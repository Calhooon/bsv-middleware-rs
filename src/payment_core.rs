//! The BRC-29 payment-output rule: one verifier, six words, no runtime.
//!
//! This module names no axum, tokio, reqwest or worker type and nothing else in
//! this crate: it uses `bsv-middleware-core` (the payment check), `bsv-rs`
//! (the streaming BEEF reader, keys), `async-trait` and `std` only.
//!
//! The verdict is a word, never a boolean ([`PaymentVerdict`]); the header
//! service is a trait ([`HeaderService`]) passed as an `Option`, and `None` is
//! [`PaymentVerdict::NoHeaderService`] before any other check. The rule is
//! pinned by `tests/vectors/brc29-payment-vectors.json` (22 cases, a
//! byte-pinned copy of the canonical file the stack review repository owns),
//! run in `tests/conformance_brc29.rs`.
//!
//! # One check, the core's
//!
//! The full verifiers ([`verify_payment`], [`verify_payment_async`]) hold no
//! reading of a payment of their own: they hand the payment, the expected
//! script and the host's [`HeaderService`] to `bsv-middleware-core`'s
//! payment check and give its answer in this crate's types. The check judges
//! a payment's scripts under the node's word of the spend's era:
//!
//! - the spend has one height: the tip plus one, or the highest height the
//!   payment's proofs give plus one, whichever is greater; with no tip, the
//!   latest activation the chain's parameters know;
//! - a coin whose creator the payment proves at or above the Genesis height
//!   is read in the era of its proven height;
//! - a coin whose creator the payment does not prove is read under every era
//!   its height can lie in: all pass, taken; all fail, refused; they differ,
//!   not judged;
//! - a coin proven below the Genesis height, or whose height can lie below
//!   it, is not judged (`beforeGenesis`): no script is read under the rules
//!   before Genesis;
//! - a height comes only from a root the header service carries;
//! - what the check does not settle is [`UnverifiableReason::NotJudged`], no
//!   verdict on the payment.
//!
//! # A host's bound on a payment's bytes
//!
//! A door that takes a payment's bytes from a request reads at most a
//! figure of them, [`DEFAULT_PAYMENT_BYTES_LIMIT`] (614,400 bytes, 600 KiB)
//! unless the host names another, and answers a larger payment
//! [`UnverifiableReason::SizeNotJudged`] before any of it is parsed or
//! verified: a bound of the host, not a rule of the chain, and no verdict on
//! the payment. The check holds a payment whole while it judges it, so every
//! full verifier reads under such a figure: [`verify_payment`] and
//! [`verify_payment_async`] under the default,
//! [`verify_payment_with_bytes_limit`] and
//! [`verify_payment_async_with_bytes_limit`] under the caller's, the Axum
//! gate (`crate::axum_layer`) under its own. No count bounds a payment within
//! the figure. An ordinary payment is
//! about a kilobyte (in 727 real payments the median was 1.2 KB and the
//! largest 434 KB); a host that must read a larger payment names its figure.
//! The check's working memory is a multiple of the payment's bytes
//! ([`verify_payment_with_bytes_limit`] gives the measure): a host that names
//! a larger figure sizes its memory by it.
//! The figure is provisional: it is read again at each bsv-rs pin of this
//! crate and raised to the door's natural figure when a pin allows it.
//!
//! Order of checks:
//! 1. a header service is configured, else `NoHeaderService`, before the
//!    source is read;
//! 2. the payment is within the figure, else `SizeNotJudged`;
//! 3. the payment is Atomic BEEF (BRC-95), else `NotAtomic`: a V1 or V2 BEEF
//!    with no Atomic prefix does not name its transaction;
//! 4. the bytes are a valid BEEF by the streaming reader (its frame, each
//!    BUMP's own root, its structure), else `InvalidBeef`; the transaction
//!    the prefix names has output `output_index`, its script the expected
//!    one, else `WrongScript`, its satoshis at least the price, else
//!    `Underpaid`; the BEEF carries a proof, else `NoProof`;
//! 5. every merkle root the BUMPs compute, lowest height first, is the header
//!    service's root at that height (case-insensitive hex): a different root
//!    is `RootMismatch`, a lookup that cannot answer is `Unverifiable` (fail
//!    closed; a mismatch at any height still wins over an outage at another);
//! 6. the scripts of every unproven transaction run under the node's word of
//!    the spend's era, else `SpendRefused` or a decline;
//! 7. `Verified { satoshis }`, the amount read from the output.
//!
//! No header is asked for a payment steps 1 to 4 refuse, and no script runs
//! before every root is held to a header.

use async_trait::async_trait;
use bsv_middleware_core as core_check;
pub use bsv_rs::block::ChainParams;
use bsv_rs::primitives::PublicKey;
pub use bsv_rs::transaction::beef_stream::ChainTip;
use bsv_rs::transaction::beef_stream::{display_hex, Step, TxBody};
use bsv_rs::transaction::{
    BeefDecoder, Element, Refusal, Transaction, ATOMIC_BEEF, BEEF_V1, BEEF_V2,
};
use bsv_rs::wallet::{Counterparty, GetPublicKeyArgs, ProtoWallet, Protocol, SecurityLevel};
use std::io::Read;

pub use bsv_rs::transaction::beef_stream::{MiningCheck, SpendRefusal};
pub use bsv_rs::transaction::{AsyncByteSource, Kind, Reason};

/// The BRC-29 payment protocol name (security level 2), the protocol the
/// payer derives the paying key under.
pub const BRC29_PROTOCOL_NAME: &str = "3241645161d8";

/// The bytes read from a [`Read`] at a time.
const CHUNK: usize = 16 * 1024;

/// The memory budget of each input's script run in the payment door, in
/// bytes per stack: bsv-rs's `script::LEGACY_DEFAULT_MEMORY_LIMIT`,
/// 32,000,000. A spend whose stacks, or one step's working memory, would
/// pass it is declined before the allocation: `Unverifiable(SpendRefused)`
/// with `SpendRefusal::Resource`, a decline
/// ([`UnverifiableReason::is_decline`]), no verdict on the script.
const SCRIPT_MEMORY_LIMIT: usize = bsv_rs::script::LEGACY_DEFAULT_MEMORY_LIMIT;

/// The most a door reads of a payment's bytes unless the host names another
/// figure: 614,400 bytes (600 KiB). A larger payment is
/// [`UnverifiableReason::SizeNotJudged`], answered 413 [`ERR_PAYMENT_SIZE`].
pub const DEFAULT_PAYMENT_BYTES_LIMIT: usize = 614_400;

/// The code of the 413 answer to [`UnverifiableReason::SizeNotJudged`]: the
/// payment was not judged, because it is longer than the host reads.
pub const ERR_PAYMENT_SIZE: &str = "ERR_PAYMENT_SIZE";

/// What a payment with no Atomic prefix is answered, at every door.
pub(crate) const NOT_ATOMIC: &str = "The payment transaction is not Atomic BEEF. Send the payment as Atomic BEEF (BRC-95): the prefix 01010101 and the payment's txid, then the BEEF of the payment and its ancestry, as a BRC-100 wallet's createAction returns it.";

/// What a payment verifier answers: six words, never a boolean.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PaymentVerdict {
    /// Accept: the output pays the derived key at least the price and every
    /// merkle root is a block header's. `satoshis` is the amount read from
    /// the output, which may exceed the price.
    Verified {
        /// Satoshis in the paying output.
        satoshis: u64,
    },
    /// Refuse: the output pays the derived key less than the price.
    Underpaid {
        /// Satoshis in the paying output.
        paid: u64,
        /// The price.
        required: u64,
    },
    /// Refuse: the output is not locked to the expected BRC-29 script.
    WrongScript {
        /// The script the server derived.
        expected: Vec<u8>,
        /// The script the output carries.
        actual: Vec<u8>,
    },
    /// Refuse: no header service is configured. A server fault (5xx), never a
    /// client error; checked before anything else.
    NoHeaderService,
    /// Refuse: the header at `height` carries a different merkle root than the
    /// proof computes. A fraud signal.
    RootMismatch {
        /// The proof's block height.
        height: u32,
        /// The root the proof computes (not the header service's).
        merkle_root: String,
    },
    /// Refuse: the payment cannot be verified; the reason says whose fault.
    Unverifiable(UnverifiableReason),
}

/// Why a payment is [`PaymentVerdict::Unverifiable`].
///
/// A refusal is for what a payment's bytes say. [`SizeNotJudged`](Self::SizeNotJudged) is the answer to a payment
/// past the figure a door reads, given before any of it is parsed: no verdict
/// on the payment.
///
/// Non-exhaustive: a reason may be added in a minor release, so a match on
/// it carries a catch-all arm. The six words of [`PaymentVerdict`] are the
/// contract and stay exhaustive.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum UnverifiableReason {
    /// The verifier has no mining tip for a contextual check: the host's
    /// header service could not answer [`HeaderService::mining_tip`]. A
    /// server-side condition (5xx), never an invalid transaction verdict.
    MiningContextUnavailable {
        /// Transaction or input offset.
        offset: u64,
        /// Spending transaction in display hex.
        txid: String,
        /// Input, when named.
        input: Option<u32>,
        /// Check whose context is absent.
        check: MiningCheck,
    },
    /// Not judged: the payment needs the chain's tip for a check (a spend of
    /// a coinbase output, judged by its depth; a time-locked transaction,
    /// judged for its finality), and this host names no mining tip
    /// ([`HeaderService::mining_tip`] answers `None`). A bound of this host,
    /// not a rule of the chain, and no verdict on the payment
    /// ([`is_decline`](Self::is_decline)); the Axum gate answers it 422
    /// `ERR_PAYMENT_NOT_JUDGED`.
    MiningTipNotNamed {
        /// Transaction or input offset.
        offset: u64,
        /// Spending transaction in display hex.
        txid: String,
        /// Input, when named.
        input: Option<u32>,
        /// The check that reads the tip.
        check: MiningCheck,
    },
    /// The BEEF's bytes are invalid: the offset of the byte and one of the
    /// streaming reader's kinds ([`Kind`]). The reading stopped there.
    InvalidBeef {
        /// The stream offset of the byte the refusal names.
        offset: u64,
        /// The kind.
        kind: Kind,
        /// The kind with its data.
        reason: Reason,
    },
    /// The BEEF's bytes are well formed up to `offset` and the script
    /// interpreter refused a spend of an unproven transaction.
    SpendRefused {
        /// The offset of the input (or of the transaction, for the value
        /// rule).
        offset: u64,
        /// The spending transaction (display hex).
        txid: String,
        /// The input, when one input is named.
        input: Option<u32>,
        /// Why.
        why: SpendRefusal,
    },
    /// The bytes are not a BEEF and not a raw transaction (the output-only
    /// check, which reads a raw transaction).
    MalformedTransaction(String),
    /// The BEEF carries no raw transaction: nothing pays.
    NoTransaction,
    /// The subject transaction has no output at the index that is paid.
    OutputMissing {
        /// The index the payment names.
        output_index: u32,
        /// How many outputs the transaction has.
        output_count: usize,
    },
    /// The derivation inputs do not name a key (the sender identity is not a
    /// public key).
    KeyDerivation(String),
    /// The BEEF is valid and gives no root to check: it carries no BUMP, or
    /// an unproven transaction has no input, so nothing beneath it is proven.
    /// Since bsv-rs 0.4.1 the reader refuses a transaction with no input
    /// first (`InvalidBeef` with `NoInputs`); this rule stays beneath it.
    NoProof,
    /// The header service could not answer for `height` (outage, timeout,
    /// height not indexed). The server's side, not the payer's.
    HeaderLookupFailed {
        /// The height asked for.
        height: u32,
        /// What the service said.
        reason: String,
    },
    /// Not judged: the payment is longer than the most this host reads of a
    /// payment ([`DEFAULT_PAYMENT_BYTES_LIMIT`] unless the host names
    /// another). A bound of this host, not a rule of the chain, and no
    /// verdict on the payment; none of it was parsed or verified. The payer
    /// presents the same payment again. Answered
    /// 413 [`ERR_PAYMENT_SIZE`].
    SizeNotJudged {
        /// The payment's length in bytes, where the door knows it; `None`
        /// where the door read no further than `budget` plus one byte.
        size: Option<u64>,
        /// The most this door reads of a payment, in bytes.
        budget: u64,
    },
    /// The payment is a V1 or V2 BEEF with no Atomic prefix (BRC-95), so it
    /// does not name its own transaction. Nothing of it is read, no header is
    /// asked, and its bytes are never rewritten. The payer's side: send the
    /// same payment as Atomic BEEF. The Axum gate answers any payment that is
    /// not Atomic BEEF 400 `ERR_INVALID_PAYMENT`.
    NotAtomic,
    /// Not judged: the check did not settle a spend of an unproven
    /// transaction of the payment under the node's word of the spend's era.
    /// `cause` says why, in the wallet server's word: `coinEraUnsettled` (the
    /// coin's creator is not proven, and the eras its height can lie in read
    /// it differently), `beforeGenesis` (the coin, the spend, or an era the
    /// coin's height can lie in is before Genesis), `memoryBudget` (the
    /// payment, read whole, is past the parse budget), or `other` (a parent
    /// given by its id alone, among others). No verdict on the payment
    /// ([`is_decline`](Self::is_decline)): the payer presents the same
    /// payment again. The Axum gate answers it 422 `ERR_PAYMENT_NOT_JUDGED`
    /// with the `cause`.
    NotJudged {
        /// The offset of the input, where the reader named one; 0 where the
        /// settlement after the reading names it.
        offset: u64,
        /// The spending transaction (display hex).
        txid: String,
        /// The input, when one input is named.
        input: Option<u32>,
        /// The cause's word.
        cause: &'static str,
        /// The cause in words.
        detail: String,
    },
    /// No door answers it since 0.7.2, which answers a BEEF with no Atomic
    /// prefix [`NotAtomic`](Self::NotAtomic); kept for a host's match. The
    /// answer to a BEEF with no Atomic prefix whose
    /// transaction written last is spent by an unproven entry of the same
    /// BEEF (an input of that entry names it, whichever output), by the
    /// reader's own answer (bsv-rs's `LastEntrySpend::UnprovenSpender`). The
    /// door judges the transaction written last as the payment, and the
    /// payment is one no unproven entry of the BEEF spends; an entry proven by
    /// a BUMP is a mined transaction whose root the door holds to a header,
    /// and is not counted. Nothing further is read of the payment. The
    /// payer's side: write the payment last, or name it with an Atomic
    /// prefix. The Axum gate answers it 400 `ERR_SUBJECT_NOT_LAST`.
    SubjectNotLast {
        /// The transaction written last (display hex).
        last: String,
        /// The earliest unproven entry, in wire order, that spends it
        /// (display hex).
        spent_by: String,
    },
    /// No door answers it since 0.7.2, as
    /// [`SubjectNotLast`](Self::SubjectNotLast). The answer to a BEEF with no
    /// Atomic prefix for which the
    /// reader cannot tell whether another entry spends the transaction
    /// written last (bsv-rs's `LastEntrySpend::NotDetermined`): at these
    /// doors, a transaction written last whose txid is also written earlier
    /// in the BEEF, in full or as a txid alone. Never accepted; nothing
    /// further is read of the payment. The payer's side: write each
    /// transaction once with the payment last, or name the payment with an
    /// Atomic prefix. The Axum gate answers it 400
    /// `ERR_SUBJECT_NOT_DETERMINED`.
    SubjectNotDetermined {
        /// The transaction written last (display hex).
        last: String,
        /// Why the reader cannot tell, as bsv-rs names it
        /// (`LastEntryUndetermined`, e.g. `RepeatedLastEntry`).
        reason: String,
    },
}

impl UnverifiableReason {
    /// True when the server, not the payment, is why it cannot be verified.
    pub fn is_server_side(&self) -> bool {
        matches!(
            self,
            Self::HeaderLookupFailed { .. } | Self::MiningContextUnavailable { .. }
        )
    }

    /// True for [`SizeNotJudged`](Self::SizeNotJudged): the payment is
    /// longer than the most this host reads of a payment and was not judged.
    pub fn is_size_decline(&self) -> bool {
        matches!(self, Self::SizeNotJudged { .. })
    }

    /// True when the payment was not judged at a bound of this host, by type:
    /// [`SizeNotJudged`](Self::SizeNotJudged), and a
    /// [`SpendRefused`](Self::SpendRefused) whose `why` bsv-rs reads as a
    /// decline (`SpendRefusal::is_decline`: a resource bound such as the
    /// script memory budget, or the reader's `NotJudged`); or where the check
    /// did not settle a spend ([`NotJudged`](Self::NotJudged)). No verdict on
    /// the payment; the Axum gate answers a declined spend 422
    /// `ERR_PAYMENT_NOT_JUDGED`.
    pub fn is_decline(&self) -> bool {
        match self {
            Self::SizeNotJudged { .. }
            | Self::MiningTipNotNamed { .. }
            | Self::NotJudged { .. } => true,
            Self::SpendRefused { why, .. } => why.is_decline(),
            _ => false,
        }
    }

    fn invalid(refusal: Refusal) -> Self {
        Self::InvalidBeef {
            offset: refusal.offset,
            kind: refusal.reason.kind(),
            reason: refusal.reason,
        }
    }
}

impl PaymentVerdict {
    /// True only for [`PaymentVerdict::Verified`].
    pub fn is_verified(&self) -> bool {
        matches!(self, Self::Verified { .. })
    }
}

impl std::fmt::Display for PaymentVerdict {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Verified { satoshis } => write!(f, "payment verified: {} satoshis", satoshis),
            Self::Underpaid { paid, required } => write!(
                f,
                "payment output carries {} satoshis, {} required",
                paid, required
            ),
            Self::WrongScript { .. } => {
                write!(f, "payment output is not locked to the server's BRC-29 key")
            }
            Self::NoHeaderService => write!(f, "no header service is configured"),
            Self::RootMismatch {
                height,
                merkle_root,
            } => write!(
                f,
                "merkle root {} does not match the block header at height {}",
                merkle_root, height
            ),
            Self::Unverifiable(reason) => write!(f, "payment cannot be verified: {}", reason),
        }
    }
}

impl std::fmt::Display for UnverifiableReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MiningContextUnavailable { offset, txid, input, check } => {
                write!(f, "mining context unavailable for {:?}: transaction {} at offset {} input {:?}", check, txid, offset, input)
            }
            Self::MiningTipNotNamed { txid, input, check, .. } => {
                write!(f, "Not judged: transaction {txid}")?;
                if let Some(input) = input {
                    write!(f, " input {input}")?;
                }
                let what = match check {
                    MiningCheck::CoinbaseMaturity => {
                        " spends a coinbase output, whose maturity is judged by its depth below the chain's tip"
                    }
                    MiningCheck::Finality => {
                        " is time-locked, and its finality is judged against the chain's tip"
                    }
                    _ => " needs the chain's tip for a check",
                };
                write!(
                    f,
                    "{what}, and this host names no mining tip: a bound of this host, not a rule of the chain, and no verdict on the payment. Present the same payment again; do not pay a second time for it."
                )
            }
            Self::InvalidBeef { offset, kind, .. } => {
                write!(f, "BEEF is invalid at offset {}: {:?}", offset, kind)
            }
            Self::SpendRefused {
                offset,
                txid,
                input,
                why,
            } => {
                write!(f, "transaction {} at offset {} ", txid, offset)?;
                if let Some(input) = input {
                    write!(f, "input {} ", input)?;
                }
                if why.is_decline() {
                    write!(
                        f,
                        "is not judged: {:?}: a bound of this host, not a rule of the chain, and no verdict on the payment. Present the same payment again once transaction {} has its proof; do not pay a second time for it.",
                        why, txid
                    )
                } else {
                    write!(f, "does not spend: {:?}", why)
                }
            }
            Self::MalformedTransaction(e) => write!(f, "transaction is malformed: {}", e),
            Self::NoTransaction => write!(f, "BEEF carries no raw transaction"),
            Self::OutputMissing {
                output_index,
                output_count,
            } => write!(
                f,
                "output {} is missing (transaction has {} outputs)",
                output_index, output_count
            ),
            Self::KeyDerivation(e) => write!(f, "key derivation failed: {}", e),
            Self::NoProof => write!(
                f,
                "BEEF gives no merkle root to check (no BUMP, or an unproven transaction with no input)"
            ),
            Self::HeaderLookupFailed { height, reason } => {
                write!(
                    f,
                    "header service could not answer at height {}: {}",
                    height, reason
                )
            }
            Self::SizeNotJudged {
                size: Some(size),
                budget,
            } => write!(
                f,
                "Not judged: this payment is {size} bytes, and this host reads at most {budget} bytes of a payment: a bound of this host, not a rule of the chain, and no verdict on the payment. Present the same payment again after the next block: if its size is unconfirmed ancestry, it will be smaller. Do not pay a second time for it."
            ),
            Self::NotAtomic => f.write_str(NOT_ATOMIC),
            Self::NotJudged {
                txid,
                input,
                cause,
                detail,
                ..
            } => {
                write!(f, "Not judged ({cause}): ")?;
                if let Some(input) = input {
                    write!(f, "input {input} of ")?;
                }
                write!(
                    f,
                    "transaction {txid}: {detail}. No verdict on the payment: present the same payment again; do not pay a second time for it."
                )
            }
            Self::SubjectNotLast { last, spent_by } => write!(
                f,
                "This door judges the transaction written last: write the payment last. The transaction written last is {last}; {spent_by}, written before it, spends it."
            ),
            Self::SubjectNotDetermined { last, reason } => {
                write!(
                    f,
                    "This door judges the transaction written last and cannot tell whether another entry of this BEEF spends it: "
                )?;
                if reason == "RepeatedLastEntry" {
                    write!(f, "{last}, written last, is also written before it.")?;
                } else {
                    write!(f, "the transaction written last is {last} ({reason}).")?;
                }
                write!(
                    f,
                    " Write each transaction once with the payment last, or name the payment with an Atomic prefix."
                )
            }
            Self::SizeNotJudged { size: None, budget } => write!(
                f,
                "Not judged: this payment is more than {budget} bytes, the most this host reads of a payment: a bound of this host, not a rule of the chain, and no verdict on the payment. Present the same payment again after the next block: if its size is unconfirmed ancestry, it will be smaller. Do not pay a second time for it."
            ),
        }
    }
}

/// The header service could not answer (outage, timeout, height not indexed,
/// unreadable reply).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeaderLookupError(pub String);

/// A source of block headers: the merkle root of the block at a height.
///
/// The verifier compares the answer with the proof's root, so the comparison
/// rules (case-insensitive hex; a different root is fraud, no answer is not)
/// live in one place and an implementation only fetches.
#[async_trait]
pub trait HeaderService: Send + Sync {
    /// The merkle root (hex) of the block at `height`, or why it cannot say.
    async fn merkle_root_at(&self, height: u32) -> Result<String, HeaderLookupError>;

    /// The chain's tip, for the checks that read it: a spend of a coinbase
    /// output (judged by its depth below the tip), a time-locked transaction
    /// (judged for its finality), and, through
    /// [`tip_height`](Self::tip_height), the era of the spend. The full checks
    /// ask for the tip at most once a payment, after its roots.
    ///
    /// `Ok(None)`, the provided answer, names no tip: the spend is judged at
    /// the latest activation [`chain_params`](Self::chain_params) knows, and a
    /// payment whose coinbase or time lock only a tip settles is not judged
    /// here, [`UnverifiableReason::MiningTipNotNamed`] (the Axum gate's 422
    /// `ERR_PAYMENT_NOT_JUDGED`). `Err` is the service unable to answer: such
    /// a payment is then [`UnverifiableReason::MiningContextUnavailable`],
    /// the server's own condition (503).
    async fn mining_tip(&self) -> Result<Option<ChainTip>, HeaderLookupError> {
        Ok(None)
    }

    /// The chain whose headers this service holds: its parameters, the
    /// Genesis and Chronicle activation heights among them, under which the
    /// full checks judge a payment's scripts. Mainnet's unless the host says
    /// otherwise: a service of another chain names its own.
    fn chain_params(&self) -> ChainParams {
        ChainParams::mainnet()
    }

    /// The tip's height alone, asked where only the spend's era is in
    /// question (no time lock and no coinbase spent). By default the height
    /// of [`mining_tip`](Self::mining_tip); a service that can answer the
    /// height in fewer requests answers it here. With no height
    /// (`Ok(None)` or `Err`) the spend is judged at the latest activation
    /// [`chain_params`](Self::chain_params) knows.
    async fn tip_height(&self) -> Result<Option<u32>, HeaderLookupError> {
        Ok(self.mining_tip().await?.map(|tip| tip.height))
    }
}

/// A host's [`HeaderService`] as the core's: the one adapter between the two
/// traits.
struct CoreHeaders<'a>(&'a dyn HeaderService);

impl core_check::HeaderService for CoreHeaders<'_> {
    async fn mining_tip(&self) -> Result<Option<ChainTip>, core_check::ServiceError> {
        self.0.mining_tip().await.map_err(service_error)
    }

    async fn merkle_root(
        &self,
        height: u32,
    ) -> Result<Option<core_check::MerkleRoot>, core_check::ServiceError> {
        match self.0.merkle_root_at(height).await {
            Ok(root) => Ok(Some(core_check::MerkleRoot::new(root))),
            Err(e) => Err(service_error(e)),
        }
    }

    fn chain_params(&self) -> ChainParams {
        self.0.chain_params()
    }

    async fn tip_height(&self) -> Result<Option<u32>, core_check::ServiceError> {
        self.0.tip_height().await.map_err(service_error)
    }
}

fn service_error(HeaderLookupError(reason): HeaderLookupError) -> core_check::ServiceError {
    core_check::ServiceError::new(reason)
}

/// One payment to verify: the output that is paid, the script it must carry
/// ([`brc29_locking_script`]) and the price. The transaction is the byte
/// source handed to the verifier beside it.
#[derive(Debug, Clone, Copy)]
pub struct PaymentToVerify<'a> {
    /// The output that is internalized (the reference uses 0).
    pub output_index: u32,
    /// The P2PKH script the server derived for this payment.
    pub expected_script: &'a [u8],
    /// The price in satoshis.
    pub required_satoshis: u64,
}

/// The P2PKH locking script a BRC-29 payment to `wallet` must carry.
///
/// The recipient's side of the derivation: protocol `[2, "3241645161d8"]`,
/// key ID `"<prefix> <suffix>"`, counterparty the sender, for self. The payer
/// derives the same public key for the counterparty `wallet` (BRC-42).
pub fn brc29_locking_script(
    wallet: &ProtoWallet,
    derivation_prefix: &str,
    derivation_suffix: &str,
    sender_identity_key: &str,
) -> Result<Vec<u8>, UnverifiableReason> {
    let derivation = |e: bsv_rs::Error| UnverifiableReason::KeyDerivation(e.to_string());
    let sender = PublicKey::from_hex(sender_identity_key).map_err(derivation)?;
    let derived = wallet
        .get_public_key(GetPublicKeyArgs {
            identity_key: false,
            protocol_id: Some(Protocol::new(
                SecurityLevel::Counterparty,
                BRC29_PROTOCOL_NAME,
            )),
            key_id: Some(format!("{} {}", derivation_prefix, derivation_suffix)),
            counterparty: Some(Counterparty::Other(sender)),
            for_self: Some(true),
            privileged: None,
            privileged_reason: None,
            seek_permission: None,
        })
        .map_err(derivation)?;
    let hash = PublicKey::from_hex(&derived.public_key)
        .map_err(derivation)?
        .hash160();
    let mut script = Vec::with_capacity(25);
    script.extend_from_slice(&[0x76, 0xa9, 0x14]);
    script.extend_from_slice(&hash);
    script.extend_from_slice(&[0x88, 0xac]);
    Ok(script)
}

/// The full check of a payment read from `transaction`, by
/// `bsv-middleware-core`'s payment check (the module documentation gives its
/// rule and its order).
///
/// `transaction` is any [`Read`] positioned at the leading byte of an Atomic
/// BEEF: a slice (`&bytes[..]`), a file, a decoder over a transport. At most
/// [`DEFAULT_PAYMENT_BYTES_LIMIT`] bytes of it are read, and held while the
/// payment is judged; a longer payment is
/// [`UnverifiableReason::SizeNotJudged`]
/// ([`verify_payment_with_bytes_limit`] takes another figure). Each input's
/// script runs under a memory budget of 32,000,000 bytes per stack. For a body
/// that arrives in chunks use [`verify_payment_async`].
///
/// `header_service` is `None` when the deployment has none: the answer is
/// [`PaymentVerdict::NoHeaderService`] before the source is read.
///
/// The source is read inside this future, before the first header is asked:
/// a `Read` that blocks holds the task while it does.
///
/// `Err` is the source's failure, an expected script that is empty (of kind
/// `InvalidInput`, before the source is read), or an answer of the check this
/// crate does not read (one a later release adds). It says nothing about the
/// payment and is never an acceptance.
pub async fn verify_payment<R: Read>(
    payment: &PaymentToVerify<'_>,
    transaction: R,
    header_service: Option<&dyn HeaderService>,
) -> std::io::Result<PaymentVerdict> {
    verify_payment_with_bytes_limit(
        payment,
        transaction,
        header_service,
        DEFAULT_PAYMENT_BYTES_LIMIT,
    )
    .await
}

/// [`verify_payment`] reading at most `payment_bytes_limit` bytes of the
/// payment, for a host that needs another figure than
/// [`DEFAULT_PAYMENT_BYTES_LIMIT`].
///
/// The payment is held whole while it is judged, and the check's working
/// memory is a multiple of its bytes: measured at 34 to 42 bytes of heap for
/// each payment byte on the smallest links a chain can have (23.3 MB for a
/// payment of 558 KB). A host that names a larger figure sizes its memory by
/// that multiple of it, for each payment it judges at once.
pub async fn verify_payment_with_bytes_limit<R: Read>(
    payment: &PaymentToVerify<'_>,
    transaction: R,
    header_service: Option<&dyn HeaderService>,
    payment_bytes_limit: usize,
) -> std::io::Result<PaymentVerdict> {
    let mut source = ReadSource(transaction);
    verify_payment_async_with_bytes_limit(payment, &mut source, header_service, payment_bytes_limit)
        .await
}

/// [`verify_payment`] over a source that yields its chunks asynchronously
/// ([`AsyncByteSource`]): a request body, an object store's body stream. The
/// same check, the same figure and the same verdicts.
pub async fn verify_payment_async<S: AsyncByteSource>(
    payment: &PaymentToVerify<'_>,
    transaction: &mut S,
    header_service: Option<&dyn HeaderService>,
) -> std::io::Result<PaymentVerdict> {
    verify_payment_async_with_bytes_limit(
        payment,
        transaction,
        header_service,
        DEFAULT_PAYMENT_BYTES_LIMIT,
    )
    .await
}

/// [`verify_payment_async`] reading at most `payment_bytes_limit` bytes of
/// the payment, as [`verify_payment_with_bytes_limit`].
pub async fn verify_payment_async_with_bytes_limit<S: AsyncByteSource>(
    payment: &PaymentToVerify<'_>,
    transaction: &mut S,
    header_service: Option<&dyn HeaderService>,
    payment_bytes_limit: usize,
) -> std::io::Result<PaymentVerdict> {
    let Some(headers) = header_service else {
        return Ok(PaymentVerdict::NoHeaderService);
    };
    Ok(
        match judge(payment, transaction, headers, payment_bytes_limit).await? {
            Judged::Taken { satoshis, .. } => PaymentVerdict::Verified { satoshis },
            Judged::Refused { verdict, .. } => verdict,
        },
    )
}

/// The core's answer in this crate's types.
// The gate, which reads every member, is behind a feature.
#[allow(dead_code)]
#[derive(Debug)]
pub(crate) enum Judged {
    /// The payment is verified: its amount, and the transaction the check
    /// judged (display hex).
    Taken { satoshis: u64, txid: String },
    /// Any other word, and the refusal in the wallet server's members where
    /// it is a spend's (`code`, `cause`, `txid`, `input`, `lockTime`,
    /// `coinbaseHeight`: the core's `NodeAnswer::data`).
    Refused {
        verdict: PaymentVerdict,
        node: Option<serde_json::Value>,
    },
}

/// The core's payment check over `source`, whole: every full verifier and the
/// Axum gate judge a payment here.
pub(crate) async fn judge<S: AsyncByteSource>(
    payment: &PaymentToVerify<'_>,
    source: &mut S,
    headers: &dyn HeaderService,
    payment_bytes_limit: usize,
) -> std::io::Result<Judged> {
    let mut source = KeptError {
        source,
        error: None,
    };
    let answer = core_check::verify_brc29_script_payment_stream_with_limits(
        &hex::encode(payment.expected_script),
        &mut source,
        payment.output_index as usize,
        payment.required_satoshis,
        Some(&CoreHeaders(headers)),
        None,
        Some(SCRIPT_MEMORY_LIMIT),
        Some(payment_bytes_limit),
    )
    .await;
    match answer {
        Ok(Ok(core_check::VerifiedPayment { satoshis, txid })) => {
            Ok(Judged::Taken { satoshis, txid })
        }
        Ok(Err(refusal)) => from_core(refusal.verdict, refusal.typed),
        Err(core_check::PaymentFault::ExpectedScript(why)) => Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("the expected script is not one: {why}"),
        )),
        Err(fault) => Err(source
            .error
            .unwrap_or_else(|| std::io::Error::other(fault.to_string()))),
    }
}

/// The core's refusal in this crate's types: the one mapping. The reader's
/// own values come from `typed`, never from a text.
pub(crate) fn from_core(
    word: core_check::PaymentVerdict,
    typed: Option<core_check::ReaderRefusal>,
) -> std::io::Result<Judged> {
    use core_check::{
        PaymentVerdict as Word, ReaderRefusal as Typed, TipAnswer, UnverifiableReason as Why,
    };
    let refused = |verdict| {
        Ok(Judged::Refused {
            verdict,
            node: None,
        })
    };
    // An answer a later release of the core adds, or one no full check
    // gives: nothing this crate can read of the payment, never an acceptance.
    let unread = |answer: &dyn std::fmt::Debug| {
        std::io::Error::other(format!(
            "the payment check's answer is not one this crate reads: {answer:?}"
        ))
    };
    let reason = match word {
        Word::Underpaid { paid, required } => {
            return refused(PaymentVerdict::Underpaid { paid, required })
        }
        Word::WrongScript { expected, actual } => {
            let bytes = |script: &str| hex::decode(script).map_err(std::io::Error::other);
            return refused(PaymentVerdict::WrongScript {
                expected: bytes(&expected)?,
                actual: bytes(&actual)?,
            });
        }
        Word::NoHeaderService => return refused(PaymentVerdict::NoHeaderService),
        Word::RootMismatch { height, root } => {
            return refused(PaymentVerdict::RootMismatch {
                height,
                merkle_root: root,
            })
        }
        Word::Unverifiable { reason } => reason,
        verified @ Word::Verified { .. } => return Err(unread(&verified)),
    };
    let node = reason.node_answer().map(|answer| answer.data());
    let spend_refused = |offset, txid, input, why| UnverifiableReason::SpendRefused {
        offset,
        txid: display_hex(&txid),
        input,
        why,
    };
    let reason = match (reason, typed) {
        (_, Some(Typed::Invalid(refusal))) => UnverifiableReason::invalid(refusal),
        (
            _,
            Some(Typed::Spend {
                offset,
                txid,
                input,
                why,
            }),
        ) => spend_refused(offset, txid, input, why),
        // The host named no tip, or its service could not answer for one.
        (
            _,
            Some(Typed::Context {
                offset,
                txid,
                input,
                check,
                tip,
            }),
        ) => {
            let txid = display_hex(&txid);
            if tip == TipAnswer::NotNamed {
                UnverifiableReason::MiningTipNotNamed {
                    offset,
                    txid,
                    input,
                    check,
                }
            } else {
                UnverifiableReason::MiningContextUnavailable {
                    offset,
                    txid,
                    input,
                    check,
                }
            }
        }
        // A bound of this host on a script: a decline by its type
        // (`SpendRefusal::is_decline`). This crate names no work bound.
        (
            _,
            Some(Typed::Memory {
                offset,
                txid,
                input,
                limit,
                ..
            }),
        ) => spend_refused(offset, txid, input, SpendRefusal::Resource(limit)),
        (
            Why::WorkNotJudged { .. },
            Some(Typed::Declined {
                offset,
                txid,
                input,
                why,
            }),
        ) => spend_refused(offset, txid, input, why),
        (
            Why::WorkNotJudged { .. },
            Some(Typed::NotJudged {
                offset,
                txid,
                input,
                cause,
            }),
        ) => spend_refused(
            offset,
            txid,
            Some(input),
            SpendRefusal::NotJudged { input, cause },
        ),
        (
            Why::NotJudged {
                offset,
                txid,
                input,
                cause,
                detail,
            },
            _,
        ) => UnverifiableReason::NotJudged {
            offset,
            txid,
            input,
            cause,
            detail,
        },
        (Why::SizeNotJudged { size, budget }, _) => {
            UnverifiableReason::SizeNotJudged { size, budget }
        }
        (Why::NotAtomic, _) => UnverifiableReason::NotAtomic,
        (Why::NoTransaction, _) => UnverifiableReason::NoTransaction,
        (
            Why::OutputMissing {
                output_index,
                output_count,
            },
            _,
        ) => UnverifiableReason::OutputMissing {
            output_index,
            output_count,
        },
        (Why::NoProof { .. }, _) => UnverifiableReason::NoProof,
        (Why::HeaderLookupFailed { height, reason }, _) => {
            UnverifiableReason::HeaderLookupFailed { height, reason }
        }
        (Why::KeyDerivation(why), _) => UnverifiableReason::KeyDerivation(why),
        (Why::SubjectNotLast { last, spent_by }, _) => {
            UnverifiableReason::SubjectNotLast { last, spent_by }
        }
        (Why::SubjectNotDetermined { last, reason }, _) => {
            UnverifiableReason::SubjectNotDetermined { last, reason }
        }
        (other, _) => return Err(unread(&other)),
    };
    Ok(Judged::Refused {
        verdict: PaymentVerdict::Unverifiable(reason),
        node,
    })
}

/// A [`Read`] as a byte source, a chunk at a time.
struct ReadSource<R>(R);

impl<R: Read> AsyncByteSource for ReadSource<R> {
    async fn next_chunk(&mut self) -> std::io::Result<Option<Vec<u8>>> {
        let mut chunk = vec![0u8; CHUNK];
        loop {
            match self.0.read(&mut chunk) {
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
                Ok(0) => return Ok(None),
                Ok(n) => {
                    chunk.truncate(n);
                    return Ok(Some(chunk));
                }
            }
        }
    }
}

/// The caller's source, its own error kept: the core answers a source's
/// failure in words, and a door hands back the error itself.
struct KeptError<'s, S> {
    source: &'s mut S,
    error: Option<std::io::Error>,
}

impl<S: AsyncByteSource> AsyncByteSource for KeptError<'_, S> {
    async fn next_chunk(&mut self) -> std::io::Result<Option<Vec<u8>>> {
        match self.source.next_chunk().await {
            Err(e) => {
                let kind = e.kind();
                self.error = Some(e);
                Err(kind.into())
            }
            chunk => chunk,
        }
    }
}

/// The output check alone: no header service, no BEEF structure, no spends,
/// no merkle roots. Opted into by name (Rule 27) by a host whose next step
/// checks the transaction itself (a storage that verifies the BEEF before it
/// records it); it never answers `NoHeaderService` or `RootMismatch`.
///
/// A BEEF is cut into its elements as it is read, one in hand and no index;
/// its frame must be whole, and the subject is the Atomic BEEF's named
/// transaction, else the last raw transaction. A source that does not lead
/// with a BEEF version word is read to its end as one raw transaction.
/// Nothing is refused for its size or its counts.
///
/// For a BEEF with no Atomic prefix this check judges the transaction
/// written last and holds no rule about the other entries: it does not ask
/// whether another entry of the BEEF spends that transaction. The full check
/// and the Axum gate take a payment only as Atomic BEEF, which names it.
///
/// `Err` is the source's failure and says nothing about the payment.
///
/// It reads bytes of any size; the caller bounds what it hands over (the
/// Axum gate does).
pub fn verify_payment_output_only<R: Read>(
    payment: &PaymentToVerify<'_>,
    mut transaction: R,
) -> std::io::Result<PaymentVerdict> {
    let mut read = |buf: &mut [u8]| loop {
        match transaction.read(buf) {
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            other => return other,
        }
    };
    let mut lead = [0u8; 4];
    let mut have = 0;
    while have < lead.len() {
        match read(&mut lead[have..])? {
            0 => break,
            n => have += n,
        }
    }
    let mut chunk = vec![0u8; CHUNK].into_boxed_slice();
    if !leads_with_beef(&lead[..have]) {
        let mut raw = lead[..have].to_vec();
        loop {
            match read(&mut chunk)? {
                0 => return Ok(raw_transaction_output(payment, &raw)),
                n => raw.extend_from_slice(&chunk[..n]),
            }
        }
    }
    let mut tap = Tap::new(payment);
    tap.feed(&lead);
    while tap.refusal.is_none() {
        match read(&mut chunk)? {
            0 => break,
            n => tap.feed(&chunk[..n]),
        }
    }
    Ok(tap.output_only())
}

/// [`verify_payment_output_only`] over an [`AsyncByteSource`].
///
/// It reads bytes of any size; the caller bounds what it hands over (the
/// Axum gate does).
pub async fn verify_payment_output_only_async<S: AsyncByteSource>(
    payment: &PaymentToVerify<'_>,
    transaction: &mut S,
) -> std::io::Result<PaymentVerdict> {
    let mut lead = Vec::new();
    let mut ended = false;
    while lead.len() < 4 && !ended {
        match transaction.next_chunk().await? {
            Some(chunk) => lead.extend_from_slice(&chunk),
            None => ended = true,
        }
    }
    if !leads_with_beef(&lead) {
        while let Some(chunk) = transaction.next_chunk().await? {
            lead.extend_from_slice(&chunk);
        }
        return Ok(raw_transaction_output(payment, &lead));
    }
    let mut tap = Tap::new(payment);
    tap.feed(&lead);
    drop(lead);
    while tap.refusal.is_none() {
        match transaction.next_chunk().await? {
            Some(chunk) => tap.feed(&chunk),
            None => break,
        }
    }
    Ok(tap.output_only())
}

/// The bytes lead with a BEEF version word (V1, V2 or the Atomic prefix).
fn leads_with_beef(lead: &[u8]) -> bool {
    matches!(
        lead.get(..4)
            .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]])),
        Some(ATOMIC_BEEF | BEEF_V1 | BEEF_V2)
    )
}

/// What the output-only check notes of the bytes as they pass: the subject's
/// output, judged. One element in hand, nothing kept of the others.
struct Tap<'p> {
    payment: &'p PaymentToVerify<'p>,
    decoder: BeefDecoder,
    /// The frame's own fault, where the cutting stopped.
    refusal: Option<Refusal>,
    /// The output check of the subject: the Atomic BEEF's named transaction,
    /// else the last raw transaction read so far.
    paid: Option<Result<u64, PaymentVerdict>>,
}

impl<'p> Tap<'p> {
    fn new(payment: &'p PaymentToVerify<'p>) -> Self {
        Self {
            payment,
            decoder: BeefDecoder::new(),
            refusal: None,
            paid: None,
        }
    }

    /// The next bytes of the source.
    fn feed(&mut self, mut input: &[u8]) {
        if self.refusal.is_some() {
            return;
        }
        loop {
            match self.decoder.next(&mut input) {
                Ok(Step::Element(element)) => self.note(&element),
                Ok(Step::NeedMore | Step::Done) => return,
                Err(refusal) => {
                    self.refusal = Some(refusal);
                    return;
                }
            }
        }
    }

    fn note(&mut self, element: &Element) {
        let Element::Tx { txid, body, .. } = element else {
            return;
        };
        let subject = match self.decoder.subject() {
            Some(named) => named == *txid && self.paid.is_none(),
            None => true,
        };
        if subject {
            self.paid = Some(streamed_output(self.payment, body));
        }
    }

    /// The output check alone, at the source's end: the frame was whole and
    /// the subject's output pays.
    fn output_only(mut self) -> PaymentVerdict {
        let refusal = match self.refusal.take() {
            Some(refusal) => Some(refusal),
            None => self.decoder.finish().err(),
        };
        if let Some(refusal) = refusal {
            return PaymentVerdict::Unverifiable(UnverifiableReason::invalid(refusal));
        }
        match (self.paid, self.decoder.subject()) {
            (Some(Ok(satoshis)), _) => PaymentVerdict::Verified { satoshis },
            (Some(Err(verdict)), _) => verdict,
            // The reader's own word for an Atomic subject the BEEF does not
            // carry, at the prefix's 32 bytes.
            (None, Some(subject)) => PaymentVerdict::Unverifiable(UnverifiableReason::invalid(
                Refusal::new(4, Reason::SubjectMissing { subject }),
            )),
            (None, None) => PaymentVerdict::Unverifiable(UnverifiableReason::NoTransaction),
        }
    }
}

/// The output check of a transaction the stream yielded.
fn streamed_output(payment: &PaymentToVerify<'_>, body: &TxBody) -> Result<u64, PaymentVerdict> {
    let output = body.outputs.get(payment.output_index as usize);
    check_output(
        payment,
        body.outputs.len(),
        output.map(|o| (o.satoshis, &body.raw[o.script.clone()])),
    )
}

/// The output check of a raw transaction, read whole (one element).
fn raw_transaction_output(payment: &PaymentToVerify<'_>, raw: &[u8]) -> PaymentVerdict {
    let malformed =
        |e: String| PaymentVerdict::Unverifiable(UnverifiableReason::MalformedTransaction(e));
    let transaction = match Transaction::from_binary(raw) {
        Ok(transaction) => transaction,
        Err(e) => return malformed(e.to_string()),
    };
    let output = match transaction.outputs().get(payment.output_index as usize) {
        None => None,
        Some(output) => match output.satoshis {
            Some(satoshis) => Some((satoshis, output.locking_script.to_binary())),
            None => return malformed("output carries no amount".to_string()),
        },
    };
    let checked = check_output(
        payment,
        transaction.outputs().len(),
        output
            .as_ref()
            .map(|(satoshis, script)| (*satoshis, &script[..])),
    );
    match checked {
        Ok(satoshis) => PaymentVerdict::Verified { satoshis },
        Err(verdict) => verdict,
    }
}

/// Script first, then amount; the satoshis on success.
fn check_output(
    payment: &PaymentToVerify<'_>,
    output_count: usize,
    output: Option<(u64, &[u8])>,
) -> Result<u64, PaymentVerdict> {
    let (paid, actual) = output.ok_or(PaymentVerdict::Unverifiable(
        UnverifiableReason::OutputMissing {
            output_index: payment.output_index,
            output_count,
        },
    ))?;
    if actual != payment.expected_script {
        return Err(PaymentVerdict::WrongScript {
            expected: payment.expected_script.to_vec(),
            actual: actual.to_vec(),
        });
    }
    if paid < payment.required_satoshis {
        return Err(PaymentVerdict::Underpaid {
            paid,
            required: payment.required_satoshis,
        });
    }
    Ok(paid)
}

/// A payment's bytes from `source`, at most `budget` of them: `Ok(None)` once
/// the source gives one byte past `budget`, without pulling again and without
/// keeping that chunk. Nothing is parsed here. The buffer grows by doubling
/// and is never reserved past `budget + 1` bytes.
// Called by the gate, which is behind a feature.
#[allow(dead_code)]
pub(crate) async fn read_at_most<S: AsyncByteSource>(
    source: &mut S,
    budget: usize,
) -> std::io::Result<Option<Vec<u8>>> {
    let mut bytes = Vec::new();
    while let Some(chunk) = source.next_chunk().await? {
        if chunk.len() > budget - bytes.len() {
            return Ok(None);
        }
        reserve_within(&mut bytes, chunk.len(), budget.saturating_add(1));
        bytes.extend_from_slice(&chunk);
    }
    Ok(Some(bytes))
}

/// Room in `bytes` for `extra` more, growing by doubling as `Vec` does but
/// never reserving past `ceiling` bytes in all. The caller keeps
/// `bytes.len() + extra` at or below `ceiling`.
// Called by the gate, which is behind a feature.
#[allow(dead_code)]
fn reserve_within(bytes: &mut Vec<u8>, extra: usize, ceiling: usize) {
    let need = bytes.len() + extra;
    if need <= bytes.capacity() {
        return;
    }
    let target = need.max(bytes.capacity().saturating_mul(2)).min(ceiling);
    bytes.reserve_exact(target - bytes.len());
}

/// The base URL of a configured header service, or `None` when the value
/// names none: unset, blank, the reserved `.invalid` TLD in any spelling, or
/// a value whose host cannot be classified without decoding.
///
/// For a [`HeaderService`] built from a configured URL: `None` here means the
/// host passes `None` to [`verify_payment`] and gets `NoHeaderService`. Ported
/// from `bsv-middleware-cloudflare@dabfb78 src/payment_verify.rs:204-287`
/// (`header_service_host`, `resolve_header_service`); trims surrounding
/// whitespace and trailing slashes, then requires an `http`/`https` scheme, an
/// ASCII authority with no userinfo (`@`) or percent-encoding, no backslash,
/// whitespace or control character anywhere, a host that is a bracketed IPv6
/// literal or dot-separated hostname labels (one optional trailing dot), and
/// an optional decimal port that fits 16 bits. The host is lowercased and its
/// trailing dot stripped before the `.invalid` test.
pub fn header_service_url(configured: Option<&str>) -> Option<&str> {
    let base = configured
        .map(str::trim)
        .unwrap_or("")
        .trim_end_matches('/');
    if base.is_empty() {
        return None;
    }
    let host = header_service_host(base)?;
    if host == "invalid" || host.ends_with(".invalid") {
        return None;
    }
    Some(base)
}

fn header_service_host(base: &str) -> Option<String> {
    if base
        .chars()
        .any(|c| c == '\\' || c.is_whitespace() || c.is_control())
    {
        return None;
    }
    let (scheme, rest) = base.split_once("://")?;
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        return None;
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || !authority.is_ascii() || authority.contains(['@', '%']) {
        return None;
    }
    let (host, port_suffix) = match authority.strip_prefix('[') {
        Some(after_bracket) => {
            let (literal, after) = after_bracket.split_once(']')?;
            literal.parse::<std::net::Ipv6Addr>().ok()?;
            (literal, after)
        }
        None => authority.split_at(authority.find(':').unwrap_or(authority.len())),
    };
    match port_suffix.strip_prefix(':') {
        Some(port) => {
            if port.is_empty()
                || !port.bytes().all(|b| b.is_ascii_digit())
                || port.parse::<u16>().is_err()
            {
                return None;
            }
        }
        None if port_suffix.is_empty() => {}
        None => return None,
    }
    let host = host.to_ascii_lowercase();
    if authority.starts_with('[') {
        return Some(host);
    }
    let name = host.strip_suffix('.').unwrap_or(&host);
    let label_ok = |label: &str| {
        !label.is_empty()
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    };
    if name.is_empty() || !name.split('.').all(label_ok) {
        return None;
    }
    Some(name.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use bsv_rs::primitives::bsv::sighash::{
        compute_sighash_for_signing, parse_transaction, SighashParams, SIGHASH_ALL, SIGHASH_FORKID,
    };
    use bsv_rs::primitives::bsv::TransactionSignature;
    use bsv_rs::primitives::PrivateKey;
    use bsv_rs::script::{LockingScript, Script, SigningContext, UnlockingScript};
    use bsv_rs::transaction::{
        Beef, MerklePath, MerklePathLeaf, TransactionInput, TransactionOutput, Txid,
    };
    use std::collections::HashMap;
    use std::sync::Mutex;

    /// The futures a multi-threaded host awaits are `Send`: the core's check
    /// over this crate's header adapter, and the doors over a slice.
    #[test]
    fn the_checks_futures_are_send() {
        fn send<T: Send>(future: T) -> T {
            future
        }
        let headers = StubHeaders::answering(HEIGHT, Ok(String::new()));
        let headers: &dyn HeaderService = &headers;
        let core_headers = CoreHeaders(headers);
        let mut source = core_check::SliceSource::new(b"");
        drop(send(
            core_check::verify_brc29_script_payment_stream_with_limits(
                "51",
                &mut source,
                0,
                PRICE,
                Some(&core_headers),
                None,
                Some(SCRIPT_MEMORY_LIMIT),
                None,
            ),
        ));
        let paid = payment(0, &[0x51]);
        drop(send(verify_payment::<&[u8]>(&paid, b"", Some(headers))));
        let mut source = core_check::SliceSource::new(b"");
        drop(send(verify_payment_async(
            &paid,
            &mut source,
            Some(headers),
        )));
    }

    const SERVER_KEY: &str = "0000000000000000000000000000000000000000000000000000000000000001";
    const SENDER_KEY: &str = "0000000000000000000000000000000000000000000000000000000000000002";
    const PREFIX: &str = "cHJlZml4LW5vbmNlLTAwMDAwMDAwMDAwMDAwMDA=";
    const SUFFIX: &str = "c3VmZml4";
    const PRICE: u64 = 100;
    const HEIGHT: u32 = 850_000;

    fn wallet(hex: &str) -> ProtoWallet {
        ProtoWallet::new(Some(PrivateKey::from_hex(hex).unwrap()))
    }

    fn p2pkh(hash: &[u8; 20]) -> Vec<u8> {
        let mut s = vec![0x76, 0xa9, 0x14];
        s.extend_from_slice(hash);
        s.extend_from_slice(&[0x88, 0xac]);
        s
    }

    /// The payer's side of BRC-29, independent of `brc29_locking_script`.
    fn payer_script() -> Vec<u8> {
        let derived = wallet(SENDER_KEY)
            .get_public_key(GetPublicKeyArgs {
                identity_key: false,
                protocol_id: Some(Protocol::new(
                    SecurityLevel::Counterparty,
                    BRC29_PROTOCOL_NAME,
                )),
                key_id: Some(format!("{} {}", PREFIX, SUFFIX)),
                counterparty: Some(Counterparty::Other(wallet(SERVER_KEY).identity_key())),
                for_self: Some(false),
                privileged: None,
                privileged_reason: None,
                seek_permission: None,
            })
            .unwrap();
        p2pkh(&PublicKey::from_hex(&derived.public_key).unwrap().hash160())
    }

    fn server_script() -> Vec<u8> {
        let sender = wallet(SENDER_KEY).identity_key().to_hex();
        brc29_locking_script(&wallet(SERVER_KEY), PREFIX, SUFFIX, &sender).unwrap()
    }

    /// A crafted payment spending a crafted, unproven parent. Never signed,
    /// never broadcast.
    fn unproven_tx(outputs: &[(u64, Vec<u8>)]) -> Transaction {
        let mut parent = coinbase(&[(10_000, p2pkh(&[7u8; 20]))]);
        // Output-only fixtures need a regular funding body; an unproven
        // coinbase is invalid under SDK 0.5.0, even in structure-only mode.
        parent.inputs_mut()[0].source_txid = Some(Txid::from_hex(&"11".repeat(32)).unwrap());
        parent.inputs_mut()[0].source_output_index = 0;
        let mut tx = Transaction::new();
        tx.add_input(TransactionInput::with_source_transaction(parent, 0))
            .unwrap();
        paying(tx, outputs)
    }

    /// `tx` with `outputs` appended.
    fn paying(mut tx: Transaction, outputs: &[(u64, Vec<u8>)]) -> Transaction {
        for (satoshis, script) in outputs {
            tx.add_output(TransactionOutput::new(
                *satoshis,
                LockingScript::from_binary(script).unwrap(),
            ))
            .unwrap();
        }
        tx
    }

    /// A root of the coinbase shape, paying `outputs`: one input, the null
    /// outpoint (the shape of bsv-rs's own one-transaction block and the
    /// Lean's `loneTx`). Nothing beneath it is in any BEEF; a BUMP proves
    /// it or nothing does.
    fn coinbase(outputs: &[(u64, Vec<u8>)]) -> Transaction {
        let mut tx = Transaction::new();
        let mut input =
            TransactionInput::new(Txid::from_hex(&"00".repeat(32)).unwrap(), 0xFFFF_FFFF);
        input.unlocking_script = Some(bsv_rs::script::UnlockingScript::new());
        tx.inputs_mut().push(input);
        paying(tx, outputs)
    }

    /// The Atomic BEEF of one payment proven by a one-leaf BUMP at `HEIGHT` (a
    /// block of one transaction: the root is the txid), and the root.
    fn proven_beef(outputs: &[(u64, Vec<u8>)]) -> (Vec<u8>, String) {
        let mut tx = Transaction::new();
        tx.add_input(TransactionInput {
            source_txid: Some(Txid::from_hex(&"11".repeat(32)).unwrap()),
            source_output_index: 0,
            ..Default::default()
        })
        .unwrap();
        for (satoshis, script) in outputs {
            tx.add_output(TransactionOutput::new(
                *satoshis,
                LockingScript::from_binary(script).unwrap(),
            ))
            .unwrap();
        }
        let txid = tx.id();
        let bump =
            MerklePath::new(HEIGHT, vec![vec![MerklePathLeaf::new_txid(0, tx.txid())]]).unwrap();
        let mut beef = Beef::new();
        beef.merge_bump(bump);
        beef.merge_transaction(tx.clone());
        (atomic(&tx, &beef.to_binary().unwrap()), txid)
    }

    /// A header service answering from a table; records the heights asked.
    struct StubHeaders {
        answers: HashMap<u32, Result<String, HeaderLookupError>>,
        asked: Mutex<Vec<u32>>,
    }

    impl StubHeaders {
        fn answering(height: u32, answer: Result<String, HeaderLookupError>) -> Self {
            Self {
                answers: HashMap::from([(height, answer)]),
                asked: Mutex::new(Vec::new()),
            }
        }
    }

    #[async_trait]
    impl HeaderService for StubHeaders {
        async fn merkle_root_at(&self, height: u32) -> Result<String, HeaderLookupError> {
            self.asked.lock().unwrap().push(height);
            self.answers
                .get(&height)
                .cloned()
                .unwrap_or_else(|| Err(HeaderLookupError("height not indexed".into())))
        }
    }

    fn payment(index: u32, script: &[u8]) -> PaymentToVerify<'_> {
        PaymentToVerify {
            output_index: index,
            expected_script: script,
            required_satoshis: PRICE,
        }
    }

    fn output_only(tx: &[u8], index: u32) -> PaymentVerdict {
        verify_payment_output_only(&payment(index, &server_script()), tx).unwrap()
    }

    // ---- the output check (P0-3's ten cases, now in words) ----

    #[test]
    fn brc29_script_matches_the_payers_derivation() {
        assert_eq!(server_script(), payer_script());
    }

    #[test]
    fn exact_price_is_verified_with_the_amount_read() {
        let tx = unproven_tx(&[(PRICE, payer_script())])
            .to_atomic_beef(true)
            .unwrap();
        assert_eq!(
            output_only(&tx, 0),
            PaymentVerdict::Verified { satoshis: PRICE }
        );
    }

    #[test]
    fn one_satoshi_under_is_underpaid() {
        let tx = unproven_tx(&[(PRICE - 1, payer_script())])
            .to_atomic_beef(true)
            .unwrap();
        assert_eq!(
            output_only(&tx, 0),
            PaymentVerdict::Underpaid {
                paid: PRICE - 1,
                required: PRICE
            }
        );
    }

    #[test]
    fn one_satoshi_over_is_verified_with_the_real_amount() {
        let tx = unproven_tx(&[(PRICE + 1, payer_script())])
            .to_atomic_beef(true)
            .unwrap();
        assert_eq!(
            output_only(&tx, 0),
            PaymentVerdict::Verified {
                satoshis: PRICE + 1
            }
        );
    }

    #[test]
    fn another_script_is_wrong_script_and_carries_both() {
        let tx = unproven_tx(&[(PRICE, p2pkh(&[9u8; 20]))])
            .to_atomic_beef(true)
            .unwrap();
        assert_eq!(
            output_only(&tx, 0),
            PaymentVerdict::WrongScript {
                expected: server_script(),
                actual: p2pkh(&[9u8; 20])
            }
        );
    }

    #[test]
    fn the_derived_output_at_another_index_does_not_pay_the_named_one() {
        let tx = unproven_tx(&[(PRICE, p2pkh(&[9u8; 20])), (PRICE, payer_script())])
            .to_atomic_beef(true)
            .unwrap();
        assert!(matches!(
            output_only(&tx, 0),
            PaymentVerdict::WrongScript { .. }
        ));
        assert_eq!(
            output_only(&tx, 1),
            PaymentVerdict::Verified { satoshis: PRICE }
        );
    }

    #[test]
    fn a_missing_output_is_unverifiable() {
        let tx = unproven_tx(&[(PRICE, payer_script())])
            .to_atomic_beef(true)
            .unwrap();
        assert_eq!(
            output_only(&tx, 1),
            PaymentVerdict::Unverifiable(UnverifiableReason::OutputMissing {
                output_index: 1,
                output_count: 1
            })
        );
    }

    #[test]
    fn malformed_bytes_are_unverifiable() {
        // No BEEF version word leads: read as a raw transaction, and it is none.
        for bytes in [&b"not a transaction"[..], &[], &[1, 1, 1]] {
            assert!(matches!(
                output_only(bytes, 0),
                PaymentVerdict::Unverifiable(UnverifiableReason::MalformedTransaction(_))
            ));
        }
        // The Atomic prefix leads and the 32 bytes of its subject are cut
        // short: the reader names the field and where it starts.
        assert_eq!(
            output_only(&[1, 1, 1, 1, 0xff], 0),
            PaymentVerdict::Unverifiable(UnverifiableReason::InvalidBeef {
                offset: 4,
                kind: Kind::Truncated,
                reason: Reason::Truncated { needed: 32 },
            })
        );
    }

    #[test]
    fn raw_plain_and_atomic_beef_are_read_alike_by_the_output_check() {
        let tx = unproven_tx(&[(PRICE - 1, payer_script())]);
        let underpaid = PaymentVerdict::Underpaid {
            paid: PRICE - 1,
            required: PRICE,
        };
        assert_eq!(output_only(&tx.to_binary(), 0), underpaid);
        assert_eq!(output_only(&tx.to_beef(true).unwrap(), 0), underpaid);
        assert_eq!(output_only(&tx.to_atomic_beef(true).unwrap(), 0), underpaid);
    }

    #[test]
    fn a_bad_sender_key_is_a_derivation_failure() {
        assert!(matches!(
            brc29_locking_script(&wallet(SERVER_KEY), PREFIX, SUFFIX, "02zz"),
            Err(UnverifiableReason::KeyDerivation(_))
        ));
    }

    // ---- the header service and the merkle roots ----

    #[test]
    fn a_key_id_past_the_wallets_bound_is_the_payers_key_derivation() {
        // The key id is "<prefix> <suffix>"; past 800 bytes the wallet
        // refuses the payer's value, answered as a derivation failure.
        let sender = wallet(SENDER_KEY).identity_key().to_hex();
        let prefix = "p".repeat(64);
        assert!(
            brc29_locking_script(&wallet(SERVER_KEY), &prefix, &"s".repeat(735), &sender).is_ok()
        );
        for suffix_len in [736, 5_000] {
            let refused = brc29_locking_script(
                &wallet(SERVER_KEY),
                &prefix,
                &"s".repeat(suffix_len),
                &sender,
            );
            assert!(
                matches!(&refused, Err(UnverifiableReason::KeyDerivation(text)) if text.contains("800")),
                "{suffix_len}: {refused:?}"
            );
            assert!(!refused.unwrap_err().is_server_side());
        }
    }

    #[test]
    fn a_sender_key_in_a_lenient_form_derives_the_compressed_keys_script() {
        // bsv-rs 0.9 reads the reference's lenient key forms: the
        // uncompressed key and its hybrid spelling name the same point.
        let key = wallet(SENDER_KEY).identity_key();
        let uncompressed = key.to_hex_uncompressed();
        let parity = if key.to_compressed()[0] == 0x03 {
            "07"
        } else {
            "06"
        };
        let hybrid = format!("{parity}{}", &uncompressed[2..]);
        let expected = server_script();
        for form in [uncompressed.clone(), hybrid] {
            assert_eq!(
                brc29_locking_script(&wallet(SERVER_KEY), PREFIX, SUFFIX, &form).unwrap(),
                expected,
                "{form}"
            );
        }
    }

    #[tokio::test]
    async fn no_header_service_is_refused_before_the_payment_is_read() {
        let script = server_script();
        for bytes in [&b"garbage"[..], &proven_beef(&[(PRICE, payer_script())]).0] {
            assert_eq!(
                verify_payment(&payment(0, &script), bytes, None)
                    .await
                    .unwrap(),
                PaymentVerdict::NoHeaderService
            );
        }
    }

    #[tokio::test]
    async fn matching_root_in_either_case_is_verified() {
        let (beef, root) = proven_beef(&[(PRICE + 5, payer_script())]);
        for answer in [root.clone(), root.to_uppercase()] {
            let headers = StubHeaders::answering(HEIGHT, Ok(answer));
            assert_eq!(
                verify_payment(&payment(0, &server_script()), &beef[..], Some(&headers))
                    .await
                    .unwrap(),
                PaymentVerdict::Verified {
                    satoshis: PRICE + 5
                }
            );
            assert_eq!(*headers.asked.lock().unwrap(), vec![HEIGHT]);
        }
    }

    #[tokio::test]
    async fn another_root_is_root_mismatch_carrying_the_proofs_root() {
        let (beef, root) = proven_beef(&[(PRICE, payer_script())]);
        let headers = StubHeaders::answering(HEIGHT, Ok("00".repeat(32)));
        assert_eq!(
            verify_payment(&payment(0, &server_script()), &beef[..], Some(&headers))
                .await
                .unwrap(),
            PaymentVerdict::RootMismatch {
                height: HEIGHT,
                merkle_root: root
            }
        );
    }

    #[tokio::test]
    async fn a_lookup_that_cannot_answer_fails_closed_on_the_servers_side() {
        let (beef, _) = proven_beef(&[(PRICE, payer_script())]);
        let headers = StubHeaders::answering(HEIGHT, Err(HeaderLookupError("HTTP 503".into())));
        let verdict = verify_payment(&payment(0, &server_script()), &beef[..], Some(&headers))
            .await
            .unwrap();
        assert_eq!(
            verdict,
            PaymentVerdict::Unverifiable(UnverifiableReason::HeaderLookupFailed {
                height: HEIGHT,
                reason: "HTTP 503".into()
            })
        );
        let PaymentVerdict::Unverifiable(reason) = verdict else {
            unreachable!()
        };
        assert!(reason.is_server_side());
    }

    #[tokio::test]
    async fn the_output_is_checked_before_any_lookup() {
        let (beef, root) = proven_beef(&[(PRICE - 1, payer_script())]);
        let headers = StubHeaders::answering(HEIGHT, Ok(root));
        assert_eq!(
            verify_payment(&payment(0, &server_script()), &beef[..], Some(&headers))
                .await
                .unwrap(),
            PaymentVerdict::Underpaid {
                paid: PRICE - 1,
                required: PRICE
            }
        );
        assert!(headers.asked.lock().unwrap().is_empty());
    }

    /// A transaction spending `parent:0` with an empty unlock.
    fn spending(parent: &Transaction, outputs: &[(u64, Vec<u8>)]) -> Transaction {
        let mut tx = Transaction::new();
        let mut input = TransactionInput::new(parent.txid(), 0);
        input.unlocking_script = Some(bsv_rs::script::UnlockingScript::new());
        tx.inputs_mut().push(input);
        paying(tx, outputs)
    }

    /// The Atomic BEEF of `txs` in order, the last the payment, the first
    /// proven by a one-leaf BUMP at `HEIGHT` when `proven`; and the first txid.
    fn beef_of(txs: &[&Transaction], proven: bool) -> (Vec<u8>, String) {
        let mut beef = Beef::new();
        let root = txs[0].id();
        let bump = proven.then(|| {
            beef.merge_bump(
                MerklePath::new(
                    HEIGHT,
                    vec![vec![MerklePathLeaf::new_txid(0, txs[0].txid())]],
                )
                .unwrap(),
            )
        });
        for (i, tx) in txs.iter().enumerate() {
            beef.merge_raw_tx(tx.to_binary(), bump.filter(|_| i == 0))
                .unwrap();
        }
        let subject = txs[txs.len() - 1];
        (atomic(subject, &beef.to_binary().unwrap()), root)
    }

    const OP_TRUE: &[u8] = &[0x51];

    async fn full(beef: &[u8], script: &[u8], headers: &StubHeaders) -> PaymentVerdict {
        verify_payment(&payment(0, script), beef, Some(headers))
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn an_unproven_beef_or_a_raw_transaction_is_unverifiable_with_spv() {
        let headers = StubHeaders::answering(HEIGHT, Ok("00".repeat(32)));
        let script = server_script();
        let tx = unproven_tx(&[(PRICE, payer_script())]);
        let missing_parent = {
            let mut beef = Beef::new();
            let mut lone = Transaction::new();
            lone.add_input(TransactionInput {
                source_txid: Some(Txid::from_hex(&"22".repeat(32)).unwrap()),
                source_output_index: 0,
                ..Default::default()
            })
            .unwrap();
            lone.add_output(TransactionOutput::new(
                PRICE,
                LockingScript::from_binary(&payer_script()).unwrap(),
            ))
            .unwrap();
            beef.merge_transaction(lone.clone());
            atomic(&lone, &beef.to_binary().unwrap())
        };
        // The Atomic prefix is 36 bytes; the input's previous txid is at
        // offset 36 + 4 + 1 + 1 + 1 + 4 + 1 = 48.
        assert_eq!(
            full(&missing_parent, &script, &headers).await,
            PaymentVerdict::Unverifiable(UnverifiableReason::InvalidBeef {
                offset: 48,
                kind: Kind::InputNamesNoElement,
                reason: Reason::InputNamesNoElement { txid: [0x22; 32] },
            })
        );
        // A raw transaction is no BEEF: its version word is not one.
        assert_eq!(
            full(&tx.to_binary(), &script, &headers).await,
            PaymentVerdict::Unverifiable(UnverifiableReason::InvalidBeef {
                offset: 0,
                kind: Kind::BadVersion,
                reason: Reason::BadVersion { word: 1 },
            })
        );
        assert!(headers.asked.lock().unwrap().is_empty());
    }

    // ---- what Verified means: the ancestry ends at a proven transaction ----

    #[tokio::test]
    async fn a_transaction_with_no_input_and_no_proof_anchors_nothing() {
        // bsv-rs 0.4.1 refuses a transaction with no input as invalid bytes
        // (`NoInputs`, the transaction's offset) before the door's own rule
        // runs; the door's `NoProof` stays beneath it for a reader that does
        // not. Alone, under a paying subject, or beside a proven stranger,
        // the answer is the reader's refusal and nothing is asked.
        let headers = StubHeaders::answering(HEIGHT, Ok("00".repeat(32)));
        // The one true transaction with no input, built here and nowhere else.
        let mut parent = Transaction::new();
        parent
            .add_output(TransactionOutput::new(
                PRICE,
                LockingScript::from_binary(OP_TRUE).unwrap(),
            ))
            .unwrap();
        assert!(parent.inputs().is_empty());
        let subject = spending(&parent, &[(PRICE, OP_TRUE.to_vec())]);
        let (alone, _) = beef_of(&[&parent], false);
        let (under, _) = beef_of(&[&parent, &subject], false);
        let stranger = spending(&coinbase(&[(1, vec![0x52])]), &[(7, vec![0x53])]);
        let (beside, root) = beef_of(&[&stranger, &parent, &subject], true);
        let no_inputs = |offset: u64| {
            PaymentVerdict::Unverifiable(UnverifiableReason::InvalidBeef {
                offset,
                kind: Kind::NoInputs,
                reason: Reason::NoInputs,
            })
        };
        // A V2 BEEF with no BUMP: the prefix, the version word, the BUMP
        // count, the transaction count, the element's format byte; the
        // transaction's leading byte is at 36 + 4 + 1 + 1 + 1 = 43.
        for beef in [&alone, &under] {
            assert_eq!(full(beef, OP_TRUE, &headers).await, no_inputs(43));
        }
        assert!(headers.asked.lock().unwrap().is_empty());
        // Every root the BEEF carries is the header's, and the reader still
        // refuses the bytes. The parent's leading byte is the subject's
        // format byte and the parent's own bytes back from the end.
        let at = (beside.len() - subject.to_binary().len() - 1 - parent.to_binary().len()) as u64;
        let carried = StubHeaders::answering(HEIGHT, Ok(root));
        assert_eq!(full(&beside, OP_TRUE, &carried).await, no_inputs(at));
        assert!(carried.asked.lock().unwrap().is_empty());
        // The output check alone reads the same bytes and refuses them at
        // the same offset: the reader's refusal is beneath both doors.
        assert_eq!(
            verify_payment_output_only(&payment(0, OP_TRUE), &under[..]).unwrap(),
            no_inputs(43)
        );
        // The control: a regular funding parent is past this rule, but
        // its non-null outpoint still names no element of the BEEF.
        let mut parent = coinbase(&[(PRICE, OP_TRUE.to_vec())]);
        parent.inputs_mut()[0].source_txid = Some(Txid::from_hex(&"11".repeat(32)).unwrap());
        parent.inputs_mut()[0].source_output_index = 0;
        let subject = spending(&parent, &[(PRICE, OP_TRUE.to_vec())]);
        let (under, _) = beef_of(&[&parent, &subject], false);
        assert!(matches!(
            full(&under, OP_TRUE, &headers).await,
            PaymentVerdict::Unverifiable(UnverifiableReason::InvalidBeef {
                kind: Kind::InputNamesNoElement,
                ..
            })
        ));
        assert_eq!(
            verify_payment_output_only(&payment(0, OP_TRUE), &under[..]).unwrap(),
            PaymentVerdict::Verified { satoshis: PRICE }
        );
    }

    #[tokio::test]
    async fn an_unproven_subject_under_a_proven_parent_is_verified_when_it_spends() {
        let parent = spending(&coinbase(&[(1, vec![0x52])]), &[(PRICE, OP_TRUE.to_vec())]);
        let subject = spending(&parent, &[(PRICE, OP_TRUE.to_vec())]);
        let (beef, root) = beef_of(&[&parent, &subject], true);
        let headers = StubHeaders::answering(HEIGHT, Ok(root));
        assert_eq!(
            full(&beef, OP_TRUE, &headers).await,
            PaymentVerdict::Verified { satoshis: PRICE }
        );
        assert_eq!(*headers.asked.lock().unwrap(), vec![HEIGHT]);
    }

    #[tokio::test]
    async fn a_spend_the_interpreter_refuses_is_unverifiable_under_a_confirmed_root() {
        // The parent is locked to a key; the subject offers no signature.
        let parent = spending(&coinbase(&[(1, vec![0x52])]), &[(PRICE, p2pkh(&[7u8; 20]))]);
        let subject = spending(&parent, &[(PRICE, OP_TRUE.to_vec())]);
        let (beef, root) = beef_of(&[&parent, &subject], true);
        let headers = StubHeaders::answering(HEIGHT, Ok(root));
        let verdict = full(&beef, OP_TRUE, &headers).await;
        let PaymentVerdict::Unverifiable(UnverifiableReason::SpendRefused {
            txid, input, why, ..
        }) = &verdict
        else {
            panic!("expected SpendRefused, got {verdict:?}");
        };
        assert_eq!(*txid, subject.id());
        assert_eq!(*input, Some(0));
        assert!(matches!(why, SpendRefusal::Script(_)), "{why:?}");
        // The roots are asked before any script runs.
        assert_eq!(*headers.asked.lock().unwrap(), vec![HEIGHT]);
        // The output check runs no script.
        assert_eq!(
            verify_payment_output_only(&payment(0, OP_TRUE), &beef[..]).unwrap(),
            PaymentVerdict::Verified { satoshis: PRICE }
        );
    }

    /// `parent:0` (a P2PKH of `key`) spent by a transaction of version
    /// `version` with a signature of hash type `scope` over
    /// `digest(raw, scope)`, `raw` being that transaction's own bytes (the
    /// digest covers the version word); the subject pays `OP_TRUE`.
    fn signed_spend(
        parent: &Transaction,
        key: &PrivateKey,
        version: u32,
        scope: u32,
        digest: impl Fn(&[u8], &Script) -> [u8; 32],
    ) -> Transaction {
        let mut subject = spending(parent, &[(PRICE, OP_TRUE.to_vec())]);
        // Before the first serialization: the digest and the bytes submitted
        // are of one transaction.
        subject.set_version(version);
        let lock = parent.outputs()[0].locking_script.as_script();
        let sighash = digest(&subject.to_binary(), lock);
        let sig = TransactionSignature::new(key.sign(&sighash).unwrap(), scope);
        let mut unlock = Script::new();
        unlock
            .write_bin(&sig.to_checksig_format())
            .write_bin(&key.public_key().to_compressed());
        subject.inputs_mut()[0].unlocking_script = Some(UnlockingScript::from_script(unlock));
        subject
    }

    /// The digest the door verifies a spend against is bsv-rs 0.7.0's
    /// signing digest, the node's dispatch: BIP143 for a FORKID type without
    /// CHRONICLE, the original digest for FORKID|CHRONICLE. A signature over
    /// the BIP143 digest under FORKID|CHRONICLE is refused. The door reads each
    /// spend under the node's word of the spend's era, Chronicle's here (the
    /// header service names no tip). The FORKID|CHRONICLE spends are built at
    /// transaction version 2, the FORKID spend at version 1.
    #[tokio::test]
    async fn the_door_verifies_against_the_sdks_dispatched_signing_digest() {
        const FORKID: u32 = SIGHASH_ALL | SIGHASH_FORKID;
        const CHRONICLE: u32 = FORKID | 0x20;
        let key = PrivateKey::from_hex(SENDER_KEY).unwrap();
        let parent = spending(
            &coinbase(&[(1, vec![0x52])]),
            &[(PRICE, p2pkh(&key.public_key().hash160()))],
        );
        let context = |scope: u32| {
            move |raw: &[u8], lock: &Script| {
                SigningContext::new(raw, 0, PRICE, lock)
                    .compute_sighash(scope)
                    .unwrap()
            }
        };
        let bip143 = |scope: u32| {
            move |raw: &[u8], lock: &Script| {
                let tx = parse_transaction(raw).unwrap();
                compute_sighash_for_signing(&SighashParams {
                    version: tx.version,
                    inputs: &tx.inputs,
                    outputs: &tx.outputs,
                    locktime: tx.locktime,
                    input_index: 0,
                    subscript: &lock.to_binary(),
                    satoshis: PRICE,
                    scope,
                })
            }
        };
        let door = |subject: &Transaction| {
            let (beef, root) = beef_of(&[&parent, subject], true);
            async move {
                let headers = StubHeaders::answering(HEIGHT, Ok(root));
                full(&beef, OP_TRUE, &headers).await
            }
        };
        for (version, scope) in [(1, FORKID), (2, CHRONICLE)] {
            let subject = signed_spend(&parent, &key, version, scope, context(scope));
            assert_eq!(
                door(&subject).await,
                PaymentVerdict::Verified { satoshis: PRICE },
                "{scope:#x} at version {version}"
            );
        }
        // Under FORKID alone the two digests are one; under CHRONICLE they part.
        let raw = signed_spend(&parent, &key, 1, FORKID, context(FORKID)).to_binary();
        let lock = parent.outputs()[0].locking_script.as_script();
        assert_eq!(context(FORKID)(&raw, lock), bip143(FORKID)(&raw, lock));
        assert_ne!(
            context(CHRONICLE)(&raw, lock),
            bip143(CHRONICLE)(&raw, lock)
        );
        let stale = signed_spend(&parent, &key, 2, CHRONICLE, bip143(CHRONICLE));
        assert!(
            matches!(
                door(&stale).await,
                PaymentVerdict::Unverifiable(UnverifiableReason::SpendRefused {
                    input: Some(0),
                    why: SpendRefusal::Script(_),
                    ..
                })
            ),
            "a CHRONICLE signature over the BIP143 digest is refused"
        );
    }

    /// The hash type and the transaction version together, as the door reads
    /// them under the node's word of the spend's era, Chronicle's here (the
    /// header service names no tip): a FORKID|CHRONICLE signature verifies at
    /// transaction version 2, and a FORKID signature verifies at version 1.
    /// Each spend is signed over its own bytes, so its digest carries the
    /// version it is submitted at.
    #[tokio::test]
    async fn a_chronicle_signature_at_version_2_and_a_forkid_signature_at_version_1_verify() {
        const FORKID: u32 = SIGHASH_ALL | SIGHASH_FORKID;
        const CHRONICLE: u32 = FORKID | 0x20;
        let key = PrivateKey::from_hex(SENDER_KEY).unwrap();
        let parent = spending(
            &coinbase(&[(1, vec![0x52])]),
            &[(PRICE, p2pkh(&key.public_key().hash160()))],
        );
        let context = |scope: u32| {
            move |raw: &[u8], lock: &Script| {
                SigningContext::new(raw, 0, PRICE, lock)
                    .compute_sighash(scope)
                    .unwrap()
            }
        };
        for (version, scope) in [(2u32, CHRONICLE), (1u32, FORKID)] {
            let subject = signed_spend(&parent, &key, version, scope, context(scope));
            // The bytes the door reads lead with the version the spend was
            // signed at.
            assert_eq!(&subject.to_binary()[..4], &version.to_le_bytes());
            let (beef, root) = beef_of(&[&parent, &subject], true);
            let headers = StubHeaders::answering(HEIGHT, Ok(root));
            assert_eq!(
                full(&beef, OP_TRUE, &headers).await,
                PaymentVerdict::Verified { satoshis: PRICE },
                "{scope:#x} at version {version}"
            );
        }
    }

    #[tokio::test]
    async fn a_transaction_that_creates_value_is_unverifiable() {
        let parent = spending(&coinbase(&[(1, vec![0x52])]), &[(PRICE, OP_TRUE.to_vec())]);
        let subject = spending(&parent, &[(PRICE + 1, OP_TRUE.to_vec())]);
        let (beef, root) = beef_of(&[&parent, &subject], true);
        let headers = StubHeaders::answering(HEIGHT, Ok(root));
        assert!(matches!(
            full(&beef, OP_TRUE, &headers).await,
            PaymentVerdict::Unverifiable(UnverifiableReason::SpendRefused {
                why: SpendRefusal::CreatesValue,
                input: None,
                ..
            })
        ));
    }

    #[tokio::test]
    async fn the_beefs_own_fault_is_answered_before_the_output_is_judged() {
        // The subject pays the wrong script and names a parent the BEEF does
        // not carry: the reading stops at the invalid bytes.
        let headers = StubHeaders::answering(HEIGHT, Ok("00".repeat(32)));
        let orphan = spending(&coinbase(&[(1, vec![0x52])]), &[(PRICE, vec![0x53])]);
        let (beef, _) = beef_of(&[&orphan], false);
        assert!(matches!(
            full(&beef, OP_TRUE, &headers).await,
            PaymentVerdict::Unverifiable(UnverifiableReason::InvalidBeef {
                kind: Kind::InputNamesNoElement,
                ..
            })
        ));
        // The output check alone reads no structure and answers the script.
        assert!(matches!(
            verify_payment_output_only(&payment(0, OP_TRUE), &beef[..]).unwrap(),
            PaymentVerdict::WrongScript { .. }
        ));
    }

    /// A funding transaction paying `lock`, spending a txid no BEEF carries.
    fn funding_paying(lock: Vec<u8>) -> Transaction {
        let mut parent = coinbase(&[(PRICE, lock)]);
        parent.inputs_mut()[0].source_txid = Some(Txid::from_hex(&"11".repeat(32)).unwrap());
        parent.inputs_mut()[0].source_output_index = 0;
        parent
    }

    /// The verdict of `subject` spending a proven `parent`, its root carried.
    async fn spent_from_proven(parent: &Transaction, subject: &Transaction) -> PaymentVerdict {
        let (beef, root) = beef_of(&[parent, subject], true);
        full(&beef, OP_TRUE, &StubHeaders::answering(HEIGHT, Ok(root))).await
    }

    /// An unlocking script must be push-only at a transaction version of 1 or
    /// below alone; and a coin proven below Chronicle's height is read
    /// without Chronicle's opcodes at either version.
    #[tokio::test]
    async fn the_door_judges_spends_under_the_era_of_the_coins_proof() {
        // An unlocking script of OP_NOP over an OP_TRUE lock.
        let parent = funding_paying(OP_TRUE.to_vec());
        for (version, accepted) in [(1, false), (2, true)] {
            let mut subject = spending(&parent, &[(PRICE, OP_TRUE.to_vec())]);
            subject.set_version(version);
            subject.inputs_mut()[0].unlocking_script =
                Some(UnlockingScript::from_binary(&[0x61]).unwrap());
            let verdict = spent_from_proven(&parent, &subject).await;
            if accepted {
                assert_eq!(verdict, PaymentVerdict::Verified { satoshis: PRICE });
            } else {
                assert!(
                    is_script_refusal(&verdict),
                    "version {version}: {verdict:?}"
                );
            }
        }
        // OP_NOP OP_1 OP_2MUL OP_2 OP_EQUAL, spent with an empty unlock.
        let parent = funding_paying(vec![0x61, 0x51, 0x8d, 0x52, 0x87]);
        for version in [1, 2] {
            let mut subject = spending(&parent, &[(PRICE, OP_TRUE.to_vec())]);
            subject.set_version(version);
            let verdict = spent_from_proven(&parent, &subject).await;
            assert!(
                is_script_refusal(&verdict),
                "version {version}: {verdict:?}"
            );
        }
    }

    fn is_script_refusal(verdict: &PaymentVerdict) -> bool {
        matches!(
            verdict,
            PaymentVerdict::Unverifiable(UnverifiableReason::SpendRefused {
                why: SpendRefusal::Script(_),
                ..
            })
        )
    }

    /// Each input's script runs under 32,000,000 bytes per stack: a spend
    /// whose stacks would pass it (two elements of 2^24 bytes, then one of
    /// 2^25) is declined as a resource, and one that stays under it (one
    /// element of 2^24 bytes) runs.
    #[tokio::test]
    async fn a_spend_past_the_memory_budget_is_declined_as_a_resource() {
        for (doublings, declined) in [(24, false), (25, true)] {
            // OP_1 (OP_DUP OP_CAT)^doublings OP_DROP OP_1
            let mut lock = vec![0x51];
            for _ in 0..doublings {
                lock.extend_from_slice(&[0x76, 0x7e]);
            }
            lock.extend_from_slice(&[0x75, 0x51]);
            let parent = funding_paying(lock);
            let subject = spending(&parent, &[(PRICE, OP_TRUE.to_vec())]);
            let verdict = spent_from_proven(&parent, &subject).await;
            if declined {
                assert!(
                    matches!(
                        verdict,
                        PaymentVerdict::Unverifiable(UnverifiableReason::SpendRefused {
                            why: SpendRefusal::Resource(_),
                            ..
                        })
                    ),
                    "{doublings} doublings: {verdict:?}"
                );
            } else {
                assert_eq!(verdict, PaymentVerdict::Verified { satoshis: PRICE });
            }
        }
    }

    #[tokio::test]
    async fn a_beef_with_no_transaction_pays_nothing() {
        let headers = StubHeaders::answering(HEIGHT, Ok("00".repeat(32)));
        let empty = Beef::new().to_binary().unwrap();
        assert_eq!(
            full(&empty, OP_TRUE, &headers).await,
            PaymentVerdict::Unverifiable(UnverifiableReason::NotAtomic)
        );
        assert_eq!(
            verify_payment_output_only(&payment(0, OP_TRUE), &empty[..]).unwrap(),
            PaymentVerdict::Unverifiable(UnverifiableReason::NoTransaction)
        );
    }

    // ---- a payment names its own transaction: Atomic BEEF ----

    /// A transaction spending `parent:vout` with an empty unlock.
    fn spending_output(parent: &Transaction, vout: u32, outputs: &[(u64, Vec<u8>)]) -> Transaction {
        let mut tx = Transaction::new();
        let mut input = TransactionInput::new(parent.txid(), vout);
        input.unlocking_script = Some(bsv_rs::script::UnlockingScript::new());
        tx.inputs_mut().push(input);
        paying(tx, outputs)
    }

    /// One entry of a BEEF written by hand.
    enum Entry<'t> {
        /// Written in full, no BUMP index.
        Raw(&'t Transaction),
        /// Written in full, proven by the BEEF's one BUMP.
        Proven(&'t Transaction),
        /// Its txid alone, a leaf of the BEEF's one BUMP.
        TxidOnly(&'t Transaction),
    }

    /// A V2 BEEF of `entries` in the order given (written by hand: the
    /// writer sorts). The proven and txid-only entries (at most two) are the
    /// leaves of one BUMP at `HEIGHT`, at offsets 0 and 1 in the order
    /// written (no BUMP when there is none). Returns
    /// the BEEF and the root (display hex).
    fn beef_written(entries: &[Entry<'_>]) -> (Vec<u8>, String) {
        use bsv_rs::primitives::{sha256d, to_var_int};
        let proven: Vec<[u8; 32]> = entries
            .iter()
            .filter_map(|e| match e {
                Entry::Proven(tx) | Entry::TxidOnly(tx) => Some(sha256d(&tx.to_binary())),
                Entry::Raw(_) => None,
            })
            .collect();
        let mut root = match proven.as_slice() {
            [] => [0u8; 32],
            [one] => *one,
            [a, b] => sha256d(&[&a[..], &b[..]].concat()),
            _ => panic!("at most two proven entries"),
        };
        let mut v = BEEF_V2.to_le_bytes().to_vec();
        if proven.is_empty() {
            v.push(0);
        } else {
            v.push(1);
            v.extend(to_var_int(u64::from(HEIGHT)));
            v.push(1);
            v.extend(to_var_int(proven.len() as u64));
            for (offset, txid) in proven.iter().enumerate() {
                v.extend(to_var_int(offset as u64));
                v.push(2);
                v.extend_from_slice(txid);
            }
        }
        v.extend(to_var_int(entries.len() as u64));
        for entry in entries {
            match entry {
                Entry::Raw(tx) => {
                    v.push(0);
                    v.extend_from_slice(&tx.to_binary());
                }
                Entry::Proven(tx) => {
                    v.extend_from_slice(&[1, 0]);
                    v.extend_from_slice(&tx.to_binary());
                }
                Entry::TxidOnly(tx) => {
                    v.push(2);
                    v.extend_from_slice(&sha256d(&tx.to_binary()));
                }
            }
        }
        root.reverse();
        (v, hex::encode(root))
    }

    /// `beef` under an Atomic prefix naming `subject`.
    fn atomic(subject: &Transaction, beef: &[u8]) -> Vec<u8> {
        let mut v = ATOMIC_BEEF.to_le_bytes().to_vec();
        v.extend_from_slice(&bsv_rs::primitives::sha256d(&subject.to_binary()));
        v.extend_from_slice(beef);
        v
    }

    /// The verdicts of the full check, `verify_payment` and
    /// `verify_payment_async`, read whole and in chunks of 1 and 7 bytes.
    async fn every_full_door(bytes: &[u8], headers: &dyn HeaderService) -> Vec<PaymentVerdict> {
        let p = payment(0, OP_TRUE);
        let mut verdicts = Vec::new();
        for chunk in [1, 7, 4096] {
            let source = || Chunks {
                bytes,
                chunk,
                fail_at_end: false,
            };
            verdicts.push(verify_payment(&p, source(), Some(headers)).await.unwrap());
            verdicts.push(
                verify_payment_async(&p, &mut source(), Some(headers))
                    .await
                    .unwrap(),
            );
        }
        verdicts
    }

    /// A BEEF with no Atomic prefix names no payment: every full door
    /// answers so, whatever it carries, and asks no header. The same bytes
    /// under a prefix are judged.
    #[tokio::test]
    async fn with_no_prefix_a_beef_is_not_atomic_at_every_full_door() {
        let parent = spending(
            &coinbase(&[(1, vec![0x52])]),
            &[(PRICE, OP_TRUE.to_vec()), (PRICE, OP_TRUE.to_vec())],
        );
        let child = spending(&parent, &[(PRICE, OP_TRUE.to_vec())]);
        let (in_order, root) = beef_written(&[Entry::Proven(&parent), Entry::Raw(&child)]);
        let (child_first, _) = beef_written(&[Entry::Raw(&child), Entry::Proven(&parent)]);
        let (twice, _) = beef_written(&[
            Entry::Proven(&parent),
            Entry::Raw(&child),
            Entry::Raw(&child),
        ]);
        let (id_alone, _) = beef_written(&[Entry::TxidOnly(&child)]);
        let v1 = {
            let mut v1 = in_order.clone();
            v1[..4].copy_from_slice(&bsv_rs::transaction::BEEF_V1.to_le_bytes());
            v1
        };
        let empty = Beef::new().to_binary().unwrap();
        for bytes in [&in_order, &child_first, &twice, &id_alone, &v1, &empty] {
            let headers = StubHeaders::answering(HEIGHT, Ok(root.clone()));
            for verdict in every_full_door(bytes, &headers).await {
                let PaymentVerdict::Unverifiable(reason) = verdict else {
                    panic!("{verdict:?}");
                };
                assert_eq!(reason, UnverifiableReason::NotAtomic);
                assert!(!reason.is_decline() && !reason.is_server_side());
                assert_eq!(reason.to_string(), NOT_ATOMIC);
            }
            assert!(headers.asked.lock().unwrap().is_empty());
        }
        for bytes in [&in_order, &child_first] {
            let headers = StubHeaders::answering(HEIGHT, Ok(root.clone()));
            for verdict in every_full_door(&atomic(&child, bytes), &headers).await {
                assert_eq!(verdict, PaymentVerdict::Verified { satoshis: PRICE });
            }
        }
    }

    #[tokio::test]
    async fn the_same_transactions_in_either_order_are_judged_by_the_named_payments_output() {
        let parent = spending(
            &coinbase(&[(1, vec![0x52])]),
            &[(PRICE, vec![0x52]), (PRICE, OP_TRUE.to_vec())],
        );
        let child = spending_output(&parent, 1, &[(PRICE, OP_TRUE.to_vec())]);
        let (plain, root) = beef_written(&[Entry::Proven(&parent), Entry::Raw(&child)]);
        let (child_first, _) = beef_written(&[Entry::Raw(&child), Entry::Proven(&parent)]);
        for bytes in [atomic(&child, &plain), atomic(&child, &child_first)] {
            let headers = StubHeaders::answering(HEIGHT, Ok(root.clone()));
            for verdict in every_full_door(&bytes, &headers).await {
                assert_eq!(verdict, PaymentVerdict::Verified { satoshis: PRICE });
            }
        }
    }

    /// The two answers no door gives, kept for a host's match: their words.
    #[test]
    fn the_subjects_two_kept_answers_say_how_to_name_the_payment() {
        let not_last = UnverifiableReason::SubjectNotLast {
            last: "aa".into(),
            spent_by: "bb".into(),
        };
        assert_eq!(
            not_last.to_string(),
            "This door judges the transaction written last: write the payment last. The transaction written last is aa; bb, written before it, spends it."
        );
        let not_determined = UnverifiableReason::SubjectNotDetermined {
            last: "aa".into(),
            reason: "RepeatedLastEntry".into(),
        };
        assert_eq!(
            not_determined.to_string(),
            "This door judges the transaction written last and cannot tell whether another entry of this BEEF spends it: aa, written last, is also written before it. Write each transaction once with the payment last, or name the payment with an Atomic prefix."
        );
        for reason in [not_last, not_determined] {
            assert!(!reason.is_server_side() && !reason.is_decline());
        }
    }

    #[tokio::test]
    async fn a_payment_named_but_not_written_in_full_pays_nothing_at_every_full_door() {
        let tx = spending(&coinbase(&[(1, vec![0x52])]), &[(PRICE, OP_TRUE.to_vec())]);
        let headers = StubHeaders::answering(HEIGHT, Ok("00".repeat(32)));
        for beef in [
            Beef::new().to_binary().unwrap(),
            beef_written(&[Entry::TxidOnly(&tx)]).0,
        ] {
            for verdict in every_full_door(&atomic(&tx, &beef), &headers).await {
                assert!(
                    matches!(
                        verdict,
                        PaymentVerdict::Unverifiable(UnverifiableReason::InvalidBeef {
                            kind: Kind::SubjectMissing,
                            ..
                        })
                    ),
                    "{verdict:?}"
                );
            }
        }
    }

    /// A host's header service with its mining tip named (`Ok(Some)`),
    /// named as none (`Ok(None)`), or not answered (`Err`); each time the tip
    /// is asked is counted.
    struct TipHeaders {
        roots: StubHeaders,
        tip: Result<Option<ChainTip>, HeaderLookupError>,
        tip_asked: Mutex<usize>,
    }

    impl TipHeaders {
        fn new(root: &str, tip: Result<Option<ChainTip>, HeaderLookupError>) -> Self {
            Self {
                roots: StubHeaders::answering(HEIGHT, Ok(root.to_string())),
                tip,
                tip_asked: Mutex::new(0),
            }
        }
    }

    #[async_trait]
    impl HeaderService for TipHeaders {
        async fn merkle_root_at(&self, height: u32) -> Result<String, HeaderLookupError> {
            self.roots.merkle_root_at(height).await
        }
        async fn mining_tip(&self) -> Result<Option<ChainTip>, HeaderLookupError> {
            *self.tip_asked.lock().unwrap() += 1;
            self.tip.clone()
        }
    }

    /// A proven coinbase at `HEIGHT` and the payment spending it, written in
    /// order and child first, both under a prefix.
    fn coinbase_spends() -> ([Vec<u8>; 2], String) {
        let mined = coinbase(&[(PRICE, OP_TRUE.to_vec())]);
        let pays = spending(&mined, &[(PRICE, OP_TRUE.to_vec())]);
        let (in_order, root) = beef_written(&[Entry::Proven(&mined), Entry::Raw(&pays)]);
        let (child_first, _) = beef_written(&[Entry::Raw(&pays), Entry::Proven(&mined)]);
        (
            [atomic(&pays, &in_order), atomic(&pays, &child_first)],
            root,
        )
    }

    #[tokio::test]
    async fn a_coinbase_spend_at_a_host_naming_its_tip_is_judged_whichever_is_written_first() {
        let (bytes, root) = coinbase_spends();
        // A tip 99 blocks above the coinbase: the next block is 100 deep.
        let mature = ChainTip::new(HEIGHT + 99, 1_700_000_000);
        for (n, bytes) in bytes.iter().enumerate() {
            let headers = TipHeaders::new(&root, Ok(Some(mature)));
            let verdicts = every_full_door(bytes, &headers).await;
            for verdict in &verdicts {
                assert_eq!(
                    *verdict,
                    PaymentVerdict::Verified { satoshis: PRICE },
                    "{n}"
                );
            }
            // Asked once by each door.
            assert_eq!(*headers.tip_asked.lock().unwrap(), verdicts.len(), "{n}");
        }
    }

    #[tokio::test]
    async fn a_coinbase_spend_under_100_blocks_deep_is_the_payers_premature_spend() {
        let (bytes, root) = coinbase_spends();
        let young = ChainTip::new(HEIGHT + 98, 1_700_000_000);
        for (n, bytes) in bytes.iter().enumerate() {
            let headers = TipHeaders::new(&root, Ok(Some(young)));
            let verdicts = every_full_door(bytes, &headers).await;
            for verdict in &verdicts {
                assert!(
                    matches!(
                        verdict,
                        PaymentVerdict::Unverifiable(
                            reason @ UnverifiableReason::SpendRefused {
                                why: SpendRefusal::PrematureCoinbase { .. },
                                ..
                            }
                        ) if !reason.is_decline() && !reason.is_server_side()
                    ),
                    "{n}: {verdict:?}"
                );
            }
            assert_eq!(*headers.tip_asked.lock().unwrap(), verdicts.len(), "{n}");
        }
    }

    #[tokio::test]
    async fn a_coinbase_spend_at_a_host_naming_no_tip_is_not_judged_here() {
        let (bytes, root) = coinbase_spends();
        for (n, bytes) in bytes.iter().enumerate() {
            // The provided method (no tip named), and a host answering none.
            let plain = StubHeaders::answering(HEIGHT, Ok(root.clone()));
            let none = TipHeaders::new(&root, Ok(None));
            let mut verdicts = every_full_door(bytes, &plain).await;
            let asked_none = every_full_door(bytes, &none).await;
            assert_eq!(*none.tip_asked.lock().unwrap(), asked_none.len(), "{n}");
            verdicts.extend(asked_none);
            for verdict in &verdicts {
                assert!(
                    matches!(
                        verdict,
                        PaymentVerdict::Unverifiable(
                            reason @ UnverifiableReason::MiningTipNotNamed {
                                check: MiningCheck::CoinbaseMaturity,
                                ..
                            }
                        ) if reason.is_decline() && !reason.is_server_side()
                    ),
                    "{n}: {verdict:?}"
                );
                assert!(verdict.to_string().contains("Not judged"), "{verdict}");
            }
            // The root is confirmed before the tip is asked for.
            assert!(!plain.asked.lock().unwrap().is_empty());
        }
    }

    #[tokio::test]
    async fn a_tip_the_host_cannot_answer_is_the_servers_own_condition() {
        let (bytes, root) = coinbase_spends();
        let headers = TipHeaders::new(&root, Err(HeaderLookupError("tip: timed out".into())));
        for verdict in every_full_door(&bytes[0], &headers).await {
            assert!(
                matches!(
                    &verdict,
                    PaymentVerdict::Unverifiable(
                        reason @ UnverifiableReason::MiningContextUnavailable {
                            check: MiningCheck::CoinbaseMaturity,
                            ..
                        }
                    ) if reason.is_server_side()
                ),
                "{verdict:?}"
            );
        }
    }

    /// A coin whose creator is proven has its era by its proof: a spend of it
    /// that needs no tip is judged whatever the host answers of one.
    #[tokio::test]
    async fn a_payment_that_needs_no_tip_is_judged_whatever_the_host_answers_of_one() {
        let parent = spending(&coinbase(&[(1, vec![0x52])]), &[(PRICE, OP_TRUE.to_vec())]);
        let subject = spending(&parent, &[(PRICE, OP_TRUE.to_vec())]);
        let (beef, root) = beef_of(&[&parent, &subject], true);
        for tip in [
            Ok(Some(ChainTip::new(HEIGHT + 500, 1_700_000_000))),
            Ok(None),
            Err(HeaderLookupError("tip: timed out".into())),
        ] {
            let headers = TipHeaders::new(&root, tip.clone());
            for verdict in every_full_door(&beef, &headers).await {
                assert_eq!(
                    verdict,
                    PaymentVerdict::Verified { satoshis: PRICE },
                    "{tip:?}"
                );
            }
        }
    }

    #[tokio::test]
    async fn a_time_locked_payment_is_judged_by_a_named_tip_and_not_judged_without_one() {
        let parent = spending(&coinbase(&[(1, vec![0x52])]), &[(PRICE, OP_TRUE.to_vec())]);
        let mut locked = spending(&parent, &[(PRICE, OP_TRUE.to_vec())]);
        locked.set_lock_time(HEIGHT + 50);
        locked.inputs_mut()[0].sequence = 0;
        let (beef, root) = beef_of(&[&parent, &locked], true);
        let named = TipHeaders::new(&root, Ok(Some(ChainTip::new(HEIGHT + 100, 1_700_000_000))));
        let verdicts = every_full_door(&beef, &named).await;
        for verdict in &verdicts {
            assert_eq!(*verdict, PaymentVerdict::Verified { satoshis: PRICE });
        }
        assert_eq!(*named.tip_asked.lock().unwrap(), verdicts.len());
        let none = StubHeaders::answering(HEIGHT, Ok(root));
        for verdict in every_full_door(&beef, &none).await {
            assert!(
                matches!(
                    &verdict,
                    PaymentVerdict::Unverifiable(
                        reason @ UnverifiableReason::MiningTipNotNamed {
                            check: MiningCheck::Finality,
                            ..
                        }
                    ) if reason.is_decline()
                ),
                "{verdict:?}"
            );
        }
    }

    // ---- the source ----

    /// A source that hands out `chunk` bytes at a time, then fails or ends.
    struct Chunks<'a> {
        bytes: &'a [u8],
        chunk: usize,
        fail_at_end: bool,
    }

    impl Read for Chunks<'_> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if self.bytes.is_empty() && self.fail_at_end {
                return Err(std::io::Error::other("the source broke"));
            }
            let n = self.chunk.min(buf.len()).min(self.bytes.len());
            buf[..n].copy_from_slice(&self.bytes[..n]);
            self.bytes = &self.bytes[n..];
            Ok(n)
        }
    }

    impl AsyncByteSource for Chunks<'_> {
        async fn next_chunk(&mut self) -> std::io::Result<Option<Vec<u8>>> {
            let mut buf = vec![0u8; self.chunk];
            let n = self.read(&mut buf)?;
            buf.truncate(n);
            Ok((n > 0).then_some(buf))
        }
    }

    #[tokio::test]
    async fn every_source_and_every_chunk_size_gives_the_same_verdict() {
        let parent = spending(&coinbase(&[(1, vec![0x52])]), &[(PRICE, OP_TRUE.to_vec())]);
        let subject = spending(&parent, &[(PRICE, OP_TRUE.to_vec())]);
        let (good, root) = beef_of(&[&parent, &subject], true);
        let (wrong, _) = proven_beef(&[(PRICE, p2pkh(&[9u8; 20]))]);
        let mut cut = good.clone();
        cut.truncate(good.len() - 3);
        let atomic = unproven_tx(&[(PRICE - 1, OP_TRUE.to_vec())])
            .to_atomic_beef(true)
            .unwrap();
        for bytes in [&good, &wrong, &cut, &atomic] {
            let headers = StubHeaders::answering(HEIGHT, Ok(root.clone()));
            let whole = full(bytes, OP_TRUE, &headers).await;
            let whole_output = verify_payment_output_only(&payment(0, OP_TRUE), &bytes[..]);
            for chunk in [1, 2, 3, 5, 7, 64, 4096] {
                let source = |fail_at_end| Chunks {
                    bytes,
                    chunk,
                    fail_at_end,
                };
                let p = payment(0, OP_TRUE);
                assert_eq!(
                    verify_payment(&p, source(false), Some(&headers))
                        .await
                        .unwrap(),
                    whole,
                    "Read, {chunk} at a time"
                );
                assert_eq!(
                    verify_payment_async(&p, &mut source(false), Some(&headers))
                        .await
                        .unwrap(),
                    whole,
                    "asynchronous, {chunk} at a time"
                );
                assert_eq!(
                    verify_payment_output_only(&p, source(false)).unwrap(),
                    *whole_output.as_ref().unwrap(),
                    "output only, Read, {chunk} at a time"
                );
                assert_eq!(
                    verify_payment_output_only_async(&p, &mut source(false))
                        .await
                        .unwrap(),
                    *whole_output.as_ref().unwrap(),
                    "output only, asynchronous, {chunk} at a time"
                );
            }
        }
    }

    #[tokio::test]
    async fn a_source_that_fails_is_an_error_and_never_a_verdict() {
        let (beef, root) = proven_beef(&[(PRICE, OP_TRUE.to_vec())]);
        let headers = StubHeaders::answering(HEIGHT, Ok(root));
        let p = payment(0, OP_TRUE);
        let broken = || Chunks {
            bytes: &beef,
            chunk: 16,
            fail_at_end: true,
        };
        // The source's own error comes back.
        for error in [
            verify_payment(&p, broken(), Some(&headers)).await,
            verify_payment_async(&p, &mut broken(), Some(&headers)).await,
        ] {
            assert_eq!(error.unwrap_err().to_string(), "the source broke");
        }
        assert!(verify_payment_output_only(&p, broken()).is_err());
        assert!(verify_payment_output_only_async(&p, &mut broken())
            .await
            .is_err());
        assert!(headers.asked.lock().unwrap().is_empty());
        // No header service is answered before the source is touched.
        assert_eq!(
            verify_payment(&p, broken(), None).await.unwrap(),
            PaymentVerdict::NoHeaderService
        );
    }

    // ---- the figure a direct door reads to ----

    /// A direct door holds a payment whole while it is judged, and reads no
    /// further than its figure and one chunk: past it, the payment is not
    /// judged, and no header is asked.
    #[tokio::test]
    async fn a_direct_door_reads_to_its_figure_and_no_further() {
        let parent = spending(&coinbase(&[(1, vec![0x52])]), &[(PRICE, OP_TRUE.to_vec())]);
        let subject = spending(&parent, &[(PRICE, OP_TRUE.to_vec())]);
        let (beef, root) = beef_of(&[&parent, &subject], true);
        let p = payment(0, OP_TRUE);
        let source = |bytes| Chunks {
            bytes,
            chunk: 8,
            fail_at_end: false,
        };
        // At its own length it is judged; one byte under, by both siblings,
        // it is not.
        for (figure, judged) in [(beef.len(), true), (beef.len() - 1, false)] {
            let headers = StubHeaders::answering(HEIGHT, Ok(root.clone()));
            let mut chunks = source(&beef);
            for verdict in [
                verify_payment_with_bytes_limit(&p, source(&beef), Some(&headers), figure)
                    .await
                    .unwrap(),
                verify_payment_async_with_bytes_limit(&p, &mut chunks, Some(&headers), figure)
                    .await
                    .unwrap(),
            ] {
                if judged {
                    assert_eq!(verdict, PaymentVerdict::Verified { satoshis: PRICE });
                    continue;
                }
                let PaymentVerdict::Unverifiable(reason) = verdict else {
                    panic!("{verdict:?}");
                };
                assert!(
                    reason.is_size_decline() && reason.is_decline(),
                    "{reason:?}"
                );
                assert!(headers.asked.lock().unwrap().is_empty());
            }
        }
        // The figure of the doors that take none.
        let long = vec![1u8; DEFAULT_PAYMENT_BYTES_LIMIT + 50_000];
        let headers = StubHeaders::answering(HEIGHT, Ok(root));
        let mut chunks = Chunks {
            bytes: &long,
            chunk: 1_000,
            fail_at_end: false,
        };
        for verdict in [
            verify_payment(&p, &long[..], Some(&headers)).await.unwrap(),
            verify_payment_async(&p, &mut chunks, Some(&headers))
                .await
                .unwrap(),
        ] {
            assert!(
                matches!(
                    verdict,
                    PaymentVerdict::Unverifiable(UnverifiableReason::SizeNotJudged {
                        budget: 614_400,
                        ..
                    })
                ),
                "{verdict:?}"
            );
        }
        assert!(chunks.bytes.len() >= 48_000, "read past the figure");
    }

    /// A script no output can carry is the caller's fault, said as one, and
    /// never a verdict on the payment.
    #[tokio::test]
    async fn an_empty_expected_script_is_invalid_input() {
        let (beef, root) = proven_beef(&[(PRICE, OP_TRUE.to_vec())]);
        let headers = StubHeaders::answering(HEIGHT, Ok(root));
        let refused = verify_payment(&payment(0, &[]), &beef[..], Some(&headers)).await;
        assert_eq!(
            refused.unwrap_err().kind(),
            std::io::ErrorKind::InvalidInput
        );
    }

    // ---- the roots ----

    /// The Atomic BEEF V2 of one BUMP at `height` (one leaf, the txid) and the
    /// transaction it proves, written by hand: the SDK's in-memory BUMP has
    /// no height above `u32::MAX`.
    fn proven_at(height: u64, tx: &Transaction) -> Vec<u8> {
        let raw = tx.to_binary();
        let txid = bsv_rs::primitives::sha256d(&raw);
        let mut v = BEEF_V2.to_le_bytes().to_vec();
        v.push(1);
        v.extend(bsv_rs::primitives::to_var_int(height));
        v.extend_from_slice(&[1, 1, 0, 2]);
        v.extend_from_slice(&txid);
        v.extend_from_slice(&[1, 1, 0]);
        v.extend_from_slice(&raw);
        atomic(tx, &v)
    }

    #[tokio::test]
    async fn a_height_no_header_service_can_be_asked_for_is_a_root_not_carried() {
        let tx = spending(&coinbase(&[(1, vec![0x52])]), &[(PRICE, OP_TRUE.to_vec())]);
        let headers = StubHeaders::answering(HEIGHT, Ok("00".repeat(32)));
        let height = u64::from(u32::MAX) + 1 + u64::from(HEIGHT);
        let verdict = full(&proven_at(height, &tx), OP_TRUE, &headers).await;
        assert!(
            matches!(
                verdict,
                PaymentVerdict::Unverifiable(UnverifiableReason::InvalidBeef {
                    offset: 41,
                    kind: Kind::RootNotCarried,
                    reason: Reason::RootNotCarried { height: h, .. },
                }) if h == height
            ),
            "{verdict:?}"
        );
        // Never asked at the height's low 32 bits.
        assert!(headers.asked.lock().unwrap().is_empty());
        // The same layout at a height a header service has is verified. The
        // height's varint is bsv-rs's canonical one since 0.5.0 (five bytes
        // here); the hand-written nine-byte form it replaced was not canonical
        // below `u32::MAX`.
        let root = tx.id();
        let headers = StubHeaders::answering(HEIGHT, Ok(root));
        assert_eq!(
            full(&proven_at(u64::from(HEIGHT), &tx), OP_TRUE, &headers).await,
            PaymentVerdict::Verified { satoshis: PRICE }
        );
    }

    #[test]
    fn header_service_url_refuses_every_shape_of_none() {
        for none in [
            None,
            Some(""),
            Some("  / "),
            Some("https://chaintracks.invalid"),
            Some("HTTPS://ChainTracks.INVALID./"),
            Some("https://chaintracks%2Einvalid"),
            Some("https://real.example\\@chaintracks.invalid"),
            Some("https://user@headers.example"),
            Some("ftp://headers.example"),
            Some("headers.example"),
            Some("https://headers.example:99999"),
            Some("https://-bad-.example"),
        ] {
            assert_eq!(header_service_url(none), None, "{:?}", none);
        }
        assert_eq!(
            header_service_url(Some(" https://headers.example/ ")),
            Some("https://headers.example")
        );
        assert_eq!(
            header_service_url(Some("http://[::1]:8080")),
            Some("http://[::1]:8080")
        );
    }
}
