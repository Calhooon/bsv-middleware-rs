//! The BRC-29 payment-output rule: one verifier, six words, no runtime.
//!
//! This module is the API `bsv-middleware-core` is to provide (bsv-stack-lean
//! #50; epoch `NETWORK-ENFORCEMENT-RULES.md` Rule 27 at 2f4ef72). It names no
//! axum, tokio, reqwest or worker type and nothing else in this crate: it uses
//! `bsv-rs` (the streaming BEEF reader, keys), `async-trait` and `std` only,
//! so when the core crate is published the module is replaced by a re-export
//! of it and the Axum layer above (`crate::axum_layer`) is unchanged.
//!
//! The verdict is a word, never a boolean ([`PaymentVerdict`]); the header
//! service is a trait ([`HeaderService`]) passed as an `Option`, and `None` is
//! [`PaymentVerdict::NoHeaderService`] before any other check. The rule is
//! pinned by `tests/vectors/brc29-payment-vectors.json` (22 cases, a
//! byte-pinned copy of the canonical file the stack review repository owns),
//! run in `tests/conformance_brc29.rs`.
//!
//! # A payment of any size
//!
//! A valid payment is never refused for its size or its counts (the ruling
//! of 2026-10-09; bsv-stack-lean `docs/charters/beef-of-any-size.md`). The
//! payment is a byte source, read once through the streaming reader of bsv-rs
//! 0.4.0 ([`bsv_rs::transaction::verify_stream`]): one element of the BEEF in
//! hand and the reader's index, never the BEEF. A refusal of the bytes names
//! the offset and one of the reader's eighteen kinds
//! ([`UnverifiableReason::InvalidBeef`]), none of which is a size or a count.
//! The verifiers here carry no bound.
//!
//! # A host's bound on a payment's bytes
//!
//! A door that takes a payment's bytes from a request reads at most a
//! figure of them, [`DEFAULT_PAYMENT_BYTES_LIMIT`] (614,400 bytes, 600 KiB)
//! unless the host names another, and answers a larger payment
//! [`UnverifiableReason::SizeNotJudged`] before any of it is parsed or
//! verified: a bound of the host, not a rule of the chain, and no verdict on
//! the payment. The Axum gate (`crate::axum_layer`) is such a door; the
//! verifiers below are called with what it read. An ordinary payment is
//! about a kilobyte (in 727 real payments the median was 1.2 KB and the
//! largest 434 KB); a host that must read a larger payment names its figure.
//! A host is memory-limited.
//! The figure is provisional: it is read again at each bsv-rs pin of this
//! crate and raised to the door's natural figure when a pin allows it.
//!
//! Order of checks:
//! 1. a header service is configured, else `NoHeaderService`, before the
//!    source is read;
//! 2. the source is a valid BEEF (V1, V2 or Atomic) by the streaming reader:
//!    the frame, every BUMP's own root, every unproven transaction's inputs
//!    naming earlier transactions and spending them (the scripts run), the
//!    Atomic subject a raw transaction of the BEEF and every other entry
//!    reachable from it through the inputs of raw entries (BRC-95, bsv-rs
//!    0.8.1; the owner's rulings of 2026-10-22); else `Unverifiable`, at the
//!    soonest fault in stream order;
//! 3. the subject (the Atomic BEEF's named transaction, else the transaction
//!    written last, which no unproven entry of the BEEF may spend, by the
//!    reader's own answer: else `Unverifiable(SubjectNotLast)`, or
//!    `Unverifiable(SubjectNotDetermined)` where the reader cannot tell) has
//!    output `output_index`, else `Unverifiable`; the
//!    output's script equals the expected BRC-29 script, else `WrongScript`;
//!    its satoshis are at least the price, else `Underpaid`;
//! 4. the BEEF carries a proof and every unproven transaction has an input
//!    (so every ancestry ends at a proven transaction), else `Unverifiable`;
//! 5. every merkle root the BUMPs compute, lowest height first, is the header
//!    service's root at that height (case-insensitive hex): a different root
//!    is `RootMismatch`, a lookup that cannot answer is `Unverifiable` (fail
//!    closed; a mismatch at any height still wins over an outage at another);
//! 6. `Verified { satoshis }`, the amount read from the output.
//!
//! The roots are asked after the output is judged (no header is asked for a
//! payment the output already refuses), so the reader runs with every root
//! granted and step 5 is where a root is held to a header: nothing is
//! `Verified` with a root unchecked.

use async_trait::async_trait;
use bsv_rs::primitives::PublicKey;
pub use bsv_rs::transaction::beef_stream::ChainTip;
use bsv_rs::transaction::beef_stream::{display_hex, Hash32, Step, TxBody};
use bsv_rs::transaction::{
    AsyncStreamVerifier, BeefDecoder, ChainTracker, ChainTrackerError, Element, LastEntrySpend,
    Progress, Refusal, StreamVerifier, Transaction, Verdict, ATOMIC_BEEF, BEEF_V1, BEEF_V2,
};
use bsv_rs::wallet::{Counterparty, GetPublicKeyArgs, ProtoWallet, Protocol, SecurityLevel};
use std::io::Read;

pub use bsv_rs::transaction::beef_stream::{MiningCheck, SpendRefusal};
pub use bsv_rs::transaction::{AsyncByteSource, Kind, Reason};

/// The BRC-29 payment protocol name (security level 2), the protocol the
/// payer derives the paying key under.
pub const BRC29_PROTOCOL_NAME: &str = "3241645161d8";

/// The bytes read from a source at a time by the output-only check.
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
/// The verifiers refuse a payment for what its bytes say, never for how many
/// they are. [`SizeNotJudged`](Self::SizeNotJudged) is the answer of a door
/// that reads at most a host's figure of a payment, given before the
/// verifiers are called: no verdict on the payment.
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
    /// streaming reader's eighteen kinds (bsv-rs 0.4.0, the Lean definition
    /// `BeefOfAnySize`). The reading stopped there.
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
    /// verdict on the payment; none of it was parsed or verified. Answered
    /// 413 [`ERR_PAYMENT_SIZE`].
    SizeNotJudged {
        /// The payment's length in bytes, where the door knows it; `None`
        /// where the door read no further than `budget` plus one byte.
        size: Option<u64>,
        /// The most this door reads of a payment, in bytes.
        budget: u64,
    },
    /// The door's own answer to a BEEF with no Atomic prefix whose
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
    /// The door's own answer to a BEEF with no Atomic prefix for which the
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
    /// script memory budget, or the reader's `NotJudged`). No verdict on the
    /// payment; the Axum gate answers a declined spend 422
    /// `ERR_PAYMENT_NOT_JUDGED`.
    pub fn is_decline(&self) -> bool {
        match self {
            Self::SizeNotJudged { .. } | Self::MiningTipNotNamed { .. } => true,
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
                    "{what}, and this host names no mining tip: a bound of this host, not a rule of the chain, and no verdict on the payment. Pay with other coins."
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
                        "is not judged: {:?}: a bound of this host, not a rule of the chain, and no verdict on the payment",
                        why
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
                "Not judged: this payment is {size} bytes, and this host reads at most {budget} bytes of a payment: a bound of this host, not a rule of the chain, and no verdict on the payment. Pay with other coins. If this payment's size is unconfirmed ancestry, it will be smaller after the next block."
            ),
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
                "Not judged: this payment is more than {budget} bytes, the most this host reads of a payment: a bound of this host, not a rule of the chain, and no verdict on the payment. Pay with other coins. If this payment's size is unconfirmed ancestry, it will be smaller after the next block."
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
    /// output (judged by its depth below the tip) and a time-locked
    /// transaction (judged for its finality). The full checks ask it once,
    /// and only for a payment whose BEEF holds such a check, in either
    /// order of its entries.
    ///
    /// `Ok(None)`, the provided answer, names no tip: such a payment is not
    /// judged here, [`UnverifiableReason::MiningTipNotNamed`] (the Axum
    /// gate's 422 `ERR_PAYMENT_NOT_JUDGED`). `Err` is the service unable to
    /// answer: [`UnverifiableReason::MiningContextUnavailable`], the
    /// server's own condition (503).
    async fn mining_tip(&self) -> Result<Option<ChainTip>, HeaderLookupError> {
        Ok(None)
    }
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

/// The full check of a payment read from `transaction`: header service, the
/// BEEF by the streaming reader, the output, the merkle roots.
///
/// `transaction` is any [`Read`] positioned at the BEEF's leading byte: a
/// slice (`&bytes[..]`), a file, a decoder over a transport. It is read once,
/// through [`verify_stream`](bsv_rs::transaction::verify_stream)'s reader;
/// the verifier holds one element of the BEEF and the reader's index, and
/// refuses nothing for its size or its counts. Each input's script runs
/// under a memory budget of 32,000,000 bytes per stack. For a body that
/// arrives in chunks use [`verify_payment_async`].
///
/// With no Atomic prefix the payment is the transaction written last, and
/// it must be one no unproven entry of the BEEF spends: once the BEEF is
/// read whole the door asks the reader
/// ([`StreamVerifier::last_entry_spend`]) and keeps nothing of its own to
/// learn it. An entry that spends it is the door's own answer,
/// [`UnverifiableReason::SubjectNotLast`]; a BEEF for which the reader
/// cannot tell (the transaction written last is also written before it) is
/// [`UnverifiableReason::SubjectNotDetermined`]; neither asks a header.
///
/// `header_service` is `None` when the deployment has none: the answer is
/// [`PaymentVerdict::NoHeaderService`] before the source is read.
///
/// The source is read inside this future, before the first header is asked:
/// a `Read` that blocks holds the task while it does.
///
/// `Err` is the source's failure, or a verdict of the BEEF reader this crate
/// does not read (one a later bsv-rs adds). It says nothing about the payment
/// and is never an acceptance.
///
/// It reads bytes of any size; the caller bounds what it hands over (the
/// Axum gate does).
pub async fn verify_payment<R: Read>(
    payment: &PaymentToVerify<'_>,
    transaction: R,
    header_service: Option<&dyn HeaderService>,
) -> std::io::Result<PaymentVerdict> {
    let Some(headers) = header_service else {
        return Ok(PaymentVerdict::NoHeaderService);
    };
    let mut tap = Tap::new(payment);
    let roots = RootsAskedAfter::default();
    let source = Tee {
        source: transaction,
        tap: &mut tap,
        held: Vec::new(),
        tip_asked: false,
    };
    let mut reader = StreamVerifier::new(source, &roots, None);
    reader.set_memory_limit(Some(SCRIPT_MEMORY_LIMIT));
    let verdict = loop {
        match reader.step() {
            Ok(Progress::Verdict(verdict)) => break verdict,
            Ok(_) => {}
            // The tee holds the chunk that needs the tip: asked once, here,
            // before the reader takes that chunk.
            Err(e) if TipWanted::is(&e) => roots.ask(headers).await,
            Err(e) => return Err(e),
        }
    };
    // Whether an unproven entry spends the transaction written last: the
    // reader's own answer, read after its verdict, no state of this crate.
    let last_entry = reader.last_entry_spend();
    drop(reader);
    tap.conclude(verdict, last_entry, headers, roots.answer())
        .await
}

/// [`verify_payment`] over a source that yields its chunks asynchronously
/// ([`AsyncByteSource`], the trait bsv-rs 0.4.0 ships): a request body, an
/// object store's body stream. The same order of checks and the same
/// verdicts, through
/// [`verify_stream_async`](bsv_rs::transaction::verify_stream_async).
///
/// It reads bytes of any size; the caller bounds what it hands over (the
/// Axum gate does).
pub async fn verify_payment_async<S: AsyncByteSource>(
    payment: &PaymentToVerify<'_>,
    transaction: &mut S,
    header_service: Option<&dyn HeaderService>,
) -> std::io::Result<PaymentVerdict> {
    let Some(headers) = header_service else {
        return Ok(PaymentVerdict::NoHeaderService);
    };
    let mut tap = Tap::new(payment);
    let roots = RootsAskedAfter::default();
    let mut source = AsyncTee {
        source: transaction,
        tap: &mut tap,
        roots: &roots,
        headers,
        tip_asked: false,
    };
    let mut reader = AsyncStreamVerifier::new(None);
    reader.set_memory_limit(Some(SCRIPT_MEMORY_LIMIT));
    let verdict = reader.run(&mut source, &roots).await.map_err(|e| match e {
        bsv_rs::transaction::beef_stream::AsyncVerifyError::Source(e) => e,
        other => std::io::Error::other(other.to_string()),
    })?;
    let last_entry = reader.last_entry_spend();
    let tip = roots.answer();
    tap.conclude(verdict, last_entry, headers, tip).await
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
/// whether another entry of the BEEF spends that transaction. A host that
/// wants that rule calls the full check ([`verify_payment`],
/// [`verify_payment_async`]), or takes the payment as Atomic BEEF, as the
/// Axum gate does.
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

/// The reader's headers while the BEEF streams: every root is granted here
/// and held to the header service afterwards, lowest height first, once the
/// output is judged ([`Tap::conclude`]). The reader's verdict hands the roots
/// back; none is accepted unasked. The mining tip is the host's
/// ([`HeaderService::mining_tip`]), asked at most once, when the tap sees a
/// check that reads it.
#[derive(Default)]
struct RootsAskedAfter {
    tip: std::sync::Mutex<TipAnswer>,
}

/// The host's answer to [`HeaderService::mining_tip`] for one payment.
#[derive(Debug, Clone, Default)]
enum TipAnswer {
    /// Not asked: the payment holds no check that reads the tip.
    #[default]
    NotAsked,
    /// The host's tip.
    Named(ChainTip),
    /// The host names no tip.
    NotNamed,
    /// The host's service could not answer.
    Failed,
}

impl RootsAskedAfter {
    async fn ask(&self, headers: &dyn HeaderService) {
        let answer = match headers.mining_tip().await {
            Ok(Some(tip)) => TipAnswer::Named(tip),
            Ok(None) => TipAnswer::NotNamed,
            Err(_) => TipAnswer::Failed,
        };
        *self.tip.lock().unwrap_or_else(|e| e.into_inner()) = answer;
    }

    fn answer(&self) -> TipAnswer {
        self.tip.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    fn named(&self) -> Option<ChainTip> {
        match self.answer() {
            TipAnswer::Named(tip) => Some(tip),
            _ => None,
        }
    }
}

impl bsv_rs::transaction::Headers for RootsAskedAfter {
    fn carries(&self, _height: u64, _root: &Hash32) -> bool {
        true
    }
    fn mining_tip(&self) -> Option<ChainTip> {
        self.named()
    }
}

#[async_trait]
impl ChainTracker for RootsAskedAfter {
    async fn is_valid_root_for_height(
        &self,
        _root: &str,
        _height: u32,
    ) -> Result<bool, ChainTrackerError> {
        Ok(true)
    }
    async fn current_height(&self) -> Result<u32, ChainTrackerError> {
        Ok(0)
    }
    async fn mining_tip(&self) -> Result<Option<ChainTip>, ChainTrackerError> {
        Ok(self.named())
    }
}

/// The tee's pause: it holds the chunk whose element needs the mining tip
/// until the door has asked it ([`verify_payment`]).
#[derive(Debug)]
struct TipWanted;

impl std::fmt::Display for TipWanted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "the mining tip is asked before the reader reads on")
    }
}

impl std::error::Error for TipWanted {}

impl TipWanted {
    fn error() -> std::io::Error {
        std::io::Error::other(TipWanted)
    }
    fn is(e: &std::io::Error) -> bool {
        e.get_ref().is_some_and(|inner| inner.is::<TipWanted>())
    }
}

/// What the door notes of the bytes as they pass to the reader: the subject's
/// output, judged. One element in hand, nothing kept of the others.
struct Tap<'p> {
    payment: &'p PaymentToVerify<'p>,
    decoder: BeefDecoder,
    /// The frame's own fault, where the cutting stopped.
    refusal: Option<Refusal>,
    /// The output check of the subject: the Atomic BEEF's named transaction,
    /// else the last raw transaction read so far.
    paid: Option<Result<u64, PaymentVerdict>>,
    /// An unproven transaction with no input was read: nothing beneath it is
    /// proven, and the reader's structure rule has no input to hold it by.
    unanchored: bool,
    /// A BUMP claims a height no header service can be asked for.
    beyond_headers: Option<Refusal>,
    /// The transaction written last in full, so far: the one the reader's
    /// `last_entry_spend` speaks of.
    last: Option<Hash32>,
    /// A proven coinbase, and an unproven transaction, have been noted: a
    /// spend of the coinbase is judged by its depth, in either order.
    proven_coinbase: bool,
    unproven: bool,
    /// A check that reads the mining tip is in the BEEF read so far.
    needs_tip: bool,
}

impl<'p> Tap<'p> {
    fn new(payment: &'p PaymentToVerify<'p>) -> Self {
        Self {
            payment,
            decoder: BeefDecoder::new(),
            refusal: None,
            paid: None,
            unanchored: false,
            beyond_headers: None,
            last: None,
            proven_coinbase: false,
            unproven: false,
            needs_tip: false,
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
        match element {
            Element::Bump(bump) => {
                if bump.block_height > u64::from(u32::MAX) && self.beyond_headers.is_none() {
                    self.beyond_headers = Some(Refusal::new(
                        bump.offset,
                        Reason::RootNotCarried {
                            height: bump.block_height,
                            root: bump.root,
                        },
                    ));
                }
            }
            Element::Tx {
                txid,
                bump_index,
                body,
                ..
            } => {
                if bump_index.is_none() && body.inputs.is_empty() {
                    self.unanchored = true;
                }
                if bump_index.is_some()
                    && body.inputs.len() == 1
                    && body.inputs[0].prev == [0; 32]
                    && body.inputs[0].vout == u32::MAX
                {
                    self.proven_coinbase = true;
                }
                self.unproven |= bump_index.is_none();
                // The checks the reader judges against the tip: an unproven
                // transaction's time lock, and a spend of a proven coinbase.
                self.needs_tip |= (bump_index.is_none()
                    && body.lock_time != 0
                    && body.inputs.iter().any(|i| i.sequence != u32::MAX))
                    || (self.proven_coinbase && self.unproven);
                self.last = Some(*txid);
                let subject = match self.decoder.subject() {
                    Some(named) => named == *txid && self.paid.is_none(),
                    None => true,
                };
                if subject {
                    self.paid = Some(streamed_output(self.payment, body));
                }
            }
            Element::TxidOnly { .. } => {}
        }
    }

    /// The six words over the reader's verdict and its answer on the
    /// transaction written last.
    async fn conclude(
        self,
        verdict: Verdict,
        last_entry: LastEntrySpend,
        headers: &dyn HeaderService,
        tip: TipAnswer,
    ) -> std::io::Result<PaymentVerdict> {
        let named = self.decoder.subject().is_some();
        let Tap {
            paid,
            unanchored,
            beyond_headers,
            last,
            ..
        } = self;
        let roots = match verdict {
            Verdict::Valid { roots, .. } => roots,
            // The tip was asked and the host names none: not judged here.
            Verdict::Unverifiable {
                offset,
                txid,
                input,
                check,
            } if matches!(tip, TipAnswer::NotNamed) => {
                return Ok(PaymentVerdict::Unverifiable(
                    UnverifiableReason::MiningTipNotNamed {
                        offset,
                        txid: display_hex(&txid),
                        input,
                        check,
                    },
                ))
            }
            Verdict::Unverifiable {
                offset,
                txid,
                input,
                check,
            } => {
                return Ok(PaymentVerdict::Unverifiable(
                    UnverifiableReason::MiningContextUnavailable {
                        offset,
                        txid: display_hex(&txid),
                        input,
                        check,
                    },
                ))
            }
            Verdict::Invalid {
                offset,
                kind,
                reason,
            } => {
                return Ok(PaymentVerdict::Unverifiable(
                    UnverifiableReason::InvalidBeef {
                        offset,
                        kind,
                        reason,
                    },
                ))
            }
            Verdict::SpendRefused {
                offset,
                txid,
                input,
                why,
            } => {
                return Ok(PaymentVerdict::Unverifiable(
                    UnverifiableReason::SpendRefused {
                        offset,
                        txid: display_hex(&txid),
                        input,
                        why,
                    },
                ))
            }
            // A local decline of the reader (its work budget, its scope): the
            // input's refusal, as the reader's own `SpendRefusal::NotJudged`.
            Verdict::NotJudged {
                offset,
                txid,
                input,
                cause,
            } => {
                return Ok(PaymentVerdict::Unverifiable(
                    UnverifiableReason::SpendRefused {
                        offset,
                        txid: display_hex(&txid),
                        input: Some(input),
                        why: SpendRefusal::NotJudged { input, cause },
                    },
                ))
            }
            // A verdict a later bsv-rs adds: nothing this crate can read of
            // the payment, and never an acceptance.
            other => {
                return Err(std::io::Error::other(format!(
                    "the BEEF reader's verdict is not one this crate reads: {other:?}"
                )))
            }
        };
        // The BEEF was read whole: with no Atomic prefix, the transaction
        // written last is the payment only when no unproven entry spends it
        // and the reader can tell.
        if !named {
            if let Some(reason) = last_written_refusal(last, last_entry) {
                return Ok(PaymentVerdict::Unverifiable(reason));
            }
        }
        let satoshis = match paid {
            None => {
                return Ok(PaymentVerdict::Unverifiable(
                    UnverifiableReason::NoTransaction,
                ))
            }
            Some(Err(verdict)) => return Ok(verdict),
            Some(Ok(satoshis)) => satoshis,
        };
        if unanchored || roots.is_empty() {
            return Ok(PaymentVerdict::Unverifiable(UnverifiableReason::NoProof));
        }
        if let Some(refusal) = beyond_headers {
            return Ok(PaymentVerdict::Unverifiable(UnverifiableReason::invalid(
                refusal,
            )));
        }
        // Each distinct root once, lowest height first. Two BUMPs that claim
        // one height with two roots are two questions, and one is a mismatch.
        let mut roots: Vec<(u32, String)> = roots
            .iter()
            .map(|(height, root)| (*height as u32, display_hex(root)))
            .collect();
        roots.sort_unstable();
        roots.dedup();
        let mut first_failure = None;
        for (height, root) in roots {
            match headers.merkle_root_at(height).await {
                Ok(header_root) if header_root.eq_ignore_ascii_case(&root) => {}
                Ok(_) => {
                    return Ok(PaymentVerdict::RootMismatch {
                        height,
                        merkle_root: root,
                    })
                }
                Err(HeaderLookupError(reason)) => {
                    first_failure
                        .get_or_insert(UnverifiableReason::HeaderLookupFailed { height, reason });
                }
            }
        }
        Ok(match first_failure {
            Some(reason) => PaymentVerdict::Unverifiable(reason),
            None => PaymentVerdict::Verified { satoshis },
        })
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

/// The door's own answer for a BEEF with no Atomic prefix, from the
/// reader's answer on the transaction written last: `None` to judge it as
/// the payment. Every answer but the two that leave it the payment is a
/// refusal, a later one among them; none is an acceptance.
fn last_written_refusal(
    last: Option<Hash32>,
    last_entry: LastEntrySpend,
) -> Option<UnverifiableReason> {
    let last = last.as_ref().map(display_hex).unwrap_or_default();
    match last_entry {
        LastEntrySpend::NoUnprovenSpender | LastEntrySpend::NoTransaction => None,
        LastEntrySpend::UnprovenSpender { by } => Some(UnverifiableReason::SubjectNotLast {
            last,
            spent_by: by.to_string(),
        }),
        LastEntrySpend::NotDetermined { reason } => {
            Some(UnverifiableReason::SubjectNotDetermined {
                last,
                reason: format!("{reason:?}"),
            })
        }
        other => Some(UnverifiableReason::SubjectNotDetermined {
            last,
            reason: format!("{other:?}"),
        }),
    }
}

/// The source, with each chunk the reader takes shown to the tap.
///
/// When the chunk shows the tap a check that reads the mining tip, the tee
/// holds it and answers [`TipWanted`]; the door asks the tip and steps the
/// reader again, which then takes the chunk held. Once per payment.
struct Tee<'t, 'p, R> {
    source: R,
    tap: &'t mut Tap<'p>,
    held: Vec<u8>,
    tip_asked: bool,
}

impl<R: Read> Read for Tee<'_, '_, R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if !self.held.is_empty() {
            let n = buf.len().min(self.held.len());
            buf[..n].copy_from_slice(&self.held[..n]);
            self.held.drain(..n);
            return Ok(n);
        }
        let n = self.source.read(buf)?;
        self.tap.feed(&buf[..n]);
        if self.tap.needs_tip && !self.tip_asked {
            self.tip_asked = true;
            self.held.extend_from_slice(&buf[..n]);
            return Err(TipWanted::error());
        }
        Ok(n)
    }
}

/// [`Tee`] over an asynchronous source.
///
/// The mining tip is asked once, before the reader takes the chunk that shows
/// the tap a check that reads it.
struct AsyncTee<'t, 'p, S> {
    source: &'t mut S,
    tap: &'t mut Tap<'p>,
    roots: &'t RootsAskedAfter,
    headers: &'t dyn HeaderService,
    tip_asked: bool,
}

impl<S: AsyncByteSource> AsyncByteSource for AsyncTee<'_, '_, S> {
    async fn next_chunk(&mut self) -> std::io::Result<Option<Vec<u8>>> {
        let chunk = self.source.next_chunk().await?;
        if let Some(chunk) = &chunk {
            self.tap.feed(chunk);
        }
        if self.tap.needs_tip && !self.tip_asked {
            self.tip_asked = true;
            self.roots.ask(self.headers).await;
        }
        Ok(chunk)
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

    /// A BEEF of one payment proven by a one-leaf BUMP at `HEIGHT` (a block of
    /// one transaction: the root is the txid). Returns the BEEF and the root.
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
        beef.merge_transaction(tx);
        (beef.to_binary().unwrap(), txid)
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

    /// A BEEF of `txs` in order, the first proven by a one-leaf BUMP at
    /// `HEIGHT` when `proven`. Returns the BEEF and the first txid.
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
        (beef.to_binary().unwrap(), root)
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
            beef.merge_transaction(lone);
            beef.to_binary().unwrap()
        };
        // The input's previous txid is at offset 4 + 1 + 1 + 1 + 4 + 1 = 12.
        assert_eq!(
            full(&missing_parent, &script, &headers).await,
            PaymentVerdict::Unverifiable(UnverifiableReason::InvalidBeef {
                offset: 12,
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
        // A V2 BEEF with no BUMP: the version word, the BUMP count, the
        // transaction count, the element's format byte; the transaction's
        // leading byte is at 4 + 1 + 1 + 1 = 7.
        for beef in [&alone, &under] {
            assert_eq!(full(beef, OP_TRUE, &headers).await, no_inputs(7));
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
            no_inputs(7)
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
    async fn a_spend_the_interpreter_refuses_is_unverifiable_and_asks_no_header() {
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
        assert!(headers.asked.lock().unwrap().is_empty());
        // 0.3.0 read the structure alone and answered Verified here.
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
    /// the BIP143 digest under FORKID|CHRONICLE (what `SigningContext` signed
    /// in bsv-rs 0.6.1) is refused. The FORKID|CHRONICLE spends are built at
    /// transaction version 2, where bsv-rs applies the Chronicle rules by
    /// default (Calhooon/bsv-rs#1064); the FORKID spend at version 1.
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
    /// them through bsv-rs's default mode (Calhooon/bsv-rs#1064): a
    /// FORKID|CHRONICLE signature verifies at transaction version 2, where
    /// the Chronicle rules apply by default, and a FORKID signature verifies
    /// at version 1. Each spend is signed over its own bytes, so its digest
    /// carries the version it is submitted at.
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

    /// The default evaluation mode of bsv-rs 0.9: an unlocking script must be
    /// push-only at a transaction version of 1 or below alone, and the
    /// Chronicle opcodes run at every version.
    #[tokio::test]
    async fn the_door_judges_spends_by_the_default_mode_of_bsv_rs_0_9() {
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
                    matches!(
                        verdict,
                        PaymentVerdict::Unverifiable(UnverifiableReason::SpendRefused {
                            why: SpendRefusal::Script(_),
                            ..
                        })
                    ),
                    "version {version}: {verdict:?}"
                );
            }
        }
        // OP_NOP OP_1 OP_2MUL OP_2 OP_EQUAL, spent with an empty unlock.
        let parent = funding_paying(vec![0x61, 0x51, 0x8d, 0x52, 0x87]);
        for version in [1, 2] {
            let mut subject = spending(&parent, &[(PRICE, OP_TRUE.to_vec())]);
            subject.set_version(version);
            assert_eq!(
                spent_from_proven(&parent, &subject).await,
                PaymentVerdict::Verified { satoshis: PRICE },
                "version {version}"
            );
        }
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
            PaymentVerdict::Unverifiable(UnverifiableReason::NoTransaction)
        );
        assert_eq!(
            verify_payment_output_only(&payment(0, OP_TRUE), &empty[..]).unwrap(),
            PaymentVerdict::Unverifiable(UnverifiableReason::NoTransaction)
        );
    }

    // ---- with no Atomic prefix: the payment is the transaction written last ----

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

    #[tokio::test]
    async fn with_no_prefix_a_last_transaction_another_entry_spends_is_the_doors_own_refusal() {
        // The parent pays the price to the expected script at 0 and OP_TRUE
        // at 1; the child, written first, spends one of them. Every full
        // door answers its own word, asks no header and judges no output.
        let parent = spending(
            &coinbase(&[(1, vec![0x52])]),
            &[(PRICE, OP_TRUE.to_vec()), (PRICE, OP_TRUE.to_vec())],
        );
        for vout in [0, 1] {
            let child = spending_output(&parent, vout, &[(PRICE, vec![0x52])]);
            let (bytes, root) = beef_written(&[Entry::Raw(&child), Entry::Proven(&parent)]);
            let headers = StubHeaders::answering(HEIGHT, Ok(root));
            let refusal = UnverifiableReason::SubjectNotLast {
                last: parent.id(),
                spent_by: child.id(),
            };
            for verdict in every_full_door(&bytes, &headers).await {
                assert_eq!(
                    verdict,
                    PaymentVerdict::Unverifiable(refusal.clone()),
                    "output {vout}"
                );
            }
            assert!(headers.asked.lock().unwrap().is_empty());
            assert!(!refusal.is_server_side());
            assert_eq!(
                refusal.to_string(),
                format!(
                    "This door judges the transaction written last: write the payment last. The transaction written last is {}; {}, written before it, spends it.",
                    parent.id(),
                    child.id()
                )
            );
        }
    }

    #[tokio::test]
    async fn the_same_transactions_written_in_order_or_named_by_a_prefix_are_judged_by_their_output(
    ) {
        let parent = spending(
            &coinbase(&[(1, vec![0x52])]),
            &[(PRICE, vec![0x52]), (PRICE, OP_TRUE.to_vec())],
        );
        let child = spending_output(&parent, 1, &[(PRICE, OP_TRUE.to_vec())]);
        let (plain, root) = beef_written(&[Entry::Proven(&parent), Entry::Raw(&child)]);
        let (child_first, _) = beef_written(&[Entry::Raw(&child), Entry::Proven(&parent)]);
        for bytes in [
            plain.clone(),
            atomic(&child, &plain),
            atomic(&child, &child_first),
        ] {
            let headers = StubHeaders::answering(HEIGHT, Ok(root.clone()));
            for verdict in every_full_door(&bytes, &headers).await {
                assert_eq!(verdict, PaymentVerdict::Verified { satoshis: PRICE });
            }
        }
    }

    #[tokio::test]
    async fn with_no_prefix_a_last_transaction_also_written_before_it_is_not_determined() {
        // The payment is written in full twice, or as its txid and then in
        // full: the reader cannot tell whether another entry spends the
        // transaction written last, and the door never accepts it.
        let parent = spending(&coinbase(&[(1, vec![0x52])]), &[(PRICE, OP_TRUE.to_vec())]);
        let child = spending(&parent, &[(PRICE, OP_TRUE.to_vec())]);
        let (twice, root) = beef_written(&[
            Entry::Proven(&parent),
            Entry::Raw(&child),
            Entry::Raw(&child),
        ]);
        let refusal = UnverifiableReason::SubjectNotDetermined {
            last: child.id(),
            reason: "RepeatedLastEntry".to_string(),
        };
        let headers = StubHeaders::answering(HEIGHT, Ok(root.clone()));
        for verdict in every_full_door(&twice, &headers).await {
            assert_eq!(verdict, PaymentVerdict::Unverifiable(refusal.clone()));
        }
        assert!(headers.asked.lock().unwrap().is_empty());
        assert!(!refusal.is_server_side());
        assert_eq!(
            refusal.to_string(),
            format!(
                "This door judges the transaction written last and cannot tell whether another entry of this BEEF spends it: {}, written last, is also written before it. Write each transaction once with the payment last, or name the payment with an Atomic prefix.",
                child.id()
            )
        );
        // Its txid first: never an acceptance.
        let (txid_first, _) = beef_written(&[
            Entry::TxidOnly(&child),
            Entry::Proven(&parent),
            Entry::Raw(&child),
        ]);
        for verdict in every_full_door(&txid_first, &headers).await {
            assert!(!verdict.is_verified(), "{verdict:?}");
        }
        // The same bytes under an Atomic prefix name the payment.
        let headers = StubHeaders::answering(HEIGHT, Ok(root));
        for verdict in every_full_door(&atomic(&child, &twice), &headers).await {
            assert!(
                !matches!(
                    verdict,
                    PaymentVerdict::Unverifiable(UnverifiableReason::SubjectNotDetermined { .. })
                ),
                "{verdict:?}"
            );
        }
    }

    #[tokio::test]
    async fn with_no_prefix_a_proven_entry_that_spends_the_last_transaction_leaves_it_the_payment()
    {
        // A proven entry's inputs are vouched for by its proof, which the
        // door holds to a header: the reader counts unproven spenders alone.
        let funding = spending(
            &coinbase(&[(1, vec![0x52])]),
            &[(PRICE + 1, OP_TRUE.to_vec())],
        );
        let last = spending(
            &funding,
            &[(PRICE, OP_TRUE.to_vec()), (1, OP_TRUE.to_vec())],
        );
        let mined = spending_output(&last, 1, &[(1, vec![0x52])]);
        let (bytes, root) = beef_written(&[
            Entry::Proven(&funding),
            Entry::Proven(&mined),
            Entry::Raw(&last),
        ]);
        let headers = StubHeaders::answering(HEIGHT, Ok(root));
        for verdict in every_full_door(&bytes, &headers).await {
            assert_eq!(verdict, PaymentVerdict::Verified { satoshis: PRICE });
        }
    }

    #[tokio::test]
    async fn a_beef_with_no_transaction_in_full_pays_nothing_at_every_full_door() {
        let tx = spending(&coinbase(&[(1, vec![0x52])]), &[(PRICE, OP_TRUE.to_vec())]);
        let headers = StubHeaders::answering(HEIGHT, Ok("00".repeat(32)));
        for bytes in [
            Beef::new().to_binary().unwrap(),
            beef_written(&[Entry::TxidOnly(&tx)]).0,
        ] {
            for verdict in every_full_door(&bytes, &headers).await {
                assert_eq!(
                    verdict,
                    PaymentVerdict::Unverifiable(UnverifiableReason::NoTransaction)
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
    /// order, child first under a prefix, in order under a prefix, and child
    /// first with no prefix (where the coinbase is written last).
    fn coinbase_spends() -> ([Vec<u8>; 4], String) {
        let mined = coinbase(&[(PRICE, OP_TRUE.to_vec())]);
        let pays = spending(&mined, &[(PRICE, OP_TRUE.to_vec())]);
        let (in_order, root) = beef_written(&[Entry::Proven(&mined), Entry::Raw(&pays)]);
        let (child_first, _) = beef_written(&[Entry::Raw(&pays), Entry::Proven(&mined)]);
        (
            [
                in_order.clone(),
                atomic(&pays, &child_first),
                atomic(&pays, &in_order),
                child_first,
            ],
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
                if n == 3 {
                    // No prefix: the coinbase, written last, is spent by an
                    // unproven entry, so it is not the payment.
                    assert!(
                        matches!(
                            verdict,
                            PaymentVerdict::Unverifiable(UnverifiableReason::SubjectNotLast { .. })
                        ),
                        "{n}: {verdict:?}"
                    );
                } else {
                    assert_eq!(
                        *verdict,
                        PaymentVerdict::Verified { satoshis: PRICE },
                        "{n}"
                    );
                }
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
            assert!(plain.asked.lock().unwrap().is_empty());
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

    #[tokio::test]
    async fn a_payment_spending_no_coinbase_never_asks_the_tip() {
        let parent = spending(&coinbase(&[(1, vec![0x52])]), &[(PRICE, OP_TRUE.to_vec())]);
        let subject = spending(&parent, &[(PRICE, OP_TRUE.to_vec())]);
        let (beef, root) = beef_of(&[&parent, &subject], true);
        let headers = TipHeaders::new(&root, Ok(Some(ChainTip::new(HEIGHT + 500, 1_700_000_000))));
        for verdict in every_full_door(&beef, &headers).await {
            assert_eq!(verdict, PaymentVerdict::Verified { satoshis: PRICE });
        }
        assert_eq!(*headers.tip_asked.lock().unwrap(), 0);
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
        assert!(verify_payment(&p, broken(), Some(&headers)).await.is_err());
        assert!(verify_payment_async(&p, &mut broken(), Some(&headers))
            .await
            .is_err());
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

    #[tokio::test]
    async fn the_async_verifier_stops_reading_at_the_invalid_byte() {
        // A bad version word in the first of three chunks: the verifier
        // refuses it there and never takes the third.
        let bytes = [0x07u8; 24];
        let (_, root) = proven_beef(&[(PRICE, OP_TRUE.to_vec())]);
        let headers = StubHeaders::answering(HEIGHT, Ok(root));
        let mut source = Chunks {
            bytes: &bytes,
            chunk: 8,
            fail_at_end: false,
        };
        let verdict = verify_payment_async(&payment(0, OP_TRUE), &mut source, Some(&headers))
            .await
            .unwrap();
        assert!(
            matches!(
                verdict,
                PaymentVerdict::Unverifiable(UnverifiableReason::InvalidBeef {
                    offset: 0,
                    kind: Kind::BadVersion,
                    ..
                })
            ),
            "{verdict:?}"
        );
        assert!(source.bytes.len() >= 8, "read past the refusal");
        assert!(headers.asked.lock().unwrap().is_empty());
    }

    // ---- the roots ----

    /// A BEEF V2 of one BUMP at `height` (one leaf, the txid) and the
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
        v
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
                    offset: 5,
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
