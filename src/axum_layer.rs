//! The payment gate for Axum 0.8 (feature `axum`): the Axum wiring over
//! `crate::payment_core`, and nothing of the rule itself.
//!
//! ```ignore
//! let gate = Arc::new(PaymentGate::new(wallet, 100, Some(headers)));
//! let paid = Router::new()
//!     .route("/api/generate", post(generate)) // takes `VerifiedPayment`
//!     .layer(axum::middleware::from_fn_with_state(gate, require_payment))
//!     .layer(/* the BRC-103/104 auth layer, which inserts `AuthContext` */);
//! ```
//!
//! The gate runs after authentication (it reads the session identity from the
//! request's [`AuthContext`], the payer the BRC-29 key is derived for) and
//! before the handler. Its statuses and codes are the reference express
//! middleware's (`[SRC] ts-stack@57c5f13
//! packages/middleware/payment-express-middleware/src/index.ts`), except in
//! the situations `docs/REFERENCE-DIFFERENCES.md` lists: no auth is
//! 500 `ERR_SERVER_MISCONFIGURED` (`:398-406`); no `x-bsv-payment` header is
//! 402 `ERR_PAYMENT_REQUIRED` with a challenge (`:195-209`); a header that
//! does not parse, or whose prefix, suffix or transaction is not canonical
//! base64, is 400 `ERR_MALFORMED_PAYMENT`, "The X-BSV-Payment header is
//! malformed." (`:47-60`, `:88-96`, `:447-456`); a prefix this server did
//! not issue is 400 `ERR_INVALID_DERIVATION_PREFIX` (`:469-477`); a
//! transaction that is not Atomic BEEF, or that pays too little, is 400
//! `ERR_INVALID_PAYMENT` (`:479-487`); the same payment presented again is
//! 409 `ERR_PAYMENT_REPLAYED`, "This payment was already used." (`:333-336`);
//! a challenge that cannot be made, or a store that cannot be read, is 503
//! `ERR_PAYMENT_UNAVAILABLE` (`:212`, `:323-331`). A payment the client
//! presented is never answered with a fresh 402: a client pays on a 402, and
//! its payment is already sent.
//!
//! Every 503 of the gate means "retry the same request": its body carries
//! `retryable: true` and the response `Retry-After: 5`
//! ([`RETRY_AFTER_SECONDS`]). The prefix is not spent by a 503.
//!
//! Answers the reference has none for are this crate's own, listed in
//! `docs/REFERENCE-DIFFERENCES.md`: a payment that pays the wrong key or
//! fails its checks is 400 `ERR_INVALID_PAYMENT`; another transaction under
//! a spent prefix is 400 `ERR_INVALID_DERIVATION_PREFIX`; a spend not judged
//! ([`UnverifiableReason::is_decline`]: a bound of this host, or a coin whose
//! era the payment does not settle) is 422 `ERR_PAYMENT_NOT_JUDGED`, no
//! verdict on the payment, its body naming the `cause`; a header service
//! that cannot answer is 503 `ERR_HEADER_SERVICE_UNAVAILABLE`, retryable;
//! no header service is 500 `ERR_PAYMENT_INTERNAL`.
//!
//! # Atomic BEEF only
//!
//! The gate takes a payment only as Atomic BEEF (BRC-95): the prefix
//! `01010101` and the payment's txid, then the BEEF of the payment and its
//! ancestry, the form a BRC-100 wallet's `createAction` returns and the form
//! the reference reads (`parseAtomicPayment`, `[SRC] ts-stack@57c5f13
//! packages/middleware/payment-express-middleware/src/index.ts:105-126`).
//! A transaction with no Atomic prefix (a plain BEEF, a raw transaction) is
//! answered as the reference answers it, 400 `ERR_INVALID_PAYMENT`
//! (`index.ts:479-487`), with a description that says what to send; the
//! answer comes before the prefix is spent from the gate's store and before
//! the handler runs, so the payer may send the same payment again as Atomic
//! BEEF under the same prefix. The payment is the transaction the prefix
//! names.
//!
//! The gate does not internalize the payment: the handler receives
//! [`VerifiedPayment`] (the transaction, the remittance and the amount read)
//! and internalizes it with its wallet. It answers its wallet's outcome with
//! the reference's statuses and codes through two answers of
//! [`VerifiedPayment`]: [`VerifiedPayment::not_newly_accepted_response`] (409
//! `ERR_PAYMENT_REPLAYED`, naming `txid`, `derivationPrefix`,
//! `derivationSuffix` and `senderIdentityKey`) for a result that is not
//! newly accepted (`accepted` not `true`, or `isMerge` present and not
//! `false`) on an attempt that is not a re-take, and
//! [`VerifiedPayment::wallet_error_response`] (400 `ERR_PAYMENT_FAILED`,
//! this crate's fixed sentences) for a call that ends in an error. Each
//! carries one [`PaymentLogLine`] in its extensions for the host's log
//! (`payment.wallet_rejected` and `payment.wallet_error`, each with the
//! four; the second also with the wallet's text, which the body never
//! carries), and no `x-bsv-payment-satoshis-paid`. A payment is judged, and
//! handed to the handler, as the bytes the payer sent. A BEEF whose one
//! fault is an entry the payment does not depend on is re-formed as the
//! reference re-forms it for its wallet (`index.ts:114-118`), the declared
//! payment with its own dependency closure alone, and those bytes are judged
//! and handed on; where a spend is refused in them, the answer is the bundle's
//! own, an invalid BEEF (400 `ERR_INVALID_PAYMENT`).
//!
//! # One payment per derivation prefix
//!
//! BRC-105: "each `derivationPrefix` can only be used once" (`[SRC]
//! BRCs@ed1b015 payments/0105.md:254-255`). The gate records every prefix it
//! issues in its [`PaymentStorage`] for the store's TTL (the prefix's window)
//! and spends it for the payment's txid when a payment under it is
//! verified, before the handler runs
//! ([`PaymentStorage::spend_derivation_prefix_for`]). The same payment presented
//! again is refused 409 `ERR_PAYMENT_REPLAYED`, the reference's answer
//! (`index.ts:333-336`); another transaction under a spent prefix is 400
//! `ERR_INVALID_DERIVATION_PREFIX` (this payment was not taken, and is the
//! host's to settle or return); a prefix past its window, one the store never recorded,
//! or a spent prefix at a store that keeps no transaction per prefix is 409
//! `ERR_PAYMENT_REPLAYED`. None reaches the handler or its wallet, but for
//! the one re-take below. The reference checks the prefix by its HMAC alone
//! and keys replay on the txid, so it takes a reused prefix with a new
//! transaction as a new payment; this gate does not.
//!
//! # A payment presented again after its wallet call's error
//!
//! Each time the handler answers [`VerifiedPayment::wallet_error_response`],
//! the gate releases the payment's prefix back to that payment's transaction
//! ([`PaymentStorage::release_derivation_prefix_for`]). Each attempt spends
//! or re-takes the prefix under a mark of its own
//! ([`PaymentStorage::spend_derivation_prefix_for`]), and its release frees
//! that attempt's hold alone. The same payment
//! presented again within the prefix's window reaches the handler once
//! more, with [`VerifiedPayment::retaken`] set (the store answered
//! [`PrefixSpend::Retaken`]). On a re-take the handler serves a wallet
//! answer of accepted, also when the wallet says it already held the
//! transaction (`isMerge: true`): the released attempt served nothing. On an
//! attempt that is not a re-take, a wallet that says it already held the
//! transaction is answered with
//! [`VerifiedPayment::not_newly_accepted_response`]. A re-take whose wallet
//! call ends in an error again is released again, and the payment presented
//! after it reaches the handler again; a re-take that is served is spent for
//! good, and the payment presented after it is 409 `ERR_PAYMENT_REPLAYED`
//! before the handler. Another transaction under the released prefix is
//! still 400 `ERR_INVALID_DERIVATION_PREFIX`; of two presentations at once,
//! one reaches the handler.
//!
//! The handler answers `wallet_error_response` only for its wallet call's
//! error, before any paid work and with nothing served, and never moves
//! that answer's extensions onto another answer: the gate releases the
//! prefix on that answer alone, and the re-take serves the payment again.
//!
//! Two conditions make it so: the store answers the release and the re-take
//! exactly (one re-take per release, under concurrent calls;
//! [`MemoryPaymentStorage`] does), and every gate that shares a wallet
//! identity uses one store. A store that keeps the provided
//! `spend_derivation_prefix_for` and `release_derivation_prefix_for` frees by
//! prefix and transaction, without the attempt's mark. A store that keeps the
//! provided `release_derivation_prefix` too releases nothing: the payment presented
//! again is 409 `ERR_PAYMENT_REPLAYED` before the handler, and its
//! [`PaymentLogLine`] names it for the host to settle. A release that does
//! not happen is noted on the wallet error's [`PaymentLogLine`].
//!
//! A wallet whose answer carries no `isMerge` (bsv-rs's
//! `InternalizeActionResult` has `accepted` alone) is read as newly accepted
//! when `accepted` is true; the gate's record of the prefix is then the only
//! guard against serving one payment twice, so every gate that shares that
//! wallet identity uses one exact store.
//!
//! # The body transport, and the most the gate reads of a payment
//!
//! The reference carries the payment in the `x-bsv-payment` header as base64
//! inside JSON. This gate reads that transport unchanged, and a second one
//! for a payment a header cannot carry: the header's JSON names
//! `derivationPrefix` and `derivationSuffix` and no `transaction`, and the
//! request body is the BEEF's bytes as they are (no base64, no JSON). The 402
//! challenge names the transports in the reference's names, and only those
//! this gate reads: `x-bsv-payment-transports: header`. The body transport is
//! this crate's own and has no name in the reference's list (`header`,
//! `multipart`), so the challenge does not name it; a client that knows it
//! may use it.
//!
//! The gate reads at most [`DEFAULT_PAYMENT_BYTES_LIMIT`] bytes of a payment
//! (614,400, 600 KiB), or the figure the host names with
//! [`PaymentGate::with_payment_bytes_limit`], and refuses a larger payment
//! before any of it is parsed or verified: 413 [`ERR_PAYMENT_SIZE`] with the
//! body of [`UnverifiableReason::size_decline_body`] (`code`, `description`,
//! `budget`, and `size` where the gate knows it). A payment in the header is
//! counted from its text's length and trailing `=` before any of it is
//! decoded, whatever that length and whether or not the text is base64; a
//! payment in the body
//! is read to its end, at most the figure, and the reading stops at one byte
//! past it. The bound is on the payment's bytes alone: a request whose payment
//! travels in the header keeps its body for the handler, of any length. An
//! ordinary payment is about a kilobyte (in 727 real payments the median was
//! 1.2 KB and the largest 434 KB); a host that must read a larger payment
//! names its figure. A host is memory-limited. The figure is provisional: it
//! is read again at each bsv-rs pin of this crate and raised to the door's
//! natural figure when a pin allows it.
//!
//! The reference's payment middleware names 4 MiB as the limit on the
//! payment part of a multipart body, a transport it leaves off by default
//! (`enableMultipart = false`), and answers a larger part 413 with
//! `ERR_MALFORMED_PAYMENT` (`[SRC] ts-stack@57c5f13
//! packages/middleware/payment-express-middleware/src/index.ts:366`, `:368`,
//! `:268-273`). The status here matches; the code differs on purpose (a
//! payment not judged is not malformed); the default here is lower.
//!
//! # Counting a size decline
//!
//! The crate writes no log. Each 413 [`ERR_PAYMENT_SIZE`] carries its
//! [`UnverifiableReason::SizeNotJudged`] in the response's extensions; a
//! host counts it with one line, written by a layer around the gate where
//! [`UnverifiableReason::is_size_decline`] holds, the payer being the
//! request's [`AuthContext::identity_key`]:
//!
//! ```text
//! payment.not_judged code=ERR_PAYMENT_SIZE resource=Size size=<bytes or none> budget=<bytes> payer=<identity key>
//! ```
//!
//! ```ignore
//! if let Some(UnverifiableReason::SizeNotJudged { size, budget }) =
//!     response.extensions().get::<UnverifiableReason>()
//! {
//!     let size = size.map_or_else(|| "none".to_string(), |s| s.to_string());
//!     log::warn!("payment.not_judged code=ERR_PAYMENT_SIZE resource=Size size={size} budget={budget} payer={payer}");
//! }
//! ```
//!
//! The handler receives the bytes read in [`VerifiedPayment::transaction`],
//! to internalize; its request body is empty, the body having been the
//! payment.

use std::collections::HashMap;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use axum::body::{Body, HttpBody};
use axum::extract::{FromRequestParts, Request, State};
use axum::http::request::Parts;
use axum::http::{HeaderName, HeaderValue, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use bsv_middleware_core::SliceSource;
use bsv_rs::primitives::PublicKey;
use bsv_rs::transaction::{Beef, Kind, ATOMIC_BEEF};
use bsv_rs::wallet::ProtoWallet;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::error::Result as StoreResult;
use crate::payment::{
    build_402_headers, create_derivation_prefix, payment_headers, verify_derivation_prefix,
    AttemptToken, PaymentStorage, PrefixSpend,
};
use crate::payment_core::{
    brc29_locking_script, judge, read_at_most, AsyncByteSource, HeaderService, Judged,
    PaymentToVerify, PaymentVerdict, UnverifiableReason, NOT_ATOMIC,
};
pub use crate::payment_core::{DEFAULT_PAYMENT_BYTES_LIMIT, ERR_PAYMENT_SIZE};
use crate::types::{AuthContext, StoredPayment};

/// The output a payment is internalized at: the reference internalizes
/// output 0 (`index.ts:339`).
pub const PAYMENT_OUTPUT_INDEX: u32 = 0;

/// The transports the challenge names: the reference's names for the
/// transports this gate reads, the header alone (the reference's client knows
/// `header` and `multipart`; the gate's body transport is its own).
pub const PAYMENT_TRANSPORTS: &str = "header";

/// The `Retry-After` of every 503 the gate answers, in seconds.
pub const RETRY_AFTER_SECONDS: u64 = 5;

/// How long an issued derivation prefix can be paid under when the gate keeps
/// its own store: one hour. `[D]` the reference's prefix has no window.
pub const DEFAULT_PREFIX_TTL_SECONDS: u64 = 3600;

/// The `x-bsv-payment` header: the remittance, and the transaction when it
/// travels in the header. Without one, the request body is the transaction.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PaymentHeader {
    derivation_prefix: String,
    derivation_suffix: String,
    #[serde(default)]
    transaction: Option<String>,
}

/// The request body as a byte source, one frame at a time.
struct BodySource {
    body: Body,
}

impl AsyncByteSource for BodySource {
    async fn next_chunk(&mut self) -> std::io::Result<Option<Vec<u8>>> {
        loop {
            let frame = std::future::poll_fn(|cx| Pin::new(&mut self.body).poll_frame(cx)).await;
            match frame {
                None => return Ok(None),
                Some(Err(e)) => return Err(std::io::Error::other(e)),
                // A frame that is not data (trailers) carries no payment byte.
                Some(Ok(frame)) => {
                    if let Ok(data) = frame.into_data() {
                        return Ok(Some(data.to_vec()));
                    }
                }
            }
        }
    }
}

/// The gate's configuration: the server's wallet (the BRC-29 recipient and the
/// challenge's HMAC key), the price, and the header service (`None` refuses
/// every payment as a server fault), and the most it reads of a payment.
pub struct PaymentGate {
    wallet: ProtoWallet,
    satoshis_required: u64,
    header_service: Option<Arc<dyn HeaderService>>,
    prefixes: Arc<dyn PaymentStorage>,
    prefix_ttl_seconds: u64,
    payment_bytes_limit: usize,
    /// The script a payment must pay in place of the one derived: the core's
    /// kit fixes the script its payments pay, which no issued prefix derives.
    #[cfg(test)]
    expected: Option<Vec<u8>>,
}

impl PaymentGate {
    /// A gate charging `satoshis_required` (0 serves without a payment). Its
    /// issued prefixes are kept in this process's memory for
    /// [`DEFAULT_PREFIX_TTL_SECONDS`]; a server of several instances shares
    /// one store with [`PaymentGate::with_prefix_store`]. It reads at most
    /// [`DEFAULT_PAYMENT_BYTES_LIMIT`] bytes of a payment.
    pub fn new(
        wallet: ProtoWallet,
        satoshis_required: u64,
        header_service: Option<Arc<dyn HeaderService>>,
    ) -> Self {
        Self {
            wallet,
            satoshis_required,
            header_service,
            prefixes: Arc::new(MemoryPaymentStorage::default()),
            prefix_ttl_seconds: DEFAULT_PREFIX_TTL_SECONDS,
            payment_bytes_limit: DEFAULT_PAYMENT_BYTES_LIMIT,
            #[cfg(test)]
            expected: None,
        }
    }

    /// The most the gate reads of a payment, in bytes, in the header or the
    /// body ([`DEFAULT_PAYMENT_BYTES_LIMIT`] unless named here). A larger
    /// payment is refused before any of it is parsed or verified: 413
    /// [`ERR_PAYMENT_SIZE`], no verdict on the payment. The check's working
    /// memory is a multiple of the payment's bytes
    /// ([`verify_payment_with_bytes_limit`](crate::verify_payment_with_bytes_limit)
    /// gives the measure): a host that names a larger figure sizes its memory
    /// by it.
    pub fn with_payment_bytes_limit(mut self, bytes: usize) -> Self {
        self.payment_bytes_limit = bytes;
        self
    }

    /// The store that records issued prefixes and consumes each once, and
    /// the window (`ttl_seconds`) an issued prefix can be paid under.
    pub fn with_prefix_store(mut self, store: Arc<dyn PaymentStorage>, ttl_seconds: u64) -> Self {
        self.prefixes = store;
        self.prefix_ttl_seconds = ttl_seconds;
        self
    }
}

/// A [`PaymentStorage`] in this process's memory, the gate's default store.
/// Expired prefixes are dropped as new ones are stored.
#[derive(Default)]
pub struct MemoryPaymentStorage {
    prefixes: Mutex<HashMap<String, Instant>>,
    /// Each spent prefix, for the rest of its window.
    spent: Mutex<HashMap<String, Spent>>,
    payments: Mutex<HashMap<(String, u32), StoredPayment>>,
}

/// A spent prefix: the transaction that spent it, its window's end, and who
/// holds it.
struct Spent {
    txid: String,
    expires: Instant,
    hold: Hold,
}

/// Who holds a spent prefix.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Hold {
    /// The attempt that spent or re-took it, by its mark; `None` for one
    /// that gave none ([`PaymentStorage::spend_derivation_prefix`]).
    By(Option<AttemptToken>),
    /// No attempt: released back to its transaction.
    Released,
}

impl MemoryPaymentStorage {
    /// Spends the prefix for `txid`, or re-takes it once released to `txid`,
    /// held by `attempt`: one step, under the store's locks.
    fn take(
        &self,
        derivation_prefix: &str,
        txid: &str,
        attempt: Option<AttemptToken>,
    ) -> PrefixSpend {
        let now = Instant::now();
        let mut prefixes = self.prefixes.lock().unwrap_or_else(|e| e.into_inner());
        let mut spent = self.spent.lock().unwrap_or_else(|e| e.into_inner());
        spent.retain(|_, s| s.expires > now);
        if let Some(expires) = prefixes.remove(derivation_prefix) {
            if expires > now {
                spent.insert(
                    derivation_prefix.to_string(),
                    Spent {
                        txid: txid.to_string(),
                        expires,
                        hold: Hold::By(attempt),
                    },
                );
                return PrefixSpend::Spent;
            }
        }
        match spent.get_mut(derivation_prefix) {
            Some(s) if s.txid != txid => PrefixSpend::OtherTransaction,
            Some(s) if s.hold == Hold::Released => {
                s.hold = Hold::By(attempt);
                PrefixSpend::Retaken
            }
            Some(_) => PrefixSpend::SameTransaction,
            None => PrefixSpend::Refused,
        }
    }

    /// Releases the prefix to `txid` when `attempt` holds it for `txid`,
    /// within its window; any other hold stands.
    fn release(&self, derivation_prefix: &str, txid: &str, attempt: Option<AttemptToken>) -> bool {
        let now = Instant::now();
        let mut spent = self.spent.lock().unwrap_or_else(|e| e.into_inner());
        spent.retain(|_, s| s.expires > now);
        match spent.get_mut(derivation_prefix) {
            Some(s) if s.txid == txid && s.hold == Hold::By(attempt) => {
                s.hold = Hold::Released;
                true
            }
            _ => false,
        }
    }
}

#[async_trait]
impl PaymentStorage for MemoryPaymentStorage {
    async fn get_payment(&self, txid: &str, vout: u32) -> StoreResult<Option<StoredPayment>> {
        let payments = self.payments.lock().unwrap_or_else(|e| e.into_inner());
        Ok(payments.get(&(txid.to_string(), vout)).cloned())
    }

    async fn payment_exists(&self, txid: &str, vout: u32) -> StoreResult<bool> {
        let payments = self.payments.lock().unwrap_or_else(|e| e.into_inner());
        Ok(payments.contains_key(&(txid.to_string(), vout)))
    }

    async fn store_payment(&self, payment: &StoredPayment) -> StoreResult<()> {
        let mut payments = self.payments.lock().unwrap_or_else(|e| e.into_inner());
        payments.insert((payment.txid.clone(), payment.vout), payment.clone());
        Ok(())
    }

    async fn mark_spent(&self, txid: &str, vout: u32) -> StoreResult<()> {
        let mut payments = self.payments.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(payment) = payments.get_mut(&(txid.to_string(), vout)) {
            payment.spent = true;
        }
        Ok(())
    }

    async fn store_derivation_prefix(
        &self,
        derivation_prefix: &str,
        ttl_seconds: u64,
    ) -> StoreResult<()> {
        let now = Instant::now();
        let mut prefixes = self.prefixes.lock().unwrap_or_else(|e| e.into_inner());
        prefixes.retain(|_, expires| *expires > now);
        let expires = now
            .checked_add(Duration::from_secs(ttl_seconds))
            .unwrap_or(now);
        prefixes.insert(derivation_prefix.to_string(), expires);
        Ok(())
    }

    async fn consume_derivation_prefix(&self, derivation_prefix: &str) -> StoreResult<bool> {
        let mut prefixes = self.prefixes.lock().unwrap_or_else(|e| e.into_inner());
        Ok(prefixes
            .remove(derivation_prefix)
            .is_some_and(|expires| expires > Instant::now()))
    }

    /// Spends the prefix for `txid` and keeps that transaction for the rest
    /// of the prefix's window, so a spent prefix is told apart: the same
    /// transaction, or another; a prefix released to `txid` is taken again
    /// by it, once per release.
    async fn spend_derivation_prefix(
        &self,
        derivation_prefix: &str,
        txid: &str,
    ) -> StoreResult<PrefixSpend> {
        Ok(self.take(derivation_prefix, txid, None))
    }

    /// Releases the prefix to `txid` when `txid` spent it, within its
    /// window, and an attempt that gave no mark holds it now. A hold taken
    /// under a mark is freed by that attempt alone
    /// ([`release_derivation_prefix_for`](PaymentStorage::release_derivation_prefix_for)).
    async fn release_derivation_prefix(
        &self,
        derivation_prefix: &str,
        txid: &str,
    ) -> StoreResult<bool> {
        Ok(self.release(derivation_prefix, txid, None))
    }

    async fn spend_derivation_prefix_for(
        &self,
        derivation_prefix: &str,
        txid: &str,
        attempt: &AttemptToken,
    ) -> StoreResult<PrefixSpend> {
        Ok(self.take(derivation_prefix, txid, Some(*attempt)))
    }

    async fn release_derivation_prefix_for(
        &self,
        derivation_prefix: &str,
        txid: &str,
        attempt: &AttemptToken,
    ) -> StoreResult<bool> {
        Ok(self.release(derivation_prefix, txid, Some(*attempt)))
    }
}

/// A payment the gate verified, for the handler: extract it as an argument.
/// Without the gate in front, extracting it is a 500.
#[derive(Debug, Clone)]
pub struct VerifiedPayment {
    /// Satoshis read from the paying output (at least the price).
    pub satoshis_paid: u64,
    /// The payment as Atomic BEEF, to internalize: the bytes the check
    /// judged. They are the payment as the payer sent it, or, where the
    /// bundle carried a transaction the payment does not rest on, the
    /// transaction the Atomic prefix names with its own dependency closure
    /// alone (the reference's re-forming, `index.ts:114-117`).
    pub transaction: Vec<u8>,
    /// The output that pays ([`PAYMENT_OUTPUT_INDEX`]).
    pub output_index: u32,
    /// The derivation prefix (issued by this server).
    pub derivation_prefix: String,
    /// The derivation suffix (chosen by the payer).
    pub derivation_suffix: String,
    /// The payer: the authenticated session's identity key.
    pub sender_identity_key: String,
    /// `true` when this payment's last attempt at this gate ended in its
    /// wallet call's error, the gate released its prefix back to it, and
    /// it is now taken again ([`PrefixSpend::Retaken`]). On a re-take a
    /// wallet answer of accepted is served, also when the wallet says it
    /// already held the transaction (`isMerge: true`): the released attempt
    /// served nothing. On any other attempt (`false`) a wallet that says it
    /// already held the transaction is answered with
    /// [`not_newly_accepted_response`](Self::not_newly_accepted_response).
    pub retaken: bool,
}

/// One line for the host's log, carried in a response's extensions: the
/// crate writes no log. The answers of [`VerifiedPayment`] for a payment its
/// wallet did not take carry one, and so does the gate's 409 for a prefix
/// it cannot spend ([`PrefixSpend::Refused`]); the gate puts no
/// `x-bsv-payment-satoshis-paid` on a response that carries one. The line
/// is one line (a wallet's text in it is escaped) for a person to read; its
/// form is not a contract to parse.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PaymentLogLine(pub String);

/// The handler answered its wallet call's error: the gate releases the
/// prefix. Carried in the response's extensions, and taken off by the gate.
#[derive(Debug, Clone, Copy)]
struct WalletErrorAnswer;

/// The description of a wallet call that ended in an error, on every
/// attempt: the crate's own.
const WALLET_ERROR: &str = "The payment could not be accepted. Nothing was served. Present this same payment again; do not pay a second time for it. If it is refused again, it is the host's to settle or return.";

/// The description of a payment the wallet did not take as new.
const NOT_NEWLY_ACCEPTED: &str = "This payment was not newly accepted. Nothing was served for it and no new payment is asked for: the payment named here is the host's to settle or return by hand.";

impl VerifiedPayment {
    /// The payment's txid (display hex): the transaction its Atomic prefix
    /// names.
    pub fn txid(&self) -> String {
        atomic_txid(&self.transaction)
    }

    /// The handler's answer when its wallet's `internalizeAction` ends in an
    /// error: 400 `ERR_PAYMENT_FAILED` (the reference's status and code,
    /// `index.ts:348-351`) with this crate's fixed sentence. The gate then
    /// releases the payment's prefix back to it, on every attempt, a
    /// re-take ([`retaken`](Self::retaken)) included, and the sentence tells
    /// the payer to present the same payment again. Answer it only for the wallet call's
    /// error, before any paid work and with nothing served. The wallet's
    /// text is never in the body: it is in the response's
    /// [`PaymentLogLine`], `payment.wallet_error txid=<txid>
    /// derivationPrefix=<prefix> derivationSuffix=<suffix>
    /// senderIdentityKey=<payer> error=<the wallet's text, quoted and
    /// escaped>`, for the host to write, and with which it can settle or
    /// return the payment by hand. When the store does not release the
    /// prefix the gate adds ` released=false` to the line, and
    /// ` releaseError=<the store's text, quoted and escaped>` when the
    /// release failed: the payment presented again is then 409.
    pub fn wallet_error_response(&self, wallet_error: &dyn std::fmt::Display) -> Response {
        let mut response = error(StatusCode::BAD_REQUEST, "ERR_PAYMENT_FAILED", WALLET_ERROR);
        response.extensions_mut().insert(PaymentLogLine(format!(
            "payment.wallet_error txid={} derivationPrefix={} derivationSuffix={} senderIdentityKey={} error={:?}",
            self.txid(),
            self.derivation_prefix,
            self.derivation_suffix,
            self.sender_identity_key,
            wallet_error.to_string()
        )));
        response.extensions_mut().insert(WalletErrorAnswer);
        response
    }

    /// The handler's answer when its wallet does not take the payment as new
    /// (`accepted` not `true`, or `isMerge` present and not `false`): 409
    /// `ERR_PAYMENT_REPLAYED` (the reference's, `index.ts:306-309`), its body
    /// naming the payment's `txid`, `derivationPrefix` and
    /// `derivationSuffix` and the payer's `senderIdentityKey`, and the
    /// response's [`PaymentLogLine`] the same four: `payment.wallet_rejected
    /// txid=<txid> derivationPrefix=<prefix> derivationSuffix=<suffix>
    /// senderIdentityKey=<payer>`, for the host to settle the payment by
    /// hand.
    pub fn not_newly_accepted_response(&self) -> Response {
        let txid = self.txid();
        let mut response = (
            StatusCode::CONFLICT,
            axum::Json(json!({
                "status": "error",
                "code": "ERR_PAYMENT_REPLAYED",
                "txid": txid,
                "derivationPrefix": self.derivation_prefix,
                "derivationSuffix": self.derivation_suffix,
                "senderIdentityKey": self.sender_identity_key,
                "description": NOT_NEWLY_ACCEPTED,
            })),
        )
            .into_response();
        response.extensions_mut().insert(PaymentLogLine(format!(
            "payment.wallet_rejected txid={txid} derivationPrefix={} derivationSuffix={} senderIdentityKey={}",
            self.derivation_prefix, self.derivation_suffix, self.sender_identity_key
        )));
        response
    }
}

/// The gate: `axum::middleware::from_fn_with_state(gate, require_payment)`.
pub async fn require_payment(
    State(gate): State<Arc<PaymentGate>>,
    mut request: Request,
    next: Next,
) -> Response {
    let sender = match request.extensions().get::<AuthContext>() {
        Some(auth) if auth.is_authenticated && PublicKey::from_hex(&auth.identity_key).is_ok() => {
            auth.identity_key.clone()
        }
        _ => {
            return error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "ERR_SERVER_MISCONFIGURED",
                "The payment middleware must run after successful Auth middleware.",
            )
        }
    };
    if gate.satoshis_required == 0 {
        return next.run(request).await;
    }
    let Some(header) = request.headers().get(payment_headers::PAYMENT) else {
        return challenge(
            &gate,
            "ERR_PAYMENT_REQUIRED",
            "A BSV payment is required. Provide the X-BSV-Payment header.",
        )
        .await;
    };
    let Some(payment) = header
        .to_str()
        .ok()
        .and_then(|h| serde_json::from_str::<PaymentHeader>(h).ok())
    else {
        return malformed();
    };
    // The reference's `parsePaymentHeader` (`index.ts:88-96`): each member
    // in canonical base64; the transaction's is read once its size is known.
    if !is_canonical_base64(&payment.derivation_prefix)
        || !is_canonical_base64(&payment.derivation_suffix)
    {
        return malformed();
    }
    if !verify_derivation_prefix(&gate.wallet, &payment.derivation_prefix).unwrap_or(false) {
        return error(
            StatusCode::BAD_REQUEST,
            "ERR_INVALID_DERIVATION_PREFIX",
            "The payment derivation prefix is invalid.",
        );
    }
    let expected_script = match brc29_locking_script(
        &gate.wallet,
        &payment.derivation_prefix,
        &payment.derivation_suffix,
        &sender,
    ) {
        Ok(script) => script,
        Err(reason) => {
            return error(
                StatusCode::BAD_REQUEST,
                "ERR_INVALID_PAYMENT",
                &reason.to_string(),
            )
        }
    };
    #[cfg(test)]
    let expected_script = gate.expected.clone().unwrap_or(expected_script);
    let to_verify = PaymentToVerify {
        output_index: PAYMENT_OUTPUT_INDEX,
        expected_script: &expected_script,
        required_satoshis: gate.satoshis_required,
    };
    // No header service: a server fault, answered before the payment is read.
    let Some(headers) = gate.header_service.as_deref() else {
        return error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "ERR_PAYMENT_INTERNAL",
            &PaymentVerdict::NoHeaderService.to_string(),
        );
    };
    let budget = gate.payment_bytes_limit;
    let sent = match &payment.transaction {
        // The reference's transport: the transaction in the header, counted
        // from its text's length before any of it is decoded.
        Some(encoded) => {
            let size = decoded_len(encoded);
            if size > budget {
                return size_declined(Some(size as u64), budget);
            }
            if !is_canonical_base64(encoded) {
                return malformed();
            }
            let Ok(transaction) = STANDARD.decode(encoded) else {
                return malformed();
            };
            transaction
        }
        // The body transport: the body is the transaction, read to its end,
        // at most the figure, before any of it is parsed.
        None => {
            let (parts, body) = request.into_parts();
            let hint = body.size_hint();
            if hint.lower() > budget as u64 {
                return size_declined(hint.exact(), budget);
            }
            let mut source = BodySource { body };
            let transaction = match read_at_most(&mut source, budget).await {
                Ok(Some(bytes)) => bytes,
                Ok(None) => return size_declined(None, budget),
                Err(_) => return unreadable_body(),
            };
            request = Request::from_parts(parts, Body::empty());
            transaction
        }
    };
    if !is_atomic(&sent) {
        return not_atomic();
    }
    // Judged, and handed on, as sent.
    let mut transaction = sent;
    let mut judged = judge(
        &to_verify,
        &mut SliceSource::new(&transaction),
        headers,
        budget,
    )
    .await;
    // The bundle carries a transaction the payment does not depend on (its
    // structure's refusal, before any header is asked): the payment's own
    // closure is judged, and handed on, alone. A spend refused there is not
    // the answer: what the closure leaves out can be the proof that the
    // refused transaction is mined, so the bundle's own refusal stands.
    if let Ok(Judged::Refused {
        verdict:
            PaymentVerdict::Unverifiable(UnverifiableReason::InvalidBeef {
                kind: Kind::UnrelatedTransaction,
                ..
            }),
        ..
    }) = &judged
    {
        if let Some(closure) = atomic_closure(&transaction) {
            // The payment sent was within the figure; re-formed, it is
            // judged whole.
            let alone = judge(
                &to_verify,
                &mut SliceSource::new(&closure),
                headers,
                budget.max(closure.len()),
            )
            .await;
            let spend_refused = matches!(
                &alone,
                Ok(Judged::Refused {
                    verdict: PaymentVerdict::Unverifiable(
                        reason @ UnverifiableReason::SpendRefused { .. }
                    ),
                    ..
                }) if !reason.is_decline()
            );
            if !spend_refused {
                transaction = closure;
                judged = alone;
            }
        }
    }
    // An answer this crate does not read: no verdict on the payment.
    let Ok(judged) = judged else {
        return unreadable_body();
    };
    // The transaction the check judged is the one its prefix is spent for.
    let (satoshis_paid, txid) = match judged {
        Judged::Taken { satoshis, txid } => (satoshis, txid),
        Judged::Refused { verdict, node } => return refusal(&verdict, node),
    };
    debug_assert_eq!(txid, atomic_txid(&transaction), "one subject");
    // BRC-105: the prefix pays once. Spent before the handler, so a second
    // payment under it never reaches the wallet.
    let Ok(attempt) = AttemptToken::random() else {
        return unavailable(
            "Payment processing is temporarily unavailable. Retry the same payment.",
        );
    };
    let retaken = match gate
        .prefixes
        .spend_derivation_prefix_for(&payment.derivation_prefix, &txid, &attempt)
        .await
    {
        Ok(PrefixSpend::Spent) => false,
        // This payment's earlier attempt ended in its wallet call's error,
        // and its prefix was released back to it: taken again, once.
        Ok(PrefixSpend::Retaken) => true,
        Ok(PrefixSpend::SameTransaction) => {
            return error(
                StatusCode::CONFLICT,
                "ERR_PAYMENT_REPLAYED",
                "This payment was already used.",
            )
        }
        Ok(PrefixSpend::OtherTransaction) => {
            return error(
                StatusCode::BAD_REQUEST,
                "ERR_INVALID_DERIVATION_PREFIX",
                "The derivation prefix was already used by another transaction (BRC-105: each prefix pays once). Nothing was internalized. Do not pay a second time for it: this payment is the host's to settle or return.",
            )
        }
        Ok(PrefixSpend::Refused) => {
            let mut response = error(
                StatusCode::CONFLICT,
                "ERR_PAYMENT_REPLAYED",
                "This payment was already used, or its derivation prefix has expired.",
            );
            response.extensions_mut().insert(PaymentLogLine(format!(
                "payment.prefix_refused txid={txid} derivationPrefix={} derivationSuffix={} senderIdentityKey={sender}",
                payment.derivation_prefix, payment.derivation_suffix
            )));
            return response;
        }
        Err(_) => {
            return unavailable(
                "Payment processing is temporarily unavailable. Retry the same payment.",
            )
        }
    };
    let derivation_prefix = payment.derivation_prefix.clone();
    request.extensions_mut().insert(VerifiedPayment {
        satoshis_paid,
        transaction,
        output_index: PAYMENT_OUTPUT_INDEX,
        derivation_prefix: payment.derivation_prefix,
        derivation_suffix: payment.derivation_suffix,
        sender_identity_key: sender,
        retaken,
    });
    let mut response = next.run(request).await;
    // The handler's wallet call ended in an error: the prefix goes back to
    // this payment's transaction, after every such answer, a re-take's
    // included. A store that releases nothing, or cannot, leaves it spent,
    // and the answer's log line says so.
    if response
        .extensions_mut()
        .remove::<WalletErrorAnswer>()
        .is_some()
    {
        let note = match gate
            .prefixes
            .release_derivation_prefix_for(&derivation_prefix, &txid, &attempt)
            .await
        {
            Ok(true) => None,
            Ok(false) => Some(" released=false".to_string()),
            Err(e) => Some(format!(" released=false releaseError={:?}", e.to_string())),
        };
        if let (Some(note), Some(PaymentLogLine(line))) =
            (note, response.extensions_mut().get_mut::<PaymentLogLine>())
        {
            line.push_str(&note);
        }
    }
    // A handler's answer for a payment its wallet did not take carries its
    // log line, and no paid header.
    if response.extensions().get::<PaymentLogLine>().is_none() {
        response.headers_mut().insert(
            HeaderName::from_static(payment_headers::SATOSHIS_PAID),
            HeaderValue::from(satoshis_paid),
        );
    }
    response
}

/// The words that serve nothing, to HTTP, in one match. `node` is a spend's
/// refusal in the wallet server's members, carried as the body's `data`; a
/// payment not judged also names its `cause` beside the code.
fn refusal(verdict: &PaymentVerdict, node: Option<Value>) -> Response {
    let description = verdict.to_string();
    let reason = match verdict {
        PaymentVerdict::Unverifiable(reason) => reason,
        PaymentVerdict::NoHeaderService => {
            return error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "ERR_PAYMENT_INTERNAL",
                &description,
            )
        }
        // The reference's answer (`index.ts:479-487`), never a fresh 402:
        // the client's payment is already sent.
        _ => return error(StatusCode::BAD_REQUEST, "ERR_INVALID_PAYMENT", &description),
    };
    match reason {
        UnverifiableReason::SizeNotJudged { size, budget } => {
            size_declined(*size, usize::try_from(*budget).unwrap_or(usize::MAX))
        }
        UnverifiableReason::NotAtomic => not_atomic(),
        // The answers to a BEEF with no Atomic prefix, by its transaction
        // written last.
        UnverifiableReason::SubjectNotLast { last, spent_by } => (
            StatusCode::BAD_REQUEST,
            axum::Json(json!({
                "status": "error",
                "code": "ERR_SUBJECT_NOT_LAST",
                "description": reason.to_string(),
                "last": last,
                "spentBy": spent_by,
            })),
        )
            .into_response(),
        UnverifiableReason::SubjectNotDetermined { last, reason: why } => (
            StatusCode::BAD_REQUEST,
            axum::Json(json!({
                "status": "error",
                "code": "ERR_SUBJECT_NOT_DETERMINED",
                "description": reason.to_string(),
                "last": last,
                "reason": why,
            })),
        )
            .into_response(),
        // Not judged: no verdict on the payment, and not the payer's fault.
        reason if reason.is_decline() => {
            let mut body = json!({
                "status": "error",
                "code": "ERR_PAYMENT_NOT_JUDGED",
                "description": description,
            });
            if let Some(node) = node {
                body["cause"] = node["cause"].clone();
                body["data"] = node;
            }
            (StatusCode::UNPROCESSABLE_ENTITY, axum::Json(body)).into_response()
        }
        reason if reason.is_server_side() => retryable(
            "ERR_HEADER_SERVICE_UNAVAILABLE",
            &format!("{description} Retry the same payment."),
        ),
        _ => {
            let mut body = json!({
                "status": "error",
                "code": "ERR_INVALID_PAYMENT",
                "description": description,
            });
            if let Some(node) = node {
                body["data"] = node;
            }
            (StatusCode::BAD_REQUEST, axum::Json(body)).into_response()
        }
    }
}

/// 402 with a fresh derivation prefix (`index.ts:187-214`), recorded in the
/// gate's store for its window; 503 if none can be made or recorded.
async fn challenge(gate: &PaymentGate, code: &str, description: &str) -> Response {
    let Ok(prefix) = create_derivation_prefix(&gate.wallet) else {
        return unavailable("Payment processing is temporarily unavailable. Retry the request.");
    };
    if gate
        .prefixes
        .store_derivation_prefix(&prefix, gate.prefix_ttl_seconds)
        .await
        .is_err()
    {
        return unavailable("Payment processing is temporarily unavailable. Retry the request.");
    };
    let mut response = (
        StatusCode::PAYMENT_REQUIRED,
        axum::Json(json!({
            "status": "error",
            "code": code,
            "satoshisRequired": gate.satoshis_required,
            "description": description,
        })),
    )
        .into_response();
    for (name, value) in build_402_headers(gate.satoshis_required, &prefix) {
        if let (Ok(name), Ok(value)) = (HeaderName::try_from(name), HeaderValue::try_from(value)) {
            response.headers_mut().insert(name, value);
        }
    }
    response.headers_mut().insert(
        HeaderName::from_static(payment_headers::TRANSPORTS),
        HeaderValue::from_static(PAYMENT_TRANSPORTS),
    );
    response
}

/// The bytes lead with an Atomic prefix: `01010101` and a txid.
fn is_atomic(bytes: &[u8]) -> bool {
    bytes.len() >= 36 && bytes[..4] == ATOMIC_BEEF.to_le_bytes()
}

/// 400 `ERR_INVALID_PAYMENT`, the reference's answer to a transaction that
/// is not Atomic BEEF (`index.ts:479-487`), saying what to send.
fn not_atomic() -> Response {
    error(StatusCode::BAD_REQUEST, "ERR_INVALID_PAYMENT", NOT_ATOMIC)
}

/// The Atomic BEEF's subject with its own dependency closure alone, as the
/// reference re-forms a payment (`Beef.toBinaryAtomic`, `index.ts:117`).
/// `None` for bytes that do not parse whole or name no subject they hold.
fn atomic_closure(bytes: &[u8]) -> Option<Vec<u8>> {
    let mut beef = Beef::from_binary(bytes).ok()?;
    beef.to_binary_atomic(beef.atomic_txid?).ok()
}

/// The bytes `encoded` decodes to as base64, counted from its length and
/// trailing `=` alone: every length is counted, whatever its remainder by
/// four and whether or not the text is base64. For a text the decoder
/// accepts, this is its decoded length.
fn decoded_len(encoded: &str) -> usize {
    let len = encoded.len();
    let padding = encoded
        .bytes()
        .rev()
        .take(2)
        .take_while(|&b| b == b'=')
        .count();
    let tail = match len % 4 {
        2 => 1,
        3 => 2,
        _ => 0,
    };
    (len / 4 * 3 + tail).saturating_sub(padding)
}

/// 413 [`ERR_PAYMENT_SIZE`]: the payment is longer than the gate reads, and
/// was not judged. The response carries the [`UnverifiableReason`] in its
/// extensions, for the host's one log line (see the module doc).
fn size_declined(size: Option<u64>, budget: usize) -> Response {
    let reason = UnverifiableReason::SizeNotJudged {
        size,
        budget: budget as u64,
    };
    let body = reason.size_decline_body().unwrap_or_default();
    let mut response = (StatusCode::PAYLOAD_TOO_LARGE, axum::Json(body)).into_response();
    response.extensions_mut().insert(reason);
    response
}

/// 400: the body failed in flight (a body cut off): no verdict on the payment.
fn unreadable_body() -> Response {
    error(
        StatusCode::BAD_REQUEST,
        "ERR_INVALID_PAYMENT",
        "The payment body could not be read.",
    )
}

/// 503 `ERR_PAYMENT_UNAVAILABLE` (`index.ts:212`, `:325-330`), meant to be
/// retried: `retryable: true` in the body and `Retry-After`.
fn unavailable(description: &str) -> Response {
    retryable("ERR_PAYMENT_UNAVAILABLE", description)
}

/// A 503 of `code` meant to be retried: `retryable: true` in the body and
/// `Retry-After`.
fn retryable(code: &str, description: &str) -> Response {
    let mut response = (
        StatusCode::SERVICE_UNAVAILABLE,
        axum::Json(json!({
            "status": "error",
            "code": code,
            "description": description,
            "retryable": true,
        })),
    )
        .into_response();
    response.headers_mut().insert(
        axum::http::header::RETRY_AFTER,
        HeaderValue::from(RETRY_AFTER_SECONDS),
    );
    response
}

/// 400 `ERR_MALFORMED_PAYMENT`, the reference's sentence (`index.ts:448`,
/// `:454`).
fn malformed() -> Response {
    error(
        StatusCode::BAD_REQUEST,
        "ERR_MALFORMED_PAYMENT",
        "The X-BSV-Payment header is malformed.",
    )
}

/// The reference's `isCanonicalBase64` (`index.ts:47-60`): the standard
/// alphabet, not empty, a length a multiple of four, at most two `=`, and
/// no bits set past the last byte.
fn is_canonical_base64(value: &str) -> bool {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let bytes = value.as_bytes();
    let padding = bytes.iter().rev().take_while(|&&b| b == b'=').count();
    if bytes.is_empty() || !bytes.len().is_multiple_of(4) || padding > 2 {
        return false;
    }
    let data = &bytes[..bytes.len() - padding];
    if !data.iter().all(|b| ALPHABET.contains(b)) {
        return false;
    }
    let last = ALPHABET
        .iter()
        .position(|&b| Some(&b) == data.last())
        .unwrap_or(0);
    match padding {
        0 => true,
        1 => last & 3 == 0,
        _ => last & 15 == 0,
    }
}

/// The txid (display hex) an Atomic BEEF's prefix names: its bytes 4 to 36,
/// in reverse.
fn atomic_txid(atomic: &[u8]) -> String {
    let mut txid = atomic.get(4..36).unwrap_or_default().to_vec();
    txid.reverse();
    hex::encode(txid)
}

/// The reference's error body (`index.ts:128-141`).
fn error(status: StatusCode, code: &str, description: &str) -> Response {
    (
        status,
        axum::Json(json!({ "status": "error", "code": code, "description": description })),
    )
        .into_response()
}

impl<S: Send + Sync> FromRequestParts<S> for VerifiedPayment {
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        parts
            .extensions
            .get::<VerifiedPayment>()
            .cloned()
            .ok_or_else(|| {
                error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "ERR_SERVER_MISCONFIGURED",
                    "No verified payment: the payment gate is not in front of this route.",
                )
            })
    }
}

#[cfg(test)]
mod tests;
