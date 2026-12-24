//! The Axum payment gate end to end: a router with `require_payment` in
//! front of a handler that takes `VerifiedPayment`, driven by crafted
//! payments (never signed, never broadcast) and a stub header service.
#![cfg(feature = "axum")]

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock, Mutex};

use async_trait::async_trait;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::Router;
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use bsv_middleware_rs::axum_layer::{
    require_payment, MemoryPaymentStorage, PaymentGate, PaymentLogLine, VerifiedPayment,
    DEFAULT_PAYMENT_BYTES_LIMIT, ERR_PAYMENT_SIZE, PAYMENT_TRANSPORTS, RETRY_AFTER_SECONDS,
};
use bsv_middleware_rs::payment::{
    create_derivation_prefix, payment_headers, verify_derivation_prefix,
};
use bsv_middleware_rs::payment_core::{UnverifiableReason, BRC29_PROTOCOL_NAME};
use bsv_middleware_rs::{
    AttemptToken, AuthContext, HeaderLookupError, HeaderService, PaymentStorage, PrefixSpend,
};
use bsv_rs::primitives::{sha256d, to_var_int, PrivateKey, PublicKey};
use bsv_rs::script::LockingScript;
use bsv_rs::transaction::{
    Beef, MerklePath, MerklePathLeaf, Transaction, TransactionInput, TransactionOutput, Txid,
    ATOMIC_BEEF,
};
use bsv_rs::wallet::{
    Counterparty, CreateHmacArgs, GetPublicKeyArgs, ProtoWallet, Protocol, SecurityLevel,
};
use futures::StreamExt;
use serde_json::{json, Value};
use tower::ServiceExt;

const SERVER_KEY: &str = "0000000000000000000000000000000000000000000000000000000000000001";
const SENDER_KEY: &str = "0000000000000000000000000000000000000000000000000000000000000002";
const OTHER_KEY: &str = "0000000000000000000000000000000000000000000000000000000000000003";
const SUFFIX: &str = "c3VmZml4";
const PRICE: u64 = 100;
const HEIGHT: u32 = 850_000;

fn wallet(hex: &str) -> ProtoWallet {
    ProtoWallet::new(Some(PrivateKey::from_hex(hex).unwrap()))
}

fn identity(hex: &str) -> String {
    wallet(hex).identity_key().to_hex()
}

fn p2pkh(hash: &[u8; 20]) -> Vec<u8> {
    let mut s = vec![0x76, 0xa9, 0x14];
    s.extend_from_slice(hash);
    s.extend_from_slice(&[0x88, 0xac]);
    s
}

/// The payer's side of BRC-29: the server's key for (prefix, suffix).
fn payer_script(payer: &str, prefix: &str) -> Vec<u8> {
    let derived = wallet(payer)
        .get_public_key(GetPublicKeyArgs {
            identity_key: false,
            protocol_id: Some(Protocol::new(
                SecurityLevel::Counterparty,
                BRC29_PROTOCOL_NAME,
            )),
            key_id: Some(format!("{} {}", prefix, SUFFIX)),
            counterparty: Some(Counterparty::Other(wallet(SERVER_KEY).identity_key())),
            for_self: Some(false),
            privileged: None,
            privileged_reason: None,
            seek_permission: None,
        })
        .unwrap();
    p2pkh(&PublicKey::from_hex(&derived.public_key).unwrap().hash160())
}

/// An Atomic BEEF of one payment proven by a one-leaf BUMP at `HEIGHT`; the
/// root is the txid.
fn proven_beef(satoshis: u64, script: &[u8]) -> (Vec<u8>, String) {
    proven_beef_at(HEIGHT, satoshis, script)
}

/// [`proven_beef`] proven at `height`, which it also spends from, so two
/// heights make two transactions.
fn proven_beef_at(height: u32, satoshis: u64, script: &[u8]) -> (Vec<u8>, String) {
    let mut tx = Transaction::new();
    tx.add_input(TransactionInput {
        source_txid: Some(Txid::from_hex(&format!("{:064x}", height)).unwrap()),
        source_output_index: 0,
        ..Default::default()
    })
    .unwrap();
    tx.add_output(TransactionOutput::new(
        satoshis,
        LockingScript::from_binary(script).unwrap(),
    ))
    .unwrap();
    let txid = tx.id();
    let subject = tx.txid();
    let bump = MerklePath::new(height, vec![vec![MerklePathLeaf::new_txid(0, tx.txid())]]).unwrap();
    let mut beef = Beef::new();
    beef.merge_bump(bump);
    beef.merge_transaction(tx);
    (beef.to_binary_atomic(subject).unwrap(), txid)
}

/// `beef` as Atomic BEEF naming `subject` (its txid in wire order).
fn atomic(subject: &[u8; 32], beef: &[u8]) -> Vec<u8> {
    let mut v = ATOMIC_BEEF.to_le_bytes().to_vec();
    v.extend_from_slice(subject);
    v.extend_from_slice(beef);
    v
}

/// A plain BEEF whose last `last_len` bytes are its last transaction, as
/// Atomic BEEF naming that transaction.
fn atomic_last(beef: &[u8], last_len: usize) -> Vec<u8> {
    atomic(&sha256d(&beef[beef.len() - last_len..]), beef)
}

/// Answers one root at `HEIGHT`, or fails every lookup.
struct StubHeaders(Result<String, HeaderLookupError>, Mutex<Vec<u32>>);

#[async_trait]
impl HeaderService for StubHeaders {
    async fn merkle_root_at(&self, height: u32) -> Result<String, HeaderLookupError> {
        self.1.lock().unwrap().push(height);
        if height == HEIGHT {
            self.0.clone()
        } else {
            Err(HeaderLookupError("not indexed".into()))
        }
    }
}

struct App {
    router: Router,
    served: Arc<AtomicUsize>,
}

/// The prefix store every gate here shares, so a prefix issued by
/// [`prefix`] is one the gate recorded.
static PREFIXES: LazyLock<Arc<MemoryPaymentStorage>> = LazyLock::new(Default::default);

fn gate(server: ProtoWallet, price: u64, headers: Option<Arc<dyn HeaderService>>) -> PaymentGate {
    PaymentGate::new(server, price, headers).with_prefix_store(PREFIXES.clone(), 3600)
}

fn app(headers: Option<Arc<dyn HeaderService>>) -> App {
    app_reading(headers, None)
}

/// [`app`] with the gate reading at most `limit` bytes of a payment (`None`:
/// the gate's default).
fn app_reading(headers: Option<Arc<dyn HeaderService>>, limit: Option<usize>) -> App {
    let mut gate = gate(wallet(SERVER_KEY), PRICE, headers);
    if let Some(limit) = limit {
        gate = gate.with_payment_bytes_limit(limit);
    }
    let gate = Arc::new(gate);
    let served = Arc::new(AtomicUsize::new(0));
    let count = served.clone();
    let router = Router::new()
        .route(
            "/paid",
            post(move |payment: VerifiedPayment| async move {
                count.fetch_add(1, Ordering::SeqCst);
                axum::Json(json!({
                    "satoshis_paid": payment.satoshis_paid,
                    "sender": payment.sender_identity_key,
                    "prefix": payment.derivation_prefix,
                    "suffix": payment.derivation_suffix,
                    "tx_len": payment.transaction.len(),
                    "tx": B64.encode(&payment.transaction),
                }))
            }),
        )
        .layer(axum::middleware::from_fn_with_state(gate, require_payment));
    App { router, served }
}

fn headers_answering_root(root: &str) -> Option<Arc<dyn HeaderService>> {
    Some(Arc::new(StubHeaders(
        Ok(root.to_string()),
        Mutex::new(Vec::new()),
    )))
}

/// A prefix as a 402 issues it: made by the server's key and recorded.
fn prefix() -> String {
    issued(create_derivation_prefix(&wallet(SERVER_KEY)).unwrap())
}

fn issued(prefix: String) -> String {
    futures::executor::block_on(PREFIXES.store_derivation_prefix(&prefix, 3600)).unwrap();
    prefix
}

fn payment_header(prefix: &str, tx: &[u8]) -> String {
    payment_header_text(prefix, &B64.encode(tx))
}

/// The header with `text` as its `transaction`, base64 or not.
fn payment_header_text(prefix: &str, text: &str) -> String {
    json!({ "derivationPrefix": prefix, "derivationSuffix": SUFFIX, "transaction": text })
        .to_string()
}

async fn send(
    app: &App,
    auth: Option<&str>,
    payment: Option<String>,
) -> (StatusCode, Response, Value) {
    send_with_body(app, auth, payment, Body::empty()).await
}

async fn send_with_body(
    app: &App,
    auth: Option<&str>,
    payment: Option<String>,
    body: Body,
) -> (StatusCode, Response, Value) {
    let mut request = Request::post("/paid");
    if let Some(p) = payment {
        request = request.header(payment_headers::PAYMENT, p);
    }
    let mut request = request.body(body).unwrap();
    if let Some(sender) = auth {
        request
            .extensions_mut()
            .insert(AuthContext::authenticated(sender.to_string()));
    }
    let response = app.router.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let (parts, body) = response.into_parts();
    let bytes = axum::body::to_bytes(body, usize::MAX).await.unwrap();
    let body = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, Response::from_parts(parts, Body::empty()), body)
}

fn header<'a>(response: &'a Response, name: &str) -> Option<&'a str> {
    response.headers().get(name).and_then(|v| v.to_str().ok())
}

/// The reference's answer to a presented payment it refuses: the status and
/// code, the body's `status`, and no challenge (a client pays on a 402).
fn assert_refused(
    status: StatusCode,
    response: &Response,
    body: &Value,
    want: StatusCode,
    code: &str,
) {
    assert_eq!(status, want, "{body}");
    assert_eq!(body["status"], "error");
    assert_eq!(body["code"], code, "{body}");
    assert!(
        header(response, payment_headers::DERIVATION_PREFIX).is_none(),
        "a presented payment is never answered with a challenge"
    );
}

/// A 503 `ERR_PAYMENT_UNAVAILABLE` meant to be retried: `retryable: true`
/// and `Retry-After: 5`.
fn assert_retryable_503(status: StatusCode, response: &Response, body: &Value) {
    assert_retryable_503_as(status, response, body, "ERR_PAYMENT_UNAVAILABLE");
}

/// A 503 of `code` meant to be retried: `retryable: true` and
/// `Retry-After: 5`.
fn assert_retryable_503_as(status: StatusCode, response: &Response, body: &Value, code: &str) {
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(body["code"], code, "{body}");
    assert_eq!(body["retryable"], true, "{body}");
    assert_eq!(header(response, "retry-after"), Some("5"));
    assert_eq!(RETRY_AFTER_SECONDS, 5);
}

/// A fresh challenge: the price and a prefix this server issued, not `spent`.
fn assert_fresh_challenge(response: &Response, spent: Option<&str>) {
    assert_eq!(header(response, payment_headers::VERSION), Some("1.0"));
    assert_eq!(
        header(response, payment_headers::SATOSHIS_REQUIRED),
        Some("100")
    );
    let prefix = header(response, payment_headers::DERIVATION_PREFIX).expect("a challenge prefix");
    assert!(verify_derivation_prefix(&wallet(SERVER_KEY), prefix).unwrap());
    assert_ne!(Some(prefix), spent);
}

#[tokio::test]
async fn no_payment_is_answered_402_with_a_challenge() {
    let app = app(headers_answering_root(""));
    let (status, response, body) = send(&app, Some(&identity(SENDER_KEY)), None).await;
    assert_eq!(status, StatusCode::PAYMENT_REQUIRED);
    assert_eq!(body["code"], "ERR_PAYMENT_REQUIRED");
    assert_eq!(body["satoshisRequired"], PRICE);
    assert_fresh_challenge(&response, None);
    assert_eq!(app.served.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn exact_and_over_are_served_with_the_amount_read() {
    for paid in [PRICE, PRICE + 1] {
        let prefix = prefix();
        let (beef, root) = proven_beef(paid, &payer_script(SENDER_KEY, &prefix));
        let app = app(headers_answering_root(&root));
        let (status, response, body) = send(
            &app,
            Some(&identity(SENDER_KEY)),
            Some(payment_header(&prefix, &beef)),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["satoshis_paid"], paid);
        assert_eq!(body["sender"], identity(SENDER_KEY));
        assert_eq!(body["prefix"], prefix);
        assert_eq!(body["suffix"], SUFFIX);
        assert_eq!(body["tx_len"], beef.len());
        assert_eq!(
            header(&response, payment_headers::SATOSHIS_PAID),
            Some(paid.to_string().as_str())
        );
        assert_eq!(app.served.load(Ordering::SeqCst), 1);
    }
}

/// Answers each root it holds at the height its proof names.
struct Roots(Vec<(u32, String)>);

#[async_trait]
impl HeaderService for Roots {
    async fn merkle_root_at(&self, height: u32) -> Result<String, HeaderLookupError> {
        self.0
            .iter()
            .find(|(h, _)| *h == height)
            .map(|(_, root)| root.clone())
            .ok_or_else(|| HeaderLookupError("not indexed".into()))
    }
}

/// One prefix, two transactions. The first is served; the second is 400
/// `ERR_INVALID_DERIVATION_PREFIX` (the prefix pays once, and this payment
/// was not taken and is the host's to settle); the first again is the
/// reference's 409 `ERR_PAYMENT_REPLAYED`, "This payment was already
/// used."; no challenge, and the handler (the wallet's caller) runs once.
#[tokio::test]
async fn another_transaction_under_a_spent_prefix_is_400_and_the_same_payment_again_409() {
    let prefix = prefix();
    let script = payer_script(SENDER_KEY, &prefix);
    let (t1, root1) = proven_beef_at(HEIGHT, PRICE, &script);
    let (t2, root2) = proven_beef_at(HEIGHT + 1, PRICE, &script);
    assert_ne!(root1, root2, "two transactions");
    let headers: Arc<dyn HeaderService> =
        Arc::new(Roots(vec![(HEIGHT, root1), (HEIGHT + 1, root2)]));
    let app = app(Some(headers));
    let sender = identity(SENDER_KEY);
    let (status, _, body) = send(&app, Some(&sender), Some(payment_header(&prefix, &t1))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["prefix"], prefix);
    let (status, response, body) =
        send(&app, Some(&sender), Some(payment_header(&prefix, &t2))).await;
    assert_refused(
        status,
        &response,
        &body,
        StatusCode::BAD_REQUEST,
        "ERR_INVALID_DERIVATION_PREFIX",
    );
    assert_eq!(
        body["description"],
        "The derivation prefix was already used by another transaction (BRC-105: each prefix pays once). Nothing was internalized. Do not pay a second time for it: this payment is the host's to settle or return."
    );
    let (status, response, body) =
        send(&app, Some(&sender), Some(payment_header(&prefix, &t1))).await;
    assert_refused(
        status,
        &response,
        &body,
        StatusCode::CONFLICT,
        "ERR_PAYMENT_REPLAYED",
    );
    assert_eq!(body["description"], "This payment was already used.");
    assert_eq!(app.served.load(Ordering::SeqCst), 1);
}

/// A host's store that answers only `consume_derivation_prefix` (the
/// provided `spend_derivation_prefix`) keeps no transaction per prefix: a
/// spent prefix is 409 `ERR_PAYMENT_REPLAYED` whichever transaction comes.
struct ConsumeOnly(MemoryPaymentStorage);

#[async_trait]
impl PaymentStorage for ConsumeOnly {
    async fn get_payment(
        &self,
        txid: &str,
        vout: u32,
    ) -> bsv_middleware_rs::Result<Option<bsv_middleware_rs::StoredPayment>> {
        self.0.get_payment(txid, vout).await
    }
    async fn payment_exists(&self, txid: &str, vout: u32) -> bsv_middleware_rs::Result<bool> {
        self.0.payment_exists(txid, vout).await
    }
    async fn store_payment(
        &self,
        payment: &bsv_middleware_rs::StoredPayment,
    ) -> bsv_middleware_rs::Result<()> {
        self.0.store_payment(payment).await
    }
    async fn mark_spent(&self, txid: &str, vout: u32) -> bsv_middleware_rs::Result<()> {
        self.0.mark_spent(txid, vout).await
    }
    async fn store_derivation_prefix(
        &self,
        prefix: &str,
        ttl_seconds: u64,
    ) -> bsv_middleware_rs::Result<()> {
        self.0.store_derivation_prefix(prefix, ttl_seconds).await
    }
    async fn consume_derivation_prefix(&self, prefix: &str) -> bsv_middleware_rs::Result<bool> {
        self.0.consume_derivation_prefix(prefix).await
    }
}

#[tokio::test]
async fn a_store_that_keeps_no_transaction_per_prefix_answers_409_for_either() {
    let store = Arc::new(ConsumeOnly(MemoryPaymentStorage::default()));
    let prefix = create_derivation_prefix(&wallet(SERVER_KEY)).unwrap();
    store.store_derivation_prefix(&prefix, 3600).await.unwrap();
    let script = payer_script(SENDER_KEY, &prefix);
    let (t1, root1) = proven_beef_at(HEIGHT, PRICE, &script);
    let (t2, root2) = proven_beef_at(HEIGHT + 1, PRICE, &script);
    let headers: Arc<dyn HeaderService> =
        Arc::new(Roots(vec![(HEIGHT, root1), (HEIGHT + 1, root2)]));
    let gate = Arc::new(
        PaymentGate::new(wallet(SERVER_KEY), PRICE, Some(headers)).with_prefix_store(store, 3600),
    );
    let router = Router::new()
        .route("/paid", post(|_: VerifiedPayment| async { "served" }))
        .layer(axum::middleware::from_fn_with_state(gate, require_payment));
    let app = App {
        router,
        served: Arc::new(AtomicUsize::new(0)),
    };
    let sender = identity(SENDER_KEY);
    let (status, _, body) = send(&app, Some(&sender), Some(payment_header(&prefix, &t1))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    for tx in [&t2, &t1] {
        let (status, response, body) =
            send(&app, Some(&sender), Some(payment_header(&prefix, tx))).await;
        assert_refused(
            status,
            &response,
            &body,
            StatusCode::CONFLICT,
            "ERR_PAYMENT_REPLAYED",
        );
    }
}

#[tokio::test]
async fn a_prefix_the_gate_never_issued_or_past_its_window_is_refused() {
    let sender = identity(SENDER_KEY);
    // HMAC-valid but never recorded: another instance's, or forged by a key holder.
    let unrecorded = create_derivation_prefix(&wallet(SERVER_KEY)).unwrap();
    let (beef, root) = proven_beef(PRICE, &payer_script(SENDER_KEY, &unrecorded));
    let app = app(headers_answering_root(&root));
    let (status, response, body) = send(
        &app,
        Some(&sender),
        Some(payment_header(&unrecorded, &beef)),
    )
    .await;
    assert_refused(
        status,
        &response,
        &body,
        StatusCode::CONFLICT,
        "ERR_PAYMENT_REPLAYED",
    );
    // A window of zero seconds: recorded, and expired by the time it is paid.
    let store = Arc::new(MemoryPaymentStorage::default());
    let gate = Arc::new(
        PaymentGate::new(wallet(SERVER_KEY), PRICE, headers_answering_root(&root))
            .with_prefix_store(store.clone(), 0),
    );
    store.store_derivation_prefix(&unrecorded, 0).await.unwrap();
    let router = Router::new()
        .route("/paid", post(|_: VerifiedPayment| async { "served" }))
        .layer(axum::middleware::from_fn_with_state(gate, require_payment));
    let expired = App {
        router,
        served: Arc::new(AtomicUsize::new(0)),
    };
    let (status, response, body) = send(
        &expired,
        Some(&sender),
        Some(payment_header(&unrecorded, &beef)),
    )
    .await;
    assert_refused(
        status,
        &response,
        &body,
        StatusCode::CONFLICT,
        "ERR_PAYMENT_REPLAYED",
    );
    assert_eq!(app.served.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn underpaid_is_400_err_invalid_payment_with_no_challenge() {
    let prefix = prefix();
    let (beef, root) = proven_beef(PRICE - 1, &payer_script(SENDER_KEY, &prefix));
    let app = app(headers_answering_root(&root));
    let (status, response, body) = send(
        &app,
        Some(&identity(SENDER_KEY)),
        Some(payment_header(&prefix, &beef)),
    )
    .await;
    assert_refused(
        status,
        &response,
        &body,
        StatusCode::BAD_REQUEST,
        "ERR_INVALID_PAYMENT",
    );
    assert_eq!(app.served.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn wrong_script_is_400_err_invalid_payment_with_no_challenge() {
    let prefix = prefix();
    let (beef, root) = proven_beef(PRICE, &p2pkh(&[9u8; 20]));
    let app = app(headers_answering_root(&root));
    let (status, response, body) = send(
        &app,
        Some(&identity(SENDER_KEY)),
        Some(payment_header(&prefix, &beef)),
    )
    .await;
    assert_refused(
        status,
        &response,
        &body,
        StatusCode::BAD_REQUEST,
        "ERR_INVALID_PAYMENT",
    );
    assert_eq!(app.served.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn the_session_identity_feeds_the_derivation() {
    // Paid for SENDER's derivation, but the session is OTHER's: not our key.
    let prefix = prefix();
    let (beef, root) = proven_beef(PRICE, &payer_script(SENDER_KEY, &prefix));
    let app = app(headers_answering_root(&root));
    let (status, response, body) = send(
        &app,
        Some(&identity(OTHER_KEY)),
        Some(payment_header(&prefix, &beef)),
    )
    .await;
    assert_refused(
        status,
        &response,
        &body,
        StatusCode::BAD_REQUEST,
        "ERR_INVALID_PAYMENT",
    );
    assert_eq!(app.served.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn an_unreadable_transaction_is_400() {
    let app = app(headers_answering_root(""));
    for tx in [&b"not a transaction"[..], &[1, 1, 1, 1, 0xff]] {
        let (status, _, body) = send(
            &app,
            Some(&identity(SENDER_KEY)),
            Some(payment_header(&prefix(), tx)),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body["code"], "ERR_INVALID_PAYMENT");
    }
    let not_base64 =
        json!({ "derivationPrefix": prefix(), "derivationSuffix": SUFFIX, "transaction": "%%%" });
    let (status, _, body) = send(
        &app,
        Some(&identity(SENDER_KEY)),
        Some(not_base64.to_string()),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["code"], "ERR_MALFORMED_PAYMENT");
    assert_eq!(app.served.load(Ordering::SeqCst), 0);
}

/// The reference's `parsePaymentHeader`: a payment whose prefix, suffix or
/// transaction is not canonical base64 (the standard alphabet, padded,
/// no bits past the last byte, not empty) is 400 `ERR_MALFORMED_PAYMENT`,
/// "The X-BSV-Payment header is malformed.", before the prefix is checked
/// or spent: the same payment, well formed, is served under it after.
#[tokio::test]
async fn a_payment_member_that_is_not_canonical_base64_is_400_malformed() {
    let prefix = prefix();
    let (beef, root) = proven_beef(PRICE, &payer_script(SENDER_KEY, &prefix));
    let app = app(headers_answering_root(&root));
    let sender = identity(SENDER_KEY);
    let tx = B64.encode(&beef);
    let unpadded = prefix.trim_end_matches('=').to_string() + "A";
    let cases = [
        // The prefix: another alphabet, cut short, trailing bits set.
        (
            prefix.replace('+', "-").replace('/', "_") + "-",
            SUFFIX.to_string(),
            tx.clone(),
        ),
        (unpadded, SUFFIX.to_string(), tx.clone()),
        ("QR==".to_string(), SUFFIX.to_string(), tx.clone()),
        // The suffix: not base64, not padded, empty, trailing bits set.
        (prefix.clone(), "not base64!".to_string(), tx.clone()),
        (prefix.clone(), "c3VmZml".to_string(), tx.clone()),
        (prefix.clone(), String::new(), tx.clone()),
        (prefix.clone(), "c3VmZmm=".to_string(), tx.clone()),
        // The transaction: empty, trailing bits set.
        (prefix.clone(), SUFFIX.to_string(), String::new()),
        (prefix.clone(), SUFFIX.to_string(), "QR==".to_string()),
    ];
    for (p, suffix, transaction) in cases {
        let header = json!({
            "derivationPrefix": p,
            "derivationSuffix": suffix,
            "transaction": transaction,
        })
        .to_string();
        let (status, response, body) = send(&app, Some(&sender), Some(header.clone())).await;
        assert_refused(
            status,
            &response,
            &body,
            StatusCode::BAD_REQUEST,
            "ERR_MALFORMED_PAYMENT",
        );
        assert_eq!(
            body["description"], "The X-BSV-Payment header is malformed.",
            "{header}"
        );
    }
    assert_eq!(app.served.load(Ordering::SeqCst), 0);
    let (status, _, body) = send(&app, Some(&sender), Some(payment_header(&prefix, &beef))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

#[tokio::test]
async fn a_malformed_header_or_a_foreign_prefix_is_400() {
    let app = app(headers_answering_root(""));
    let (status, _, body) = send(&app, Some(&identity(SENDER_KEY)), Some("{not json".into())).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["code"], "ERR_MALFORMED_PAYMENT");
    let foreign = create_derivation_prefix(&wallet(OTHER_KEY)).unwrap();
    let (beef, _) = proven_beef(PRICE, &payer_script(SENDER_KEY, &foreign));
    let (status, _, body) = send(
        &app,
        Some(&identity(SENDER_KEY)),
        Some(payment_header(&foreign, &beef)),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["code"], "ERR_INVALID_DERIVATION_PREFIX");
    assert_eq!(app.served.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn no_header_service_is_a_server_fault_even_for_a_good_payment() {
    let prefix = prefix();
    let (beef, _) = proven_beef(PRICE, &payer_script(SENDER_KEY, &prefix));
    let app = app(None);
    let (status, _, body) = send(
        &app,
        Some(&identity(SENDER_KEY)),
        Some(payment_header(&prefix, &beef)),
    )
    .await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(body["code"], "ERR_PAYMENT_INTERNAL");
    assert_eq!(app.served.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_root_mismatch_is_400_and_a_lookup_failure_is_503() {
    let prefix = prefix();
    let (beef, _) = proven_beef(PRICE, &payer_script(SENDER_KEY, &prefix));
    let app_mismatch = app(headers_answering_root(&"00".repeat(32)));
    let (status, _, body) = send(
        &app_mismatch,
        Some(&identity(SENDER_KEY)),
        Some(payment_header(&prefix, &beef)),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["code"], "ERR_INVALID_PAYMENT");
    let down: Option<Arc<dyn HeaderService>> = Some(Arc::new(StubHeaders(
        Err(HeaderLookupError("HTTP 503".into())),
        Mutex::new(Vec::new()),
    )));
    let app_down = app(down);
    let (status, response, body) = send(
        &app_down,
        Some(&identity(SENDER_KEY)),
        Some(payment_header(&prefix, &beef)),
    )
    .await;
    assert_retryable_503_as(status, &response, &body, "ERR_HEADER_SERVICE_UNAVAILABLE");
    assert_eq!(
        app_mismatch.served.load(Ordering::SeqCst) + app_down.served.load(Ordering::SeqCst),
        0
    );
}

#[tokio::test]
async fn without_the_auth_layer_the_gate_is_misconfigured() {
    let app = app(headers_answering_root(""));
    for auth in [None, Some("not a key")] {
        let (status, _, body) = send(&app, auth, None).await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(body["code"], "ERR_SERVER_MISCONFIGURED");
    }
    assert_eq!(app.served.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn the_extractor_without_the_gate_is_a_server_fault() {
    let router: Router =
        Router::new().route("/paid", post(|_: VerifiedPayment| async { "served" }));
    let response = router
        .oneshot(Request::post("/paid").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
}

// ---- the body transport: a payment of any size, streamed ----

/// The header of a payment whose transaction is the request body.
fn body_payment_header(prefix: &str) -> String {
    json!({ "derivationPrefix": prefix, "derivationSuffix": SUFFIX }).to_string()
}

/// A body that arrives `chunk` bytes at a time.
fn in_pieces(bytes: &[u8], chunk: usize) -> Body {
    let pieces: Vec<Result<Vec<u8>, std::io::Error>> =
        bytes.chunks(chunk).map(|c| Ok(c.to_vec())).collect();
    Body::from_stream(futures::stream::iter(pieces))
}

/// A raw transaction spending `source:0` with an empty unlock, paying
/// `satoshis` to `script` and, when `padding` is not 0, a second output of no
/// satoshis carrying `padding` bytes nothing spends.
fn raw_tx(source: &[u8; 32], satoshis: u64, script: &[u8], padding: usize) -> Vec<u8> {
    let mut v = 1u32.to_le_bytes().to_vec();
    v.push(1);
    v.extend_from_slice(source);
    v.extend_from_slice(&0u32.to_le_bytes());
    v.push(0);
    v.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    v.push(if padding == 0 { 1 } else { 2 });
    v.extend_from_slice(&satoshis.to_le_bytes());
    v.extend(to_var_int(script.len() as u64));
    v.extend_from_slice(script);
    if padding != 0 {
        v.extend_from_slice(&0u64.to_le_bytes());
        v.extend(to_var_int(padding as u64 + 7));
        v.extend_from_slice(&[0x00, 0x6a, 0x4e]);
        v.extend_from_slice(&(padding as u32).to_le_bytes());
        v.resize(v.len() + padding, 0xAB);
    }
    v.extend_from_slice(&0u32.to_le_bytes());
    v
}

/// A funding transaction proven by a one-leaf BUMP at `HEIGHT`, `links`
/// unproven `OP_TRUE` transactions each spending the one before, and the
/// payment spending the last: `satoshis` to `script`, with `padding` bytes.
/// Returns the Atomic BEEF naming the payment and its one root.
fn chain_beef(links: usize, satoshis: u64, script: &[u8], padding: usize) -> (Vec<u8>, String) {
    let (plain, root) = chain_plain(links, satoshis, script, padding);
    let last = raw_tx(&[0; 32], satoshis, script, padding).len();
    (atomic_last(&plain, last), root)
}

/// [`chain_beef`] as a plain BEEF V2, with no Atomic prefix.
fn chain_plain(links: usize, satoshis: u64, script: &[u8], padding: usize) -> (Vec<u8>, String) {
    let funding = raw_tx(&[0xAA; 32], 10 * PRICE, &[0x51], 0);
    let mut prev = sha256d(&funding);
    let mut root = prev;
    root.reverse();
    let mut v = 0xEFBE_0002u32.to_le_bytes().to_vec();
    v.push(1);
    v.extend(to_var_int(u64::from(HEIGHT)));
    v.extend_from_slice(&[1, 1, 0, 2]);
    v.extend_from_slice(&prev);
    v.extend(to_var_int(links as u64 + 2));
    v.extend_from_slice(&[1, 0]);
    v.extend_from_slice(&funding);
    for _ in 0..links {
        let link = raw_tx(&prev, 10 * PRICE, &[0x51], 0);
        prev = sha256d(&link);
        v.push(0);
        v.extend_from_slice(&link);
    }
    v.push(0);
    v.extend_from_slice(&raw_tx(&prev, satoshis, script, padding));
    (v, hex::encode(root))
}

#[tokio::test]
async fn the_challenge_names_only_the_reference_transports_the_gate_reads() {
    let app = app(headers_answering_root(""));
    let (status, response, _) = send(&app, Some(&identity(SENDER_KEY)), None).await;
    assert_eq!(status, StatusCode::PAYMENT_REQUIRED);
    let named = header(&response, payment_headers::TRANSPORTS).unwrap();
    assert_eq!(named, PAYMENT_TRANSPORTS);
    // Each name is one the reference's client knows ("header", "multipart")
    // and one this gate reads: the header.
    for name in named.split(',') {
        assert_eq!(name, "header", "{named}");
    }
    // The key library's client reads it as the header transport alone.
    assert_eq!(
        bsv_rs::auth::clients::payment_transports_header(Some(named)).unwrap(),
        (true, false)
    );
}

#[tokio::test]
async fn a_payment_in_the_body_is_streamed_verified_and_served() {
    // 300 transactions: over the 128 that 0.2.2 and 0.3.0 refused.
    let prefix = prefix();
    let (beef, root) = chain_beef(298, PRICE, &payer_script(SENDER_KEY, &prefix), 0);
    for chunk in [1, 7, 4096, beef.len()] {
        // A fresh server per reading, which issued this prefix.
        issued(prefix.clone());
        let app = app(headers_answering_root(&root));
        let (status, response, body) = send_with_body(
            &app,
            Some(&identity(SENDER_KEY)),
            Some(body_payment_header(&prefix)),
            in_pieces(&beef, chunk),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{chunk} at a time: {body}");
        assert_eq!(body["satoshis_paid"], PRICE);
        assert_eq!(body["tx_len"], beef.len());
        assert_eq!(body["prefix"], prefix);
        assert_eq!(
            header(&response, payment_headers::SATOSHIS_PAID),
            Some("100")
        );
        assert_eq!(app.served.load(Ordering::SeqCst), 1);
    }
}

#[tokio::test]
async fn a_payment_over_four_mebibytes_in_the_body_is_served_under_a_hosts_figure() {
    let prefix = prefix();
    let (beef, root) = chain_beef(
        1,
        PRICE,
        &payer_script(SENDER_KEY, &prefix),
        4 * 1024 * 1024,
    );
    assert!(beef.len() > 4 * 1024 * 1024);
    let app = app_reading(headers_answering_root(&root), Some(8 * 1024 * 1024));
    let (status, _, body) = send_with_body(
        &app,
        Some(&identity(SENDER_KEY)),
        Some(body_payment_header(&prefix)),
        in_pieces(&beef, 64 * 1024),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["tx_len"], beef.len());
    assert_eq!(app.served.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn the_same_payment_in_the_header_is_served_as_before() {
    let prefix = prefix();
    let (beef, root) = chain_beef(298, PRICE, &payer_script(SENDER_KEY, &prefix), 0);
    let app = app(headers_answering_root(&root));
    let (status, _, body) = send(
        &app,
        Some(&identity(SENDER_KEY)),
        Some(payment_header(&prefix, &beef)),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["tx_len"], beef.len());
}

#[tokio::test]
async fn an_underpaying_body_is_400_err_invalid_payment_with_no_challenge() {
    let prefix = prefix();
    let (beef, root) = chain_beef(3, PRICE - 1, &payer_script(SENDER_KEY, &prefix), 0);
    let app = app(headers_answering_root(&root));
    let (status, response, body) = send_with_body(
        &app,
        Some(&identity(SENDER_KEY)),
        Some(body_payment_header(&prefix)),
        in_pieces(&beef, 11),
    )
    .await;
    assert_refused(
        status,
        &response,
        &body,
        StatusCode::BAD_REQUEST,
        "ERR_INVALID_PAYMENT",
    );
    assert_eq!(app.served.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn an_invalid_body_is_400_naming_the_offset_and_the_kind() {
    let prefix = prefix();
    let (mut beef, root) = chain_beef(298, PRICE, &payer_script(SENDER_KEY, &prefix), 0);
    // The Atomic prefix (36 bytes), the version word, the BUMP count, the
    // height as a five-byte varint: the tree-height byte is at offset 46.
    assert_eq!(beef[46], 1);
    beef[46] = 65;
    let app = app(headers_answering_root(&root));
    let (status, _, body) = send_with_body(
        &app,
        Some(&identity(SENDER_KEY)),
        Some(body_payment_header(&prefix)),
        in_pieces(&beef, 7),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["code"], "ERR_INVALID_PAYMENT");
    let description = body["description"].as_str().unwrap();
    assert!(description.contains("offset 46"), "{description}");
    assert!(description.contains("TreeHeightOver64"), "{description}");
    // An empty body carries no Atomic prefix.
    let (status, _, body) = send_with_body(
        &app,
        Some(&identity(SENDER_KEY)),
        Some(body_payment_header(&prefix)),
        Body::empty(),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["code"], "ERR_INVALID_PAYMENT");
    assert!(
        body["description"].as_str().unwrap().contains(NOT_ATOMIC),
        "{body}"
    );
    assert_eq!(app.served.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn the_body_is_read_to_its_end_within_the_figure_before_it_is_judged() {
    // No Atomic prefix in the first piece; the third is read before the
    // payment is judged.
    let polled_past = Arc::new(AtomicBool::new(false));
    let flag = polled_past.clone();
    let pieces = futures::stream::iter(0..3).map(move |i| {
        if i == 2 {
            flag.store(true, Ordering::SeqCst);
        }
        Ok::<_, std::io::Error>(vec![0x07u8; 8])
    });
    let app = app(headers_answering_root(""));
    let (status, _, body) = send_with_body(
        &app,
        Some(&identity(SENDER_KEY)),
        Some(body_payment_header(&prefix())),
        Body::from_stream(pieces),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let description = body["description"].as_str().unwrap();
    assert_eq!(body["code"], "ERR_INVALID_PAYMENT");
    assert!(description.contains(NOT_ATOMIC), "{description}");
    assert!(
        polled_past.load(Ordering::SeqCst),
        "judged before the body was read"
    );
}

// ---- the most the gate reads of a payment ----

/// A valid payment paying `prefix` of exactly `len` bytes, and its root.
fn payment_of_length(prefix: &str, len: usize) -> (Vec<u8>, String) {
    let script = payer_script(SENDER_KEY, prefix);
    let (probe, _) = chain_beef(1, PRICE, &script, 100_000);
    let padding = 100_000 + len - probe.len();
    let (beef, root) = chain_beef(1, PRICE, &script, padding);
    assert_eq!(beef.len(), len);
    (beef, root)
}

/// The 413 body, pinned: the size known or not.
fn size_decline(size: Option<usize>, budget: usize) -> Value {
    match size {
        Some(size) => json!({
            "code": "ERR_PAYMENT_SIZE",
            "budget": budget,
            "size": size,
            "description": format!(
                "Not judged: this payment is {size} bytes, and this host reads at most {budget} bytes of a payment: a bound of this host, not a rule of the chain, and no verdict on the payment. Present the same payment again after the next block: if its size is unconfirmed ancestry, it will be smaller. Do not pay a second time for it."
            ),
        }),
        None => json!({
            "code": "ERR_PAYMENT_SIZE",
            "budget": budget,
            "description": format!(
                "Not judged: this payment is more than {budget} bytes, the most this host reads of a payment: a bound of this host, not a rule of the chain, and no verdict on the payment. Present the same payment again after the next block: if its size is unconfirmed ancestry, it will be smaller. Do not pay a second time for it."
            ),
        }),
    }
}

/// A header service that records the heights it is asked, and answers `root`.
fn recording_headers(root: &str) -> Arc<StubHeaders> {
    Arc::new(StubHeaders(Ok(root.to_string()), Mutex::new(Vec::new())))
}

#[test]
fn the_default_figure_is_600_kib() {
    assert_eq!(DEFAULT_PAYMENT_BYTES_LIMIT, 614_400);
    assert_eq!(ERR_PAYMENT_SIZE, "ERR_PAYMENT_SIZE");
}

#[tokio::test]
async fn a_payment_of_exactly_the_figure_is_read_and_served() {
    let prefix = prefix();
    let (beef, root) = payment_of_length(&prefix, DEFAULT_PAYMENT_BYTES_LIMIT);
    for body in [in_pieces(&beef, 64 * 1024), Body::from(beef.clone())] {
        issued(prefix.clone());
        let app = app(headers_answering_root(&root));
        let (status, _, body) = send_with_body(
            &app,
            Some(&identity(SENDER_KEY)),
            Some(body_payment_header(&prefix)),
            body,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["tx_len"], DEFAULT_PAYMENT_BYTES_LIMIT);
        assert_eq!(app.served.load(Ordering::SeqCst), 1);
    }
    // The same payment in the header.
    issued(prefix.clone());
    let app = app(headers_answering_root(&root));
    let (status, _, body) = send(
        &app,
        Some(&identity(SENDER_KEY)),
        Some(payment_header(&prefix, &beef)),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["tx_len"], DEFAULT_PAYMENT_BYTES_LIMIT);
}

#[tokio::test]
async fn one_byte_over_the_figure_is_413_with_the_pinned_body_and_never_parsed() {
    let over = DEFAULT_PAYMENT_BYTES_LIMIT + 1;
    let prefix = prefix();
    let (beef, root) = payment_of_length(&prefix, over);
    // Bytes no BEEF reader would pass (a bad version word at offset 0): a
    // parse would answer 400, the bound answers 413 first.
    let garbage = vec![0x07u8; over];
    // The payment's base64 with one of its two `=` dropped: an odd length
    // (819,203), counted as 614,401 bytes.
    let encoded = B64.encode(&beef);
    assert!(encoded.ends_with("=="));
    let odd = &encoded[..encoded.len() - 1];
    assert_eq!(odd.len() % 2, 1);
    // Header text that is not base64 at all, counted as 614,403 bytes.
    let not_base64 = "!".repeat(819_205);
    let cases: [(Body, Option<String>, Option<usize>); 7] = [
        // Streamed, its length unknown until one byte past the figure.
        (in_pieces(&beef, 64 * 1024), None, None),
        (in_pieces(&garbage, 4096), None, None),
        // A body of a known length.
        (Body::from(beef.clone()), None, Some(over)),
        (Body::from(garbage.clone()), None, Some(over)),
        // In the header, measured before it is decoded.
        (
            Body::empty(),
            Some(payment_header(&prefix, &beef)),
            Some(over),
        ),
        (
            Body::empty(),
            Some(payment_header_text(&prefix, odd)),
            Some(over),
        ),
        (
            Body::empty(),
            Some(payment_header_text(&prefix, &not_base64)),
            Some(over + 2),
        ),
    ];
    for (body, header, size) in cases {
        let headers = recording_headers(&root);
        let app = app(Some(headers.clone()));
        let payment = header.unwrap_or_else(|| body_payment_header(&prefix));
        let (status, _, answer) =
            send_with_body(&app, Some(&identity(SENDER_KEY)), Some(payment), body).await;
        assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE, "{answer}");
        assert_eq!(answer, size_decline(size, DEFAULT_PAYMENT_BYTES_LIMIT));
        assert!(headers.1.lock().unwrap().is_empty(), "a header was asked");
        assert_eq!(app.served.load(Ordering::SeqCst), 0);
    }
    // The prefix was not consumed: the same payment under a host's larger
    // figure is served.
    let app = app_reading(headers_answering_root(&root), Some(over));
    let (status, _, body) = send_with_body(
        &app,
        Some(&identity(SENDER_KEY)),
        Some(body_payment_header(&prefix)),
        in_pieces(&beef, 64 * 1024),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["tx_len"], over);
}

#[tokio::test]
async fn every_header_length_is_counted_at_the_figure_and_one_byte_over() {
    // Each remainder of the text's length by four, and both paddings: at
    // exactly the figure the text goes on to the decoder and the verifier
    // (400, these are no payment); one byte over, it is 413 before either.
    let texts = [
        ("A".repeat(400), 300),
        ("A".repeat(401), 300),
        ("A".repeat(402), 301),
        ("A".repeat(403), 302),
        (format!("{}=", "A".repeat(399)), 299),
        (format!("{}==", "A".repeat(398)), 298),
    ];
    let prefix = prefix();
    for (text, count) in texts {
        let remainder = text.len() % 4;
        let headers = recording_headers("");
        let at = app_reading(Some(headers.clone()), Some(count));
        let (status, _, body) = send(
            &at,
            Some(&identity(SENDER_KEY)),
            Some(payment_header_text(&prefix, &text)),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "remainder {remainder}: {body}"
        );
        let code = if B64.decode(&text).is_ok() {
            "ERR_INVALID_PAYMENT"
        } else {
            "ERR_MALFORMED_PAYMENT"
        };
        assert_eq!(body["code"], code, "remainder {remainder}");
        let over = app_reading(Some(headers.clone()), Some(count - 1));
        let (status, _, body) = send(
            &over,
            Some(&identity(SENDER_KEY)),
            Some(payment_header_text(&prefix, &text)),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::PAYLOAD_TOO_LARGE,
            "remainder {remainder}: {body}"
        );
        assert_eq!(body, size_decline(Some(count), count - 1));
        assert!(headers.1.lock().unwrap().is_empty(), "a header was asked");
        assert_eq!(at.served.load(Ordering::SeqCst), 0);
        assert_eq!(over.served.load(Ordering::SeqCst), 0);
    }
}

#[tokio::test]
async fn a_size_decline_carries_its_reason_for_the_hosts_log_line() {
    let prefix = prefix();
    let app = app_reading(headers_answering_root(""), Some(10));
    let (status, response, _) = send(
        &app,
        Some(&identity(SENDER_KEY)),
        Some(payment_header_text(&prefix, &"A".repeat(16))),
    )
    .await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    let reason = response
        .extensions()
        .get::<UnverifiableReason>()
        .expect("the reason in the response's extensions");
    assert!(reason.is_size_decline());
    assert_eq!(
        *reason,
        UnverifiableReason::SizeNotJudged {
            size: Some(12),
            budget: 10
        }
    );
}

#[tokio::test]
async fn a_hosts_larger_figure_admits_it_and_a_smaller_one_refuses() {
    let prefix = prefix();
    let (beef, root) = payment_of_length(&prefix, DEFAULT_PAYMENT_BYTES_LIMIT + 1);
    let app = app_reading(headers_answering_root(&root), Some(1024 * 1024));
    let (status, _, body) = send(
        &app,
        Some(&identity(SENDER_KEY)),
        Some(payment_header(&prefix, &beef)),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["tx_len"], DEFAULT_PAYMENT_BYTES_LIMIT + 1);
    // A host's smaller figure is the one in force.
    let prefix = self::prefix();
    let (beef, root) = chain_beef(3, PRICE, &payer_script(SENDER_KEY, &prefix), 0);
    let app = app_reading(headers_answering_root(&root), Some(beef.len() - 1));
    let (status, _, body) = send_with_body(
        &app,
        Some(&identity(SENDER_KEY)),
        Some(body_payment_header(&prefix)),
        in_pieces(&beef, 7),
    )
    .await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(body, size_decline(None, beef.len() - 1));
}

#[tokio::test]
async fn a_large_request_beside_a_small_payment_is_untouched() {
    let prefix = prefix();
    let (beef, root) = chain_beef(3, PRICE, &payer_script(SENDER_KEY, &prefix), 0);
    let request_body = vec![0x5Au8; 2 * DEFAULT_PAYMENT_BYTES_LIMIT];
    let app = app(headers_answering_root(&root));
    let (status, _, body) = send_with_body(
        &app,
        Some(&identity(SENDER_KEY)),
        Some(payment_header(&prefix, &beef)),
        Body::from(request_body),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["tx_len"], beef.len());
    assert_eq!(app.served.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn a_body_cut_off_in_flight_is_400_and_never_served() {
    let prefix = prefix();
    let (beef, root) = chain_beef(3, PRICE, &payer_script(SENDER_KEY, &prefix), 0);
    let half = beef[..beef.len() / 2].to_vec();
    let pieces = futures::stream::iter([
        Ok(half),
        Err(std::io::Error::other("the connection closed")),
    ]);
    let app = app(headers_answering_root(&root));
    let (status, _, body) = send_with_body(
        &app,
        Some(&identity(SENDER_KEY)),
        Some(body_payment_header(&prefix)),
        Body::from_stream(pieces),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["code"], "ERR_INVALID_PAYMENT");
    assert_eq!(body["description"], "The payment body could not be read.");
    assert_eq!(app.served.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn no_header_service_is_answered_before_the_body_is_read() {
    let polled = Arc::new(AtomicBool::new(false));
    let flag = polled.clone();
    let pieces = futures::stream::iter(0..1).map(move |_| {
        flag.store(true, Ordering::SeqCst);
        Ok::<_, std::io::Error>(vec![0u8; 8])
    });
    let app = app(None);
    let (status, _, body) = send_with_body(
        &app,
        Some(&identity(SENDER_KEY)),
        Some(body_payment_header(&prefix())),
        Body::from_stream(pieces),
    )
    .await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(body["code"], "ERR_PAYMENT_INTERNAL");
    assert!(!polled.load(Ordering::SeqCst), "the body was read");
}

/// Replay all canonical cases at the HTTP door. The wire fixtures use a
/// static derivation prefix that is not an issued challenge. Rebuild only
/// the synthetic payment scripts and their proof roots for a fresh challenge,
/// preserving amounts, output order, wrong scripts and header-answer classes.
#[tokio::test]
async fn all_22_vector_cases_reach_the_axum_door() {
    let vectors: Value =
        serde_json::from_str(include_str!("vectors/brc29-payment-vectors.json")).unwrap();
    let cases = vectors["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 22);
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let server = wallet(case["server_private_key"].as_str().unwrap());
        let prefix = issued(create_derivation_prefix(&server).unwrap());
        let sender = case["sender_identity_key"].as_str().unwrap();
        let suffix = case["derivation_suffix"].as_str().unwrap();
        let script =
            bsv_middleware_rs::brc29_locking_script(&server, &prefix, suffix, sender).unwrap();
        let mut tx = Transaction::new();
        tx.add_input(TransactionInput::new(
            Txid::from_hex(&"11".repeat(32)).unwrap(),
            0,
        ))
        .unwrap();
        for output in case["transaction"]["outputs"].as_array().unwrap() {
            let original = output["locking_script"].as_str().unwrap();
            let locking = if original == case["expected_locking_script"].as_str().unwrap() {
                script.clone()
            } else {
                hex::decode(original).unwrap()
            };
            tx.add_output(TransactionOutput::new(
                output["satoshis"].as_u64().unwrap(),
                LockingScript::from_binary(&locking).unwrap(),
            ))
            .unwrap();
        }
        let root = tx.id();
        let mut beef = Beef::new();
        if !case["transaction"]["proof"].is_null() {
            beef.merge_bump(
                MerklePath::new(HEIGHT, vec![vec![MerklePathLeaf::new_txid(0, tx.txid())]])
                    .unwrap(),
            );
        }
        let subject = tx.txid();
        beef.merge_transaction(tx);
        let lookup = &case["header_service"]["lookup"];
        let word = case["expected"]["word"].as_str().unwrap();
        let headers = if case["stage"] == "config" {
            None
        } else {
            let answer = if lookup["answer"] == "error" {
                Err(HeaderLookupError("synthetic lookup failure".into()))
            } else if word == "RootMismatch" {
                Ok("00".repeat(32))
            } else if name == "spv-root-match-uppercase" {
                Ok(root.to_uppercase())
            } else {
                Ok(root.clone())
            };
            Some(Arc::new(StubHeaders(answer, Mutex::new(Vec::new()))) as Arc<dyn HeaderService>)
        };
        let gate = Arc::new(gate(
            server,
            case["required_satoshis"].as_u64().unwrap(),
            headers,
        ));
        let served = Arc::new(AtomicUsize::new(0));
        let count = served.clone();
        let router = Router::new()
            .route(
                "/paid",
                post(move |p: VerifiedPayment| async move {
                    count.fetch_add(1, Ordering::SeqCst);
                    axum::Json(json!({"satoshis_paid": p.satoshis_paid}))
                }),
            )
            .layer(axum::middleware::from_fn_with_state(gate, require_payment));
        let app = App { router, served };
        let payment = json!({"derivationPrefix": prefix, "derivationSuffix": suffix, "transaction": B64.encode(beef.to_binary_atomic(subject).unwrap())}).to_string();
        let (status, _, body) = send(&app, Some(sender), Some(payment)).await;
        let expected = match word {
            "Verified" => StatusCode::OK,
            "Underpaid" | "WrongScript" => StatusCode::BAD_REQUEST,
            "NoHeaderService" => StatusCode::INTERNAL_SERVER_ERROR,
            "RootMismatch" => StatusCode::BAD_REQUEST,
            "Unverifiable" if case["expected"]["fields"].get("height").is_some() => {
                StatusCode::SERVICE_UNAVAILABLE
            }
            "Unverifiable" => StatusCode::BAD_REQUEST,
            other => panic!("unexpected word {other}"),
        };
        assert_eq!(status, expected, "{name}: {body}");
        assert_eq!(
            app.served.load(Ordering::SeqCst),
            usize::from(word == "Verified"),
            "{name}"
        );
        if word == "Verified" {
            assert_eq!(
                body["satoshis_paid"], case["expected"]["fields"]["satoshis"],
                "{name}"
            );
        }
        println!("{name}: {status}");
    }
    println!("22 of 22 cases through the Axum door");
}

/// A header service whose tip lookup fails.
struct TipFails(String);

#[async_trait]
impl HeaderService for TipFails {
    async fn merkle_root_at(&self, height: u32) -> Result<String, HeaderLookupError> {
        if height == HEIGHT {
            Ok(self.0.clone())
        } else {
            Err(HeaderLookupError("not indexed".into()))
        }
    }
    async fn mining_tip(
        &self,
    ) -> Result<Option<bsv_rs::transaction::beef_stream::ChainTip>, HeaderLookupError> {
        Err(HeaderLookupError("tip: timed out".into()))
    }
}

#[tokio::test]
async fn a_time_lock_is_503_when_the_tip_cannot_be_read_and_422_when_none_is_named() {
    let prefix = prefix();
    let script = payer_script(SENDER_KEY, &prefix);
    let (mut beef, root) = chain_plain(1, PRICE, &script, 0);
    let subject_len = raw_tx(&[0; 32], PRICE, &script, 0).len();
    let subject_at = beef.len() - subject_len;
    beef[subject_at + 42..subject_at + 46].copy_from_slice(&0u32.to_le_bytes());
    let end = beef.len();
    beef[end - 4..].copy_from_slice(&1u32.to_le_bytes());
    let beef = atomic_last(&beef, subject_len);
    let cases: [(Arc<dyn HeaderService>, StatusCode, &str); 2] = [
        (
            Arc::new(TipFails(root.clone())),
            StatusCode::SERVICE_UNAVAILABLE,
            "ERR_HEADER_SERVICE_UNAVAILABLE",
        ),
        (
            Arc::new(StubHeaders(Ok(root.clone()), Mutex::new(Vec::new()))),
            StatusCode::UNPROCESSABLE_ENTITY,
            "ERR_PAYMENT_NOT_JUDGED",
        ),
    ];
    for (headers, expected, code) in cases {
        issued(prefix.clone());
        let app = app(Some(headers));
        let (status, _, body) = send_with_body(
            &app,
            Some(&identity(SENDER_KEY)),
            Some(body_payment_header(&prefix)),
            in_pieces(&beef, 7),
        )
        .await;
        assert_eq!(status, expected, "{body}");
        assert_eq!(body["code"], code);
        assert_eq!(app.served.load(Ordering::SeqCst), 0);
    }
    // The 503 is meant to be retried, the prefix kept.
    issued(prefix.clone());
    let app = app(Some(Arc::new(TipFails(root))));
    let (status, response, body) = send_with_body(
        &app,
        Some(&identity(SENDER_KEY)),
        Some(body_payment_header(&prefix)),
        in_pieces(&beef, 7),
    )
    .await;
    assert_retryable_503_as(status, &response, &body, "ERR_HEADER_SERVICE_UNAVAILABLE");
}

/// A 32-byte prefix built exactly as v0.6.5's `create_derivation_prefix`
/// built it.
fn prefix_as_0_6_5_made_it(wallet: &ProtoWallet) -> String {
    let mut random_bytes = [0u8; 16];
    getrandom::fill(&mut random_bytes).unwrap();
    let hmac_result = wallet
        .create_hmac(CreateHmacArgs {
            data: random_bytes.to_vec(),
            protocol_id: Protocol::new(SecurityLevel::Silent, "server hmac"),
            key_id: B64.encode(random_bytes),
            counterparty: None,
            privileged: None,
            privileged_reason: None,
            seek_permission: None,
        })
        .unwrap();
    let hmac_prefix: Vec<u8> = hmac_result.hmac.into_iter().take(16).collect();
    let mut nonce_bytes = random_bytes.to_vec();
    nonce_bytes.extend_from_slice(&hmac_prefix);
    B64.encode(&nonce_bytes)
}

/// One prefix of each shape the gate accepts, made by the server's key and
/// not recorded: the 48-byte prefix this release issues and the 32-byte
/// prefix of a release before 0.6.6.
fn both_shapes() -> [(&'static str, String); 2] {
    [
        (
            "48-byte",
            create_derivation_prefix(&wallet(SERVER_KEY)).unwrap(),
        ),
        ("32-byte", prefix_as_0_6_5_made_it(&wallet(SERVER_KEY))),
    ]
}

#[tokio::test]
async fn a_challenge_carries_a_48_byte_prefix() {
    let app = app(headers_answering_root(""));
    let (status, response, _) = send(&app, Some(&identity(SENDER_KEY)), None).await;
    assert_eq!(status, StatusCode::PAYMENT_REQUIRED);
    let prefix = header(&response, payment_headers::DERIVATION_PREFIX).unwrap();
    assert_eq!(B64.decode(prefix).unwrap().len(), 48);
}

/// The replay store under both shapes: each prefix is served once; a
/// second transaction under it is 400 `ERR_INVALID_DERIVATION_PREFIX`, the
/// first again 409 `ERR_PAYMENT_REPLAYED`; no challenge.
#[tokio::test]
async fn each_shape_is_served_once_and_refused_when_paid_again() {
    let sender = identity(SENDER_KEY);
    for (shape, prefix) in both_shapes() {
        let prefix = issued(prefix);
        let script = payer_script(SENDER_KEY, &prefix);
        let (t1, root1) = proven_beef_at(HEIGHT, PRICE, &script);
        let (t2, root2) = proven_beef_at(HEIGHT + 1, PRICE, &script);
        let headers: Arc<dyn HeaderService> =
            Arc::new(Roots(vec![(HEIGHT, root1), (HEIGHT + 1, root2)]));
        let app = app(Some(headers));
        let (status, _, body) = send(&app, Some(&sender), Some(payment_header(&prefix, &t1))).await;
        assert_eq!(status, StatusCode::OK, "{shape}: {body}");
        assert_eq!(body["prefix"], prefix, "{shape}");
        for (tx, want, code) in [
            (
                &t2,
                StatusCode::BAD_REQUEST,
                "ERR_INVALID_DERIVATION_PREFIX",
            ),
            (&t1, StatusCode::CONFLICT, "ERR_PAYMENT_REPLAYED"),
        ] {
            let (status, response, body) =
                send(&app, Some(&sender), Some(payment_header(&prefix, tx))).await;
            assert_refused(status, &response, &body, want, code);
        }
        assert_eq!(app.served.load(Ordering::SeqCst), 1, "{shape}");
    }
}

/// Expiry under both shapes: a prefix the store never recorded, and one
/// recorded with a window of zero seconds, are refused 409.
#[tokio::test]
async fn each_shape_unrecorded_or_past_its_window_is_refused() {
    let sender = identity(SENDER_KEY);
    for (shape, prefix) in both_shapes() {
        let (beef, root) = proven_beef(PRICE, &payer_script(SENDER_KEY, &prefix));
        let app = app(headers_answering_root(&root));
        let (status, _, body) =
            send(&app, Some(&sender), Some(payment_header(&prefix, &beef))).await;
        assert_eq!(status, StatusCode::CONFLICT, "{shape}: {body}");
        assert_eq!(body["code"], "ERR_PAYMENT_REPLAYED", "{shape}");
        let store = Arc::new(MemoryPaymentStorage::default());
        let gate = Arc::new(
            PaymentGate::new(wallet(SERVER_KEY), PRICE, headers_answering_root(&root))
                .with_prefix_store(store.clone(), 0),
        );
        store.store_derivation_prefix(&prefix, 0).await.unwrap();
        let served = Arc::new(AtomicUsize::new(0));
        let count = served.clone();
        let router = Router::new()
            .route(
                "/paid",
                post(move |_: VerifiedPayment| async move {
                    count.fetch_add(1, Ordering::SeqCst);
                    "served"
                }),
            )
            .layer(axum::middleware::from_fn_with_state(gate, require_payment));
        let expired = App { router, served };
        let (status, _, body) = send(
            &expired,
            Some(&sender),
            Some(payment_header(&prefix, &beef)),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT, "{shape}: {body}");
        assert_eq!(body["code"], "ERR_PAYMENT_REPLAYED", "{shape}");
        assert_eq!(app.served.load(Ordering::SeqCst), 0, "{shape}");
        assert_eq!(expired.served.load(Ordering::SeqCst), 0, "{shape}");
    }
}

/// A prefix of either shape under another server's key, one with a byte
/// changed, and one of another length are refused 400
/// `ERR_INVALID_DERIVATION_PREFIX`, as a malformed prefix is.
#[tokio::test]
async fn a_foreign_changed_or_other_length_prefix_is_400_in_either_shape() {
    let app = app(headers_answering_root(""));
    let sender = identity(SENDER_KEY);
    let mut refused = vec![
        create_derivation_prefix(&wallet(OTHER_KEY)).unwrap(),
        prefix_as_0_6_5_made_it(&wallet(OTHER_KEY)),
    ];
    for (_, prefix) in both_shapes() {
        let mut bytes = B64.decode(issued(prefix)).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 0x01;
        refused.push(B64.encode(&bytes));
        bytes.push(0);
        refused.push(B64.encode(&bytes));
    }
    for prefix in refused {
        let (beef, _) = proven_beef(PRICE, &payer_script(SENDER_KEY, &prefix));
        let (status, _, body) =
            send(&app, Some(&sender), Some(payment_header(&prefix, &beef))).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{prefix}: {body}");
        assert_eq!(body["code"], "ERR_INVALID_DERIVATION_PREFIX", "{prefix}");
    }
    assert_eq!(app.served.load(Ordering::SeqCst), 0);
}

/// A raw version-1 transaction: `inputs` (previous txid in wire order,
/// output index), each with an empty unlock, paying `outputs`.
fn raw_spend(inputs: &[([u8; 32], u32)], outputs: &[(u64, &[u8])]) -> Vec<u8> {
    let mut v = 1u32.to_le_bytes().to_vec();
    v.extend(to_var_int(inputs.len() as u64));
    for (prev, vout) in inputs {
        v.extend_from_slice(prev);
        v.extend_from_slice(&vout.to_le_bytes());
        v.push(0);
        v.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    }
    v.extend(to_var_int(outputs.len() as u64));
    for (satoshis, script) in outputs {
        v.extend_from_slice(&satoshis.to_le_bytes());
        v.extend(to_var_int(script.len() as u64));
        v.extend_from_slice(script);
    }
    v.extend_from_slice(&0u32.to_le_bytes());
    v
}

fn display(wire: &[u8; 32]) -> String {
    let mut id = *wire;
    id.reverse();
    hex::encode(id)
}

/// A V2 BEEF of `entries` (raw bytes, proven) in the order given, the one
/// proven entry the one leaf of a BUMP at `HEIGHT`.
fn written(entries: &[(&[u8], bool)]) -> Vec<u8> {
    let proven = entries.iter().find(|(_, p)| *p).unwrap().0;
    let mut beef = 0xEFBE_0002u32.to_le_bytes().to_vec();
    beef.push(1);
    beef.extend(to_var_int(u64::from(HEIGHT)));
    beef.extend_from_slice(&[1, 1, 0, 2]);
    beef.extend_from_slice(&sha256d(proven));
    beef.extend(to_var_int(entries.len() as u64));
    for (raw, proven) in entries {
        beef.extend_from_slice(if *proven { &[1, 0][..] } else { &[0][..] });
        beef.extend_from_slice(raw);
    }
    beef
}

/// The words of the gate's answer to a payment with no Atomic prefix.
const NOT_ATOMIC: &str = "Send the payment as Atomic BEEF (BRC-95)";

/// Asserts the gate's answer to a payment with no Atomic prefix: the
/// reference's 400 `ERR_INVALID_PAYMENT`, saying what to send.
fn assert_not_atomic(status: StatusCode, body: &Value) {
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["status"], "error");
    assert_eq!(body["code"], "ERR_INVALID_PAYMENT");
    let description = body["description"].as_str().unwrap();
    assert!(description.contains(NOT_ATOMIC), "{description}");
}

#[tokio::test]
async fn a_payment_with_no_atomic_prefix_is_400_before_its_prefix_is_spent() {
    // The payment written last after its proven parent, as a plain BEEF:
    // refused in both transports, never served, and the prefix kept, so
    // the same payment as Atomic BEEF is then served.
    let prefix = prefix();
    let script = payer_script(SENDER_KEY, &prefix);
    let (plain, root) = chain_plain(3, PRICE, &script, 0);
    let app = app(headers_answering_root(&root));
    let sender = identity(SENDER_KEY);
    let (status, _, body) = send(&app, Some(&sender), Some(payment_header(&prefix, &plain))).await;
    assert_not_atomic(status, &body);
    let (status, _, body) = send_with_body(
        &app,
        Some(&sender),
        Some(body_payment_header(&prefix)),
        in_pieces(&plain, 7),
    )
    .await;
    assert_not_atomic(status, &body);
    // A raw transaction is no Atomic BEEF either.
    let raw = raw_tx(&[0xAA; 32], PRICE, &script, 0);
    let (status, _, body) = send(&app, Some(&sender), Some(payment_header(&prefix, &raw))).await;
    assert_not_atomic(status, &body);
    assert_eq!(app.served.load(Ordering::SeqCst), 0);
    let (atomic, _) = chain_beef(3, PRICE, &script, 0);
    let (status, _, body) = send(&app, Some(&sender), Some(payment_header(&prefix, &atomic))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(app.served.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn a_plain_beef_whose_last_transaction_is_spent_or_repeated_is_400_not_atomic() {
    // Two plain BEEFs the verifier answers by their transaction written
    // last: at the gate each is first a payment with no Atomic prefix.
    let prefix = prefix();
    let pays = payer_script(SENDER_KEY, &prefix);
    let parent = raw_spend(&[([0xAA; 32], 0)], &[(PRICE, &pays), (PRICE, &[0x51])]);
    let parent_id = sha256d(&parent);
    let child = raw_spend(&[(parent_id, 1)], &[(PRICE, &[0x52])]);
    let spent_last = written(&[(&child, false), (&parent, true)]);
    let funding = raw_spend(&[([0xAA; 32], 0)], &[(PRICE, &[0x51])]);
    let funding_id = sha256d(&funding);
    let payment = raw_spend(&[(funding_id, 0)], &[(PRICE, &pays)]);
    let repeated = written(&[(&funding, true), (&payment, false), (&payment, false)]);
    for (beef, root) in [(spent_last, parent_id), (repeated, funding_id)] {
        let app = app(headers_answering_root(&display(&root)));
        let (status, _, body) = send(
            &app,
            Some(&identity(SENDER_KEY)),
            Some(payment_header(&prefix, &beef)),
        )
        .await;
        assert_not_atomic(status, &body);
        assert_eq!(app.served.load(Ordering::SeqCst), 0);
    }
}

#[tokio::test]
async fn the_handler_receives_the_declared_payment_and_its_dependency_closure_alone() {
    // An Atomic BEEF naming the payment that also carries an entry the
    // payment does not depend on (a sibling spending the parent's other
    // output): the handler receives the payment's closure alone, as the
    // reference re-forms it.
    let prefix = prefix();
    let pays = payer_script(SENDER_KEY, &prefix);
    let parent = raw_spend(&[([0xAA; 32], 0)], &[(PRICE, &[0x51]), (PRICE, &[0x51])]);
    let parent_id = sha256d(&parent);
    let payment = raw_spend(&[(parent_id, 0)], &[(PRICE, &pays)]);
    let sibling = raw_spend(&[(parent_id, 1)], &[(PRICE, &[0x52])]);
    let payment_id = sha256d(&payment);
    let plain = written(&[(&parent, true), (&payment, false), (&sibling, false)]);
    let sent = atomic(&payment_id, &plain);
    let mut whole = Beef::from_binary(&plain).unwrap();
    let closure = whole
        .to_binary_atomic(Txid::from_hex(&display(&payment_id)).unwrap())
        .unwrap();
    assert_ne!(closure, sent);
    let app = app(headers_answering_root(&display(&parent_id)));
    let (status, _, body) = send(
        &app,
        Some(&identity(SENDER_KEY)),
        Some(payment_header(&prefix, &sent)),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["tx"], B64.encode(&closure));
    let held = Beef::from_binary(&closure).unwrap();
    assert_eq!(held.txs().len(), 2);
}

#[tokio::test]
async fn a_spend_past_the_memory_budget_is_not_judged_422() {
    // The payment spends a proven parent whose lock doubles one element 25
    // times (2^25 bytes, past 32,000,000 bytes a stack): declined before
    // the allocation, a bound of this host and no verdict on the payment.
    let prefix = prefix();
    let pays = payer_script(SENDER_KEY, &prefix);
    let mut lock = vec![0x51];
    for _ in 0..25 {
        lock.extend_from_slice(&[0x76, 0x7e]);
    }
    lock.extend_from_slice(&[0x75, 0x51]);
    let parent = raw_spend(&[([0xAA; 32], 0)], &[(PRICE, &lock)]);
    let parent_id = sha256d(&parent);
    let payment = raw_spend(&[(parent_id, 0)], &[(PRICE, &pays)]);
    let beef = atomic(
        &sha256d(&payment),
        &written(&[(&parent, true), (&payment, false)]),
    );
    let app = app(headers_answering_root(&display(&parent_id)));
    let (status, _, body) = send(
        &app,
        Some(&identity(SENDER_KEY)),
        Some(payment_header(&prefix, &beef)),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert_eq!(body["code"], "ERR_PAYMENT_NOT_JUDGED");
    assert_eq!(body["status"], "error");
    let description = body["description"].as_str().unwrap();
    assert!(description.contains("not judged"), "{description}");
    assert!(
        description.contains("no verdict on the payment"),
        "{description}"
    );
    assert_eq!(app.served.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_suffix_past_the_wallets_key_id_bound_is_the_payers_400() {
    // The key id is "<prefix> <suffix>", at most 800 bytes: with this
    // server's 64-character prefix a suffix of 736 characters passes it,
    // and the wallet's refusal of the payer's value is the payer's 400.
    // (732 is the longest canonical base64 suffix within it.)
    let prefix = prefix();
    assert_eq!(prefix.len(), 64);
    let (beef, root) = proven_beef(PRICE, &[0x51]);
    for (suffix_len, refused) in [(732, false), (736, true), (2_000, true)] {
        let app = app(headers_answering_root(&root));
        let header = json!({
            "derivationPrefix": prefix,
            "derivationSuffix": "s".repeat(suffix_len),
            "transaction": B64.encode(&beef),
        })
        .to_string();
        let (status, _, body) = send(&app, Some(&identity(SENDER_KEY)), Some(header)).await;
        if refused {
            assert_eq!(status, StatusCode::BAD_REQUEST, "{suffix_len}: {body}");
            assert_eq!(body["code"], "ERR_INVALID_PAYMENT");
            let description = body["description"].as_str().unwrap();
            assert!(
                description.starts_with("key derivation failed"),
                "{description}"
            );
        } else {
            // Derived and judged: the output pays another script.
            assert_eq!(status, StatusCode::BAD_REQUEST, "{suffix_len}: {body}");
            assert_eq!(body["code"], "ERR_INVALID_PAYMENT");
        }
        assert_eq!(app.served.load(Ordering::SeqCst), 0);
    }
}

/// A host's header service with the root at `HEIGHT` and, when named, its
/// mining tip.
struct TipStub {
    root: String,
    tip: Option<bsv_rs::transaction::beef_stream::ChainTip>,
}

#[async_trait]
impl HeaderService for TipStub {
    async fn merkle_root_at(&self, height: u32) -> Result<String, HeaderLookupError> {
        if height == HEIGHT {
            Ok(self.root.clone())
        } else {
            Err(HeaderLookupError("not indexed".into()))
        }
    }
    async fn mining_tip(
        &self,
    ) -> Result<Option<bsv_rs::transaction::beef_stream::ChainTip>, HeaderLookupError> {
        Ok(self.tip)
    }
}

/// A coinbase mined at `HEIGHT` (proven by a one-leaf BUMP) and the payment
/// spending its output: `PRICE` to `script`. Returns the Atomic BEEF naming
/// the payment and its root.
fn coinbase_spend_beef(script: &[u8]) -> (Vec<u8>, String) {
    let mut mined = 1u32.to_le_bytes().to_vec();
    mined.push(1);
    mined.extend_from_slice(&[0u8; 32]);
    mined.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    mined.push(0);
    mined.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    mined.push(1);
    mined.extend_from_slice(&(10 * PRICE).to_le_bytes());
    mined.extend_from_slice(&[1, 0x51]);
    mined.extend_from_slice(&0u32.to_le_bytes());
    let txid = sha256d(&mined);
    let mut root = txid;
    root.reverse();
    let mut v = 0xEFBE_0002u32.to_le_bytes().to_vec();
    v.push(1);
    v.extend(to_var_int(u64::from(HEIGHT)));
    v.extend_from_slice(&[1, 1, 0, 2]);
    v.extend_from_slice(&txid);
    v.push(2);
    v.extend_from_slice(&[1, 0]);
    v.extend_from_slice(&mined);
    v.push(0);
    let payment = raw_tx(&txid, PRICE, script, 0);
    v.extend_from_slice(&payment);
    (atomic_last(&v, payment.len()), hex::encode(root))
}

#[tokio::test]
async fn a_coinbase_spend_at_a_host_naming_its_tip_is_judged_and_served() {
    let prefix = prefix();
    let (beef, root) = coinbase_spend_beef(&payer_script(SENDER_KEY, &prefix));
    let tip = bsv_rs::transaction::beef_stream::ChainTip::new(HEIGHT + 99, 1_700_000_000);
    let headers: Arc<dyn HeaderService> = Arc::new(TipStub {
        root,
        tip: Some(tip),
    });
    let app = app(Some(headers));
    let (status, _, body) = send(
        &app,
        Some(&identity(SENDER_KEY)),
        Some(payment_header(&prefix, &beef)),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

#[tokio::test]
async fn a_coinbase_spend_at_a_host_naming_no_tip_is_422_not_judged_never_503() {
    let prefix = prefix();
    let (beef, root) = coinbase_spend_beef(&payer_script(SENDER_KEY, &prefix));
    // The provided method, and a host that names none.
    let hosts: [Arc<dyn HeaderService>; 2] = [
        Arc::new(StubHeaders(Ok(root.clone()), Mutex::new(Vec::new()))),
        Arc::new(TipStub { root, tip: None }),
    ];
    for headers in hosts {
        issued(prefix.clone());
        let app = app(Some(headers));
        let (status, _, body) = send(
            &app,
            Some(&identity(SENDER_KEY)),
            Some(payment_header(&prefix, &beef)),
        )
        .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
        assert_eq!(body["code"], "ERR_PAYMENT_NOT_JUDGED");
        let description = body["description"].as_str().unwrap();
        assert!(description.contains("Not judged"), "{description}");
        assert!(description.contains("names no mining tip"), "{description}");
        assert!(
            description.contains("no verdict on the payment"),
            "{description}"
        );
    }
}

/// A store that records nothing and spends nothing: each call fails, or,
/// when `records`, only spending fails.
struct DownStore {
    records: bool,
}

#[async_trait]
impl PaymentStorage for DownStore {
    async fn get_payment(
        &self,
        _: &str,
        _: u32,
    ) -> bsv_middleware_rs::Result<Option<bsv_middleware_rs::StoredPayment>> {
        Ok(None)
    }
    async fn payment_exists(&self, _: &str, _: u32) -> bsv_middleware_rs::Result<bool> {
        Ok(false)
    }
    async fn store_payment(
        &self,
        _: &bsv_middleware_rs::StoredPayment,
    ) -> bsv_middleware_rs::Result<()> {
        Ok(())
    }
    async fn mark_spent(&self, _: &str, _: u32) -> bsv_middleware_rs::Result<()> {
        Ok(())
    }
    async fn store_derivation_prefix(&self, _: &str, _: u64) -> bsv_middleware_rs::Result<()> {
        if self.records {
            Ok(())
        } else {
            Err(bsv_middleware_rs::AuthError::StorageError("down".into()))
        }
    }
    async fn consume_derivation_prefix(&self, _: &str) -> bsv_middleware_rs::Result<bool> {
        Err(bsv_middleware_rs::AuthError::StorageError("down".into()))
    }
}

#[tokio::test]
async fn every_503_of_the_gate_is_retryable_with_retry_after() {
    // A challenge that cannot be recorded, and a prefix that cannot be
    // spent: each 503 `ERR_PAYMENT_UNAVAILABLE`, `retryable: true`,
    // `Retry-After: 5`, never served. (A header service that cannot answer
    // is pinned in `a_root_mismatch_is_400_and_a_lookup_failure_is_503` and
    // the time-lock test.)
    let prefix = prefix();
    let (beef, root) = proven_beef(PRICE, &payer_script(SENDER_KEY, &prefix));
    for records in [false, true] {
        let gate = Arc::new(
            PaymentGate::new(wallet(SERVER_KEY), PRICE, headers_answering_root(&root))
                .with_prefix_store(Arc::new(DownStore { records }), 3600),
        );
        let served = Arc::new(AtomicUsize::new(0));
        let count = served.clone();
        let router = Router::new()
            .route(
                "/paid",
                post(move |_: VerifiedPayment| async move {
                    count.fetch_add(1, Ordering::SeqCst);
                    "served"
                }),
            )
            .layer(axum::middleware::from_fn_with_state(gate, require_payment));
        let app = App { router, served };
        // No payment: the challenge's prefix cannot be recorded. A payment:
        // its prefix cannot be spent.
        let payment = records.then(|| payment_header(&prefix, &beef));
        let (status, response, body) = send(&app, Some(&identity(SENDER_KEY)), payment).await;
        assert_retryable_503(status, &response, &body);
        assert_eq!(app.served.load(Ordering::SeqCst), 0);
    }
}

// ---- the handler's answers for its wallet's internalizeAction ----

/// What a wallet said when its call ended in an error, which the payer is
/// not given.
const WALLET_TEXT: &str =
    "internalizeAction: storage at /srv/wallet/main.sqlite is locked by pid 4242\nretry later";

/// A router whose handler answers its wallet's outcome with `answer`.
fn handler_app(root: &str, answer: fn(&VerifiedPayment) -> Response) -> App {
    let gate = Arc::new(gate(
        wallet(SERVER_KEY),
        PRICE,
        headers_answering_root(root),
    ));
    let served = Arc::new(AtomicUsize::new(0));
    let count = served.clone();
    let router = Router::new()
        .route(
            "/paid",
            post(move |payment: VerifiedPayment| async move {
                count.fetch_add(1, Ordering::SeqCst);
                answer(&payment)
            }),
        )
        .layer(axum::middleware::from_fn_with_state(gate, require_payment));
    App { router, served }
}

/// The payment's txid as the gate read it: the Atomic prefix's subject.
#[tokio::test]
async fn the_verified_payment_names_its_txid() {
    let prefix = prefix();
    let (beef, txid) = proven_beef(PRICE, &payer_script(SENDER_KEY, &prefix));
    let app = handler_app(&txid, |payment| {
        axum::Json(json!({ "txid": payment.txid() })).into_response()
    });
    let (status, _, body) = send(
        &app,
        Some(&identity(SENDER_KEY)),
        Some(payment_header(&prefix, &beef)),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["txid"], txid);
}

/// A wallet call that ends in an error: 400 `ERR_PAYMENT_FAILED`, the
/// crate's fixed sentence, and the wallet's text in the one log line the
/// response carries for the host, never in the body. The line names the
/// payment's four members and the wallet's text escaped, on one line.
#[tokio::test]
async fn a_wallet_error_answers_the_fixed_sentence_and_its_text_goes_to_the_log_alone() {
    let prefix = prefix();
    let (beef, txid) = proven_beef(PRICE, &payer_script(SENDER_KEY, &prefix));
    let app = handler_app(&txid, |payment| payment.wallet_error_response(&WALLET_TEXT));
    let sender = identity(SENDER_KEY);
    let (status, response, body) =
        send(&app, Some(&sender), Some(payment_header(&prefix, &beef))).await;
    assert_refused(
        status,
        &response,
        &body,
        StatusCode::BAD_REQUEST,
        "ERR_PAYMENT_FAILED",
    );
    assert_eq!(body["description"], WALLET_ERROR_FIRST);
    let text = body.to_string();
    assert!(!text.contains("locked by pid"), "{text}");
    assert!(!text.contains("sqlite"), "{text}");
    let line = response
        .extensions()
        .get::<PaymentLogLine>()
        .expect("a log line")
        .0
        .clone();
    assert_eq!(
        line,
        format!(
            "payment.wallet_error txid={txid} derivationPrefix={prefix} derivationSuffix={SUFFIX} senderIdentityKey={sender} error={WALLET_TEXT:?}"
        )
    );
    assert!(!line.contains('\n'), "one line: {line}");
    assert_eq!(header(&response, payment_headers::SATOSHIS_PAID), None);
    assert_eq!(app.served.load(Ordering::SeqCst), 1);
}

/// A wallet result that does not take the payment as new (`accepted` not
/// `true`, or `isMerge` not `false`): 409 `ERR_PAYMENT_REPLAYED`, naming the
/// payment's `txid`, `derivationPrefix`, `derivationSuffix` and the payer's
/// `senderIdentityKey`, and one log line for the host with the same four.
#[tokio::test]
async fn a_payment_the_wallet_did_not_take_as_new_names_its_four_members_and_one_log_line() {
    let prefix = prefix();
    let (beef, txid) = proven_beef(PRICE, &payer_script(SENDER_KEY, &prefix));
    let app = handler_app(&txid, VerifiedPayment::not_newly_accepted_response);
    let sender = identity(SENDER_KEY);
    let (status, response, body) =
        send(&app, Some(&sender), Some(payment_header(&prefix, &beef))).await;
    assert_refused(
        status,
        &response,
        &body,
        StatusCode::CONFLICT,
        "ERR_PAYMENT_REPLAYED",
    );
    assert_eq!(
        body,
        json!({
            "status": "error",
            "code": "ERR_PAYMENT_REPLAYED",
            "txid": txid,
            "derivationPrefix": prefix,
            "derivationSuffix": SUFFIX,
            "senderIdentityKey": sender,
            "description": "This payment was not newly accepted. Nothing was served for it and no new payment is asked for: the payment named here is the host's to settle or return by hand.",
        })
    );
    assert_eq!(
        response.extensions().get::<PaymentLogLine>(),
        Some(&PaymentLogLine(format!(
            "payment.wallet_rejected txid={txid} derivationPrefix={prefix} derivationSuffix={SUFFIX} senderIdentityKey={sender}"
        )))
    );
    assert_eq!(header(&response, payment_headers::SATOSHIS_PAID), None);
}

// ---- a payment presented again after its wallet call ended in an error ----

/// The sentence of every wallet error, on a first attempt and on a re-take.
const WALLET_ERROR_FIRST: &str = "The payment could not be accepted. Nothing was served. Present this same payment again; do not pay a second time for it. If it is refused again, it is the host's to settle or return.";

/// A router over `store` (the shared store when `None`) whose handler's
/// wallet call ends in an error on its first `errors` calls and answers
/// accepted on every later one; a served answer names `retaken`.
fn wallet_errs_app(
    headers: Option<Arc<dyn HeaderService>>,
    store: Option<Arc<dyn PaymentStorage>>,
    errors: usize,
) -> App {
    let mut gate = PaymentGate::new(wallet(SERVER_KEY), PRICE, headers);
    if let Some(store) = store {
        gate = gate.with_prefix_store(store, 3600);
    } else {
        gate = gate.with_prefix_store(PREFIXES.clone(), 3600);
    }
    let gate = Arc::new(gate);
    let served = Arc::new(AtomicUsize::new(0));
    let count = served.clone();
    let router = Router::new()
        .route(
            "/paid",
            post(move |payment: VerifiedPayment| async move {
                if count.fetch_add(1, Ordering::SeqCst) < errors {
                    payment.wallet_error_response(&WALLET_TEXT)
                } else {
                    axum::Json(json!({ "retaken": payment.retaken })).into_response()
                }
            }),
        )
        .layer(axum::middleware::from_fn_with_state(gate, require_payment));
    App { router, served }
}

/// The handler's wallet call ends in an error; the same payment presented
/// again reaches the handler once more, marked as a re-take, and is served.
#[tokio::test]
async fn a_payment_presented_again_after_its_wallet_error_is_served_once() {
    let prefix = prefix();
    let (beef, root) = proven_beef(PRICE, &payer_script(SENDER_KEY, &prefix));
    let app = wallet_errs_app(headers_answering_root(&root), None, 1);
    let sender = identity(SENDER_KEY);
    let (status, response, body) =
        send(&app, Some(&sender), Some(payment_header(&prefix, &beef))).await;
    assert_refused(
        status,
        &response,
        &body,
        StatusCode::BAD_REQUEST,
        "ERR_PAYMENT_FAILED",
    );
    assert_eq!(body["description"], WALLET_ERROR_FIRST);
    let (status, response, body) =
        send(&app, Some(&sender), Some(payment_header(&prefix, &beef))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["retaken"], true);
    assert_eq!(
        header(&response, payment_headers::SATOSHIS_PAID),
        Some("100")
    );
    assert_eq!(app.served.load(Ordering::SeqCst), 2);
}

/// Every wallet error releases the prefix back to the payment: after one,
/// two or three wallet errors in a row, the next presentation is served as
/// a re-take, and a served re-take is spent for good: the presentation after
/// it is 409 before the handler.
#[tokio::test]
async fn a_served_retake_is_spent_for_good_after_any_number_of_wallet_errors() {
    for errors in [1, 2, 3] {
        let prefix = prefix();
        let (beef, root) = proven_beef(PRICE, &payer_script(SENDER_KEY, &prefix));
        let app = wallet_errs_app(headers_answering_root(&root), None, errors);
        let sender = identity(SENDER_KEY);
        let send_it = || send(&app, Some(&sender), Some(payment_header(&prefix, &beef)));
        for attempt in 0..errors {
            let (status, response, body) = send_it().await;
            assert_refused(
                status,
                &response,
                &body,
                StatusCode::BAD_REQUEST,
                "ERR_PAYMENT_FAILED",
            );
            assert_eq!(
                body["description"], WALLET_ERROR_FIRST,
                "errors={errors} attempt={attempt}"
            );
        }
        let (status, _, body) = send_it().await;
        assert_eq!(status, StatusCode::OK, "errors={errors}: {body}");
        assert_eq!(body["retaken"], true);
        let (status, response, body) = send_it().await;
        assert_refused(
            status,
            &response,
            &body,
            StatusCode::CONFLICT,
            "ERR_PAYMENT_REPLAYED",
        );
        assert_eq!(body["description"], "This payment was already used.");
        assert_eq!(
            app.served.load(Ordering::SeqCst),
            errors + 1,
            "errors={errors}"
        );
    }
}

/// A re-take whose wallet call ends in an error again is released again:
/// another transaction under the prefix is still 400
/// `ERR_INVALID_DERIVATION_PREFIX`, and of two presentations of the payment
/// at once, one reaches the handler and is served, the other is 409.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_second_wallet_error_releases_again_and_a_third_presentation_is_served() {
    let prefix = prefix();
    let script = payer_script(SENDER_KEY, &prefix);
    let (t1, root1) = proven_beef_at(HEIGHT, PRICE, &script);
    let (t2, root2) = proven_beef_at(HEIGHT + 1, PRICE, &script);
    let headers: Arc<dyn HeaderService> =
        Arc::new(Roots(vec![(HEIGHT, root1), (HEIGHT + 1, root2)]));
    let app = wallet_errs_app(Some(headers), None, 2);
    let sender = identity(SENDER_KEY);
    let header = payment_header(&prefix, &t1);
    for _ in 0..2 {
        let (status, response, body) = send(&app, Some(&sender), Some(header.clone())).await;
        assert_refused(
            status,
            &response,
            &body,
            StatusCode::BAD_REQUEST,
            "ERR_PAYMENT_FAILED",
        );
        assert_eq!(body["description"], WALLET_ERROR_FIRST);
    }
    let (status, response, body) =
        send(&app, Some(&sender), Some(payment_header(&prefix, &t2))).await;
    assert_refused(
        status,
        &response,
        &body,
        StatusCode::BAD_REQUEST,
        "ERR_INVALID_DERIVATION_PREFIX",
    );
    let (a, b) = tokio::join!(
        send(&app, Some(&sender), Some(header.clone())),
        send(&app, Some(&sender), Some(header.clone()))
    );
    let mut answers = [(a.0, a.2), (b.0, b.2)];
    answers.sort_by_key(|(status, _)| *status);
    assert_eq!(answers[0].0, StatusCode::OK, "{}", answers[0].1);
    assert_eq!(answers[0].1["retaken"], true);
    assert_eq!(answers[1].0, StatusCode::CONFLICT, "{}", answers[1].1);
    assert_eq!(app.served.load(Ordering::SeqCst), 3);
}

/// A prefix released to its own transaction stays refused to another: 400
/// `ERR_INVALID_DERIVATION_PREFIX`, and the payment itself is still
/// served on its re-take.
#[tokio::test]
async fn another_transaction_under_a_released_prefix_is_400_and_the_payment_still_served() {
    let prefix = prefix();
    let script = payer_script(SENDER_KEY, &prefix);
    let (t1, root1) = proven_beef_at(HEIGHT, PRICE, &script);
    let (t2, root2) = proven_beef_at(HEIGHT + 1, PRICE, &script);
    let headers: Arc<dyn HeaderService> =
        Arc::new(Roots(vec![(HEIGHT, root1), (HEIGHT + 1, root2)]));
    let app = wallet_errs_app(Some(headers), None, 1);
    let sender = identity(SENDER_KEY);
    let (status, _, body) = send(&app, Some(&sender), Some(payment_header(&prefix, &t1))).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    let (status, response, body) =
        send(&app, Some(&sender), Some(payment_header(&prefix, &t2))).await;
    assert_refused(
        status,
        &response,
        &body,
        StatusCode::BAD_REQUEST,
        "ERR_INVALID_DERIVATION_PREFIX",
    );
    let (status, _, body) = send(&app, Some(&sender), Some(payment_header(&prefix, &t1))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["retaken"], true);
    assert_eq!(app.served.load(Ordering::SeqCst), 2);
}

/// Two presentations of the payment at once after its wallet error, on the
/// built-in store: one reaches the handler, the other is 409.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_presentations_at_once_after_a_wallet_error_reach_the_handler_once() {
    let prefix = prefix();
    let (beef, root) = proven_beef(PRICE, &payer_script(SENDER_KEY, &prefix));
    let app = wallet_errs_app(headers_answering_root(&root), None, 1);
    let sender = identity(SENDER_KEY);
    let header = payment_header(&prefix, &beef);
    let (status, _, body) = send(&app, Some(&sender), Some(header.clone())).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    let (a, b) = tokio::join!(
        send(&app, Some(&sender), Some(header.clone())),
        send(&app, Some(&sender), Some(header.clone()))
    );
    let mut statuses = [a.0, b.0];
    statuses.sort();
    assert_eq!(statuses, [StatusCode::OK, StatusCode::CONFLICT]);
    assert_eq!(app.served.load(Ordering::SeqCst), 2);
}

/// A host's store written with only the methods it had before
/// (`consume_derivation_prefix`; the provided `spend_derivation_prefix` and
/// `release_derivation_prefix`) releases nothing: the wallet error's log
/// line says so (`released=false`), and the payment presented again after
/// its wallet error is 409 before the handler, with a log line naming it
/// for the host.
#[tokio::test]
async fn a_host_store_with_only_the_old_methods_answers_the_retry_409() {
    let store = Arc::new(ConsumeOnly(MemoryPaymentStorage::default()));
    let prefix = create_derivation_prefix(&wallet(SERVER_KEY)).unwrap();
    store.store_derivation_prefix(&prefix, 3600).await.unwrap();
    let (beef, root) = proven_beef(PRICE, &payer_script(SENDER_KEY, &prefix));
    let app = wallet_errs_app(headers_answering_root(&root), Some(store), 1);
    let sender = identity(SENDER_KEY);
    let (status, response, body) =
        send(&app, Some(&sender), Some(payment_header(&prefix, &beef))).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(
        response.extensions().get::<PaymentLogLine>(),
        Some(&PaymentLogLine(format!(
            "payment.wallet_error txid={root} derivationPrefix={prefix} derivationSuffix={SUFFIX} senderIdentityKey={sender} error={WALLET_TEXT:?} released=false"
        )))
    );
    let (status, response, body) =
        send(&app, Some(&sender), Some(payment_header(&prefix, &beef))).await;
    assert_refused(
        status,
        &response,
        &body,
        StatusCode::CONFLICT,
        "ERR_PAYMENT_REPLAYED",
    );
    assert_eq!(
        body["description"],
        "This payment was already used, or its derivation prefix has expired."
    );
    assert_eq!(
        response.extensions().get::<PaymentLogLine>(),
        Some(&PaymentLogLine(format!(
            "payment.prefix_refused txid={root} derivationPrefix={prefix} derivationSuffix={SUFFIX} senderIdentityKey={sender}"
        )))
    );
    assert_eq!(app.served.load(Ordering::SeqCst), 1);
}

/// A store whose release fails: the wallet error's log line notes it, with
/// the store's text (`released=false releaseError="…"`), and the payment
/// presented again is 409 before the handler.
#[tokio::test]
async fn a_release_that_fails_is_noted_in_the_wallet_errors_log_line() {
    struct ReleaseFails(MemoryPaymentStorage);
    #[async_trait]
    impl PaymentStorage for ReleaseFails {
        async fn get_payment(
            &self,
            txid: &str,
            vout: u32,
        ) -> bsv_middleware_rs::Result<Option<bsv_middleware_rs::StoredPayment>> {
            self.0.get_payment(txid, vout).await
        }
        async fn payment_exists(&self, txid: &str, vout: u32) -> bsv_middleware_rs::Result<bool> {
            self.0.payment_exists(txid, vout).await
        }
        async fn store_payment(
            &self,
            payment: &bsv_middleware_rs::StoredPayment,
        ) -> bsv_middleware_rs::Result<()> {
            self.0.store_payment(payment).await
        }
        async fn mark_spent(&self, txid: &str, vout: u32) -> bsv_middleware_rs::Result<()> {
            self.0.mark_spent(txid, vout).await
        }
        async fn store_derivation_prefix(
            &self,
            prefix: &str,
            ttl_seconds: u64,
        ) -> bsv_middleware_rs::Result<()> {
            self.0.store_derivation_prefix(prefix, ttl_seconds).await
        }
        async fn consume_derivation_prefix(&self, prefix: &str) -> bsv_middleware_rs::Result<bool> {
            self.0.consume_derivation_prefix(prefix).await
        }
        async fn spend_derivation_prefix(
            &self,
            prefix: &str,
            txid: &str,
        ) -> bsv_middleware_rs::Result<PrefixSpend> {
            self.0.spend_derivation_prefix(prefix, txid).await
        }
        async fn release_derivation_prefix(
            &self,
            _prefix: &str,
            _txid: &str,
        ) -> bsv_middleware_rs::Result<bool> {
            Err(bsv_middleware_rs::AuthError::StorageError(
                "release fault".into(),
            ))
        }
    }
    let store = Arc::new(ReleaseFails(MemoryPaymentStorage::default()));
    let prefix = create_derivation_prefix(&wallet(SERVER_KEY)).unwrap();
    store.store_derivation_prefix(&prefix, 3600).await.unwrap();
    let (beef, root) = proven_beef(PRICE, &payer_script(SENDER_KEY, &prefix));
    let app = wallet_errs_app(headers_answering_root(&root), Some(store), 1);
    let sender = identity(SENDER_KEY);
    let (status, response, body) =
        send(&app, Some(&sender), Some(payment_header(&prefix, &beef))).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(
        response.extensions().get::<PaymentLogLine>(),
        Some(&PaymentLogLine(format!(
            "payment.wallet_error txid={root} derivationPrefix={prefix} derivationSuffix={SUFFIX} senderIdentityKey={sender} error={WALLET_TEXT:?} released=false releaseError=\"Storage error: release fault\""
        )))
    );
    let (status, response, body) =
        send(&app, Some(&sender), Some(payment_header(&prefix, &beef))).await;
    assert_refused(
        status,
        &response,
        &body,
        StatusCode::CONFLICT,
        "ERR_PAYMENT_REPLAYED",
    );
    assert_eq!(app.served.load(Ordering::SeqCst), 1);
}

/// The built-in store releases a spent prefix to the transaction that spent
/// it, and to no other, each time that transaction holds it: after its
/// spend and after each re-take; a released prefix is re-taken once per
/// release.
#[tokio::test]
async fn the_memory_store_releases_a_prefix_to_its_own_transaction_after_each_take() {
    let store = MemoryPaymentStorage::default();
    let (a, b) = ("aa".repeat(32), "bb".repeat(32));
    assert!(!store.release_derivation_prefix("p", &a).await.unwrap());
    store.store_derivation_prefix("p", 3600).await.unwrap();
    assert_eq!(
        store.spend_derivation_prefix("p", &a).await.unwrap(),
        PrefixSpend::Spent
    );
    assert!(!store.release_derivation_prefix("p", &b).await.unwrap());
    for _ in 0..3 {
        assert!(store.release_derivation_prefix("p", &a).await.unwrap());
        assert!(!store.release_derivation_prefix("p", &a).await.unwrap());
        assert_eq!(
            store.spend_derivation_prefix("p", &b).await.unwrap(),
            PrefixSpend::OtherTransaction
        );
        assert_eq!(
            store.spend_derivation_prefix("p", &a).await.unwrap(),
            PrefixSpend::Retaken
        );
        assert_eq!(
            store.spend_derivation_prefix("p", &a).await.unwrap(),
            PrefixSpend::SameTransaction
        );
    }
    assert!(!store.release_derivation_prefix("p", &b).await.unwrap());
}

/// A release frees the hold of the attempt it names and no other: once
/// another attempt has re-taken the prefix, the earlier attempt's release,
/// presented again, frees nothing.
#[tokio::test]
async fn a_release_frees_its_own_attempts_hold_alone() {
    let store = MemoryPaymentStorage::default();
    let txid = "aa".repeat(32);
    let (first, second) = (
        AttemptToken::random().unwrap(),
        AttemptToken::random().unwrap(),
    );
    store.store_derivation_prefix("p", 3600).await.unwrap();
    let take = |attempt| store.spend_derivation_prefix_for("p", &txid, attempt);
    let release = |attempt| store.release_derivation_prefix_for("p", &txid, attempt);
    assert_eq!(take(&first).await.unwrap(), PrefixSpend::Spent);
    assert!(!release(&second).await.unwrap(), "another attempt's hold");
    assert!(release(&first).await.unwrap());
    assert_eq!(take(&second).await.unwrap(), PrefixSpend::Retaken);
    // The first attempt's release again, marked or not: the re-take stands.
    assert!(!release(&first).await.unwrap());
    assert!(!store.release_derivation_prefix("p", &txid).await.unwrap());
    let third = AttemptToken::random().unwrap();
    assert_eq!(take(&third).await.unwrap(), PrefixSpend::SameTransaction);
    // Its own attempt still releases it.
    assert!(release(&second).await.unwrap());
    assert_eq!(take(&third).await.unwrap(), PrefixSpend::Retaken);
}

/// A store with the methods it had before the marked ones answers through
/// them: the provided methods call the two it has, by prefix and transaction.
#[tokio::test]
async fn a_store_without_the_marked_methods_is_called_by_the_ones_it_has() {
    #[derive(Default)]
    struct Old(Mutex<Vec<String>>);
    #[async_trait]
    impl PaymentStorage for Old {
        async fn get_payment(
            &self,
            _: &str,
            _: u32,
        ) -> bsv_middleware_rs::Result<Option<bsv_middleware_rs::StoredPayment>> {
            Ok(None)
        }
        async fn payment_exists(&self, _: &str, _: u32) -> bsv_middleware_rs::Result<bool> {
            Ok(false)
        }
        async fn store_payment(
            &self,
            _: &bsv_middleware_rs::StoredPayment,
        ) -> bsv_middleware_rs::Result<()> {
            Ok(())
        }
        async fn mark_spent(&self, _: &str, _: u32) -> bsv_middleware_rs::Result<()> {
            Ok(())
        }
        async fn store_derivation_prefix(&self, _: &str, _: u64) -> bsv_middleware_rs::Result<()> {
            Ok(())
        }
        async fn consume_derivation_prefix(&self, _: &str) -> bsv_middleware_rs::Result<bool> {
            Ok(false)
        }
        async fn spend_derivation_prefix(
            &self,
            prefix: &str,
            txid: &str,
        ) -> bsv_middleware_rs::Result<PrefixSpend> {
            self.0
                .lock()
                .unwrap()
                .push(format!("spend {prefix} {txid}"));
            Ok(PrefixSpend::Retaken)
        }
        async fn release_derivation_prefix(
            &self,
            prefix: &str,
            txid: &str,
        ) -> bsv_middleware_rs::Result<bool> {
            self.0
                .lock()
                .unwrap()
                .push(format!("release {prefix} {txid}"));
            Ok(true)
        }
    }
    let store = Old::default();
    let attempt = AttemptToken::random().unwrap();
    assert_eq!(
        store
            .spend_derivation_prefix_for("p", "t", &attempt)
            .await
            .unwrap(),
        PrefixSpend::Retaken
    );
    assert!(store
        .release_derivation_prefix_for("p", "t", &attempt)
        .await
        .unwrap());
    assert_eq!(*store.0.lock().unwrap(), ["spend p t", "release p t"]);
}
