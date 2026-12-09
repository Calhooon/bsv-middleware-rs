//! # Axum Server with BRC-31 Auth + BRC-29 Micropayments
//!
//! A complete BSV-authenticated API server using Axum.
//!
//! ```bash
//! cargo run --example axum_server
//! ```
//!
//! `PORT` names the port (3000 when unset). `EXAMPLE_HEADER_ROOTS` names the
//! merkle roots the example's header service answers, as
//! `height:root_hex,height:root_hex`: a fixed list for a local check
//! (`tools/reference-client/`), not a header service for real payments.
//! Unset, the example has no header service and refuses every payment as a
//! server fault.
//!
//! The auth layer signs every answer of the routes behind it, the payment
//! gate's included (its 402 challenge and its refusals), as the reference's
//! auth middleware does: a BRC-104 client reads an answer only when it is
//! signed.
//!
//! ## Endpoints
//!
//! | Method | Path                | Auth | Payment | Description            |
//! |--------|---------------------|------|---------|------------------------|
//! | POST   | `/.well-known/auth` | No   | No      | BRC-31 handshake       |
//! | GET    | `/api/hello`        | Yes  | No      | Free authenticated API |
//! | POST   | `/api/generate`     | Yes  | 100 sat | Paid API endpoint      |

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use axum::{
    body::Bytes,
    extract::State,
    http::{HeaderMap, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
    Extension, Json, Router,
};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use bsv_middleware_rs::axum_layer::{
    require_payment, PaymentGate, PaymentLogLine, VerifiedPayment,
};
use bsv_middleware_rs::payment::create_derivation_prefix;
use bsv_middleware_rs::transport::{
    auth_headers, build_request_payload, filter_signable_headers, HttpResponseData,
};
use bsv_middleware_rs::{
    sign_message, verify_message_signature, AuthContext, HeaderLookupError, HeaderService,
    SessionStorage, StoredSession,
};
use bsv_rs::auth::{AuthMessage, MessageType, AUTH_VERSION};
use bsv_rs::primitives::PrivateKey;
use bsv_rs::wallet::{Counterparty, CreateSignatureArgs, ProtoWallet, Protocol, SecurityLevel};
use bsv_rs::PublicKey;
use serde_json::json;
use tokio::sync::RwLock;

// ─── In-Memory Session Storage ──────────────────────────────────────────
//
// Replace this with Redis, PostgreSQL, etc. in production.

struct MemorySessionStorage {
    by_nonce: RwLock<HashMap<String, StoredSession>>,
    by_identity: RwLock<HashMap<String, String>>,
}

impl MemorySessionStorage {
    fn new() -> Self {
        Self {
            by_nonce: RwLock::new(HashMap::new()),
            by_identity: RwLock::new(HashMap::new()),
        }
    }
}

#[async_trait]
impl SessionStorage for MemorySessionStorage {
    async fn get_session(&self, nonce: &str) -> bsv_middleware_rs::Result<Option<StoredSession>> {
        Ok(self.by_nonce.read().await.get(nonce).cloned())
    }

    async fn save_session(&self, session: &StoredSession) -> bsv_middleware_rs::Result<()> {
        self.by_identity.write().await.insert(
            session.peer_identity_key.clone(),
            session.session_nonce.clone(),
        );
        self.by_nonce
            .write()
            .await
            .insert(session.session_nonce.clone(), session.clone());
        Ok(())
    }

    async fn remove_session(&self, nonce: &str) -> bsv_middleware_rs::Result<()> {
        if let Some(s) = self.by_nonce.write().await.remove(nonce) {
            self.by_identity.write().await.remove(&s.peer_identity_key);
        }
        Ok(())
    }

    async fn update_session(&self, session: &StoredSession) -> bsv_middleware_rs::Result<()> {
        self.save_session(session).await
    }

    async fn has_session(&self, nonce: &str) -> bsv_middleware_rs::Result<bool> {
        Ok(self.by_nonce.read().await.contains_key(nonce))
    }

    async fn get_session_by_identity(
        &self,
        identity_key: &str,
    ) -> bsv_middleware_rs::Result<Option<StoredSession>> {
        let ids = self.by_identity.read().await;
        match ids.get(identity_key) {
            Some(nonce) => Ok(self.by_nonce.read().await.get(nonce).cloned()),
            None => Ok(None),
        }
    }
}

// ─── App State ──────────────────────────────────────────────────────────

struct AppState {
    wallet: ProtoWallet,
    sessions: MemorySessionStorage,
    payments: ExampleWallet,
}

// ─── A Stand-in for Your Wallet's internalizeAction ─────────────────────
//
// The example holds no coins and runs no wallet. This stand-in keeps each
// payment's txid and answers as a BRC-100 wallet's `internalizeAction`
// answers: accepted, with `isMerge: true` for a transaction it already
// held. Put your wallet's call in its place (protocol "wallet payment",
// output `payment.output_index`, the prefix, suffix and sender of
// `VerifiedPayment`, the bytes `payment.transaction`). A wallet whose answer
// carries no `isMerge` (bsv-rs's `InternalizeActionResult` has `accepted`
// alone) is read here as newly accepted when `accepted` is true; the gate's
// record of the prefix is then the only guard against serving one payment
// twice, so every gate that shares that wallet identity uses one exact store.

/// What a wallet's `internalizeAction` answered.
struct Internalized {
    accepted: bool,
    is_merge: Option<bool>,
}

#[derive(Default)]
struct ExampleWallet {
    held: Mutex<HashSet<String>>,
}

impl ExampleWallet {
    fn internalize(&self, payment: &VerifiedPayment) -> Result<Internalized, String> {
        let mut held = self.held.lock().map_err(|e| e.to_string())?;
        let new = held.insert(payment.txid());
        Ok(Internalized {
            accepted: true,
            is_merge: Some(!new),
        })
    }
}

// ─── BRC-31 Handshake ───────────────────────────────────────────────────
//
// The client sends an InitialRequest, and we return an InitialResponse
// with our identity key and a signed session nonce.

async fn auth_handshake(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    let msg: AuthMessage = match serde_json::from_slice(&body) {
        Ok(m) => m,
        Err(e) => return err_json(StatusCode::BAD_REQUEST, "ERR_PARSE", &e.to_string()),
    };

    if msg.message_type != MessageType::InitialRequest {
        return err_json(
            StatusCode::BAD_REQUEST,
            "ERR_TYPE",
            "Expected initialRequest",
        );
    }

    // Generate server session nonce (HMAC-based, stateless-verifiable)
    let session_nonce = match create_derivation_prefix(&state.wallet) {
        Ok(n) => n,
        Err(e) => {
            return err_json(
                StatusCode::INTERNAL_SERVER_ERROR,
                "ERR_NONCE",
                &e.to_string(),
            )
        }
    };

    let peer_nonce = msg.initial_nonce.clone().or_else(|| msg.nonce.clone());

    // Create and persist session
    let mut session = StoredSession::new(session_nonce.clone(), msg.identity_key.to_hex());
    session.peer_nonce = peer_nonce.clone();
    session.is_authenticated = true;

    if let Err(e) = state.sessions.save_session(&session).await {
        return err_json(
            StatusCode::INTERNAL_SERVER_ERROR,
            "ERR_STORAGE",
            &e.to_string(),
        );
    }

    // Build InitialResponse
    let server_key = state.wallet.identity_key();
    let mut resp = AuthMessage::new(MessageType::InitialResponse, server_key.clone());
    resp.nonce = Some(session_nonce.clone());
    resp.initial_nonce = Some(session_nonce);
    resp.your_nonce = peer_nonce;

    // Sign — InitialResponse uses its own signing_data() and get_key_id()
    let data = resp.signing_data();
    let key_id = resp.get_key_id(None);
    match state.wallet.create_signature(CreateSignatureArgs {
        data: Some(data),
        hash_to_directly_sign: None,
        protocol_id: Protocol::new(SecurityLevel::Counterparty, "auth message signature"),
        key_id,
        counterparty: Some(Counterparty::Other(msg.identity_key.clone())),
        privileged: None,
        privileged_reason: None,
        seek_permission: None,
    }) {
        Ok(r) => resp.signature = Some(r.signature),
        Err(e) => {
            return err_json(
                StatusCode::INTERNAL_SERVER_ERROR,
                "ERR_SIGN",
                &e.to_string(),
            )
        }
    }

    // Return JSON body + BRC-104 headers
    let mut headers = HeaderMap::new();
    headers.insert(auth_headers::VERSION, AUTH_VERSION.parse().unwrap());
    headers.insert(
        auth_headers::IDENTITY_KEY,
        server_key.to_hex().parse().unwrap(),
    );
    headers.insert(
        auth_headers::MESSAGE_TYPE,
        "initialResponse".parse().unwrap(),
    );
    headers.insert("content-type", "application/json".parse().unwrap());

    let body = serde_json::to_string(&resp).unwrap();
    (StatusCode::OK, headers, body).into_response()
}

// ─── Auth Middleware ────────────────────────────────────────────────────
//
// Verifies BRC-31 auth headers on every request. Extracts the binary
// request payload (method + path + query + headers + body), verifies
// the signature, and passes `Authenticated` to the handler.

#[derive(Clone)]
struct Authenticated {
    pub identity_key: String,
    pub session: StoredSession,
    pub request_id: [u8; 32],
    // Carried for handlers that read the request body; the demo routes do not.
    #[allow(dead_code)]
    pub body: Bytes,
}

async fn require_auth(
    State(state): State<Arc<AppState>>,
    request: axum::http::Request<axum::body::Body>,
    next: Next,
) -> Response {
    let hdrs = request.headers();

    if !hdrs.contains_key(auth_headers::SIGNATURE) {
        return err_json(StatusCode::UNAUTHORIZED, "UNAUTHORIZED", "Auth required");
    }

    // Extract BRC-104 headers
    let hdr = |name: &str| {
        hdrs.get(name)
            .and_then(|v| v.to_str().ok())
            .map(String::from)
    };
    let identity_hex = require_hdr!(hdr(auth_headers::IDENTITY_KEY), "Missing identity key");
    let sig_hex = require_hdr!(hdr(auth_headers::SIGNATURE), "Missing signature");
    let req_id_b64 = require_hdr!(hdr(auth_headers::REQUEST_ID), "Missing request ID");
    let nonce = hdr(auth_headers::NONCE);
    let your_nonce = hdr(auth_headers::YOUR_NONCE);

    // Decode request ID (32 bytes, base64)
    let request_id: [u8; 32] = match B64.decode(&req_id_b64) {
        Ok(b) if b.len() == 32 => b.try_into().unwrap(),
        _ => return err_json(StatusCode::UNAUTHORIZED, "ERR_AUTH", "Bad request ID"),
    };

    // Decode DER signature
    let signature = match hex::decode(&sig_hex) {
        Ok(s) => s,
        Err(_) => return err_json(StatusCode::UNAUTHORIZED, "ERR_AUTH", "Bad signature hex"),
    };

    // Look up session — your_nonce is the server's session nonce
    let session = match &your_nonce {
        Some(yn) => state.sessions.get_session(yn).await.ok().flatten(),
        None => state
            .sessions
            .get_session_by_identity(&identity_hex)
            .await
            .ok()
            .flatten(),
    };
    let session = match session {
        Some(s) if s.is_authenticated => s,
        _ => {
            return err_json(
                StatusCode::UNAUTHORIZED,
                "ERR_SESSION",
                "No session. POST /.well-known/auth first.",
            )
        }
    };

    // Capture request metadata before consuming body
    let method = request.method().to_string();
    let path = request.uri().path().to_string();
    // The URL's search as the reference signs it: the query with its `?`,
    // empty when there is none.
    let search = request
        .uri()
        .query()
        .filter(|q| !q.is_empty())
        .map(|q| format!("?{q}"))
        .unwrap_or_default();
    let raw_headers: Vec<(String, String)> = request
        .headers()
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_str().unwrap_or("").to_string()))
        .collect();
    // A signed header name given twice is refused before the body or the
    // signature is read, as the reference's middleware refuses it.
    let signable = match filter_signable_headers(&raw_headers) {
        Ok(signable) => signable,
        Err(_) => {
            return err_json(
                StatusCode::BAD_REQUEST,
                "ERR_AUTH_MALFORMED",
                "The authentication request is malformed.",
            )
        }
    };

    // Consume body
    let (parts, body) = request.into_parts();
    let body_bytes = match axum::body::to_bytes(body, 10_000_000).await {
        Ok(b) => b,
        Err(_) => return err_json(StatusCode::BAD_REQUEST, "ERR_BODY", "Body too large"),
    };

    // Build BRC-104 binary payload and verify signature
    let payload =
        match build_request_payload(&request_id, &method, &path, &search, &signable, &body_bytes) {
            Ok(payload) => payload,
            Err(_) => {
                return err_json(
                    StatusCode::BAD_REQUEST,
                    "ERR_AUTH_MALFORMED",
                    "The authentication request is malformed.",
                )
            }
        };

    let peer_key = match PublicKey::from_hex(&identity_hex) {
        Ok(k) => k,
        Err(_) => return err_json(StatusCode::UNAUTHORIZED, "ERR_AUTH", "Invalid identity key"),
    };

    let mut auth_msg = AuthMessage::new(MessageType::General, peer_key);
    auth_msg.nonce = nonce;
    auth_msg.your_nonce = your_nonce;
    auth_msg.signature = Some(signature);
    auth_msg.payload = Some(payload);

    match verify_message_signature(&state.wallet, &auth_msg, &session) {
        Ok(true) => {}
        Ok(false) => return err_json(StatusCode::UNAUTHORIZED, "ERR_AUTH", "Signature invalid"),
        Err(e) => {
            return err_json(
                StatusCode::UNAUTHORIZED,
                "ERR_AUTH",
                &format!("Verify error: {}", e),
            )
        }
    }

    // Pass auth context to handler via extension
    let auth = Authenticated {
        identity_key: identity_hex,
        session,
        request_id,
        body: body_bytes,
    };
    // The body was read here to check its signature (BRC-31 signs it), at
    // most this layer's own bound; the request goes on with the same bytes,
    // so the payment gate's body transport reads them, at most its figure.
    let body = axum::body::Body::from(auth.body.clone());
    let mut req = axum::http::Request::from_parts(parts, body);
    // The payment gate derives the BRC-29 key for this identity.
    req.extensions_mut()
        .insert(AuthContext::authenticated(auth.identity_key.clone()));
    req.extensions_mut().insert(auth.clone());
    // Every answer behind this layer is signed: the handler's, and the
    // payment gate's 402 and refusals.
    let response = next.run(req).await;
    // The payment's log line for the host (the gate's or the handler's
    // answer carries it): this example's logger is stderr.
    if let Some(PaymentLogLine(line)) = response.extensions().get::<PaymentLogLine>() {
        eprintln!("{line}");
    }
    let (parts, body) = response.into_parts();
    let body = match axum::body::to_bytes(body, 10_000_000).await {
        Ok(b) => b,
        Err(_) => {
            return err_json(
                StatusCode::INTERNAL_SERVER_ERROR,
                "ERR_BODY",
                "Response too large",
            )
        }
    };
    let headers: Vec<(String, String)> = parts
        .headers
        .iter()
        .filter_map(|(k, v)| Some((k.to_string(), v.to_str().ok()?.to_string())))
        .collect();
    let mut signed = signed_response(
        &state.wallet,
        &auth.session,
        &auth.request_id,
        parts.status,
        body.to_vec(),
        headers,
    );
    // The inner answer's extensions (its `PaymentLogLine`) go on with the
    // signed answer, for a layer outside this one.
    signed.extensions_mut().extend(parts.extensions);
    signed
}

/// Helper macro — returns 401 if a header is missing.
macro_rules! require_hdr {
    ($expr:expr, $msg:literal) => {
        match $expr {
            Some(v) => v,
            None => return err_json(StatusCode::UNAUTHORIZED, "ERR_AUTH", $msg),
        }
    };
}
use require_hdr;

// ─── Signed Response Helper ────────────────────────────────────────────
//
// Signs a response body using BRC-104 and attaches all auth headers. The
// response's own headers are kept; its x-bsv-* (not x-bsv-auth*) and
// authorization headers are signed.

fn signed_response(
    wallet: &ProtoWallet,
    session: &StoredSession,
    request_id: &[u8; 32],
    status: StatusCode,
    body_bytes: Vec<u8>,
    extra_headers: Vec<(String, String)>,
) -> Response {
    // Build response payload for signing
    let resp_data = HttpResponseData {
        request_id: *request_id,
        status: status.as_u16(),
        headers: extra_headers.clone(),
        body: body_bytes.clone(),
    };
    // A response whose handler gave a signed header name twice is not
    // signed: the host's log names the error, and the client gets a 500 in
    // its place, unsigned.
    let payload = match resp_data.to_payload() {
        Ok(payload) => payload,
        Err(e) => {
            eprintln!("auth.response_not_signed error=\"{e}\"");
            return err_json(
                StatusCode::INTERNAL_SERVER_ERROR,
                "ERR_SIGN",
                "The response could not be signed.",
            );
        }
    };

    // Create General response message with random nonce
    let server_key = wallet.identity_key();
    let mut msg = AuthMessage::new(MessageType::General, server_key.clone());
    let mut rng = [0u8; 32];
    getrandom::fill(&mut rng).unwrap();
    msg.nonce = Some(B64.encode(rng));
    msg.your_nonce = session.peer_nonce.clone();
    msg.payload = Some(payload);

    // Sign using middleware (handles key derivation for General messages)
    if let Err(e) = sign_message(wallet, &mut msg, session) {
        return err_json(
            StatusCode::INTERNAL_SERVER_ERROR,
            "ERR_SIGN",
            &e.to_string(),
        );
    }

    // Attach BRC-104 auth headers
    let mut headers = HeaderMap::new();
    for (k, v) in &extra_headers {
        if let (Ok(name), Ok(val)) = (
            k.parse::<axum::http::HeaderName>(),
            v.parse::<axum::http::HeaderValue>(),
        ) {
            headers.insert(name, val);
        }
    }
    headers.insert(auth_headers::VERSION, AUTH_VERSION.parse().unwrap());
    headers.insert(
        auth_headers::IDENTITY_KEY,
        server_key.to_hex().parse().unwrap(),
    );
    headers.insert(auth_headers::MESSAGE_TYPE, "general".parse().unwrap());
    headers.insert(auth_headers::NONCE, msg.nonce.unwrap().parse().unwrap());
    if let Some(ref yn) = msg.your_nonce {
        headers.insert(auth_headers::YOUR_NONCE, yn.parse().unwrap());
    }
    headers.insert(
        auth_headers::SIGNATURE,
        hex::encode(msg.signature.unwrap()).parse().unwrap(),
    );
    headers.insert(
        auth_headers::REQUEST_ID,
        B64.encode(request_id).parse().unwrap(),
    );

    (status, headers, body_bytes).into_response()
}

// ─── Route Handlers ─────────────────────────────────────────────────────

/// GET /api/hello — free, authenticated endpoint (signed by the auth layer).
async fn hello(Extension(auth): Extension<Authenticated>) -> Response {
    let short_key = &auth.identity_key[..12];
    Json(json!({ "message": format!("Hello, {}...!", short_key) })).into_response()
}

/// POST /api/generate — paid endpoint, 100 satoshis per request.
///
/// `require_payment` runs first: it answers 402 with a challenge, refuses a
/// payment that does not pay this server at least the price, and hands over
/// the verified payment, which carries `x-bsv-payment-satoshis-paid` on a
/// served answer. The handler internalizes `payment.transaction` (Atomic
/// BEEF) with its wallet before it serves:
///
/// - the call ends in an error: `payment.wallet_error_response(&e)` (400
///   `ERR_PAYMENT_FAILED`), answered only before any paid work. The gate
///   then releases the prefix back to this payment, after every such
///   answer, and the same payment presented again reaches this handler
///   once more with `payment.retaken` set;
/// - the wallet newly accepts it (`accepted` true, `isMerge` absent or
///   false), or, on a re-take, accepts it at all: served;
/// - otherwise (not accepted, or a transaction the wallet already held on
///   an attempt that is not a re-take): `payment.not_newly_accepted_response()`
///   (409 `ERR_PAYMENT_REPLAYED`).
///
/// Each refusal carries a `PaymentLogLine`, which the auth layer above
/// writes to the log.
async fn generate(State(state): State<Arc<AppState>>, payment: VerifiedPayment) -> Response {
    let answer = match state.payments.internalize(&payment) {
        Ok(answer) => answer,
        Err(e) => return payment.wallet_error_response(&e),
    };
    let newly_accepted = answer.accepted && answer.is_merge != Some(true);
    if !(newly_accepted || (payment.retaken && answer.accepted)) {
        return payment.not_newly_accepted_response();
    }
    Json(json!({
        "result": "Here is your generated content!",
        "satoshis_paid": payment.satoshis_paid,
    }))
    .into_response()
}

/// A header service answering a fixed list of roots
/// (`EXAMPLE_HEADER_ROOTS`): for a local check, not for real payments.
struct FixedRoots(HashMap<u32, String>);

#[async_trait]
impl HeaderService for FixedRoots {
    async fn merkle_root_at(&self, height: u32) -> Result<String, HeaderLookupError> {
        self.0
            .get(&height)
            .cloned()
            .ok_or_else(|| HeaderLookupError(format!("no root at {height}")))
    }
}

fn fixed_roots(list: &str) -> FixedRoots {
    FixedRoots(
        list.split(',')
            .filter_map(|pair| {
                let (height, root) = pair.trim().split_once(':')?;
                Some((height.parse().ok()?, root.to_string()))
            })
            .collect(),
    )
}

// ─── Helpers ────────────────────────────────────────────────────────────

fn err_json(status: StatusCode, code: &str, desc: &str) -> Response {
    (
        status,
        Json(json!({ "status": "error", "code": code, "description": desc })),
    )
        .into_response()
}

// ─── Main ───────────────────────────────────────────────────────────────

#[tokio::main]
async fn main() {
    // In production, load from env: SERVER_PRIVATE_KEY
    let server_key = PrivateKey::random();
    let wallet = ProtoWallet::new(Some(server_key));

    println!("BSV Auth Server starting");
    println!("  Identity: {}", wallet.identity_key_hex());
    println!("  Endpoints:");
    println!("    POST /.well-known/auth  — BRC-31 handshake");
    println!("    GET  /api/hello         — authenticated (free)");
    println!("    POST /api/generate      — authenticated (100 sat)");
    println!();

    // Your header service (a ChainTracks you run, a cached header store):
    // implement `HeaderService` for it. With none, every payment is refused
    // as a server fault (500 ERR_PAYMENT_INTERNAL), never served unchecked.
    let header_service: Option<Arc<dyn HeaderService>> = std::env::var("EXAMPLE_HEADER_ROOTS")
        .ok()
        .map(|list| Arc::new(fixed_roots(&list)) as Arc<dyn HeaderService>);
    let payment_gate = Arc::new(PaymentGate::new(wallet.clone(), 100, header_service));

    let state = Arc::new(AppState {
        wallet,
        sessions: MemorySessionStorage::new(),
        payments: ExampleWallet::default(),
    });

    // Protected routes with auth middleware
    let api = Router::new()
        .route("/api/hello", get(hello))
        .route(
            "/api/generate",
            post(generate).layer(middleware::from_fn_with_state(
                payment_gate,
                require_payment,
            )),
        )
        .layer(middleware::from_fn_with_state(state.clone(), require_auth));

    let app = Router::new()
        .route("/.well-known/auth", post(auth_handshake))
        .merge(api)
        .with_state(state);

    let port = std::env::var("PORT").unwrap_or_else(|_| "3000".to_string());
    let listener = tokio::net::TcpListener::bind(format!("0.0.0.0:{port}"))
        .await
        .unwrap();
    println!("Listening on http://localhost:{port}");
    axum::serve(listener, app).await.unwrap();
}
