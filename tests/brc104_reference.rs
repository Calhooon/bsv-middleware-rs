//! The BRC-104 helpers against the key library's own client.
//!
//! The helpers build their preimages through bsv-rs's `HttpRequest` and
//! `HttpResponse` payloads and sign and verify under
//! `[2, "auth message signature"]` with the reference's key IDs. These tests
//! hold that from both sides:
//!
//! - the key library's recorded request payloads (bsv-rs v0.9.3
//!   `tests/vectors/auth_fetch_multipart_1081.json`, recorded from the
//!   reference's `AuthFetch` at ts-stack 57c5f130, copied byte for byte under
//!   `tests/vectors/bsv-rs/`) are rebuilt here from the request a server
//!   receives;
//! - a request sent by the key library's `AuthFetch` verifies at
//!   `verify_message_signature`, and the answer `HttpResponseData` and
//!   `sign_message` build verifies at that `AuthFetch`.

use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use bsv_middleware_rs::transport::{HttpRequestData, HttpResponseData};
use bsv_middleware_rs::types::StoredSession;
use bsv_middleware_rs::{sign_message, verify_message_signature};
use bsv_rs::auth::transports::{HttpRequest, TransportCallback};
use bsv_rs::auth::{AuthFetch, AuthFetchOptions, AuthMessage, MessageType, Transport};
use bsv_rs::primitives::{from_hex, sha256, to_hex, PrivateKey};
use bsv_rs::wallet::{Counterparty, CreateSignatureArgs, ProtoWallet, Protocol, SecurityLevel};

const VECTORS: &str = include_str!("vectors/bsv-rs/auth_fetch_multipart_1081.json");
const VECTORS_SHA256: &str = "c38b1d2fddad24bf0c778478e9f8841c72ab1978448beec68f13a730c696b9bc";

#[test]
fn the_key_librarys_recorded_request_payloads_are_rebuilt_byte_for_byte() {
    assert_eq!(to_hex(&sha256(VECTORS.as_bytes())), VECTORS_SHA256);
    let vectors: serde_json::Value = serde_json::from_str(VECTORS).unwrap();
    let url = vectors["url"].as_str().unwrap();
    assert_eq!(url, "https://multipart-1081.invalid/upload?x=1");
    let request_id: [u8; 32] = from_hex(vectors["request_nonce"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let cases = vectors["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 11);
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let method = case["method"].as_str().unwrap();
        // The headers as a server receives them: in the order sent, in the
        // case sent, the content type whole.
        let headers: Vec<(String, String)> = case["headers"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(k, v)| (k.clone(), v.as_str().unwrap().to_string()))
            .collect();
        // The body the client sends: its own, or the reference's `{}` for a
        // bodyless POST, PUT, PATCH or DELETE whose content type names JSON.
        let body = match case["body"].as_str() {
            Some(hex) => from_hex(hex).unwrap(),
            None if ["POST", "PUT", "PATCH", "DELETE"].contains(&method)
                && headers.iter().any(|(k, v)| {
                    k.eq_ignore_ascii_case("content-type") && v.contains("application/json")
                }) =>
            {
                b"{}".to_vec()
            }
            None => Vec::new(),
        };
        let request = HttpRequestData {
            request_id,
            method: method.to_string(),
            path: "/upload".to_string(),
            search: "?x=1".to_string(),
            headers,
            body,
        };
        assert_eq!(
            to_hex(&request.to_payload().unwrap()),
            case["payload"].as_str().unwrap(),
            "{name}"
        );
    }
}

// ---- the key library's client against the helpers ----

fn key(n: u8) -> PrivateKey {
    PrivateKey::from_hex(&format!("{n:064x}")).unwrap()
}

fn client_key() -> PrivateKey {
    key(41)
}

fn server_key() -> PrivateKey {
    key(42)
}

/// What the server saw of one request, for the test to read.
#[derive(Default)]
struct Seen {
    verified: Vec<bool>,
    rebuilt_equal: Vec<bool>,
}

/// A server on this crate's helpers, behind the library's `Transport`: the
/// handshake answered as the reference's `Peer` answers it, each general
/// message read as an HTTP server receives it (headers in another order,
/// unsigned ones beside them, the content type whole), its preimage rebuilt
/// by `HttpRequestData`, verified by `verify_message_signature`, and answered
/// with a payload `HttpResponseData` builds and `sign_message` signs.
struct HelperServer {
    callback: Mutex<Option<Arc<TransportCallback>>>,
    session: Mutex<Option<StoredSession>>,
    seen: Arc<Mutex<Seen>>,
    signer: PrivateKey,
}

impl HelperServer {
    fn wallet(&self) -> ProtoWallet {
        ProtoWallet::new(Some(server_key()))
    }

    async fn deliver(&self, message: AuthMessage) -> bsv_rs::Result<()> {
        let callback = self.callback.lock().unwrap().clone().unwrap();
        callback(message).await
    }

    fn handshake(&self, initial: &AuthMessage) -> AuthMessage {
        let wallet = self.wallet();
        let session_nonce = bsv_middleware_rs::payment::create_derivation_prefix(&wallet).unwrap();
        let mut session = StoredSession::new(session_nonce.clone(), initial.identity_key.to_hex());
        session.peer_nonce = initial.initial_nonce.clone();
        session.is_authenticated = true;
        *self.session.lock().unwrap() = Some(session);
        let mut response = AuthMessage::new(MessageType::InitialResponse, wallet.identity_key());
        response.initial_nonce = Some(session_nonce);
        response.your_nonce = initial.initial_nonce.clone();
        let signature = wallet
            .create_signature(CreateSignatureArgs {
                data: Some(response.signing_data()),
                protocol_id: Protocol::new(SecurityLevel::Counterparty, "auth message signature"),
                key_id: response.get_key_id(None),
                counterparty: Some(Counterparty::Other(initial.identity_key.clone())),
                ..Default::default()
            })
            .unwrap();
        response.signature = Some(signature.signature);
        response
    }

    fn general(&self, message: &AuthMessage) -> AuthMessage {
        let session = self.session.lock().unwrap().clone().unwrap();
        // The request as the HTTP server receives it.
        let sent = HttpRequest::from_payload(message.payload.as_ref().unwrap()).unwrap();
        let mut headers = vec![
            ("Accept".to_string(), "*/*".to_string()),
            (
                "X-Bsv-Auth-Nonce".to_string(),
                message.nonce.clone().unwrap(),
            ),
        ];
        // The signed headers in reverse order and upper case; the content
        // type with the parameter the client's caller wrote.
        headers.extend(sent.headers.iter().rev().map(|(k, v)| {
            let value = if k == "content-type" {
                format!("{v}; charset=utf-8")
            } else {
                v.clone()
            };
            (k.to_uppercase(), value)
        }));
        let received = HttpRequestData {
            request_id: sent.request_id,
            method: sent.method.clone(),
            path: sent.path.clone(),
            search: sent.search.clone(),
            headers,
            body: sent.body.clone(),
        };
        let mut rebuilt = message.clone();
        rebuilt.payload = Some(received.to_payload().unwrap());
        let wallet = self.wallet();
        let verified = matches!(
            verify_message_signature(&wallet, &rebuilt, &session),
            Ok(true)
        );
        {
            let mut seen = self.seen.lock().unwrap();
            seen.rebuilt_equal.push(rebuilt.payload == message.payload);
            seen.verified.push(verified);
        }
        // The answer: signed headers given out of order beside one that is
        // not signed, and a body.
        let answer = HttpResponseData {
            request_id: sent.request_id,
            status: 200,
            headers: vec![
                ("content-type".to_string(), "application/json".to_string()),
                ("X-Bsv-Zed".to_string(), "z".to_string()),
                ("x-bsv-a-b".to_string(), "dash".to_string()),
                ("x-bsv-a_b".to_string(), "low line".to_string()),
                (
                    "x-bsv-auth-request-id".to_string(),
                    "not signed".to_string(),
                ),
            ],
            body: b"{\"hello\":\"world\"}".to_vec(),
        };
        let mut response = AuthMessage::new(MessageType::General, wallet.identity_key());
        response.your_nonce = session.peer_nonce.clone();
        response.payload = Some(answer.to_payload().unwrap());
        let signer = ProtoWallet::new(Some(self.signer.clone()));
        sign_message(&signer, &mut response, &session).unwrap();
        assert!(response.nonce.is_some(), "sign_message names its nonce");
        response
    }
}

#[async_trait]
impl Transport for HelperServer {
    async fn send(&self, message: &AuthMessage) -> bsv_rs::Result<()> {
        let answer = match message.message_type {
            MessageType::InitialRequest => self.handshake(message),
            MessageType::General => self.general(message),
            ref other => panic!("not asked here: {other:?}"),
        };
        self.deliver(answer).await
    }

    fn set_callback(&self, callback: Box<TransportCallback>) {
        *self.callback.lock().unwrap() = Some(Arc::from(callback));
    }

    fn clear_callback(&self) {
        *self.callback.lock().unwrap() = None;
    }
}

fn client(signer: PrivateKey, seen: Arc<Mutex<Seen>>) -> AuthFetch<ProtoWallet, HelperServer> {
    AuthFetch::with_transport_factory(
        ProtoWallet::new(Some(client_key())),
        None,
        None,
        move |_| HelperServer {
            callback: Mutex::new(None),
            session: Mutex::new(None),
            seen: seen.clone(),
            signer: signer.clone(),
        },
    )
}

fn options() -> AuthFetchOptions {
    AuthFetchOptions::default()
        .with_method(Some("POST".to_string()))
        .with_headers([
            ("X-Bsv-Zed".to_string(), "z".to_string()),
            (
                "content-type".to_string(),
                "application/json; charset=utf-8".to_string(),
            ),
            ("x-bsv-a-b".to_string(), "dash".to_string()),
            ("authorization".to_string(), "Bearer t".to_string()),
            ("x-bsv-a_b".to_string(), "low line".to_string()),
            ("x-bsv-a1".to_string(), "digit".to_string()),
        ])
        .with_body(Some(b"{\"ask\":1}".to_vec()))
        .with_retry_counter(Some(1))
}

#[tokio::test]
async fn a_request_signed_by_the_key_librarys_client_verifies_here_and_its_answer_there() {
    let seen = Arc::new(Mutex::new(Seen::default()));
    let fetch = client(server_key(), seen.clone());
    let response = fetch
        .fetch("https://helpers.invalid/api/ask?x=1&y=2", options())
        .await
        .unwrap();
    let seen = seen.lock().unwrap();
    assert_eq!(
        seen.rebuilt_equal,
        [true],
        "the preimage the server rebuilds"
    );
    assert_eq!(seen.verified, [true], "verify_message_signature");
    assert_eq!(response.status, 200);
    assert_eq!(response.body, b"{\"hello\":\"world\"}");
    assert_eq!(response.header("x-bsv-a_b"), Some("low line"));
}

#[tokio::test]
async fn a_path_with_no_query_is_rebuilt_and_verified_alike() {
    let seen = Arc::new(Mutex::new(Seen::default()));
    let fetch = client(server_key(), seen.clone());
    let response = fetch
        .fetch(
            "https://helpers.invalid/",
            AuthFetchOptions::default().with_retry_counter(Some(1)),
        )
        .await
        .unwrap();
    let seen = seen.lock().unwrap();
    assert_eq!(seen.rebuilt_equal, [true]);
    assert_eq!(seen.verified, [true]);
    assert_eq!(response.status, 200);
}

#[tokio::test]
async fn an_answer_signed_by_another_key_is_refused_by_the_key_librarys_client() {
    let seen = Arc::new(Mutex::new(Seen::default()));
    let fetch = client(key(43), seen.clone());
    assert!(fetch
        .fetch("https://helpers.invalid/api/ask?x=1&y=2", options())
        .await
        .is_err());
    assert_eq!(seen.lock().unwrap().verified, [true]);
}
