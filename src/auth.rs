//! BRC-31 authentication protocol logic.
//!
//! Provides session storage traits, message signing/verification,
//! and the core handshake state machine — all framework-agnostic.

use async_trait::async_trait;
use bsv_rs::auth::AuthMessage;
use bsv_rs::wallet::{
    Counterparty, CreateSignatureArgs, ProtoWallet, Protocol, SecurityLevel, VerifySignatureArgs,
};
use bsv_rs::PublicKey;

use crate::error::Result;
use crate::types::StoredSession;

/// Trait for session persistence backends.
///
/// Implement this for your storage backend (Redis, KV, in-memory, SQL, etc.).
/// The middleware uses this to store and retrieve BRC-31 session state.
#[async_trait]
pub trait SessionStorage: Send + Sync {
    /// Retrieves a session by its nonce.
    async fn get_session(&self, session_nonce: &str) -> Result<Option<StoredSession>>;

    /// Persists a session. Should use TTL-based expiration.
    async fn save_session(&self, session: &StoredSession) -> Result<()>;

    /// Removes a session by its nonce.
    async fn remove_session(&self, session_nonce: &str) -> Result<()>;

    /// Updates an existing session (touch timestamp, update peer nonce, etc.).
    async fn update_session(&self, session: &StoredSession) -> Result<()>;

    /// Checks if a session exists.
    async fn has_session(&self, session_nonce: &str) -> Result<bool>;

    /// Finds an existing session for an identity key.
    /// Returns the most recent session if multiple exist.
    async fn get_session_by_identity(
        &self,
        identity_key_hex: &str,
    ) -> Result<Option<StoredSession>>;
}

/// Session info needed for response signing.
///
/// After successful authentication, this struct contains the keys and nonces
/// needed to sign responses back to the client.
#[derive(Debug, Clone)]
pub struct AuthSession {
    /// Server's private key (hex).
    pub server_private_key: String,
    /// Server's session nonce.
    pub session_nonce: String,
    /// Peer's last nonce (from handshake).
    pub peer_nonce: Option<String>,
    /// Peer's identity key (hex).
    pub peer_identity_key: String,
    /// 32-byte request correlation ID.
    pub request_id: [u8; 32],
}

/// The protocol every BRC-104 message is signed under, as the reference's
/// `Peer` signs it: `[2, "auth message signature"]`.
fn auth_protocol() -> Protocol {
    Protocol::new(SecurityLevel::Counterparty, "auth message signature")
}

/// Signs a general message to the session's peer, as the reference's `Peer`
/// signs one (`Peer.ts`, `toPeer`).
///
/// Protocol `[2, "auth message signature"]`, key ID
/// `"<the message's nonce> <the peer's session nonce>"`, counterparty the
/// peer. The message's nonce is its `x-bsv-auth-nonce`: when the message has
/// none, a fresh one (base64 of 32 random bytes) is written to it first.
pub fn sign_message(
    wallet: &ProtoWallet,
    message: &mut AuthMessage,
    session: &StoredSession,
) -> Result<()> {
    let nonce = match &message.nonce {
        Some(nonce) => nonce.clone(),
        None => {
            let mut random = [0u8; 32];
            getrandom::fill(&mut random)
                .map_err(|e| crate::error::AuthError::SdkError(e.to_string()))?;
            let nonce = bsv_rs::primitives::to_base64(&random);
            message.nonce = Some(nonce.clone());
            nonce
        }
    };
    let key_id = format!(
        "{} {}",
        nonce,
        session.peer_nonce.as_deref().unwrap_or_default()
    );

    let data_to_sign = if let Some(ref payload) = message.payload {
        payload.clone()
    } else {
        Vec::new()
    };

    let counterparty_key = PublicKey::from_hex(&session.peer_identity_key)
        .map_err(|e| crate::error::AuthError::SdkError(e.to_string()))?;

    let result = wallet.create_signature(CreateSignatureArgs {
        data: Some(data_to_sign),
        hash_to_directly_sign: None,
        protocol_id: auth_protocol(),
        key_id,
        counterparty: Some(Counterparty::Other(counterparty_key)),
        privileged: None,
        privileged_reason: None,
        seek_permission: None,
    })?;

    message.signature = Some(result.signature);
    Ok(())
}

/// Verifies a general message from the session's peer, as the reference's
/// `Peer` verifies one (`Peer.ts`, `processGeneralMessage`).
///
/// Protocol `[2, "auth message signature"]`, key ID
/// `"<the message's nonce> <this server's session nonce>"`, counterparty the
/// session's peer, not for self. `Ok(false)` for a message with no
/// signature, no nonce, or an identity key other than the session's peer;
/// a signature that does not verify is the wallet's error.
pub fn verify_message_signature(
    wallet: &ProtoWallet,
    message: &AuthMessage,
    session: &StoredSession,
) -> Result<bool> {
    let signature = match &message.signature {
        Some(sig) => sig,
        None => return Ok(false),
    };
    let nonce = match message.nonce.as_deref() {
        Some(nonce) if !nonce.is_empty() => nonce,
        _ => return Ok(false),
    };

    let counterparty_key = PublicKey::from_hex(&session.peer_identity_key)
        .map_err(|e| crate::error::AuthError::SdkError(e.to_string()))?;
    if message.identity_key != counterparty_key {
        return Ok(false);
    }

    let key_id = format!("{} {}", nonce, session.session_nonce);

    let data = if let Some(ref payload) = message.payload {
        payload.clone()
    } else {
        Vec::new()
    };

    let result = wallet.verify_signature(VerifySignatureArgs {
        data: Some(data),
        hash_to_directly_verify: None,
        signature: signature.clone(),
        protocol_id: auth_protocol(),
        key_id,
        counterparty: Some(Counterparty::Other(counterparty_key)),
        for_self: None,
        privileged: None,
        privileged_reason: None,
        seek_permission: None,
    })?;

    Ok(result.valid)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_auth_session_debug() {
        let session = AuthSession {
            server_private_key: "abc".to_string(),
            session_nonce: "nonce1".to_string(),
            peer_nonce: Some("nonce2".to_string()),
            peer_identity_key: "03abcdef".to_string(),
            request_id: [0u8; 32],
        };
        // Ensure Debug impl works
        let _debug = format!("{:?}", session);
    }

    use bsv_rs::auth::MessageType;
    use bsv_rs::primitives::PrivateKey;

    fn key(n: u8) -> PrivateKey {
        PrivateKey::from_hex(&format!("{n:064x}")).unwrap()
    }

    /// The server's session with the client (key 41): its own session nonce
    /// and the client's.
    fn session() -> StoredSession {
        let mut session =
            StoredSession::new("server-session".into(), key(41).public_key().to_hex());
        session.peer_nonce = Some("client-session".into());
        session
    }

    fn reference_protocol() -> Protocol {
        Protocol::new(SecurityLevel::Counterparty, "auth message signature")
    }

    /// A general message from the client signed as the reference's `Peer`
    /// signs it (`Peer.ts:219-226`): `[2, "auth message signature"]`, key ID
    /// `"<its nonce> <the server's session nonce>"`, counterparty the server.
    #[test]
    fn a_message_the_reference_signs_verifies_and_another_does_not() {
        let client = ProtoWallet::new(Some(key(41)));
        let server = ProtoWallet::new(Some(key(42)));
        let sign = |key_id: &str, protocol: Protocol| {
            client
                .create_signature(CreateSignatureArgs {
                    data: Some(b"payload".to_vec()),
                    hash_to_directly_sign: None,
                    protocol_id: protocol,
                    key_id: key_id.to_string(),
                    counterparty: Some(Counterparty::Other(key(42).public_key())),
                    privileged: None,
                    privileged_reason: None,
                    seek_permission: None,
                })
                .unwrap()
                .signature
        };
        let message = |signature: Vec<u8>, nonce: Option<&str>, from: u8| {
            let mut m = AuthMessage::new(MessageType::General, key(from).public_key());
            m.nonce = nonce.map(String::from);
            m.payload = Some(b"payload".to_vec());
            m.signature = Some(signature);
            m
        };
        let verified =
            |m: AuthMessage| matches!(verify_message_signature(&server, &m, &session()), Ok(true));
        let honest = sign("request-nonce server-session", reference_protocol());
        assert!(verified(message(honest.clone(), Some("request-nonce"), 41)));
        // Another nonce, no nonce, a message naming another identity than
        // the session's, or the security level 1: not verified.
        assert!(!verified(message(honest.clone(), Some("other-nonce"), 41)));
        assert!(!verified(message(honest.clone(), None, 41)));
        assert!(!verified(message(honest, Some("request-nonce"), 43)));
        let level_one = sign(
            "request-nonce server-session",
            Protocol::new(SecurityLevel::App, "auth message signature"),
        );
        assert!(!verified(message(level_one, Some("request-nonce"), 41)));
    }

    /// The server's answer verifies as the reference's `Peer` verifies it
    /// (`Peer.ts:1414-1421`): `[2, "auth message signature"]`, key ID
    /// `"<the answer's nonce> <the client's session nonce>"`, counterparty the
    /// server, not for self. `sign_message` names a fresh nonce when the
    /// message has none.
    #[test]
    fn an_answer_is_signed_as_the_reference_verifies_it() {
        let server = ProtoWallet::new(Some(key(42)));
        let client = ProtoWallet::new(Some(key(41)));
        for nonce in [Some("answer-nonce".to_string()), None] {
            let mut answer = AuthMessage::new(MessageType::General, key(42).public_key());
            answer.nonce = nonce.clone();
            answer.payload = Some(b"answer".to_vec());
            sign_message(&server, &mut answer, &session()).unwrap();
            let named = answer.nonce.clone().expect("the answer's nonce");
            if let Some(given) = nonce {
                assert_eq!(named, given);
            } else {
                assert_eq!(bsv_rs::primitives::from_base64(&named).unwrap().len(), 32);
            }
            let valid = client
                .verify_signature(VerifySignatureArgs {
                    data: Some(b"answer".to_vec()),
                    hash_to_directly_verify: None,
                    signature: answer.signature.clone().unwrap(),
                    protocol_id: reference_protocol(),
                    key_id: format!("{named} client-session"),
                    counterparty: Some(Counterparty::Other(key(42).public_key())),
                    for_self: None,
                    privileged: None,
                    privileged_reason: None,
                    seek_permission: None,
                })
                .unwrap()
                .valid;
            assert!(valid);
        }
    }
}
