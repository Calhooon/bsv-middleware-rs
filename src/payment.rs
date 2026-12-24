//! BRC-29 payment protocol logic.
//!
//! Provides payment storage traits, HMAC nonce creation/verification,
//! payment header constants, and payment parsing — all framework-agnostic.

use async_trait::async_trait;
use bsv_rs::wallet::{CreateHmacArgs, ProtoWallet, Protocol, SecurityLevel, VerifyHmacArgs};
use subtle::ConstantTimeEq;

/// One attempt's mark on a derivation prefix: 128 random bits
/// (`bsv-middleware-core`'s token).
pub use bsv_middleware_core::AttemptToken;

use crate::error::{AuthError, Result};
use crate::types::{BsvPayment, StoredPayment};

/// BRC-29 payment header name constants.
pub mod payment_headers {
    /// Client → Server: JSON payment object.
    pub const PAYMENT: &str = "x-bsv-payment";
    /// Server → Client (402): Payment protocol version.
    pub const VERSION: &str = "x-bsv-payment-version";
    /// Server → Client (402): Amount required in satoshis.
    pub const SATOSHIS_REQUIRED: &str = "x-bsv-payment-satoshis-required";
    /// Server → Client (402): Derivation prefix nonce for key derivation.
    pub const DERIVATION_PREFIX: &str = "x-bsv-payment-derivation-prefix";
    /// Server → Client (200): Amount paid in satoshis.
    pub const SATOSHIS_PAID: &str = "x-bsv-payment-satoshis-paid";
    /// Server → Client (200): Transaction ID of accepted payment.
    pub const TXID: &str = "x-bsv-payment-txid";
    /// Server → Client (402): Supported payment transports.
    pub const TRANSPORTS: &str = "x-bsv-payment-transports";
}

/// Trait for payment persistence backends.
///
/// Implement this for your storage backend to track payments
/// and prevent replay attacks via derivation prefix consumption.
#[async_trait]
pub trait PaymentStorage: Send + Sync {
    /// Retrieves a payment record by transaction ID and output index.
    async fn get_payment(&self, txid: &str, vout: u32) -> Result<Option<StoredPayment>>;

    /// Checks if a payment exists.
    async fn payment_exists(&self, txid: &str, vout: u32) -> Result<bool>;

    /// Stores a new payment record.
    async fn store_payment(&self, payment: &StoredPayment) -> Result<()>;

    /// Marks a payment output as spent.
    async fn mark_spent(&self, txid: &str, vout: u32) -> Result<()>;

    /// Stores a derivation prefix with TTL for one-time use.
    async fn store_derivation_prefix(
        &self,
        derivation_prefix: &str,
        ttl_seconds: u64,
    ) -> Result<()>;

    /// Consumes a derivation prefix (returns true if it existed and was consumed).
    /// This prevents replay attacks — each prefix can only be used once.
    async fn consume_derivation_prefix(&self, derivation_prefix: &str) -> Result<bool>;

    /// Spends a derivation prefix for the payment `txid` (display hex): the
    /// Axum gate's call. [`PrefixSpend::Spent`] when the prefix was recorded,
    /// is within its window and is now spent by this payment; a store that
    /// keeps the transaction each prefix was spent by answers
    /// [`PrefixSpend::SameTransaction`] or [`PrefixSpend::OtherTransaction`]
    /// for a spent prefix, within its window.
    ///
    /// The provided method spends through
    /// [`consume_derivation_prefix`](Self::consume_derivation_prefix) and
    /// keeps no transaction: a prefix it cannot spend is
    /// [`PrefixSpend::Refused`].
    async fn spend_derivation_prefix(
        &self,
        derivation_prefix: &str,
        txid: &str,
    ) -> Result<PrefixSpend> {
        let _ = txid;
        Ok(
            if self.consume_derivation_prefix(derivation_prefix).await? {
                PrefixSpend::Spent
            } else {
                PrefixSpend::Refused
            },
        )
    }

    /// Releases a prefix spent by the payment `txid` (display hex) back to
    /// that transaction: the Axum gate's call each time the handler's
    /// wallet call ended in an error (the handler answered
    /// `VerifiedPayment::wallet_error_response`), on a re-take too.
    /// `true` when released: the prefix was spent by `txid`, is within its
    /// window and is held by it (spent or re-taken, not released already).
    /// The next [`spend_derivation_prefix`](Self::spend_derivation_prefix)
    /// of it for `txid` answers [`PrefixSpend::Retaken`], once per release;
    /// for any other transaction it stays [`PrefixSpend::OtherTransaction`].
    ///
    /// A store that implements it answers both calls exactly: one re-take
    /// per release, under concurrent calls and across every gate that
    /// shares the wallet identity and so the store.
    ///
    /// The provided method releases nothing (`false`): the payment
    /// presented again is answered as a spent prefix.
    async fn release_derivation_prefix(&self, derivation_prefix: &str, txid: &str) -> Result<bool> {
        let _ = (derivation_prefix, txid);
        Ok(false)
    }

    /// [`spend_derivation_prefix`](Self::spend_derivation_prefix) by one
    /// attempt, marked `attempt`: the Axum gate's call. A store that binds its
    /// releases writes the mark beside the spend or the re-take, in the same
    /// indivisible step, replacing an earlier attempt's.
    ///
    /// Implement it together with
    /// [`release_derivation_prefix_for`](Self::release_derivation_prefix_for)
    /// or not at all. The provided methods drop the mark and call the two
    /// methods above, whose release frees by prefix and transaction.
    async fn spend_derivation_prefix_for(
        &self,
        derivation_prefix: &str,
        txid: &str,
        attempt: &AttemptToken,
    ) -> Result<PrefixSpend> {
        let _ = attempt;
        self.spend_derivation_prefix(derivation_prefix, txid).await
    }

    /// [`release_derivation_prefix`](Self::release_derivation_prefix) by the
    /// attempt that took the prefix as `attempt`
    /// ([`spend_derivation_prefix_for`](Self::spend_derivation_prefix_for)):
    /// `true` only when that attempt holds the prefix now. A release that
    /// comes after another attempt's re-take frees nothing (`false`).
    async fn release_derivation_prefix_for(
        &self,
        derivation_prefix: &str,
        txid: &str,
        attempt: &AttemptToken,
    ) -> Result<bool> {
        let _ = attempt;
        self.release_derivation_prefix(derivation_prefix, txid)
            .await
    }
}

/// What [`PaymentStorage::spend_derivation_prefix`] found.
///
/// A later release may add an answer: a match on it ends in a wildcard arm.
///
/// ```compile_fail,E0004
/// use bsv_middleware_rs::PrefixSpend;
/// fn named(spend: PrefixSpend) -> u8 {
///     match spend {
///         PrefixSpend::Spent => 0,
///         PrefixSpend::SameTransaction => 1,
///         PrefixSpend::OtherTransaction => 2,
///         PrefixSpend::Refused => 3,
///         PrefixSpend::Retaken => 4,
///     }
/// }
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum PrefixSpend {
    /// Recorded, within its window, and now spent by this payment.
    Spent,
    /// Already spent by this same transaction. The Axum gate answers 409
    /// `ERR_PAYMENT_REPLAYED`, "This payment was already used.".
    SameTransaction,
    /// Already spent by another transaction. The Axum gate answers 400
    /// `ERR_INVALID_DERIVATION_PREFIX`: this payment was not taken, and it is
    /// the host's to settle or return.
    OtherTransaction,
    /// Never recorded, past its window, or spent where the store keeps no
    /// transaction. The Axum gate answers 409 `ERR_PAYMENT_REPLAYED`.
    Refused,
    /// Spent by this same transaction, released back to it
    /// ([`PaymentStorage::release_derivation_prefix`]), and now taken
    /// again by it, once per release. The Axum gate hands the payment to the handler
    /// with `VerifiedPayment::retaken` set.
    Retaken,
}

/// The originator string used for HMAC nonce creation/verification.
pub const NONCE_ORIGINATOR: &str = "payment middleware";

/// The protocol name of the derivation prefix's HMAC.
const PREFIX_PROTOCOL: &str = "server hmac";

/// The length in bytes of a derivation prefix this crate issues: 16 random
/// bytes and the whole 32-byte HMAC of them.
const PREFIX_BYTES: usize = 48;

/// The length in bytes of a derivation prefix issued by a release before
/// 0.6.6: 16 random bytes and the first 16 bytes of their HMAC. Kept for
/// values already issued; to be removed in a later release.
const PREFIX_BYTES_BEFORE_0_6_6: usize = 32;

/// The message of the `bsv_rs::Error::WalletError` with which
/// `ProtoWallet::verify_hmac` answers an HMAC that does not match.
const HMAC_MISMATCH: &str = "HMAC is not valid";

/// Creates a stateless HMAC-based derivation prefix nonce.
///
/// The prefix is 48 bytes, base64-encoded: 16 random bytes and the whole
/// 32-byte HMAC of them made with the wallet's `create_hmac` under the
/// protocol `[2, "server hmac"]`, the key id the base64 of the random bytes,
/// counterparty self. The server can verify it later using only its private
/// key, with no database lookup required.
pub fn create_derivation_prefix(wallet: &ProtoWallet) -> Result<String> {
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine;

    let mut random_bytes = [0u8; 16];
    getrandom::fill(&mut random_bytes)
        .map_err(|e| AuthError::SdkError(format!("RNG error: {}", e)))?;

    let hmac_result = wallet.create_hmac(CreateHmacArgs {
        data: random_bytes.to_vec(),
        protocol_id: Protocol::new(SecurityLevel::Counterparty, PREFIX_PROTOCOL),
        key_id: STANDARD.encode(random_bytes),
        counterparty: None,
        privileged: None,
        privileged_reason: None,
        seek_permission: None,
    })?;

    // Nonce = base64(random || the whole HMAC)
    let mut nonce_bytes = Vec::with_capacity(PREFIX_BYTES);
    nonce_bytes.extend_from_slice(&random_bytes);
    nonce_bytes.extend_from_slice(&hmac_result.hmac);
    Ok(STANDARD.encode(&nonce_bytes))
}

/// Verifies a derivation prefix nonce was created by this server.
///
/// A 48-byte prefix is checked with the wallet's `verify_hmac` on its whole
/// 32-byte tag, under the protocol, key id and counterparty it was made with
/// (a mismatch is `Ok(false)`). A 32-byte prefix, the shape a release before
/// 0.6.6 issued, is checked as those releases checked it, with a
/// constant-time comparison of its 16 tag bytes; that path is kept for values
/// already issued and is to be removed in a later release. A prefix of any
/// other length is `Ok(false)`, and one that is not base64 is
/// [`AuthError::InvalidDerivationPrefix`].
pub fn verify_derivation_prefix(wallet: &ProtoWallet, nonce: &str) -> Result<bool> {
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine;

    let nonce_bytes = STANDARD
        .decode(nonce)
        .map_err(|_| AuthError::InvalidDerivationPrefix)?;

    match nonce_bytes.len() {
        PREFIX_BYTES => {
            let (random_bytes, tag) = nonce_bytes.split_at(16);
            let mut hmac = [0u8; 32];
            hmac.copy_from_slice(tag);
            match wallet.verify_hmac(VerifyHmacArgs {
                data: random_bytes.to_vec(),
                hmac,
                protocol_id: Protocol::new(SecurityLevel::Counterparty, PREFIX_PROTOCOL),
                key_id: STANDARD.encode(random_bytes),
                counterparty: None,
                privileged: None,
                privileged_reason: None,
                seek_permission: None,
            }) {
                Ok(result) => Ok(result.valid),
                Err(bsv_rs::Error::WalletError(message)) if message == HMAC_MISMATCH => Ok(false),
                Err(e) => Err(e.into()),
            }
        }
        PREFIX_BYTES_BEFORE_0_6_6 => verify_prefix_issued_before_0_6_6(wallet, &nonce_bytes),
        _ => Ok(false),
    }
}

/// Checks a 32-byte prefix as releases before 0.6.6 issued it: 16 random
/// bytes and the first 16 bytes of their HMAC under the protocol
/// `[0, "server hmac"]`, the key id the base64 of the random bytes,
/// counterparty self. The 16 bytes are compared with `subtle`'s
/// `ConstantTimeEq`.
///
/// Kept for values already issued; to be removed in a later release.
fn verify_prefix_issued_before_0_6_6(wallet: &ProtoWallet, nonce_bytes: &[u8]) -> Result<bool> {
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine;

    let (random_bytes, claimed_tag) = nonce_bytes.split_at(16);
    let hmac_result = wallet.create_hmac(CreateHmacArgs {
        data: random_bytes.to_vec(),
        protocol_id: Protocol::new(SecurityLevel::Silent, PREFIX_PROTOCOL),
        key_id: STANDARD.encode(random_bytes),
        counterparty: None,
        privileged: None,
        privileged_reason: None,
        seek_permission: None,
    })?;
    Ok(bool::from(hmac_result.hmac[..16].ct_eq(claimed_tag)))
}

/// Parses the x-bsv-payment header value into a BsvPayment struct.
///
/// It reads bytes of any size; the caller bounds what it hands over.
pub fn parse_payment_header(header_value: &str) -> Result<BsvPayment> {
    serde_json::from_str(header_value).map_err(|e| AuthError::MalformedPayment(e.to_string()))
}

// The payment-output rule lives in `crate::payment_core` (the core's API);
// it is re-exported here so `payment::` paths keep naming it.
pub use crate::payment_core::{
    brc29_locking_script, header_service_url, verify_payment, verify_payment_async,
    verify_payment_async_with_bytes_limit, verify_payment_output_only,
    verify_payment_output_only_async, verify_payment_with_bytes_limit, AsyncByteSource,
    HeaderLookupError, HeaderService, Kind, PaymentToVerify, PaymentVerdict, Reason, SpendRefusal,
    UnverifiableReason, BRC29_PROTOCOL_NAME, DEFAULT_PAYMENT_BYTES_LIMIT, ERR_PAYMENT_SIZE,
};

impl UnverifiableReason {
    /// The JSON body of the 413 [`ERR_PAYMENT_SIZE`] answer, for a size
    /// decline alone (`None` for every other reason): `code`, `description`,
    /// `budget` (the most the door reads of a payment, bytes) and `size` (the
    /// payment's bytes where the door knows them, else absent).
    ///
    /// The description is the reason's text: "Not judged: this payment is
    /// {size} bytes, and this host reads at most {budget} bytes of a payment:
    /// a bound of this host, not a rule of the chain, and no verdict on the
    /// payment. Present the same payment again after the next block: if its
    /// size is unconfirmed ancestry, it will be smaller. Do not pay a second
    /// time for it." (With the size not known: "this payment is more than {budget} bytes, the most this host
    /// reads of a payment".)
    pub fn size_decline_body(&self) -> Option<serde_json::Value> {
        let UnverifiableReason::SizeNotJudged { size, budget } = self else {
            return None;
        };
        let mut body = serde_json::json!({
            "code": ERR_PAYMENT_SIZE,
            "description": self.to_string(),
            "budget": budget,
        });
        if let Some(size) = size {
            body["size"] = serde_json::json!(size);
        }
        Some(body)
    }
}

/// Builds the 402 Payment Required response headers.
///
/// Returns a list of (header_name, header_value) pairs to include
/// in the 402 response.
pub fn build_402_headers(satoshis: u64, derivation_prefix: &str) -> Vec<(String, String)> {
    vec![
        (payment_headers::VERSION.to_string(), "1.0".to_string()),
        (
            payment_headers::SATOSHIS_REQUIRED.to_string(),
            satoshis.to_string(),
        ),
        (
            payment_headers::DERIVATION_PREFIX.to_string(),
            derivation_prefix.to_string(),
        ),
        (
            payment_headers::TRANSPORTS.to_string(),
            "header".to_string(),
        ),
    ]
}

/// Builds payment success response headers.
///
/// Returns headers to include in the 200 response after successful payment.
pub fn build_success_headers(satoshis_paid: u64, txid: &str) -> Vec<(String, String)> {
    vec![
        (
            payment_headers::SATOSHIS_PAID.to_string(),
            satoshis_paid.to_string(),
        ),
        (payment_headers::TXID.to_string(), txid.to_string()),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine;
    use bsv_rs::primitives::PrivateKey;

    const SERVER: &str = "0000000000000000000000000000000000000000000000000000000000000001";
    const OTHER: &str = "0000000000000000000000000000000000000000000000000000000000000003";

    fn server(hex_key: &str) -> ProtoWallet {
        ProtoWallet::new(Some(PrivateKey::from_hex(hex_key).unwrap()))
    }

    /// 16 random bytes and the first `tag_len` bytes of their HMAC under
    /// `[level, "server hmac"]`, key id the base64 of the random bytes.
    fn prefix_under(wallet: &ProtoWallet, level: SecurityLevel, tag_len: usize) -> String {
        let mut random_bytes = [0u8; 16];
        getrandom::fill(&mut random_bytes).unwrap();
        let hmac_result = wallet
            .create_hmac(CreateHmacArgs {
                data: random_bytes.to_vec(),
                protocol_id: Protocol::new(level, "server hmac"),
                key_id: STANDARD.encode(random_bytes),
                counterparty: None,
                privileged: None,
                privileged_reason: None,
                seek_permission: None,
            })
            .unwrap();
        let mut nonce_bytes = random_bytes.to_vec();
        nonce_bytes.extend_from_slice(&hmac_result.hmac[..tag_len]);
        STANDARD.encode(&nonce_bytes)
    }

    /// A 32-byte prefix built exactly as v0.6.5's `create_derivation_prefix`
    /// built it.
    fn prefix_as_0_6_5_made_it(wallet: &ProtoWallet) -> String {
        let mut random_bytes = [0u8; 16];
        getrandom::fill(&mut random_bytes)
            .map_err(|e| AuthError::SdkError(format!("RNG error: {}", e)))
            .unwrap();

        let hmac_result = wallet
            .create_hmac(CreateHmacArgs {
                data: random_bytes.to_vec(),
                protocol_id: Protocol::new(SecurityLevel::Silent, "server hmac"),
                key_id: STANDARD.encode(random_bytes),
                counterparty: None,
                privileged: None,
                privileged_reason: None,
                seek_permission: None,
            })
            .unwrap();

        let hmac_prefix: Vec<u8> = hmac_result.hmac.into_iter().take(16).collect();

        let mut nonce_bytes = random_bytes.to_vec();
        nonce_bytes.extend_from_slice(&hmac_prefix);
        STANDARD.encode(&nonce_bytes)
    }

    fn with_byte_changed(prefix: &str, index: usize) -> String {
        let mut bytes = STANDARD.decode(prefix).unwrap();
        bytes[index] ^= 0x01;
        STANDARD.encode(bytes)
    }

    #[test]
    fn a_prefix_this_release_issues_is_48_bytes_and_verifies() {
        let wallet = server(SERVER);
        for _ in 0..8 {
            let prefix = create_derivation_prefix(&wallet).unwrap();
            assert_eq!(STANDARD.decode(&prefix).unwrap().len(), 48);
            assert!(verify_derivation_prefix(&wallet, &prefix).unwrap());
        }
    }

    /// The reference's shape: 16 random bytes and the whole 32-byte HMAC of
    /// them under `[2, "server hmac"]`.
    #[test]
    fn the_prefix_is_the_random_bytes_and_their_whole_tag_under_level_2_server_hmac() {
        let wallet = server(SERVER);
        let bytes = STANDARD
            .decode(create_derivation_prefix(&wallet).unwrap())
            .unwrap();
        let (random_bytes, tag) = bytes.split_at(16);
        let expected = wallet
            .create_hmac(CreateHmacArgs {
                data: random_bytes.to_vec(),
                protocol_id: Protocol::new(SecurityLevel::Counterparty, "server hmac"),
                key_id: STANDARD.encode(random_bytes),
                counterparty: None,
                privileged: None,
                privileged_reason: None,
                seek_permission: None,
            })
            .unwrap();
        assert_eq!(tag, expected.hmac.as_slice());
    }

    #[test]
    fn a_48_byte_prefix_with_any_byte_changed_is_refused() {
        let wallet = server(SERVER);
        let prefix = create_derivation_prefix(&wallet).unwrap();
        for index in 0..48 {
            let changed = with_byte_changed(&prefix, index);
            assert!(
                !verify_derivation_prefix(&wallet, &changed).unwrap(),
                "byte {index}"
            );
        }
    }

    /// A 48-byte value whose tag is under another security level is refused.
    #[test]
    fn a_48_byte_prefix_under_another_protocol_level_is_refused() {
        let wallet = server(SERVER);
        for level in [SecurityLevel::Silent, SecurityLevel::App] {
            let prefix = prefix_under(&wallet, level, 32);
            assert!(!verify_derivation_prefix(&wallet, &prefix).unwrap());
        }
        let prefix = prefix_under(&wallet, SecurityLevel::Counterparty, 32);
        assert!(verify_derivation_prefix(&wallet, &prefix).unwrap());
    }

    #[test]
    fn a_prefix_issued_under_another_server_key_is_refused_in_either_shape() {
        let wallet = server(SERVER);
        let other = server(OTHER);
        let new = create_derivation_prefix(&other).unwrap();
        assert!(verify_derivation_prefix(&other, &new).unwrap());
        assert!(!verify_derivation_prefix(&wallet, &new).unwrap());
        let old = prefix_as_0_6_5_made_it(&other);
        assert!(verify_derivation_prefix(&other, &old).unwrap());
        assert!(!verify_derivation_prefix(&wallet, &old).unwrap());
    }

    #[test]
    fn a_32_byte_prefix_made_as_0_6_5_made_it_still_verifies() {
        let wallet = server(SERVER);
        for _ in 0..8 {
            let prefix = prefix_as_0_6_5_made_it(&wallet);
            assert_eq!(STANDARD.decode(&prefix).unwrap().len(), 32);
            assert!(verify_derivation_prefix(&wallet, &prefix).unwrap());
        }
    }

    #[test]
    fn a_32_byte_prefix_with_any_byte_changed_is_refused() {
        let wallet = server(SERVER);
        let prefix = prefix_as_0_6_5_made_it(&wallet);
        for index in 0..32 {
            let changed = with_byte_changed(&prefix, index);
            assert!(
                !verify_derivation_prefix(&wallet, &changed).unwrap(),
                "byte {index}"
            );
        }
    }

    /// A 32-byte value whose 16 tag bytes are under the new protocol level is
    /// refused: the 32-byte path reads the shape issued before 0.6.6 only.
    #[test]
    fn a_32_byte_prefix_under_level_2_is_refused() {
        let wallet = server(SERVER);
        let prefix = prefix_under(&wallet, SecurityLevel::Counterparty, 16);
        assert!(!verify_derivation_prefix(&wallet, &prefix).unwrap());
    }

    /// Any length but 48 and 32 is refused as a malformed prefix is: `false`,
    /// and text that is not base64 is `InvalidDerivationPrefix`.
    #[test]
    fn a_prefix_of_any_other_length_is_refused() {
        let wallet = server(SERVER);
        let new = STANDARD
            .decode(create_derivation_prefix(&wallet).unwrap())
            .unwrap();
        let old = STANDARD.decode(prefix_as_0_6_5_made_it(&wallet)).unwrap();
        for len in (0..=96).filter(|len| *len != 32 && *len != 48) {
            // A valid prefix cut short, or carried on with zeros.
            for source in [&new, &old] {
                let mut bytes = source.clone();
                bytes.resize(len, 0);
                let text = STANDARD.encode(&bytes);
                assert!(!verify_derivation_prefix(&wallet, &text).unwrap(), "{len}");
            }
        }
        assert!(matches!(
            verify_derivation_prefix(&wallet, "not base64!"),
            Err(AuthError::InvalidDerivationPrefix)
        ));
    }

    #[test]
    fn test_parse_payment_header() {
        let json =
            r#"{"derivationPrefix":"abc","derivationSuffix":"def","transaction":"base64tx"}"#;
        let payment = parse_payment_header(json).unwrap();
        assert_eq!(payment.derivation_prefix, "abc");
        assert_eq!(payment.derivation_suffix, "def");
        assert_eq!(payment.transaction, "base64tx");
    }

    #[test]
    fn test_parse_payment_header_invalid() {
        let result = parse_payment_header("not json");
        assert!(result.is_err());
        match result.unwrap_err() {
            AuthError::MalformedPayment(_) => {}
            other => panic!("Expected MalformedPayment, got {:?}", other),
        }
    }

    #[test]
    fn test_build_402_headers() {
        let headers = build_402_headers(1000, "test-prefix");
        assert_eq!(headers.len(), 4);
        assert_eq!(headers[0].1, "1.0");
        assert_eq!(headers[1].1, "1000");
        assert_eq!(headers[2].1, "test-prefix");
        assert_eq!(headers[3].1, "header");
    }

    #[test]
    fn the_size_decline_body_names_the_code_the_budget_and_the_size_where_known() {
        let known = UnverifiableReason::SizeNotJudged {
            size: Some(614_401),
            budget: 614_400,
        };
        assert!(known.is_size_decline());
        assert_eq!(
            known.size_decline_body().unwrap(),
            serde_json::json!({
                "code": "ERR_PAYMENT_SIZE",
                "description": "Not judged: this payment is 614401 bytes, and this host reads at most 614400 bytes of a payment: a bound of this host, not a rule of the chain, and no verdict on the payment. Present the same payment again after the next block: if its size is unconfirmed ancestry, it will be smaller. Do not pay a second time for it.",
                "budget": 614_400,
                "size": 614_401,
            })
        );
        let unknown = UnverifiableReason::SizeNotJudged {
            size: None,
            budget: 614_400,
        };
        assert_eq!(
            unknown.size_decline_body().unwrap(),
            serde_json::json!({
                "code": "ERR_PAYMENT_SIZE",
                "description": "Not judged: this payment is more than 614400 bytes, the most this host reads of a payment: a bound of this host, not a rule of the chain, and no verdict on the payment. Present the same payment again after the next block: if its size is unconfirmed ancestry, it will be smaller. Do not pay a second time for it.",
                "budget": 614_400,
            })
        );
        assert!(!unknown.is_server_side());
        assert!(!UnverifiableReason::NoProof.is_size_decline());
        assert_eq!(UnverifiableReason::NoProof.size_decline_body(), None);
        assert_eq!(DEFAULT_PAYMENT_BYTES_LIMIT, 614_400);
    }

    #[test]
    fn test_build_success_headers() {
        let headers = build_success_headers(500, "abc123");
        assert_eq!(headers.len(), 2);
        assert_eq!(headers[0].1, "500");
        assert_eq!(headers[1].1, "abc123");
    }
}
