//! A payment door reads a BEEF up to one figure of bytes, the host's own
//! (`DEFAULT_PAYMENT_BYTES_LIMIT` unless it names another), and refuses none
//! for its counts: what it refuses under that figure, it refuses for invalid
//! bytes, naming the offset and the kind. Past the figure a payment is not
//! judged. The output check alone reads any length.
//!
//! The numbers 4 MiB, 128 and 32 below are the bounds 0.2.2 carried, kept
//! here as plain numbers: the crate exports none of them.

use async_trait::async_trait;
use bsv_middleware_rs::{
    verify_payment, verify_payment_output_only, verify_payment_with_bytes_limit, HeaderLookupError,
    HeaderService, Kind, PaymentToVerify, PaymentVerdict, Reason, UnverifiableReason,
};
use bsv_rs::primitives::{sha256d, to_var_int};
use bsv_rs::transaction::{Beef, MerklePath, Txid, ATOMIC_BEEF, BEEF_V2};
use std::collections::HashMap;
use std::sync::Mutex;

const SCRIPT: &[u8] = &[0x51];
const PRICE: u64 = 100;
const PAID: PaymentVerdict = PaymentVerdict::Verified { satoshis: PRICE };
const HEIGHT: u32 = 800_000;

/// The bounds of 0.2.2, which no longer decide anything.
const OLD_MAX_BYTES: usize = 4 * 1024 * 1024;
const OLD_MAX_TXS: usize = 128;
const OLD_MAX_BUMPS: usize = 32;

/// The headers of a payment: the root at each height, and the heights asked.
struct Roots {
    roots: HashMap<u32, String>,
    asked: Mutex<Vec<u32>>,
}

impl Roots {
    fn of(roots: &[(u32, String)]) -> Self {
        Self {
            roots: roots.iter().cloned().collect(),
            asked: Mutex::new(Vec::new()),
        }
    }

    fn asked(&self) -> Vec<u32> {
        self.asked.lock().unwrap().clone()
    }
}

#[async_trait]
impl HeaderService for Roots {
    async fn merkle_root_at(&self, height: u32) -> Result<String, HeaderLookupError> {
        self.asked.lock().unwrap().push(height);
        self.roots
            .get(&height)
            .cloned()
            .ok_or_else(|| HeaderLookupError(format!("no header at {height}")))
    }
}

const PAYMENT: PaymentToVerify<'static> = PaymentToVerify {
    output_index: 0,
    expected_script: SCRIPT,
    required_satoshis: PRICE,
};

/// The output check alone. A slice is a source that does not fail.
fn check(transaction: &[u8]) -> PaymentVerdict {
    verify_payment_output_only(&PAYMENT, transaction).expect("a slice does not fail")
}

/// The full check against `headers`.
async fn full(transaction: &[u8], headers: Option<&Roots>) -> PaymentVerdict {
    verify_payment(
        &PAYMENT,
        transaction,
        headers.map(|h| h as &dyn HeaderService),
    )
    .await
    .expect("a slice does not fail")
}

/// The full check by a host that reads a payment to `figure` bytes.
async fn full_to(figure: usize, transaction: &[u8], headers: &Roots) -> PaymentVerdict {
    verify_payment_with_bytes_limit(&PAYMENT, transaction, Some(headers), figure)
        .await
        .expect("a slice does not fail")
}

/// A refusal of the bytes: the offset and the kind.
fn invalid(offset: u64, reason: Reason) -> PaymentVerdict {
    PaymentVerdict::Unverifiable(UnverifiableReason::InvalidBeef {
        offset,
        kind: reason.kind(),
        reason,
    })
}

/// The text of a refusal; panics on any other word.
fn refusal(verdict: PaymentVerdict, what: &str) -> String {
    match verdict {
        PaymentVerdict::Unverifiable(reason) => reason.to_string(),
        other => panic!("{what}: expected Unverifiable, got {other:?}"),
    }
}

/// A raw transaction with one input per source, each spending output 0 with
/// an empty unlock, paying `PRICE` to `OP_TRUE` at output 0 and, when
/// `padding` is not 0, a second output of no satoshis whose script is
/// `OP_FALSE OP_RETURN` and one push of `padding` bytes. Never signed, never
/// broadcast.
fn raw_tx(sources: &[[u8; 32]], nonce: u32, padding: usize) -> Vec<u8> {
    let mut v = 1u32.to_le_bytes().to_vec();
    v.extend(to_var_int(sources.len() as u64));
    for source in sources {
        v.extend_from_slice(source);
        v.extend_from_slice(&0u32.to_le_bytes());
        v.push(0);
        v.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    }
    v.push(if padding == 0 { 1 } else { 2 });
    v.extend_from_slice(&PRICE.to_le_bytes());
    v.extend(to_var_int(SCRIPT.len() as u64));
    v.extend_from_slice(SCRIPT);
    if padding != 0 {
        v.extend_from_slice(&0u64.to_le_bytes());
        v.extend(to_var_int(padding as u64 + 7));
        v.extend_from_slice(&[0x00, 0x6a, 0x4e]);
        v.extend_from_slice(&(padding as u32).to_le_bytes());
        v.resize(v.len() + padding, 0xAB);
    }
    v.extend_from_slice(&nonce.to_le_bytes());
    v
}

/// The txid of a raw transaction, in wire order.
fn txid(raw: &[u8]) -> [u8; 32] {
    sha256d(raw)
}

/// A txid as the SDK names it (the bytes reversed, in hex).
fn display(txid: &[u8; 32]) -> String {
    let mut bytes = *txid;
    bytes.reverse();
    hex::encode(bytes)
}

/// The P0-5 shape: a funding transaction proven by a one-leaf BUMP at
/// `HEIGHT` and `count - 1` unproven transactions, each spending the one
/// before. The last carries `padding` bytes nothing spends. Returns the
/// Atomic BEEF and its one root.
fn chain_atomic(count: usize, padding: usize) -> (Vec<u8>, Vec<(u32, String)>) {
    let funding = raw_tx(&[[0xAA; 32]], 0, 0);
    let mut subject = txid(&funding);
    let root = display(&subject);
    let mut beef = Beef::new();
    let bump = beef.merge_bump(MerklePath::from_coinbase_txid(
        Txid::from_hex(&root).unwrap(),
        HEIGHT,
    ));
    beef.merge_raw_tx(funding, Some(bump)).unwrap();
    for nonce in 1..count {
        let last = nonce + 1 == count;
        let raw = raw_tx(&[subject], nonce as u32, if last { padding } else { 0 });
        subject = txid(&raw);
        beef.merge_raw_tx(raw, None).unwrap();
    }
    assert_eq!(beef.txs().len(), count);
    let bytes = beef
        .to_binary_atomic(Txid::from_hex(&display(&subject)).unwrap())
        .expect("Atomic BEEF");
    (bytes, vec![(HEIGHT, root)])
}

/// The txid of an outside transaction of its own for each `number`: what the
/// funding transaction of that number spends output 0 of.
fn outside(number: u32) -> [u8; 32] {
    let mut source = [0xAA; 32];
    source[..4].copy_from_slice(&number.to_le_bytes());
    source
}

/// A subject funded by `bump_count` transactions, each spending an outside
/// coin of its own and proven by its own one-leaf BUMP at its own height.
/// Returns the Atomic BEEF and its roots.
fn funded_atomic(bump_count: usize) -> (Vec<u8>, Vec<(u32, String)>) {
    let mut beef = Beef::new();
    let mut sources = Vec::new();
    let mut roots = Vec::new();
    for nonce in 0..bump_count {
        let funding = raw_tx(&[outside(nonce as u32)], nonce as u32, 0);
        let id = txid(&funding);
        let height = HEIGHT + nonce as u32;
        let bump = beef.merge_bump(MerklePath::from_coinbase_txid(
            Txid::from_hex(&display(&id)).unwrap(),
            height,
        ));
        beef.merge_raw_tx(funding, Some(bump)).unwrap();
        sources.push(id);
        roots.push((height, display(&id)));
    }
    let subject = raw_tx(&sources, 0, 0);
    let id = Txid::from_hex(&display(&txid(&subject))).unwrap();
    beef.merge_raw_tx(subject, None).unwrap();
    assert_eq!(beef.bumps().len(), bump_count);
    assert_eq!(beef.txs().len(), bump_count + 1);
    (beef.to_binary_atomic(id).expect("Atomic BEEF"), roots)
}

/// The heights of `roots`, lowest first: the order the door asks in.
fn heights(roots: &[(u32, String)]) -> Vec<u32> {
    let mut heights: Vec<u32> = roots.iter().map(|(h, _)| *h).collect();
    heights.sort_unstable();
    heights
}

// ---- a payment's length is the host's figure, and nothing else ----

#[tokio::test]
async fn a_valid_payment_over_the_old_byte_bound_is_verified() {
    let (bytes, roots) = chain_atomic(2, OLD_MAX_BYTES);
    assert!(bytes.len() > OLD_MAX_BYTES + 1);
    assert_eq!(check(&bytes), PAID);
    let headers = Roots::of(&roots);
    // Not judged at the figure of a host that names none.
    assert!(matches!(
        full(&bytes, Some(&headers)).await,
        PaymentVerdict::Unverifiable(UnverifiableReason::SizeNotJudged { .. })
    ));
    assert!(headers.asked().is_empty());
    assert_eq!(full_to(bytes.len(), &bytes, &headers).await, PAID);
    assert_eq!(headers.asked(), vec![HEIGHT]);
}

#[test]
fn a_raw_transaction_over_the_old_byte_bound_passes_the_output_check() {
    let raw = raw_tx(&[[0xAA; 32]], 0, OLD_MAX_BYTES);
    assert!(raw.len() > OLD_MAX_BYTES + 1);
    assert_eq!(check(&raw), PAID);
}

#[tokio::test]
async fn garbage_over_the_old_byte_bound_is_refused_for_its_bytes_not_its_length() {
    // The Atomic prefix, then an inner version word of zero, then zeros.
    let mut bytes = vec![0; OLD_MAX_BYTES + 1];
    bytes[..4].copy_from_slice(&[1, 1, 1, 1]);
    let headers = Roots::of(&[]);
    assert_eq!(check(&bytes), invalid(36, Reason::BadVersion { word: 0 }));
    for text in [
        refusal(check(&bytes), "a zero version word"),
        refusal(
            full_to(bytes.len(), &bytes, &headers).await,
            "a zero version word",
        ),
    ] {
        assert!(text.contains("offset 36"), "names the offset: {text}");
        assert!(text.contains("BadVersion"), "names the kind: {text}");
        assert!(!text.contains("max_bytes"), "names no bound: {text}");
        assert!(!text.contains("4194305"), "names no length: {text}");
    }
    assert!(headers.asked().is_empty());
}

// ---- nor for its counts ----

#[tokio::test]
async fn the_old_transaction_bound_and_one_over_are_both_verified() {
    for count in [OLD_MAX_TXS, OLD_MAX_TXS + 1, 1_000] {
        let (bytes, roots) = chain_atomic(count, 0);
        assert_eq!(check(&bytes), PAID, "{count} transactions");
        let headers = Roots::of(&roots);
        assert_eq!(
            full(&bytes, Some(&headers)).await,
            PAID,
            "{count} transactions"
        );
        assert_eq!(headers.asked(), vec![HEIGHT]);
    }
}

#[tokio::test]
async fn the_old_bump_bound_and_one_over_are_both_verified() {
    for count in [OLD_MAX_BUMPS, OLD_MAX_BUMPS + 1, 200] {
        let (bytes, roots) = funded_atomic(count);
        assert_eq!(check(&bytes), PAID, "{count} BUMPs");
        let headers = Roots::of(&roots);
        assert_eq!(full(&bytes, Some(&headers)).await, PAID, "{count} BUMPs");
        // Every root is asked once, lowest height first.
        assert_eq!(headers.asked(), heights(&roots));
    }
}

// ---- a refusal is for invalid bytes, and names them ----

#[tokio::test]
async fn a_tree_height_of_65_is_refused_at_its_offset_with_its_kind() {
    let (mut bytes, roots) = funded_atomic(OLD_MAX_BUMPS + 1);
    // 36 bytes of Atomic prefix, the version word, the BUMP count, the block
    // height as a five-byte varint: the tree-height byte of BUMP 0 is at 46.
    assert_eq!(bytes[41], 0xFE);
    assert_eq!(bytes[46], 1);
    bytes[46] = 65;
    let headers = Roots::of(&roots);
    let refused = invalid(46, Reason::TreeHeightOver64 { height: 65 });
    assert_eq!(check(&bytes), refused);
    assert_eq!(full(&bytes, Some(&headers)).await, refused);
    for text in [
        refusal(check(&bytes), "tree height 65"),
        refusal(full(&bytes, Some(&headers)).await, "tree height 65"),
    ] {
        assert!(text.contains("offset 46"), "names the offset: {text}");
        assert!(text.contains("TreeHeightOver64"), "names the kind: {text}");
    }
    assert!(headers.asked().is_empty(), "no header for invalid bytes");
}

#[tokio::test]
async fn a_payment_cut_short_is_refused_at_the_field_that_ran_out() {
    let (mut bytes, roots) = chain_atomic(OLD_MAX_TXS + 1, 0);
    // The last transaction ends: satoshis (8), script length (1), script (1),
    // lock time (4). Ten bytes off leaves four of the eight satoshi bytes.
    let field = bytes.len() - 14;
    bytes.truncate(bytes.len() - 10);
    let headers = Roots::of(&roots);
    let refused = invalid(field as u64, Reason::Truncated { needed: 8 });
    assert_eq!(check(&bytes), refused);
    assert_eq!(full(&bytes, Some(&headers)).await, refused);
    for text in [
        refusal(check(&bytes), "cut short"),
        refusal(full(&bytes, Some(&headers)).await, "cut short"),
    ] {
        assert!(
            text.contains(&format!("offset {field}")),
            "names the offset {field}: {text}"
        );
        assert!(text.contains("Truncated"), "names the kind: {text}");
    }
    assert!(headers.asked().is_empty(), "no header for invalid bytes");
}

#[tokio::test]
async fn a_claimed_count_is_refused_for_the_bytes_it_does_not_have() {
    // An Atomic BEEF V2 claiming 4,294,967,295 BUMPs and carrying none.
    let mut bytes = vec![1; 36];
    bytes.extend_from_slice(&0xEFBE_0002u32.to_le_bytes());
    bytes.extend_from_slice(&[0xFE, 0xFF, 0xFF, 0xFF, 0xFF]);
    let headers = Roots::of(&[]);
    assert_eq!(check(&bytes), invalid(45, Reason::BadVarint));
    assert_eq!(
        full(&bytes, Some(&headers)).await,
        invalid(45, Reason::BadVarint)
    );
    for text in [
        refusal(check(&bytes), "a claimed count"),
        refusal(full(&bytes, Some(&headers)).await, "a claimed count"),
    ] {
        assert!(text.contains("offset 45"), "names the offset: {text}");
        assert!(text.contains("BadVarint"), "names the kind: {text}");
        assert!(!text.contains("4294967295"), "names no count: {text}");
    }
}

// ---- what does not move ----

#[tokio::test]
async fn no_header_service_is_answered_before_the_payment_is_read() {
    let (bytes, _) = chain_atomic(OLD_MAX_TXS + 1, 0);
    assert_eq!(full(&bytes, None).await, PaymentVerdict::NoHeaderService);
    assert_eq!(
        full(b"garbage", None).await,
        PaymentVerdict::NoHeaderService
    );
}

#[tokio::test]
async fn a_root_the_headers_do_not_carry_is_a_mismatch_at_any_size() {
    let (bytes, _) = chain_atomic(OLD_MAX_TXS + 1, 0);
    let headers = Roots::of(&[(HEIGHT, "00".repeat(32))]);
    assert!(matches!(
        full(&bytes, Some(&headers)).await,
        PaymentVerdict::RootMismatch { height: HEIGHT, .. }
    ));
}

#[tokio::test]
async fn the_output_check_reads_the_declared_atomic_subject() {
    let (honest, roots) = chain_atomic(3, 0);
    let mut beef = Beef::from_binary(&honest).expect("honest BEEF");
    let subject = beef.atomic_txid.expect("Atomic subject");
    // A retained descendant that underpays, framed by hand after the
    // declared subject: bsv-rs 0.8.1's `to_binary_atomic` writes the
    // subject's closure and would drop it. The Atomic prefix, then the V2
    // BEEF of every entry, the descendant last as a raw transaction.
    let mut wire = subject.to_display_bytes();
    wire.reverse();
    let mut descendant = raw_tx(&[wire], 99, 0);
    let satoshis = descendant.len() - 14;
    descendant[satoshis..satoshis + 8].copy_from_slice(&(PRICE - 1).to_le_bytes());
    beef.merge_raw_tx(descendant.clone(), None).unwrap();
    let mut bytes = ATOMIC_BEEF.to_le_bytes().to_vec();
    bytes.extend_from_slice(&wire);
    bytes.extend(beef.to_binary().unwrap());
    assert_eq!(bytes[36..40], BEEF_V2.to_le_bytes());
    let mut tail = vec![0x00];
    tail.extend_from_slice(&descendant);
    assert!(bytes.ends_with(&tail), "the descendant is the last entry");
    let at = (bytes.len() - descendant.len()) as u64;
    assert_eq!(check(&bytes), PAID);
    // The full check holds an Atomic BEEF to BRC-95's rule on the subject's
    // graph (the owner's rulings of 2026-10-22, bsv-stack-lean
    // `docs/RULINGS-2026-10-12.md`): every entry is reachable from the
    // subject through the inputs of raw entries. The descendant is not, and
    // is refused at its offset. 0.2.2 read past it. The headers carry the
    // BUMP's root: the refusal is the subject rule's, not the root's.
    let headers = Roots::of(&roots);
    assert_eq!(
        full(&bytes, Some(&headers)).await,
        invalid(
            at,
            Reason::UnrelatedTransaction {
                txid: txid(&descendant)
            }
        )
    );
    assert!(headers.asked().is_empty());
}

#[test]
fn an_atomic_subject_the_beef_does_not_carry_is_refused() {
    let (mut bytes, _) = chain_atomic(2, 0);
    bytes[4..36].fill(0);
    let refused = invalid(4, Reason::SubjectMissing { subject: [0; 32] });
    assert_eq!(check(&bytes), refused);
    assert_eq!(
        Kind::SubjectMissing,
        Reason::SubjectMissing { subject: [0; 32] }.kind()
    );
}

/// The crate's sources name none of these bounds on a payment's bytes or
/// counts; the one figure they name is the door's, `DEFAULT_PAYMENT_BYTES_LIMIT`.
#[test]
fn the_crate_names_no_payment_bound() {
    let sources = [
        ("src/lib.rs", include_str!("../src/lib.rs")),
        ("src/payment.rs", include_str!("../src/payment.rs")),
        (
            "src/payment_core.rs",
            include_str!("../src/payment_core.rs"),
        ),
        ("src/axum_layer.rs", include_str!("../src/axum_layer.rs")),
    ];
    for (path, source) in sources {
        for gone in [
            "MAX_PAYMENT_BYTES",
            "MAX_PAYMENT_BEEF_TXS",
            "MAX_PAYMENT_BEEF_BUMPS",
            "PAYMENT_BEEF_LIMITS",
            "BeefLimits",
            "PaymentTooLarge",
            "BeefTransactionsExceeded",
            "BeefBumpsExceeded",
        ] {
            assert!(!source.contains(gone), "{path} still names {gone}");
        }
    }
}
