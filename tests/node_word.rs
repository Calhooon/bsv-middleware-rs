//! The payment check judges a payment's scripts under the node's word of the
//! spend's era, and reads a coin of an unproven creator under every era its
//! height can lie in.
//!
//! The cases, the stack's coin-era rows and the properties are
//! `bsv-middleware-core`'s kit (`conformance::payment`), run here through the
//! two direct doors; the Axum gate runs the same kit in
//! `src/axum_layer/tests.rs`. Nothing of the kit is copied here.

use async_trait::async_trait;
use bsv_middleware_core::conformance::payment::{
    self, Case, Class, Report, Spend, Tx, EVERY_FORM_SEED, MTP,
};
use bsv_middleware_core::node_word;
use bsv_middleware_rs::{
    verify_payment, verify_payment_async, AsyncByteSource, ChainParams, ChainTip,
    HeaderLookupError, HeaderService, PaymentToVerify, PaymentVerdict, SpendRefusal,
    UnverifiableReason,
};

/// A case's header source as this crate's trait: its roots, its tip, its
/// chain.
struct CaseHeaders(Case);

#[async_trait]
impl HeaderService for CaseHeaders {
    async fn merkle_root_at(&self, height: u32) -> Result<String, HeaderLookupError> {
        self.0
            .roots
            .iter()
            .find(|(h, _)| *h == height)
            .map(|(_, root)| root.clone())
            .ok_or_else(|| HeaderLookupError(format!("no header at {height}")))
    }
    async fn mining_tip(&self) -> Result<Option<ChainTip>, HeaderLookupError> {
        Ok(self.0.tip.map(|height| ChainTip::new(height, MTP)))
    }
    fn chain_params(&self) -> ChainParams {
        self.0.chain.clone()
    }
}

/// A source that yields its bytes `at_a_time`.
struct Chunks<'a>(std::slice::Chunks<'a, u8>);

impl AsyncByteSource for Chunks<'_> {
    async fn next_chunk(&mut self) -> std::io::Result<Option<Vec<u8>>> {
        Ok(self.0.next().map(<[u8]>::to_vec))
    }
}

/// The name of a value's variant, from its `Debug`.
fn variant(value: &impl std::fmt::Debug) -> String {
    let debug = format!("{value:?}");
    let end = debug
        .find(|c: char| !c.is_alphanumeric())
        .unwrap_or(debug.len());
    debug[..end].to_string()
}

/// This crate's answer as the kit reads one. `bytes` names the payment: the
/// transaction the Atomic prefix names.
fn class_of(verdict: &PaymentVerdict, bytes: &[u8]) -> Class {
    let not_judged = |cause: &str| Class::NotJudged {
        cause: cause.to_string(),
    };
    let refused = |code: &str| Class::Refused {
        code: code.to_string(),
    };
    let reason = match verdict {
        PaymentVerdict::Verified { .. } => {
            let mut txid = bytes[4..36].to_vec();
            txid.reverse();
            return Class::Taken {
                txid: hex::encode(txid),
            };
        }
        PaymentVerdict::RootMismatch { .. } => return Class::RootMismatch,
        PaymentVerdict::Unverifiable(reason) => reason,
        other => return Class::Other(variant(other)),
    };
    match reason {
        UnverifiableReason::HeaderLookupFailed { .. } => Class::HeaderLookupFailed,
        UnverifiableReason::NotJudged { cause, .. } => not_judged(cause),
        UnverifiableReason::MiningTipNotNamed { .. }
        | UnverifiableReason::MiningContextUnavailable { .. } => not_judged(node_word::NEEDS_TIP),
        UnverifiableReason::SpendRefused { why, .. } => match why {
            SpendRefusal::Resource(_) => not_judged(node_word::MEMORY_BUDGET),
            why if why.is_decline() => not_judged(node_word::OTHER),
            SpendRefusal::NonFinal { .. } => refused(node_word::NOT_FINAL_CODE),
            SpendRefusal::PrematureCoinbase { .. } => refused(node_word::IMMATURE_COINBASE_CODE),
            _ => refused(node_word::SPEND_REFUSED_CODE),
        },
        other => Class::Other(variant(other)),
    }
}

/// A case through `verify_payment`, over a slice.
async fn through_the_read_door(case: Case) -> Class {
    let script = hex::decode(&case.expected_script).unwrap();
    let payment = PaymentToVerify {
        output_index: case.output_index as u32,
        expected_script: &script,
        required_satoshis: case.price,
    };
    let bytes = case.bytes.clone();
    let headers = CaseHeaders(case);
    let verdict = verify_payment(&payment, &bytes[..], Some(&headers))
        .await
        .expect("a slice does not fail");
    class_of(&verdict, &bytes)
}

/// A case through `verify_payment_async`, over a source of small chunks.
async fn through_the_async_door(case: Case) -> Class {
    let script = hex::decode(&case.expected_script).unwrap();
    let payment = PaymentToVerify {
        output_index: case.output_index as u32,
        expected_script: &script,
        required_satoshis: case.price,
    };
    let bytes = case.bytes.clone();
    let headers = CaseHeaders(case);
    let verdict = verify_payment_async(&payment, &mut Chunks(bytes.chunks(61)), Some(&headers))
        .await
        .expect("the source does not fail");
    class_of(&verdict, &bytes)
}

/// One stack of a script may hold 32,000,000 bytes at this crate's doors, the
/// core's default being 1,000,000; the kit holds a door to that default in
/// one case, whose script stores 2^20 bytes in the era its coin's proof
/// gives. Here it runs, and the payment is taken: exactly that case is off.
/// Past 32,000,000 the answer is the kit's
/// (`past_this_crates_memory_budget`).
const UNDER_THIS_CRATES_BUDGET: &str =
    "the same payment, its root carried: its era's memory budget";

/// The kit's payment whose coin runs past a memory budget in its proof's era,
/// past this crate's: 25 doublings, 2^25 bytes.
fn past_this_crates_memory_budget() -> Case {
    let mut lock = vec![0x51, 0x8d];
    for _ in 0..25 {
        lock.extend_from_slice(&[0x76, 0x7e]);
    }
    lock.extend_from_slice(&[0x75, 0x51]);
    payment::build(&[Tx::proven(950_000)], 0, &Spend::plain(&lock))
        .case("past 32,000,000 bytes a stack", Some(960_000))
}

fn assert_holds(door: &str, report: &Report) {
    println!(
        "{door}: {} cases, {} off\n{}",
        report.outcomes.len(),
        report.wrong().len(),
        report.table()
    );
    for (group, count) in [
        ("rule", 8),
        ("lock", 4),
        ("row", 36),
        ("root", 3),
        ("form", 3),
        ("settled", 96),
        ("found", 1),
    ] {
        assert_eq!(report.count(group), count, "{door}: {group}");
    }
    let off = report.wrong();
    assert_eq!(off.len(), 1, "{door}: {off:?}");
    assert_eq!(off[0].name, UNDER_THIS_CRATES_BUDGET);
    assert!(matches!(off[0].got, Class::Taken { .. }), "{door}: {off:?}");
}

#[tokio::test]
async fn the_payment_kit_through_verify_payment() {
    assert_holds("verify_payment", &payment::run(through_the_read_door).await);
}

#[tokio::test]
async fn the_payment_kit_through_verify_payment_async() {
    assert_holds(
        "verify_payment_async",
        &payment::run(through_the_async_door).await,
    );
}

#[tokio::test]
async fn past_this_crates_memory_budget_a_payment_is_not_judged() {
    let not_judged = Class::NotJudged {
        cause: node_word::MEMORY_BUDGET.into(),
    };
    let case = past_this_crates_memory_budget();
    assert_eq!(through_the_read_door(case.clone()).await, not_judged);
    assert_eq!(through_the_async_door(case).await, not_judged);
}

/// The property over every form of bundle the reader admits: a payment is
/// taken only where the key library's verifier takes it, of the transaction
/// the prefix names, every unproven transaction it rests on passing under
/// every era its coins can lie in. Both direct doors, form by form alike.
/// `EVERY_FORM_COUNT` sets how many forms are drawn.
#[tokio::test]
async fn the_property_over_every_form_through_both_direct_doors() {
    let count = std::env::var("EVERY_FORM_COUNT")
        .ok()
        .and_then(|n| n.parse().ok())
        .unwrap_or(4_000);
    let report = payment::every_form(count, EVERY_FORM_SEED, |case: Case| async move {
        let read = through_the_read_door(case.clone()).await;
        let chunked = through_the_async_door(case.clone()).await;
        assert_eq!(read, chunked, "the doors differ on {}", case.name);
        read
    })
    .await;
    println!("{count} forms: {:?}", report.classes);
    for d in report.differ.iter().take(10) {
        println!(
            "form {} (tip {:?}): {}; door {}; library {}; {}",
            d.n, d.tip, d.why, d.door, d.library, d.bytes
        );
    }
    assert!(
        report.differ.is_empty(),
        "{} of {count} forms differ",
        report.differ.len()
    );
}
