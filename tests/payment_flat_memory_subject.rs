//! The payment an Atomic prefix names may be written anywhere in the BEEF, and
//! the door's memory does not turn on where: 2,000 unproven links written in
//! order, and with the last link written before the link it spends, are the
//! same payment, judged alike at the same peak.
//!
//! One test, so the profiles do not overlap.

mod support {
    pub mod beef_chain;
}

use async_trait::async_trait;
use bsv_middleware_rs::{
    verify_payment, HeaderLookupError, HeaderService, PaymentToVerify, PaymentVerdict,
};
use support::beef_chain::{funding_root, ChainSource, HEIGHT, OP_TRUE, SATS};

#[global_allocator]
static ALLOC: dhat::Alloc = dhat::Alloc;

const PAYMENT: PaymentToVerify<'static> = PaymentToVerify {
    output_index: 0,
    expected_script: &[OP_TRUE],
    required_satoshis: SATS,
};

/// The one header the chain needs.
struct OneHeader(String);

#[async_trait]
impl HeaderService for OneHeader {
    async fn merkle_root_at(&self, height: u32) -> Result<String, HeaderLookupError> {
        if u64::from(height) == HEIGHT {
            Ok(self.0.clone())
        } else {
            Err(HeaderLookupError(format!("no header at {height}")))
        }
    }
}

/// The peak heap of `f`, in bytes, counted from an empty profile.
fn peak<T>(f: impl FnOnce() -> T) -> (u64, T) {
    let _profiler = dhat::Profiler::builder().testing().build();
    let value = f();
    (dhat::HeapStats::get().max_bytes as u64, value)
}

#[test]
fn the_named_payment_is_judged_at_the_same_peak_wherever_it_is_written() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let mut root = funding_root();
    root.reverse();
    let headers = OneHeader(hex::encode(root));
    let n = 2_001;
    let mut judge = |chain: ChainSource| {
        let chain = chain.atomic();
        let (heap, verdict) = peak(|| {
            runtime
                .block_on(verify_payment(&PAYMENT, chain, Some(&headers)))
                .unwrap()
        });
        assert_eq!(verdict, PaymentVerdict::Verified { satoshis: SATS });
        heap
    };
    let in_order = judge(ChainSource::new(n));
    let swapped = judge(ChainSource::with_last_two_swapped(n));
    println!("\n  2,000 unproven links: {in_order} B in order; {swapped} B the last link first");
    // One transaction held for its parent: a constant.
    assert!(
        swapped.abs_diff(in_order) < 16 * 1024,
        "{swapped} B against {in_order} B"
    );
}
