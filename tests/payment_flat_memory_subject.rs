//! With no Atomic prefix the door asks the reader whether an unproven entry
//! spends the transaction written last, and keeps nothing of its own to
//! learn it: at 100,000 unproven links the door's peak is the same whether
//! the chain is written in order (the transaction written last is the
//! payment) or its last link is written before the link it spends (the
//! door's own refusal, `SubjectNotLast`).
//!
//! One test, so the profiles do not overlap.

mod support {
    pub mod beef_chain;
}

use std::sync::Mutex;

use async_trait::async_trait;
use bsv_middleware_rs::{
    verify_payment, HeaderLookupError, HeaderService, PaymentToVerify, PaymentVerdict,
    UnverifiableReason,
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
struct OneHeader {
    root: String,
    asked: Mutex<Vec<u32>>,
}

#[async_trait]
impl HeaderService for OneHeader {
    async fn merkle_root_at(&self, height: u32) -> Result<String, HeaderLookupError> {
        self.asked.lock().unwrap().push(height);
        if u64::from(height) == HEIGHT {
            Ok(self.root.clone())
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
fn the_door_asks_whether_the_last_transaction_is_spent_with_flat_memory() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let mut root = funding_root();
    root.reverse();
    let headers = OneHeader {
        root: hex::encode(root),
        asked: Mutex::new(Vec::new()),
    };
    let links = 100_000usize;
    let n = links + 1;

    let (in_order, verdict) = peak(|| {
        runtime
            .block_on(verify_payment(
                &PAYMENT,
                ChainSource::new(n),
                Some(&headers),
            ))
            .unwrap()
    });
    assert_eq!(verdict, PaymentVerdict::Verified { satoshis: SATS });

    let (swapped, verdict) = peak(|| {
        runtime
            .block_on(verify_payment(
                &PAYMENT,
                ChainSource::with_last_two_swapped(n),
                Some(&headers),
            ))
            .unwrap()
    });
    assert!(
        matches!(
            verdict,
            PaymentVerdict::Unverifiable(UnverifiableReason::SubjectNotLast { .. })
        ),
        "{verdict:?}"
    );
    // The refusal asks no header: one ask, the chain written in order.
    assert_eq!(*headers.asked.lock().unwrap(), vec![HEIGHT as u32]);

    println!(
        "\n  {links} unproven links: the door {in_order} B written in order (Verified); \
         {swapped} B with the last link written first (SubjectNotLast); delta {} B",
        swapped as i64 - in_order as i64
    );
    // One transaction held for its parent, and nothing that grows with the
    // depth: a constant, as the door's own band over the SDK's reading.
    assert!(
        swapped.abs_diff(in_order) < 16 * 1024,
        "{swapped} B against {in_order} B"
    );
}
