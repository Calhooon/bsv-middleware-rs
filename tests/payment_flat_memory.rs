//! The memory of the payment doors, on the P0-5 deep chain (a proven funding
//! transaction and unproven links, each spending the one before) from a source
//! that writes itself link by link, so the heap holds no BEEF but the door's:
//!
//! - the output check alone holds one chunk and one element: the same peak at
//!   every depth, to 100,000 links;
//! - the full check holds a payment whole while it is judged: a bounded number
//!   of bytes for each byte of the payment, the same at every depth;
//! - a payment past the figure a door reads costs what the figure costs, not
//!   what the payment is long.
//!
//! One test, so the profiles do not overlap.

mod support {
    pub mod beef_chain;
}

use async_trait::async_trait;
use bsv_middleware_rs::{
    verify_payment, verify_payment_output_only, HeaderLookupError, HeaderService, PaymentToVerify,
    PaymentVerdict, UnverifiableReason, DEFAULT_PAYMENT_BYTES_LIMIT,
};
use support::beef_chain::{funding_root, ChainSource, HEIGHT, OP_TRUE, SATS};

#[global_allocator]
static ALLOC: dhat::Alloc = dhat::Alloc;

/// The full check's peak heap for each byte of a payment of 62-byte links, the
/// smallest a chain can have. A heap regression witness, never a limit on a
/// payment.
const MAX_HEAP_PER_BYTE: u64 = 48;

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
fn the_doors_memory_is_bounded_by_an_element_or_by_the_payment_held() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let mut root = funding_root();
    root.reverse();
    let headers = OneHeader(hex::encode(root));
    let paid = PaymentVerdict::Verified { satoshis: SATS };

    println!("\n=== the output check, the P0-5 deep chain ===");
    let mut peaks = Vec::new();
    for links in [1_000usize, 10_000, 100_000] {
        let (heap, verdict) =
            peak(|| verify_payment_output_only(&PAYMENT, ChainSource::new(links + 1)).unwrap());
        assert_eq!(verdict, paid, "{links} links, the output check");
        println!("  {links} unproven links: {heap} B");
        assert!(heap < 64 * 1024, "more than a chunk and an element");
        peaks.push(heap);
    }
    // The rule: the peak does not grow with the depth. Equality was too strict
    // for an allocator's first-touch cost (a hosted runner measured 900 bytes
    // more at the first depth than at the deeper ones, bsv-middleware-rs #8);
    // a 4 KiB band around the first measurement states the rule and no more.
    assert!(
        peaks.iter().all(|heap| heap.abs_diff(peaks[0]) <= 4096),
        "the output check's peak moved with the depth: {peaks:?}"
    );

    println!("=== the full check, the same chain, held whole ===");
    for links in [1_000usize, 3_000, 9_000] {
        let mut chain = ChainSource::new(links + 1).atomic();
        let (heap, verdict) = peak(|| {
            runtime
                .block_on(verify_payment(&PAYMENT, &mut chain, Some(&headers)))
                .unwrap()
        });
        assert_eq!(verdict, paid, "{links} links, the full check");
        println!(
            "  {links} unproven links, {} bytes: {heap} B ({:.1} B a byte)",
            chain.total,
            heap as f64 / chain.total as f64
        );
        assert!(
            heap < MAX_HEAP_PER_BYTE * chain.total + 64 * 1024,
            "{links} links: {heap} B over {} bytes",
            chain.total
        );
    }

    // 6.2 MB at the default figure: read to the figure and a chunk, then not
    // judged.
    let mut chain = ChainSource::new(100_001).atomic();
    let (heap, verdict) = peak(|| {
        runtime
            .block_on(verify_payment(&PAYMENT, &mut chain, Some(&headers)))
            .unwrap()
    });
    assert!(
        matches!(
            verdict,
            PaymentVerdict::Unverifiable(UnverifiableReason::SizeNotJudged { .. })
        ),
        "{verdict:?}"
    );
    println!("  past the figure: {} bytes read, {heap} B", chain.total);
    assert!(chain.total <= DEFAULT_PAYMENT_BYTES_LIMIT as u64 + 64 * 1024);
    assert!(heap < 3 * DEFAULT_PAYMENT_BYTES_LIMIT as u64);
}
