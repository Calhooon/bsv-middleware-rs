//! The P0-5 deep chain as a byte source that writes itself link by link, so a
//! reading of it holds no BEEF: `tx[0]` carries a BUMP and every `tx[i]`
//! spends `tx[i-1]:0` unproven, `OP_TRUE` locks spent by empty unlocks.
//!
//! Copied from `bsv-rs@b69b984 tests/support/beef_chain.rs` (v0.4.0, the
//! NL-3 lane's builder; bsv-stack-lean #57), less the resumption helper.
//! Its varint is bsv-rs's `to_var_int` (0.5.0; the copy's own was deleted).
#![allow(dead_code)]

use std::io::Read;

use bsv_rs::primitives::{sha256d, to_var_int};

pub type Hash32 = [u8; 32];

pub const SATS: u64 = 1_000;
pub const HEIGHT: u64 = 800_000;
pub const OP_TRUE: u8 = 0x51;

/// A transaction spending `prev:0` with an empty unlock, paying `outputs`
/// `OP_TRUE` outputs of `SATS` each (the P0-5 `spend`).
pub fn spend(prev: &Hash32, outputs: usize) -> Vec<u8> {
    let mut v = 1u32.to_le_bytes().to_vec();
    v.push(1);
    v.extend_from_slice(prev);
    v.extend_from_slice(&0u32.to_le_bytes());
    v.push(0);
    v.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    v.extend(to_var_int(outputs as u64));
    for _ in 0..outputs {
        v.extend_from_slice(&SATS.to_le_bytes());
        v.push(1);
        v.push(OP_TRUE);
    }
    v.extend_from_slice(&0u32.to_le_bytes());
    v
}

/// The OP_TRUE locking script with disposable data, for the body-flatness check.
pub fn padded_lock(padding: usize) -> Vec<u8> {
    assert!(padding <= u16::MAX as usize);
    let mut script = vec![0x4d];
    script.extend_from_slice(&(padding as u16).to_le_bytes());
    script.resize(script.len() + padding, 0);
    script.extend_from_slice(&[0x75, OP_TRUE]);
    script
}

/// The proven funding transaction of the P0-5 chain.
pub fn funding() -> Vec<u8> {
    spend(&[0xAA; 32], 2)
}

/// The funding transaction's txid: the root its one-leaf BUMP computes.
pub fn funding_root() -> Hash32 {
    sha256d(&funding())
}

/// The chain of `n` transactions as a BEEF V2, written as it is read; under
/// an Atomic prefix naming its last link where [`ChainSource::atomic`] wraps
/// it.
pub struct ChainSource {
    n: usize,
    output_padding: usize,
    /// The transactions written so far.
    written: usize,
    prev: Hash32,
    /// The txid of the chain's last link, once it is written.
    payment: Hash32,
    piece: Vec<u8>,
    at: usize,
    /// The bytes handed out.
    pub total: u64,
    /// The last link is written before the one it spends.
    last_two_swapped: bool,
}

impl ChainSource {
    pub fn new(n: usize) -> Self {
        Self::with_output_padding(n, 0)
    }

    /// Pad each unproven locking script with a push and OP_DROP before OP_TRUE.
    /// The source still holds one transaction; the script result stays true.
    pub fn with_output_padding(n: usize, output_padding: usize) -> Self {
        assert!(output_padding <= u16::MAX as usize);
        assert!(n >= 1);
        // The version word, one BUMP (the coinbase shape: one level, the one
        // leaf at offset 0 flagged as a txid), the transaction count.
        let mut piece = 0xEFBE_0002u32.to_le_bytes().to_vec();
        piece.push(1);
        piece.extend(to_var_int(HEIGHT));
        piece.extend_from_slice(&[1, 1, 0, 2]);
        piece.extend_from_slice(&funding_root());
        piece.extend(to_var_int(n as u64));
        Self {
            n,
            output_padding,
            written: 0,
            prev: [0u8; 32],
            payment: [0u8; 32],
            piece,
            at: 0,
            total: 0,
            last_two_swapped: false,
        }
    }

    /// This chain under an Atomic prefix naming its last link: the chain is
    /// walked once to learn that link's txid, then written from its start.
    pub fn atomic(self) -> Self {
        let mut walk = Self {
            piece: Vec::new(),
            ..self
        };
        while walk.next_piece() {}
        let mut chain = Self::with_output_padding(self.n, self.output_padding);
        chain.last_two_swapped = self.last_two_swapped;
        let mut piece = vec![1, 1, 1, 1];
        piece.extend_from_slice(&walk.payment);
        piece.extend_from_slice(&chain.piece);
        chain.piece = piece;
        chain
    }

    /// The same chain with its last link written before the link it spends.
    pub fn with_last_two_swapped(n: usize) -> Self {
        assert!(n >= 3);
        Self {
            last_two_swapped: true,
            ..Self::new(n)
        }
    }

    fn next_piece(&mut self) -> bool {
        if self.written == self.n {
            return false;
        }
        self.piece.clear();
        self.at = 0;
        let raw = if self.written == 0 {
            // The funding transaction, format 1 with BUMP index 0.
            self.piece.extend_from_slice(&[1, 0]);
            funding()
        } else if self.last_two_swapped && self.written == self.n - 2 {
            // The last link first, then the link it spends.
            let spent = spend(&self.prev, 1);
            let last = spend(&sha256d(&spent), 1);
            self.piece.push(0);
            self.piece.extend_from_slice(&last);
            self.piece.push(0);
            self.piece.extend_from_slice(&spent);
            self.prev = sha256d(&spent);
            self.payment = sha256d(&last);
            self.written += 2;
            return true;
        } else {
            self.piece.push(0);
            let mut raw = spend(&self.prev, 1);
            if self.output_padding != 0 {
                // Replace the one-byte output script at byte 56. The
                // unlocking script stays empty (push-only); each parent
                // locking script drops its padding before yielding true.
                let script = padded_lock(self.output_padding);
                let mut padded = raw[..55].to_vec();
                padded.extend(to_var_int(script.len() as u64));
                padded.extend_from_slice(&script);
                padded.extend_from_slice(&raw[57..]);
                raw = padded;
            }
            raw
        };
        self.prev = sha256d(&raw);
        self.payment = self.prev;
        self.piece.extend_from_slice(&raw);
        self.written += 1;
        true
    }
}

impl Read for ChainSource {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let mut n = 0;
        while n < buf.len() {
            if self.at == self.piece.len() && !self.next_piece() {
                break;
            }
            let take = (buf.len() - n).min(self.piece.len() - self.at);
            buf[n..n + take].copy_from_slice(&self.piece[self.at..self.at + take]);
            self.at += take;
            n += take;
        }
        self.total += n as u64;
        Ok(n)
    }
}
