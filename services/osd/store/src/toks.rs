// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
// SPDX-FileContributor: Igor Fedotov, croit GmbH
// SPDX-FileContributor: Mahamudur Rahaman Sajib, croit GmbH
//! Wake tokens (adr 0043 am. 9): small fixed-size sets of u64 tokens naming what a blocked probe waits for (a tree page
//! miss, an in-flight prefetch run, a parked collection fence) and what a store wake resolved. No allocation; overflow is
//! flagged and means "unknown" (the consumer falls back to waking everything).

use denc::types::CollT;

/// Bounded token set; `push` past `N` entries only sets the overflow flag.
#[derive(Clone, Copy, Debug)]
pub struct Toks<const N: usize> {
    n: u8,
    ovf: bool,
    t: [u64; N],
}

impl<const N: usize> Default for Toks<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> Toks<N> {
    pub const fn new() -> Self {
        Toks {
            n: 0,
            ovf: false,
            t: [0; N],
        }
    }
    pub fn push(&mut self, t: u64) {
        let n = self.n as usize;
        if self.t[..n].contains(&t) {
            return;
        }
        if n < N {
            self.t[n] = t;
            self.n += 1;
        } else {
            self.ovf = true;
        }
    }
    /// Mark the set incomplete (the consumer must treat it as unknown).
    pub fn set_overflow(&mut self) {
        self.ovf = true;
    }
    pub fn as_slice(&self) -> &[u64] {
        &self.t[..self.n as usize]
    }
    /// More tokens were pushed than fit: the set is incomplete.
    pub fn overflowed(&self) -> bool {
        self.ovf
    }
    pub fn is_empty(&self) -> bool {
        self.n == 0 && !self.ovf
    }
    pub fn clear(&mut self) {
        self.n = 0;
        self.ovf = false;
    }
    pub fn merge<const M: usize>(&mut self, o: &Toks<M>) {
        for &t in o.as_slice() {
            self.push(t);
        }
        self.ovf |= o.ovf;
    }
}

const KIND_PAGE: u64 = 1 << 62;
const KIND_PF: u64 = 2 << 62;
const KIND_SLICE: u64 = 3 << 62;
const ID_MASK: u64 = (1 << 48) - 1;
// The two kind bits are taken (and kind 0 belongs to the EC tokens, `peering::wake`); the 6 bits between the shard
// field and the kind field carry no token id, so a fence tags itself there instead of on a kind.
const KIND_FENCE: u64 = KIND_PAGE | (1 << 61);

/// Token of tree page `addr` of shard `si`.
pub fn tok_page(si: usize, addr: u64) -> u64 {
    KIND_PAGE | ((si as u64 & 0xff) << 48) | (addr & ID_MASK)
}

/// Token of the prefetch run starting at block `pba` of shard `si`.
pub fn tok_pf(si: usize, pba: u64) -> u64 {
    KIND_PF | ((si as u64 & 0xff) << 48) | (pba & ID_MASK)
}

/// Token of listing slice `seq` of shard `si` (adr 0021 S8): the sliced request waits for it, the next poll delivers it.
pub fn tok_slice(si: usize, seq: u64) -> u64 {
    KIND_SLICE | ((si as u64 & 0xff) << 48) | (seq & ID_MASK)
}

/// Token of the parked FIFO fence of collection `cid` of shard `si` (adr 0082 am. 5): a probe a parked entry refuses
/// names it, the removal of a parked entry that names `cid` emits it. Tagged inside the page kind: no page, prefetch or
/// slice token can set bit 61 (the shard field is 8 bits, the id field 48), no EC token has bit 62 set; equal tags of
/// different collections (48-bit hash collision) only probe a gated op once more, never miss a wake.
pub fn tok_fence(si: usize, cid: &CollT) -> u64 {
    KIND_FENCE | ((si as u64 & 0xff) << 48) | (coll_tag(cid) & ID_MASK)
}

/// Deterministic name of a collection below the token id mask: FNV-1a over variant, pool, seed and shard.
fn coll_tag(cid: &CollT) -> u64 {
    let (kind, pg) = match cid {
        CollT::Meta => (0u64, None),
        CollT::Pg(s) => (1, Some(s)),
        CollT::PgTemp(s) => (2, Some(s)),
    };
    let (pool, seed, shard) = pg.map_or((0, 0, 0), |s| {
        (
            s.pgid.pool,
            u64::from(s.pgid.seed),
            u64::from(s.shard.0 as u8),
        )
    });
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for v in [kind, pool, seed, shard] {
        h = (h ^ v).wrapping_mul(0x0100_0000_01b3);
    }
    h ^ (h >> 31)
}
