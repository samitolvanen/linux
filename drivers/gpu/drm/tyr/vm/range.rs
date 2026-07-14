// SPDX-License-Identifier: GPL-2.0 or MIT

//! Range allocator.
//!
//! This module allows Tyr to reserve unused GPU virtual address ranges for
//! kernel-owned objects such as queue ring buffers and firmware-visible state.

use core::ops::Range;

use kernel::{
    alloc::Flags,
    maple_tree::MapleTreeAlloc,
    new_mutex,
    prelude::*,
    ptr::{
        Alignable,
        Alignment, //
    },
    sync::{
        Arc,
        Mutex, //
    },
};

#[cfg(CONFIG_DEBUG_FS)]
use kernel::sync::atomic::{
    Atomic,
    Relaxed, //
};

#[pin_data]
struct RangeAllocInner {
    #[pin]
    maple: MapleTreeAlloc<()>,
    #[pin]
    lock: Mutex<()>,
    range: Range<u64>,
    /// Bytes currently handed out, for debug occupancy reporting.
    /// Updated under `lock`; read without it.
    #[cfg(CONFIG_DEBUG_FS)]
    used: Atomic<usize>,
}

// SAFETY: `RangeAllocInner` can be sent between threads because all access to
// the underlying maple tree is serialized by `lock`.
unsafe impl Send for RangeAllocInner {}

// SAFETY: `RangeAllocInner` is `Sync` because every maple-tree mutation goes
// through `lock`, preventing concurrent unsynchronized access.
unsafe impl Sync for RangeAllocInner {}

pub(crate) struct RangeAlloc {
    inner: Arc<RangeAllocInner>,
}

pub(crate) struct LiveRange {
    inner: Arc<RangeAllocInner>,
    offset: u64,
    size: usize,
    /// Whether `Drop` keeps the reservation instead of returning it to
    /// the allocator.
    leaked: bool,
}

impl RangeAlloc {
    pub(crate) fn new(start: u64, end: u64, gfp: Flags) -> Result<Self> {
        if end < start {
            return Err(EINVAL);
        }

        // The tree indexes the window with a `usize`, so on 32-bit a wider
        // window is managed up to that limit and the rest goes unused.
        #[cfg(target_pointer_width = "32")]
        let end = end.min(start.saturating_add(u64::from(u32::MAX)));

        let inner = Arc::pin_init(
            try_pin_init!(RangeAllocInner {
                maple <- MapleTreeAlloc::new(),
                lock <- new_mutex!(()),
                range: start..end,
                #[cfg(CONFIG_DEBUG_FS)]
                used: Atomic::new(0),
            }),
            gfp,
        )?;

        Ok(Self { inner })
    }

    /// Reserves `size` bytes at an address aligned to `align`, or at the
    /// first free address when no wider gap exists.
    pub(crate) fn allocate(&self, size: usize, align: Alignment, gfp: Flags) -> Result<LiveRange> {
        let _guard = self.inner.lock.lock();
        let offset = self.inner.alloc_aligned(size, align, gfp)?;

        #[cfg(CONFIG_DEBUG_FS)]
        self.inner.used.add(size, Relaxed);
        Ok(LiveRange {
            inner: self.inner.clone(),
            offset,
            size,
            leaked: false,
        })
    }

    pub(crate) fn insert(&self, start: u64, end: u64, gfp: Flags) -> Result<LiveRange> {
        if end <= start {
            return Err(EINVAL);
        }

        let _guard = self.inner.lock.lock();

        #[cfg(target_pointer_width = "32")]
        {
            if let Some(range) = self.inner.maple_range(start, end) {
                self.inner.maple.insert_range(range, (), gfp)?;
            }
        }

        #[cfg(target_pointer_width = "64")]
        {
            self.inner
                .maple
                .insert_range(start as usize..end as usize, (), gfp)?;
        }

        let size = (end - start) as usize;
        #[cfg(CONFIG_DEBUG_FS)]
        self.inner.used.add(size, Relaxed);
        Ok(LiveRange {
            inner: self.inner.clone(),
            offset: start,
            size,
            leaked: false,
        })
    }

    /// Bytes currently handed out and the size of the managed window,
    /// for debug occupancy reporting. Reservations count the same as
    /// allocations.
    #[cfg(CONFIG_DEBUG_FS)]
    pub(crate) fn occupancy(&self) -> (u64, u64) {
        let used = self.inner.used.load(Relaxed) as u64;
        let total = self.inner.range.end - self.inner.range.start;
        (used, total)
    }
}

impl RangeAllocInner {
    /// The address that tree index zero maps to.
    fn base(&self) -> u64 {
        #[cfg(target_pointer_width = "32")]
        {
            self.range.start
        }

        #[cfg(target_pointer_width = "64")]
        {
            0
        }
    }

    /// Reserves `size` bytes, preferring an address aligned to `align`, and
    /// returns the address.
    ///
    /// # Locking
    ///
    /// The reservation is built in several tree operations, so the caller
    /// must hold `lock` across the call.
    fn alloc_aligned(&self, size: usize, align: Alignment, gfp: Flags) -> Result<u64> {
        let base = self.base();
        let window = (self.range.start - base) as usize..(self.range.end - base) as usize;
        let span = size.checked_add(align.as_usize() - 1).ok_or(EINVAL)?;

        let index = self.maple.alloc_range(size, (), window.clone(), gfp)?;
        let addr = base + index as u64;
        if addr.align_down(align) == addr {
            return Ok(addr);
        }

        self.maple.erase(index);

        // The span only locates a gap. The aligned block inside it is
        // reserved.
        let span_index = match self.maple.alloc_range(span, (), window, gfp) {
            Ok(span_index) => span_index,
            Err(_) => {
                self.maple.insert_range(index..index + size, (), gfp)?;
                return Ok(addr);
            }
        };

        self.maple.erase(span_index);

        let span_addr = base + span_index as u64;
        let aligned_addr = span_addr.align_up(align).ok_or(EINVAL)?;
        let aligned_index = span_index + (aligned_addr - span_addr) as usize;
        self.maple
            .insert_range(aligned_index..aligned_index + size, (), gfp)?;

        Ok(aligned_addr)
    }
}

#[cfg(target_pointer_width = "32")]
impl RangeAllocInner {
    fn maple_range(&self, start: u64, end: u64) -> Option<Range<usize>> {
        let range_start = u64::max(start, self.range.start);
        let range_end = u64::min(end, self.range.end);

        if range_start != range_end {
            let maple_start = (range_start - self.range.start) as usize;
            let maple_end = (range_end - self.range.start) as usize;
            Some(maple_start..maple_end)
        } else {
            None
        }
    }
}

impl LiveRange {
    pub(crate) fn start(&self) -> u64 {
        self.offset
    }

    pub(crate) fn end(&self) -> u64 {
        self.offset + self.size as u64
    }

    pub(crate) fn range(&self) -> Range<u64> {
        self.start()..self.end()
    }

    /// Keeps the range reserved for the life of the allocator.
    ///
    /// The caller could not tear down what occupies the range, so its
    /// addresses must never be handed out again.
    pub(crate) fn leak(mut self) {
        self.leaked = true;
    }
}

impl Drop for LiveRange {
    #[cfg(target_pointer_width = "32")]
    fn drop(&mut self) {
        if self.leaked {
            return;
        }

        let _guard = self.inner.lock.lock();

        if let Some(range) = self.inner.maple_range(self.start(), self.end()) {
            self.inner.maple.erase(range.start);
        }
        #[cfg(CONFIG_DEBUG_FS)]
        self.inner.used.fetch_sub(self.size, Relaxed);
    }

    #[cfg(target_pointer_width = "64")]
    fn drop(&mut self) {
        if self.leaked {
            return;
        }

        let _guard = self.inner.lock.lock();
        self.inner.maple.erase(self.offset as usize);
        #[cfg(CONFIG_DEBUG_FS)]
        self.inner.used.fetch_sub(self.size, Relaxed);
    }
}
