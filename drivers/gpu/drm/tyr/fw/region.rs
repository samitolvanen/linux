// SPDX-License-Identifier: GPL-2.0 or MIT

//! Base types for firmware interface blocks.

use core::marker::PhantomData;

use kernel::{
    const_assert,
    ptr::{
        Alignment,
        KnownSize, //
    }, //
};

// Nominal tags for the nine CSF firmware interface blocks.
pub(in crate::fw) enum GlbControl {}
pub(in crate::fw) enum GlbInput {}
pub(in crate::fw) enum GlbOutput {}
pub(in crate::fw) enum CsgControl {}
pub(in crate::fw) enum CsgInput {}
pub(in crate::fw) enum CsgOutput {}
pub(in crate::fw) enum CsControl {}
pub(in crate::fw) enum CsInput {}
pub(in crate::fw) enum CsOutput {}

/// Marker trait for host-owned firmware interface block tags.
pub(in crate::fw) trait HostWritable {}

impl HostWritable for GlbInput {}
impl HostWritable for CsgInput {}
impl HostWritable for CsInput {}

/// Nominally tagged firmware interface block.
///
/// The infallible accessors refuse an access that needs a stronger alignment than the base type
/// promises through `KnownSize::MIN_ALIGN`, so blocks with 64-bit fields use `ALIGN = 8`.
/// Raising the layout alignment instead would round `size_of_val()` up to a multiple of 8, past
/// the end of a block whose size is 4 mod 8. The layout alignment therefore stays at 4, and the
/// stronger alignment `ALIGN` is a type invariant.
///
/// # Invariants
///
/// - The base address of the region is aligned to `ALIGN`.
/// - The size of the region is at least `SIZE` and a multiple of 4.
#[repr(C, align(4))]
pub(in crate::fw) struct FwRegion<Tag, const SIZE: usize, const ALIGN: usize = 4> {
    _tag: PhantomData<Tag>,
    inner: [u8],
}

impl<Tag, const SIZE: usize, const ALIGN: usize> FwRegion<Tag, SIZE, ALIGN> {
    /// Creates a raw mutable pointer to the `size` bytes at `base`.
    ///
    /// Just like other methods on raw pointers, creating a raw pointer that does not uphold the
    /// type invariants of `Self` is safe. However such pointers are not valid.
    #[inline]
    pub(in crate::fw) fn ptr_from_parts(base: *mut u8, size: usize) -> *mut Self {
        core::ptr::slice_from_raw_parts_mut(base, size) as *mut Self
    }
}

impl<Tag, const SIZE: usize, const ALIGN: usize> KnownSize for FwRegion<Tag, SIZE, ALIGN> {
    const MIN_SIZE: usize = SIZE;
    const MIN_ALIGN: Alignment = {
        const_assert!(ALIGN >= 4);
        Alignment::new::<ALIGN>()
    };

    #[inline(always)]
    fn size(p: *const Self) -> usize {
        (p as *const [u8]).len()
    }
}
