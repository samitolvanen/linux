// SPDX-License-Identifier: GPL-2.0

//! Integer arithmetic helpers.
//!
//! C header: [`include/linux/math64.h`](srctree/include/linux/math64.h).

use core::num::NonZero;

/// Divides a [`u64`] dividend by a [`u64`] divisor, rounding down.
///
/// On 32-bit architectures, `/` on [`u64`] needs a function that the kernel does
/// not provide. Use this function in code that is also built for 32-bit
/// architectures.
///
/// # Panics
///
/// Panics if `divisor` is zero.
///
/// # Examples
///
/// ```
/// use kernel::math::div64_u64;
///
/// assert_eq!(div64_u64(7, 2), 3);
/// assert_eq!(div64_u64(u64::MAX, 1 << 32), u64::from(u32::MAX));
/// ```
#[track_caller]
#[inline]
pub fn div64_u64(dividend: u64, divisor: u64) -> u64 {
    #[cfg(CONFIG_64BIT)]
    {
        dividend / divisor
    }

    #[cfg(not(CONFIG_64BIT))]
    {
        if divisor == 0 {
            panic!("attempt to divide by zero");
        }

        // SAFETY: `div64_u64()` requires a non-zero `divisor`, which is
        // checked above.
        unsafe { bindings::div64_u64(dividend, divisor) }
    }
}

/// Divides a [`u64`] dividend by a [`u64`] divisor, rounding up.
///
/// # Panics
///
/// Panics if `divisor` is zero.
///
/// # Examples
///
/// ```
/// use kernel::math::div64_u64_round_up;
///
/// assert_eq!(div64_u64_round_up(7, 2), 4);
/// assert_eq!(div64_u64_round_up(6, 2), 3);
/// assert_eq!(div64_u64_round_up(u64::MAX, 2), 1 << 63);
/// ```
#[track_caller]
#[inline]
pub fn div64_u64_round_up(dividend: u64, divisor: u64) -> u64 {
    let quotient = div64_u64(dividend, divisor);

    // `quotient * divisor` is not greater than `dividend`, so this does not
    // overflow.
    if dividend - quotient * divisor == 0 {
        quotient
    } else {
        // A non-zero remainder means `divisor >= 2`, so this does not overflow.
        quotient + 1
    }
}

/// Divides a [`u64`] dividend by a [`u32`] divisor, returning the quotient and
/// the remainder.
///
/// # Examples
///
/// ```
/// use core::num::NonZero;
/// use kernel::math::div_u64_rem;
///
/// let (quot, rem) = div_u64_rem(1_500_000_000, NonZero::new(1_000_000_000).unwrap());
/// assert_eq!((quot, rem), (1, 500_000_000));
///
/// let (quot, rem) = div_u64_rem(u64::MAX, NonZero::new(u32::MAX).unwrap());
/// assert_eq!((quot, rem), (u64::from(u32::MAX) + 2, 0));
/// ```
#[inline]
pub fn div_u64_rem(dividend: u64, divisor: NonZero<u32>) -> (u64, u32) {
    #[cfg(CONFIG_64BIT)]
    {
        let divisor = NonZero::<u64>::from(divisor);
        let rem = dividend % divisor;

        // The remainder is less than `divisor`, so the conversion cannot fail.
        (dividend / divisor, u32::try_from(rem).unwrap_or(u32::MAX))
    }

    #[cfg(not(CONFIG_64BIT))]
    {
        let mut rem = 0;

        // SAFETY: The divisor is non-zero, as `div_u64_rem()` requires, and `rem`
        // points to a live `u32`.
        let quot = unsafe { bindings::div_u64_rem(dividend, divisor.get(), &mut rem) };

        (quot, rem)
    }
}
