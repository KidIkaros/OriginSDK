// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-MITNC-1.0

//! Secure memory zeroing — replacement for the `zeroize` crate.
//!
//! Uses `core::ptr::write_volatile` and `core::sync::atomic::compiler_fence`
//! to prevent the compiler from optimizing away the zeroing operation.

use core::sync::atomic::{compiler_fence, Ordering};

/// Securely zero memory using volatile writes and compiler fences.
///
/// This prevents the compiler from optimizing away the zeroing
/// operation, even when the memory is about to be dropped.
pub fn secure_zero_memory(data: &mut [u8]) {
    for byte in data.iter_mut() {
        // Volatile write ensures the compiler cannot elide this store
        unsafe {
            core::ptr::write_volatile(byte, 0);
        }
    }
    // Prevent reordering of memory operations across this point
    compiler_fence(Ordering::SeqCst);
}

/// Trait for types that can be securely zeroized.
///
/// Replacement for `zeroize::Zeroize`.
pub trait Zeroize {
    /// Zero out all sensitive data in this value.
    fn zeroize(&mut self);
}

impl Zeroize for [u8] {
    fn zeroize(&mut self) {
        secure_zero_memory(self);
    }
}

impl Zeroize for Vec<u8> {
    fn zeroize(&mut self) {
        secure_zero_memory(self.as_mut_slice());
    }
}

impl<const N: usize> Zeroize for [u8; N] {
    fn zeroize(&mut self) {
        secure_zero_memory(self.as_mut_slice());
    }
}

impl<const N: usize> Zeroize for [i64; N] {
    fn zeroize(&mut self) {
        let ptr = self.as_mut_ptr() as *mut u8;
        let bytes =
            unsafe { core::slice::from_raw_parts_mut(ptr, N * core::mem::size_of::<i64>()) };
        secure_zero_memory(bytes);
    }
}

impl<const N: usize> Zeroize for [i8; N] {
    fn zeroize(&mut self) {
        let ptr = self.as_mut_ptr() as *mut u8;
        let bytes = unsafe { core::slice::from_raw_parts_mut(ptr, N * core::mem::size_of::<i8>()) };
        secure_zero_memory(bytes);
    }
}

impl<const N: usize> Zeroize for [u32; N] {
    fn zeroize(&mut self) {
        let ptr = self.as_mut_ptr() as *mut u8;
        let bytes =
            unsafe { core::slice::from_raw_parts_mut(ptr, N * core::mem::size_of::<u32>()) };
        secure_zero_memory(bytes);
    }
}

// `char` is a 4-byte scalar and U+0000 is a valid value, so fully zeroing the
// backing bytes leaves every element in a representable state.
impl Zeroize for [char] {
    fn zeroize(&mut self) {
        let ptr = self.as_mut_ptr() as *mut u8;
        let bytes = unsafe {
            core::slice::from_raw_parts_mut(ptr, self.len() * core::mem::size_of::<char>())
        };
        secure_zero_memory(bytes);
    }
}

impl Zeroize for Vec<char> {
    fn zeroize(&mut self) {
        self.as_mut_slice().zeroize();
    }
}

impl Zeroize for String {
    fn zeroize(&mut self) {
        unsafe {
            for byte in self.as_mut_vec().iter_mut() {
                core::ptr::write_volatile(byte, 0);
            }
        }
        compiler_fence(Ordering::SeqCst);
    }
}

// NOTE: a `Zeroizing<T>` wrapper (parity with the `zeroize` crate) used to
// live here. It was removed — nothing in the crate constructed it, and the
// 30-line type can be re-added if a real need appears.

#[cfg(test)]
mod coverage_tests {
    use super::Zeroize;

    #[test]
    fn zeroize_u8_arrays() {
        let mut a = [0xAAu8; 16];
        a.zeroize();
        assert!(a.iter().all(|&b| b == 0));
    }

    #[test]
    fn zeroize_integer_arrays() {
        let mut a = [-1i64; 8];
        a.zeroize();
        assert!(a.iter().all(|&v| v == 0));
        let mut b = [-1i8; 8];
        b.zeroize();
        assert!(b.iter().all(|&v| v == 0));
        let mut c = [u32::MAX; 8];
        c.zeroize();
        assert!(c.iter().all(|&v| v == 0));
    }

    #[test]
    fn zeroize_char_containers() {
        let mut s: Vec<char> = "secret".chars().collect();
        s.zeroize();
        assert!(s.iter().all(|&c| c == '\0'));
        let mut arr: [char; 4] = ['x'; 4];
        {
            let sl: &mut [char] = &mut arr;
            sl.zeroize();
        }
        assert!(arr.iter().all(|&c| c == '\0'));
    }

    #[test]
    fn zeroize_string() {
        let mut s = String::from("hunter2");
        s.zeroize();
        assert!(s.as_bytes().iter().all(|&b| b == 0));
    }

    #[test]
    fn zeroize_byte_vecs_and_slices() {
        let mut v = vec![0xFFu8; 32];
        v.zeroize();
        assert!(v.iter().all(|&b| b == 0));
        let mut arr = [0xFFu8; 32];
        let sl: &mut [u8] = &mut arr;
        sl.zeroize();
        assert!(arr.iter().all(|&b| b == 0));
    }
}
