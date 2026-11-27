//! Platform memory locking module.
//!
//! Provides OS-level page locking (`VirtualLock` on Windows, `mlock` on Unix)
//! to protect sensitive cryptographic key buffers from being written to swap or
//! hibernation files.

use zeroize::Zeroize;

/// Locks a memory buffer in physical RAM, preventing it from being paged to disk.
///
/// Returns `true` if locking succeeded, or `false` if the OS disallowed page locking
/// (e.g., due to insufficient working set size quota or unprivileged sandbox).
pub fn lock_memory(slice: &[u8]) -> bool {
    if slice.is_empty() {
        return true;
    }
    let ptr = slice.as_ptr();
    let len = slice.len();

    #[cfg(windows)]
    // SAFETY: `ptr` and `len` come from a valid `slice`, and `VirtualLock` only locks the
    // backing pages in physical memory without dereferencing or mutating the data.
    unsafe {
        use windows_sys::Win32::System::Memory::VirtualLock;
        VirtualLock(ptr.cast(), len) != 0
    }

    #[cfg(unix)]
    // SAFETY: `ptr` and `len` come from a valid `slice`, and `mlock` only locks the
    // backing pages in physical memory without dereferencing or mutating the data.
    unsafe {
        libc::mlock(ptr.cast(), len) == 0
    }

    #[cfg(not(any(windows, unix)))]
    {
        let _ = (ptr, len);
        false
    }
}

/// Unlocks a previously locked memory buffer.
pub fn unlock_memory(slice: &[u8]) -> bool {
    if slice.is_empty() {
        return true;
    }
    let ptr = slice.as_ptr();
    let len = slice.len();

    #[cfg(windows)]
    // SAFETY: `ptr` and `len` come from a valid `slice`, and `VirtualUnlock` only unlocks the
    // previously locked pages without dereferencing or mutating the data.
    unsafe {
        use windows_sys::Win32::System::Memory::VirtualUnlock;
        VirtualUnlock(ptr.cast(), len) != 0
    }

    #[cfg(unix)]
    // SAFETY: `ptr` and `len` come from a valid `slice`, and `munlock` only unlocks the
    // previously locked pages without dereferencing or mutating the data.
    unsafe {
        libc::munlock(ptr.cast(), len) == 0
    }

    #[cfg(not(any(windows, unix)))]
    {
        let _ = (ptr, len);
        false
    }
}

/// RAII wrapper that automatically locks a sensitive byte buffer in RAM on creation
/// and unlocks and zeroes it on drop.
pub struct MemoryGuardedBuffer {
    buffer: Vec<u8>,
    is_locked: bool,
}

impl MemoryGuardedBuffer {
    /// Allocates and locks a zeroed buffer of the requested capacity.
    #[must_use]
    pub fn new_zeroed(len: usize) -> Self {
        let buffer = vec![0u8; len];
        let is_locked = lock_memory(&buffer);
        Self { buffer, is_locked }
    }

    /// Creates a guarded buffer from existing bytes.
    #[must_use]
    pub fn from_slice(slice: &[u8]) -> Self {
        let buffer = slice.to_vec();
        let is_locked = lock_memory(&buffer);
        Self { buffer, is_locked }
    }

    /// Accesses the underlying bytes.
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        &self.buffer
    }

    /// Accesses the underlying mutable bytes.
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        &mut self.buffer
    }

    /// Returns whether the OS page lock succeeded.
    #[must_use]
    pub const fn is_locked(&self) -> bool {
        self.is_locked
    }
}

impl Drop for MemoryGuardedBuffer {
    fn drop(&mut self) {
        self.buffer.zeroize();
        if self.is_locked {
            unlock_memory(&self.buffer);
        }
    }
}

impl std::fmt::Debug for MemoryGuardedBuffer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "MemoryGuardedBuffer([REDACTED; {}])", self.buffer.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_memory_guard_lifecycle() {
        let mut buf = MemoryGuardedBuffer::new_zeroed(64);
        assert_eq!(buf.as_slice().len(), 64);
        buf.as_mut_slice()[0] = 0xAA;
        assert_eq!(buf.as_slice()[0], 0xAA);
        // On drop, memory is unlocked and zeroized
    }
}
