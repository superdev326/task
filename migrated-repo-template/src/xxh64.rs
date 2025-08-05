//! XXH64 - 64-bit hash function implementation

use crate::common::*;
use crate::XXHError;

/// XXH64 state structure
#[derive(Debug, Clone)]
pub struct XXH64State {
    total_len: u64,
    acc: [u64; 4],
    buffer: [u8; 32],
    buffered_size: u32,
    reserved32: u32,
    reserved64: u64,
}

impl XXH64State {
    /// Create a new XXH64 state
    pub fn new() -> Self {
        Self {
            total_len: 0,
            acc: [0; 4],
            buffer: [0; 32],
            buffered_size: 0,
            reserved32: 0,
            reserved64: 0,
        }
    }

    /// Reset the state with a seed (XXH64_reset from C source)
    pub fn reset(&mut self, seed: u64) -> Result<(), XXHError> {
        self.total_len = 0;
        // XXH64_initAccs from C source
        self.acc[0] = seed.wrapping_add(PRIME64_1).wrapping_add(PRIME64_2);
        self.acc[1] = seed.wrapping_add(PRIME64_2);
        self.acc[2] = seed.wrapping_add(0);
        self.acc[3] = seed.wrapping_sub(PRIME64_1);
        self.buffered_size = 0;
        self.reserved32 = 0;
        self.reserved64 = 0;
        Ok(())
    }

    /// Update the state with new data (XXH64_update from C source)
    pub fn update(&mut self, input: &[u8]) -> Result<(), XXHError> {
        if input.is_empty() {
            return Ok(());
        }

        let mut input_ptr = input.as_ptr();
        let mut input_len = input.len();

        // Update total length
        self.total_len = self.total_len.wrapping_add(input_len as u64);

        // Process buffered data first
        if self.buffered_size > 0 {
            let buffer_space = 32 - self.buffered_size as usize;
            let copy_size = std::cmp::min(buffer_space, input_len);
            
            let buffer_start = self.buffered_size as usize;
            let buffer_end = buffer_start + copy_size;
            self.buffer[buffer_start..buffer_end].copy_from_slice(&input[..copy_size]);
            
            self.buffered_size += copy_size as u32;
            input_ptr = unsafe { input_ptr.add(copy_size) };
            input_len -= copy_size;

            if self.buffered_size == 32 {
                let buffer_copy = self.buffer;
                self.process_stripe(&buffer_copy);
                self.buffered_size = 0;
            }
        }

        // Process full stripes (XXH64_consumeLong from C source)
        while input_len >= 32 {
            self.process_stripe(unsafe { std::slice::from_raw_parts(input_ptr, 32) });
            input_ptr = unsafe { input_ptr.add(32) };
            input_len -= 32;
        }

        // Buffer remaining data
        if input_len > 0 {
            self.buffer[..input_len].copy_from_slice(unsafe { std::slice::from_raw_parts(input_ptr, input_len) });
            self.buffered_size = input_len as u32;
        }

        Ok(())
    }

    /// Get the final hash value (XXH64_digest from C source)
    pub fn digest(&self) -> u64 {
        let mut h64;
        
        if self.total_len >= 32 {
            // XXH64_mergeAccs from C source
            h64 = self.acc[0].rotate_left(1)
            .wrapping_add(self.acc[1].rotate_left(7))
            .wrapping_add(self.acc[2].rotate_left(12))
            .wrapping_add(self.acc[3].rotate_left(18));

        h64 = merge_round(h64, self.acc[0]);
        h64 = merge_round(h64, self.acc[1]);
        h64 = merge_round(h64, self.acc[2]);
        h64 = merge_round(h64, self.acc[3]);
        } else {
            // Special case for total_len < 32
            h64 = self.acc[2].wrapping_add(PRIME64_5);
        }

        h64 = h64.wrapping_add(self.total_len);

        // XXH64_finalize from C source
        self.finalize(h64, &self.buffer[..self.buffered_size as usize])
    }

    /// Copy state from another XXH64State
    pub fn copy_from(&mut self, other: &XXH64State) {
        self.total_len = other.total_len;
        self.acc = other.acc;
        self.buffer = other.buffer;
        self.buffered_size = other.buffered_size;
        self.reserved32 = other.reserved32;
        self.reserved64 = other.reserved64;
    }

    /// Process a stripe of 32 bytes (XXH64_round from C source)
    fn process_stripe(&mut self, data: &[u8]) {
        // Process 4 64-bit values
        for i in 0..4 {
            let input = u64::from_le_bytes([
                data[i * 8], data[i * 8 + 1], data[i * 8 + 2], data[i * 8 + 3],
                data[i * 8 + 4], data[i * 8 + 5], data[i * 8 + 6], data[i * 8 + 7]
            ]);
            self.acc[i] = round(self.acc[i], input);
        }
    }

    /// Finalize the hash (XXH64_finalize from C source)
    fn finalize(&self, mut hash: u64, ptr: &[u8]) -> u64 {
        let mut len = ptr.len();
        let mut ptr_idx = 0;
        
        // len &= 31;
        len &= 31;
        
        // Process 8 bytes at a time
        while len >= 8 {
            let input = u64::from_le_bytes([
                ptr[ptr_idx], ptr[ptr_idx + 1], ptr[ptr_idx + 2], ptr[ptr_idx + 3],
                ptr[ptr_idx + 4], ptr[ptr_idx + 5], ptr[ptr_idx + 6], ptr[ptr_idx + 7]
            ]);
            let k1 = round(0, input);
            hash ^= k1;
            hash = hash.rotate_left(27).wrapping_mul(PRIME64_1).wrapping_add(PRIME64_4);
            ptr_idx += 8;
            len -= 8;
        }
        
        // Process 4 bytes if available
        if len >= 4 {
            let input = u32::from_le_bytes([
                ptr[ptr_idx], ptr[ptr_idx + 1], ptr[ptr_idx + 2], ptr[ptr_idx + 3]
            ]) as u64;
            hash ^= input.wrapping_mul(PRIME64_1);
            hash = hash.rotate_left(23).wrapping_mul(PRIME64_2).wrapping_add(PRIME64_3);
            ptr_idx += 4;
            len -= 4;
        }
        
        // Process remaining bytes one by one
        while len > 0 {
            hash ^= (ptr[ptr_idx] as u64).wrapping_mul(PRIME64_5);
            hash = hash.rotate_left(11).wrapping_mul(PRIME64_1);
            ptr_idx += 1;
            len -= 1;
        }
        
        // XXH64_avalanche from C source
        hash ^= hash >> 33;
        hash = hash.wrapping_mul(PRIME64_2);
        hash ^= hash >> 29;
        hash = hash.wrapping_mul(PRIME64_3);
        hash ^= hash >> 32;
        hash
    }
}

impl Default for XXH64State {
    fn default() -> Self {
        Self::new()
    }
}

/// XXH64 hash function
pub struct XXH64;

impl XXH64 {
    /// Compute XXH64 hash of data with seed
    pub fn hash(data: &[u8], seed: u64) -> u64 {
        let mut state = Self::new_state();
        state.reset(seed).unwrap();
        state.update(data).unwrap();
        state.digest()
    }

    /// Create a new XXH64 state
    pub fn new_state() -> XXH64State {
        XXH64State::new()
    }
}

/// Convenience function for XXH64 hashing
pub fn xxh64(input: &[u8], seed: u64) -> u64 {
    XXH64::hash(input, seed)
}

/// XXH64_round from C source
fn round(acc: u64, input: u64) -> u64 {
    let mut acc = acc.wrapping_add(input.wrapping_mul(PRIME64_2));
    acc = acc.rotate_left(31);
    acc = acc.wrapping_mul(PRIME64_1);
    acc
}

/// XXH64_mergeRound from C source
fn merge_round(acc: u64, val: u64) -> u64 {
    let val = round(0, val);
    let mut acc = acc ^ val;
    acc = acc.wrapping_mul(PRIME64_1).wrapping_add(PRIME64_4);
    acc
}

/// XXH64 canonical representation
#[derive(Debug, Clone, Copy)]
pub struct XXH64Canonical {
    pub digest: [u8; 8],
}

impl XXH64Canonical {
    /// Create a new canonical representation from a hash
    pub fn from_hash(hash: u64) -> Self {
        let mut canonical = Self { digest: [0; 8] };
        canonical.set_hash(hash);
        canonical
    }

    /// Set the hash value in big-endian format
    pub fn set_hash(&mut self, hash: u64) {
        self.digest[0] = ((hash >> 56) & 0xFF) as u8;
        self.digest[1] = ((hash >> 48) & 0xFF) as u8;
        self.digest[2] = ((hash >> 40) & 0xFF) as u8;
        self.digest[3] = ((hash >> 32) & 0xFF) as u8;
        self.digest[4] = ((hash >> 24) & 0xFF) as u8;
        self.digest[5] = ((hash >> 16) & 0xFF) as u8;
        self.digest[6] = ((hash >> 8) & 0xFF) as u8;
        self.digest[7] = (hash & 0xFF) as u8;
    }

    /// Get the hash value from big-endian format
    pub fn get_hash(&self) -> u64 {
        ((self.digest[0] as u64) << 56) |
        ((self.digest[1] as u64) << 48) |
        ((self.digest[2] as u64) << 40) |
        ((self.digest[3] as u64) << 32) |
        ((self.digest[4] as u64) << 24) |
        ((self.digest[5] as u64) << 16) |
        ((self.digest[6] as u64) << 8) |
        (self.digest[7] as u64)
    }
}

impl Default for XXH64Canonical {
    fn default() -> Self {
        Self { digest: [0; 8] }
    }
}

// Public API functions for canonical conversion
pub fn xxh64_canonical_from_hash(dst: &mut XXH64Canonical, hash: u64) {
    dst.set_hash(hash);
}

pub fn xxh64_hash_from_canonical(src: &XXH64Canonical) -> u64 {
    src.get_hash()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_xxh64_empty() {
        let hash = xxh64(b"", 0);
        assert_eq!(hash, 0xef46db3751d8e999);
    }

    #[test]
    fn test_xxh64_simple() {
        let hash = xxh64(b"a", 0);
        assert_eq!(hash, 0xd24ec4f1a98c6e5b);
        
        let hash = xxh64(b"ab", 0);
        assert_eq!(hash, 0x65f708ca92d04a61);
        
        let hash = xxh64(b"abc", 0);
        assert_eq!(hash, 0x44bc2cf5ad770999);
        
        let hash = xxh64(b"hello", 0);
        assert_eq!(hash, 0x26c7827d889f6da3);
    }

    #[test]
    fn test_xxh64_state() {
        let mut state = XXH64State::new();
        state.reset(0).unwrap();
        state.update(b"hello").unwrap();
        let hash = state.digest();
        assert_eq!(hash, 0x26c7827d889f6da3);
    }

    #[test]
    fn test_xxh64_state_multiple_updates() {
        let mut state = XXH64State::new();
        state.reset(0).unwrap();
        state.update(b"he").unwrap();
        state.update(b"llo").unwrap();
        let hash = state.digest();
        assert_eq!(hash, 0x26c7827d889f6da3);
    }

    #[test]
    fn test_xxh64_copy_state() {
        let mut state1 = XXH64State::new();
        state1.reset(0).unwrap();
        state1.update(b"hello").unwrap();
        
        let mut state2 = XXH64State::new();
        state2.copy_from(&state1);
        
        let hash1 = state1.digest();
        let hash2 = state2.digest();
        assert_eq!(hash1, hash2);
    }

    #[test]
    fn test_merge_round() {
        let acc = 0x123456789abcdef0;
        let val = 0xfedcba9876543210;
        let result = merge_round(acc, val);
        assert_ne!(result, acc);
        assert_ne!(result, val);
    }

    #[test]
    fn test_xxh64_known_values() {
        // Test with known values from C implementation
        let empty_hash = XXH64::hash(b"", 0);
        println!("XXH64('') = 0x{:016x}", empty_hash);
        assert_eq!(empty_hash, 0xef46db3751d8e999);
        
        let a_hash = XXH64::hash(b"a", 0);
        println!("XXH64('a') = 0x{:016x}", a_hash);
        assert_eq!(a_hash, 0xd24ec4f1a98c6e5b);
        
        let ab_hash = XXH64::hash(b"ab", 0);
        println!("XXH64('ab') = 0x{:016x}", ab_hash);
        assert_eq!(ab_hash, 0x65f708ca92d04a61);
        
        let abc_hash = XXH64::hash(b"abc", 0);
        println!("XXH64('abc') = 0x{:016x}", abc_hash);
        assert_eq!(abc_hash, 0x44bc2cf5ad770999);
        
        let hello_hash = XXH64::hash(b"hello", 0);
        println!("XXH64('hello') = 0x{:016x}", hello_hash);
        assert_eq!(hello_hash, 0x26c7827d889f6da3);
        
        println!("XXH64 known values test passed!");
    }
    
    #[test]
    fn test_hello_world() {
        // This is a template test - replace with actual implementation tests
        assert_eq!(1 + 1, 2);
    }
} 
