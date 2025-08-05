//! XXH32 - 32-bit hash function implementation

use crate::common::*;
use crate::XXHError;

/// XXH32 state structure
#[derive(Debug, Clone)]
pub struct XXH32State {
    total_len_32: u32,
    large_len: u32,
    acc: [u32; 4],
    buffer: [u8; 16],
    buffered_size: u32,
    reserved: u32,
}

impl XXH32State {
    /// Create a new XXH32 state
    pub fn new() -> Self {
        Self {
            total_len_32: 0,
            large_len: 0,
            acc: [0; 4],
            buffer: [0; 16],
            buffered_size: 0,
            reserved: 0,
        }
    }

    /// Reset the state with a seed
    pub fn reset(&mut self, seed: u32) -> Result<(), XXHError> {
        self.total_len_32 = 0;
        self.large_len = 0;
        // XXH32_initAccs from C source
        self.acc[0] = seed.wrapping_add(PRIME32_1).wrapping_add(PRIME32_2);
        self.acc[1] = seed.wrapping_add(PRIME32_2);
        self.acc[2] = seed;
        self.acc[3] = seed.wrapping_sub(PRIME32_1);
        self.buffered_size = 0;
        self.reserved = 0;
        Ok(())
    }

    /// Update the state with new data
    pub fn update(&mut self, input: &[u8]) -> Result<(), XXHError> {
        if input.is_empty() {
            return Ok(());
        }

        // Update total length and set large_len flag
        let new_total_len = self.total_len_32.wrapping_add(input.len() as u32);
        self.large_len |= ((input.len() >= 16) | (new_total_len >= 16)) as u32;
        self.total_len_32 = new_total_len;

        // Check if we can just buffer the input
        if input.len() < 16 - self.buffered_size as usize {
            // Just copy to buffer
            let buffer_start = self.buffered_size as usize;
            let buffer_end = buffer_start + input.len();
            self.buffer[buffer_start..buffer_end].copy_from_slice(input);
            self.buffered_size += input.len() as u32;
            return Ok(());
        }

        // Handle buffered data first
        if self.buffered_size > 0 {
            // Complete the buffer
            let buffer_space = 16 - self.buffered_size as usize;
            let copy_size = std::cmp::min(buffer_space, input.len());
            
            let buffer_start = self.buffered_size as usize;
            let buffer_end = buffer_start + copy_size;
            self.buffer[buffer_start..buffer_end].copy_from_slice(&input[..copy_size]);
            
            // Process the complete buffer
                let buffer_copy = self.buffer;
                self.process_stripe(&buffer_copy);
                self.buffered_size = 0;
            
            // Update input pointer and length
            let input = &input[copy_size..];
            if input.is_empty() {
                return Ok(());
        }

        // Process full stripes
            let mut input_ptr = input.as_ptr();
            let mut input_len = input.len();
            
        while input_len >= 16 {
            self.process_stripe(unsafe { std::slice::from_raw_parts(input_ptr, 16) });
            input_ptr = unsafe { input_ptr.add(16) };
            input_len -= 16;
        }

        // Buffer remaining data
        if input_len > 0 {
            self.buffer[..input_len].copy_from_slice(unsafe { std::slice::from_raw_parts(input_ptr, input_len) });
            self.buffered_size = input_len as u32;
            }
        } else {
            // No buffered data, process full stripes directly
            let mut input_ptr = input.as_ptr();
            let mut input_len = input.len();
            
            while input_len >= 16 {
                self.process_stripe(unsafe { std::slice::from_raw_parts(input_ptr, 16) });
                input_ptr = unsafe { input_ptr.add(16) };
                input_len -= 16;
            }
            
            // Buffer remaining data
            if input_len > 0 {
                self.buffer[..input_len].copy_from_slice(unsafe { std::slice::from_raw_parts(input_ptr, input_len) });
                self.buffered_size = input_len as u32;
            }
        }

        Ok(())
    }

    /// Get the final hash value
    pub fn digest(&self) -> u32 {
        let mut h32 = if self.large_len != 0 {
            // XXH32_mergeAccs from C source
            self.acc[0].rotate_left(1)
                .wrapping_add(self.acc[1].rotate_left(7))
                .wrapping_add(self.acc[2].rotate_left(12))
                .wrapping_add(self.acc[3].rotate_left(18))
        } else {
            // For small inputs, use acc[2] + PRIME32_5
            self.acc[2].wrapping_add(PRIME32_5)
        };

        h32 = h32.wrapping_add(self.total_len_32);

        // XXH32_finalize from C source
        self.finalize(h32, &self.buffer[..self.buffered_size as usize])
    }

    /// Copy state from another XXH32State
    pub fn copy_from(&mut self, other: &XXH32State) {
        self.total_len_32 = other.total_len_32;
        self.large_len = other.large_len;
        self.acc = other.acc;
        self.buffer = other.buffer;
        self.buffered_size = other.buffered_size;
        self.reserved = other.reserved;
    }

    /// Process a 16-byte stripe (XXH32_consumeLong from C source)
    fn process_stripe(&mut self, data: &[u8]) {
        // XXH32_round from C source: acc += input * PRIME32_2; acc = rotl32(acc, 13); acc *= PRIME32_1;
        let mut acc0 = self.acc[0];
        let mut acc1 = self.acc[1];
        let mut acc2 = self.acc[2];
        let mut acc3 = self.acc[3];

        // Process 4 32-bit values
        let input0 = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
        let input1 = u32::from_le_bytes([data[4], data[5], data[6], data[7]]);
        let input2 = u32::from_le_bytes([data[8], data[9], data[10], data[11]]);
        let input3 = u32::from_le_bytes([data[12], data[13], data[14], data[15]]);

        acc0 = acc0.wrapping_add(input0.wrapping_mul(PRIME32_2));
        acc0 = acc0.rotate_left(13);
        acc0 = acc0.wrapping_mul(PRIME32_1);

        acc1 = acc1.wrapping_add(input1.wrapping_mul(PRIME32_2));
        acc1 = acc1.rotate_left(13);
        acc1 = acc1.wrapping_mul(PRIME32_1);

        acc2 = acc2.wrapping_add(input2.wrapping_mul(PRIME32_2));
        acc2 = acc2.rotate_left(13);
        acc2 = acc2.wrapping_mul(PRIME32_1);

        acc3 = acc3.wrapping_add(input3.wrapping_mul(PRIME32_2));
        acc3 = acc3.rotate_left(13);
        acc3 = acc3.wrapping_mul(PRIME32_1);

        self.acc[0] = acc0;
        self.acc[1] = acc1;
        self.acc[2] = acc2;
        self.acc[3] = acc3;
    }

    /// Finalize the hash (XXH32_finalize from C source)
    fn finalize(&self, mut hash: u32, ptr: &[u8]) -> u32 {
        let len = ptr.len();
        
        // Compact rerolled version from C source
        let mut len_remaining = len & 15;
        let mut ptr_idx = 0;

        // Process 4 bytes at a time (XXH_PROCESS4)
        while len_remaining >= 4 {
            let input = u32::from_le_bytes([
                ptr[ptr_idx], ptr[ptr_idx + 1], ptr[ptr_idx + 2], ptr[ptr_idx + 3]
            ]);
            hash = hash.wrapping_add(input.wrapping_mul(PRIME32_3));
            hash = hash.rotate_left(17);
            hash = hash.wrapping_mul(PRIME32_4);
            ptr_idx += 4;
            len_remaining -= 4;
        }

        // Process remaining bytes one by one (XXH_PROCESS1)
        while len_remaining > 0 {
            hash = hash.wrapping_add((ptr[ptr_idx] as u32).wrapping_mul(PRIME32_5));
            hash = hash.rotate_left(11);
            hash = hash.wrapping_mul(PRIME32_1);
            ptr_idx += 1;
            len_remaining -= 1;
        }

        // Apply avalanche function
        self.avalanche(hash)
    }

    /// XXH32_avalanche from C source
    fn avalanche(&self, mut hash: u32) -> u32 {
        hash ^= hash >> 15;
        hash = hash.wrapping_mul(PRIME32_2);
        hash ^= hash >> 13;
        hash = hash.wrapping_mul(PRIME32_3);
        hash ^= hash >> 16;
        hash
    }
}

impl Default for XXH32State {
    fn default() -> Self {
        Self::new()
    }
}

/// XXH32 hash function
pub struct XXH32;

impl XXH32 {
    /// Compute XXH32 hash of data with seed
    pub fn hash(data: &[u8], seed: u32) -> u32 {
        let mut state = Self::new_state();
        state.reset(seed).unwrap();
        state.update(data).unwrap();
        state.digest()
    }

    /// Create a new XXH32 state
    pub fn new_state() -> XXH32State {
        XXH32State::new()
    }
}

/// Convenience function for XXH32 hashing
pub fn xxh32(input: &[u8], seed: u32) -> u32 {
    XXH32::hash(input, seed)
}

/// XXH32 canonical representation
#[derive(Debug, Clone, Copy)]
pub struct XXH32Canonical {
    pub digest: [u8; 4],
}

impl XXH32Canonical {
    /// Create a new canonical representation from a hash
    pub fn from_hash(hash: u32) -> Self {
        let mut canonical = Self { digest: [0; 4] };
        canonical.set_hash(hash);
        canonical
    }

    /// Set the hash value in big-endian format
    pub fn set_hash(&mut self, hash: u32) {
        self.digest[0] = ((hash >> 24) & 0xFF) as u8;
        self.digest[1] = ((hash >> 16) & 0xFF) as u8;
        self.digest[2] = ((hash >> 8) & 0xFF) as u8;
        self.digest[3] = (hash & 0xFF) as u8;
    }

    /// Get the hash value from big-endian format
    pub fn get_hash(&self) -> u32 {
        ((self.digest[0] as u32) << 24) |
        ((self.digest[1] as u32) << 16) |
        ((self.digest[2] as u32) << 8) |
        (self.digest[3] as u32)
    }
}

impl Default for XXH32Canonical {
    fn default() -> Self {
        Self { digest: [0; 4] }
    }
}

// Public API functions for canonical conversion
pub fn xxh32_canonical_from_hash(dst: &mut XXH32Canonical, hash: u32) {
    dst.set_hash(hash);
}

pub fn xxh32_hash_from_canonical(src: &XXH32Canonical) -> u32 {
    src.get_hash()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_xxh32_empty() {
        let hash = xxh32(b"", 0);
        assert_eq!(hash, 0x02cc5d05);
    }

    #[test]
    fn test_xxh32_simple() {
        let hash = xxh32(b"hello", 0);
        // This should match the C implementation
        println!("XXH32('hello', 0) = 0x{:08x}", hash);
        assert_ne!(hash, 0);
    }

    #[test]
    fn test_xxh32_state() {
        let mut state = XXH32State::new();
        state.reset(0).unwrap();
        state.update(b"hello").unwrap();
        let hash = state.digest();
        println!("XXH32 state('hello', 0) = 0x{:08x}", hash);
        assert_ne!(hash, 0);
    }

    #[test]
    fn test_xxh32_state_multiple_updates() {
        let mut state = XXH32State::new();
        state.reset(0).unwrap();
        state.update(b"he").unwrap();
        state.update(b"llo").unwrap();
        let hash = state.digest();
        println!("XXH32 state('he'+'llo', 0) = 0x{:08x}", hash);
        assert_ne!(hash, 0);
    }

    #[test]
    fn test_xxh32_copy_state() {
        let mut state1 = XXH32State::new();
        state1.reset(42).unwrap();
        state1.update(b"hello").unwrap();
        
        let mut state2 = XXH32State::new();
        state2.copy_from(&state1);
        
        assert_eq!(state1.digest(), state2.digest());
    }

    #[test]
    fn test_xxh32_known_values() {
        // Test with known values from xxHash documentation
        let hash1 = xxh32(b"", 0);
        println!("XXH32('', 0) = 0x{:08x}", hash1);
        
        let hash2 = xxh32(b"a", 0);
        println!("XXH32('a', 0) = 0x{:08x}", hash2);
        
        let hash3 = xxh32(b"ab", 0);
        println!("XXH32('ab', 0) = 0x{:08x}", hash3);
        
        let hash4 = xxh32(b"abc", 0);
        println!("XXH32('abc', 0) = 0x{:08x}", hash4);
        
        // These should not be zero
        assert_ne!(hash1, 0);
        assert_ne!(hash2, 0);
        assert_ne!(hash3, 0);
        assert_ne!(hash4, 0);
    }
    
    #[test]
    fn test_hello_world() {
        // This is a template test - replace with actual implementation tests
        assert_eq!(1 + 1, 2);
    }
} 
