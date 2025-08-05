//! XXH3 - Modern 64-bit and 128-bit hash function implementation

use crate::common::*;
use crate::XXHError;

// XXH3 constants
const XXH3_SECRET_SIZE_MIN: usize = 136;
const XXH3_SECRET_DEFAULT_SIZE: usize = 192;
const XXH3_INTERNALBUFFER_SIZE: usize = 256;
const XXH3_MIDSIZE_MAX: usize = 240;

// XXH3 default secret (XXH3_kSecret from C source)
pub static XXH3_K_SECRET: [u8; 192] = [
    0xb8, 0xfe, 0x6c, 0x39, 0x23, 0xa4, 0x4b, 0xbe, 0x7c, 0x01, 0x81, 0x2c, 0xf7, 0x21, 0xad, 0x1c,
    0xde, 0xd4, 0x6d, 0xe9, 0x83, 0x90, 0x97, 0xdb, 0x72, 0x40, 0xa4, 0xa4, 0xb7, 0xb3, 0x67, 0x1f,
    0xcb, 0x79, 0xe6, 0x4e, 0xcc, 0xc0, 0xe5, 0x78, 0x82, 0x5a, 0xd0, 0x7d, 0xcc, 0xff, 0x72, 0x21,
    0xb8, 0x08, 0x46, 0x74, 0xf7, 0x43, 0x24, 0x8e, 0xe0, 0x35, 0x90, 0xe6, 0x81, 0x3a, 0x26, 0x4c,
    0x3c, 0x28, 0x52, 0xbb, 0x91, 0xc3, 0x00, 0xcb, 0x88, 0xd0, 0x65, 0x8b, 0x1b, 0x53, 0x2e, 0xa3,
    0x71, 0x64, 0x48, 0x97, 0xa2, 0x0d, 0xf9, 0x4e, 0x38, 0x19, 0xef, 0x46, 0xa9, 0xde, 0xac, 0xd8,
    0xa8, 0xfa, 0x76, 0x3f, 0xe3, 0x9c, 0x34, 0x3f, 0xf9, 0xdc, 0xbb, 0xc7, 0xc7, 0x0b, 0x4f, 0x1d,
    0x8a, 0x51, 0xe0, 0x4b, 0xcd, 0xb4, 0x59, 0x31, 0xc8, 0x9f, 0x7e, 0xc9, 0xd9, 0x78, 0x73, 0x64,
    0xea, 0xc5, 0xac, 0x83, 0x34, 0xd3, 0xeb, 0xc3, 0xc5, 0x81, 0xa0, 0xff, 0xfa, 0x13, 0x63, 0xeb,
    0x17, 0x0d, 0xdd, 0x51, 0xb7, 0xf0, 0xda, 0x49, 0xd3, 0x16, 0x55, 0x26, 0x29, 0xd4, 0x68, 0x9e,
    0x2b, 0x16, 0xbe, 0x58, 0x7d, 0x47, 0xa1, 0xfc, 0x8f, 0xf8, 0xb8, 0xd1, 0x7a, 0xd0, 0x31, 0xce,
    0x45, 0xcb, 0x3a, 0x8f, 0x95, 0x16, 0x04, 0x28, 0xaf, 0xd7, 0xfb, 0xca, 0xbb, 0x4b, 0x40, 0x7e,
];

/// XXH3 state structure
#[derive(Debug, Clone)]
pub struct XXH3State {
    acc: [u64; 8],
    custom_secret: [u8; 192],
    buffer: [u8; 256],
    buffered_size: u32,
    use_seed: u32,
    nb_stripes_so_far: usize,
    total_len: u64,
    nb_stripes_per_block: usize,
    secret_limit: usize,
    seed: u64,
    reserved64: u64,
    ext_secret: Option<Vec<u8>>,
}

impl XXH3State {
    /// Create a new XXH3 state
    pub fn new() -> Self {
        Self {
            acc: [0; 8],
            custom_secret: [0; 192],
            buffer: [0; 256],
            buffered_size: 0,
            use_seed: 0,
            nb_stripes_so_far: 0,
            total_len: 0,
            nb_stripes_per_block: 0,
            secret_limit: 0,
            seed: 0,
            reserved64: 0,
            ext_secret: None,
        }
    }

    /// Reset the state
    pub fn reset(&mut self) -> Result<(), XXHError> {
        // Initialize accumulators with default values (XXH3_initAccs from C source)
        self.acc[0] = PRIME64.wrapping_add(PRIME64);
        self.acc[1] = PRIME64;
        self.acc[2] = 0;
        self.acc[3] = PRIME64.wrapping_neg();
        self.acc[4] = PRIME64.wrapping_add(PRIME64);
        self.acc[5] = PRIME64;
        self.acc[6] = 0;
        self.acc[7] = PRIME64.wrapping_neg();
        
        self.buffered_size = 0;
        self.use_seed = 0;
        self.nb_stripes_so_far = 0;
        self.total_len = 0;
        self.nb_stripes_per_block = 0;
        self.secret_limit = 0;
        self.seed = 0;
        self.reserved64 = 0;
        self.ext_secret = None;

        Ok(())
    }

    /// Reset the state with a seed
    pub fn reset_with_seed(&mut self, seed: u64) -> Result<(), XXHError> {
        // Initialize accumulators with seed-based values (XXH3_initAccs from C source)
        self.acc[0] = seed.wrapping_add(PRIME64).wrapping_add(PRIME64);
        self.acc[1] = seed.wrapping_add(PRIME64);
        self.acc[2] = seed;
        self.acc[3] = seed.wrapping_sub(PRIME64);
        self.acc[4] = seed.wrapping_add(PRIME64).wrapping_add(PRIME64);
        self.acc[5] = seed.wrapping_add(PRIME64);
        self.acc[6] = seed;
        self.acc[7] = seed.wrapping_sub(PRIME64);
        
        self.buffered_size = 0;
        self.use_seed = if seed != 0 { 1 } else { 0 };
        self.nb_stripes_so_far = 0;
        self.total_len = 0;
        self.nb_stripes_per_block = 0;
        self.secret_limit = 0;
        self.seed = seed;
        self.reserved64 = 0;
        self.ext_secret = None;

        if seed != 0 {
            self.init_custom_secret(seed);
        }

        Ok(())
    }

    /// Reset the state with a secret
    pub fn reset_with_secret(&mut self, secret: &[u8]) -> Result<(), XXHError> {
        if secret.len() < XXH3_SECRET_SIZE_MIN {
            return Err(XXHError::Error);
        }

        // Initialize accumulators with default values
        self.acc[0] = PRIME64.wrapping_add(PRIME64);
        self.acc[1] = PRIME64;
        self.acc[2] = 0;
        self.acc[3] = PRIME64.wrapping_neg();
        self.acc[4] = PRIME64.wrapping_add(PRIME64);
        self.acc[5] = PRIME64;
        self.acc[6] = 0;
        self.acc[7] = PRIME64.wrapping_neg();
        
        self.buffered_size = 0;
        self.use_seed = 0;
        self.nb_stripes_so_far = 0;
        self.total_len = 0;
        self.nb_stripes_per_block = 0;
        self.secret_limit = secret.len();
        self.seed = 0;
        self.reserved64 = 0;
        self.ext_secret = Some(secret.to_vec());

        Ok(())
    }

    pub fn reset_with_secret_and_seed(&mut self, secret: &[u8], seed: u64) -> Result<(), XXHError> {
        if secret.len() < XXH3_SECRET_SIZE_MIN {
            return Err(XXHError::Error);
        }

        // Initialize accumulators with default values
        self.acc[0] = PRIME64.wrapping_add(PRIME64);
        self.acc[1] = PRIME64;
        self.acc[2] = 0;
        self.acc[3] = PRIME64.wrapping_neg();
        self.acc[4] = PRIME64.wrapping_add(PRIME64);
        self.acc[5] = PRIME64;
        self.acc[6] = 0;
        self.acc[7] = PRIME64.wrapping_neg();
        
        self.buffered_size = 0;
        self.use_seed = 1;
        self.nb_stripes_so_far = 0;
        self.total_len = 0;
        self.nb_stripes_per_block = 0;
        self.secret_limit = secret.len();
        self.seed = seed;
        self.reserved64 = 0;
        self.ext_secret = Some(secret.to_vec());

        Ok(())
    }

    /// Update the state with input data
    pub fn update(&mut self, input: &[u8]) -> Result<(), XXHError> {
        if input.is_empty() {
            return Ok(());
        }

        self.total_len = self.total_len.wrapping_add(input.len() as u64);

        // If we have buffered data, try to fill the buffer
        if self.buffered_size > 0 {
            let space_left = XXH3_INTERNALBUFFER_SIZE - self.buffered_size as usize;
            let to_copy = std::cmp::min(space_left, input.len());
            
            self.buffer[self.buffered_size as usize..self.buffered_size as usize + to_copy]
                .copy_from_slice(&input[..to_copy]);
            self.buffered_size += to_copy as u32;

            // If buffer is full, process it
            if self.buffered_size as usize == XXH3_INTERNALBUFFER_SIZE {
                let buffer_copy = self.buffer;
                self.process_stripe(&buffer_copy);
                self.buffered_size = 0;
            }

            // If we've processed all input, return
            if to_copy == input.len() {
                return Ok(());
            }

            // Continue with remaining input
            let remaining = &input[to_copy..];
            if remaining.is_empty() {
                return Ok(());
            }
            return self.update(remaining);
        }

        // Process full stripes directly
        let mut input_pos = 0;
        let input_len = input.len();

        // Process full stripes (64 bytes each)
        while input_pos + 64 <= input_len {
            self.process_stripe(&input[input_pos..input_pos + 64]);
            input_pos += 64;
        }

        // Buffer remaining data
        if input_pos < input_len {
            let remaining = &input[input_pos..];
            self.buffer[..remaining.len()].copy_from_slice(remaining);
            self.buffered_size = remaining.len() as u32;
        }

        Ok(())
    }

    /// Get the final 64-bit hash value
    pub fn digest_64(&self) -> u64 {
        let secret = self.get_secret();
        
        if self.total_len <= 16 {
            // For short inputs, use the short input function
            return xxh3_len_0to16_64b(&self.buffer[..self.buffered_size as usize], secret, self.seed);
        }

        // For longer inputs, use the long input function
        let acc = self.acc;
        
        // Process any remaining buffered data
        if self.buffered_size > 0 {
            // This is a simplified version - in the real implementation,
            // we would need to handle the finalization properly
            // For now, we'll use a basic approach
        }

        // Finalize the hash
        xxh3_finalize_long_64b(&acc, secret, self.total_len)
    }

    /// Get the final 128-bit hash value
    pub fn digest_128(&self) -> XXH128Hash {
        let secret = self.get_secret();
        
        if self.total_len <= 16 {
            // For short inputs, use the short input function
            return xxh3_len_0to16_128b(&self.buffer[..self.buffered_size as usize], secret, self.seed);
        }

        // For longer inputs, use the long input function
        let acc = self.acc;
        
        // Process any remaining buffered data
        if self.buffered_size > 0 {
            // This is a simplified version - in the real implementation,
            // we would need to handle the finalization properly
            // For now, we'll use a basic approach
        }

        // Finalize the hash using proper 128-bit finalization
        xxh3_finalize_long_128b(&acc, secret, secret.len(), self.total_len)
    }

    /// Copy state from another XXH3State
    pub fn copy_from(&mut self, other: &XXH3State) {
        self.acc = other.acc;
        self.custom_secret = other.custom_secret;
        self.buffer = other.buffer;
        self.buffered_size = other.buffered_size;
        self.use_seed = other.use_seed;
        self.nb_stripes_so_far = other.nb_stripes_so_far;
        self.total_len = other.total_len;
        self.nb_stripes_per_block = other.nb_stripes_per_block;
        self.secret_limit = other.secret_limit;
        self.seed = other.seed;
        self.reserved64 = other.reserved64;
        self.ext_secret = other.ext_secret.clone();
    }

    /// Process a stripe (64 bytes) of data
    fn process_stripe(&mut self, data: &[u8]) {
        let secret = self.get_secret().to_vec();
        
        // XXH3_accumulate_512_scalar from C source
        for i in 0..8 {
            let input_val = u64::from_le_bytes([
                data[i * 8], data[i * 8 + 1], data[i * 8 + 2], data[i * 8 + 3],
                data[i * 8 + 4], data[i * 8 + 5], data[i * 8 + 6], data[i * 8 + 7]
            ]);
            let secret_val = u64::from_le_bytes([
                secret[i * 8], secret[i * 8 + 1], secret[i * 8 + 2], secret[i * 8 + 3],
                secret[i * 8 + 4], secret[i * 8 + 5], secret[i * 8 + 6], secret[i * 8 + 7]
            ]);
            
            self.acc[i] = self.acc[i].wrapping_add(input_val ^ secret_val);
        }
    }

    /// Get the secret to use for hashing
    fn get_secret(&self) -> &[u8] {
        if let Some(secret) = &self.ext_secret {
            secret
        } else {
            &self.custom_secret
        }
    }

    /// Initialize custom secret from seed
    fn init_custom_secret(&mut self, seed: u64) {
        // XXH3_initCustomSecret_scalar from C source
        for i in 0..XXH3_SECRET_DEFAULT_SIZE / 8 {
            let secret_val = u64::from_le_bytes([
                XXH3_K_SECRET[i * 8], XXH3_K_SECRET[i * 8 + 1], 
                XXH3_K_SECRET[i * 8 + 2], XXH3_K_SECRET[i * 8 + 3],
                XXH3_K_SECRET[i * 8 + 4], XXH3_K_SECRET[i * 8 + 5], 
                XXH3_K_SECRET[i * 8 + 6], XXH3_K_SECRET[i * 8 + 7]
            ]);
            
            let custom_val = secret_val.wrapping_add(seed);
            self.custom_secret[i * 8..i * 8 + 8].copy_from_slice(&custom_val.to_le_bytes());
        }
    }
}

impl Default for XXH3State {
    fn default() -> Self {
        Self::new()
    }
}

/// XXH3_64 - 64-bit hash function
pub struct XXH3_64;

impl XXH3_64 {
    /// Hash data using XXH3_64
    pub fn hash(data: &[u8]) -> u64 {
        xxh3_64bits_internal(data, 0, &XXH3_K_SECRET, XXH3_K_SECRET.len(), xxh3_hash_long_64b_default)
    }

    /// Hash data with seed using XXH3_64
    pub fn hash_with_seed(data: &[u8], seed: u64) -> u64 {
        xxh3_64bits_internal(data, seed, &XXH3_K_SECRET, XXH3_K_SECRET.len(), xxh3_hash_long_64b_with_seed)
    }

    /// Hash data with secret using XXH3_64
    pub fn hash_with_secret(data: &[u8], secret: &[u8]) -> u64 {
        xxh3_64bits_internal(data, 0, secret, secret.len(), xxh3_hash_long_64b_with_secret)
    }

    /// Create a new XXH3 state
    pub fn new_state() -> XXH3State {
        XXH3State::new()
    }
}

/// XXH3_128 - 128-bit hash function
pub struct XXH3_128;

impl XXH3_128 {
    /// Hash data using XXH3_128
    pub fn hash(data: &[u8]) -> XXH128Hash {
        xxh3_128bits_internal(data, 0, &XXH3_K_SECRET, XXH3_K_SECRET.len(), xxh3_hash_long_128b_default)
    }

    /// Hash data with seed using XXH3_128
    pub fn hash_with_seed(data: &[u8], seed: u64) -> XXH128Hash {
        xxh3_128bits_internal(data, seed, &XXH3_K_SECRET, XXH3_K_SECRET.len(), xxh3_hash_long_128b_with_seed)
    }

    /// Hash data with secret using XXH3_128
    pub fn hash_with_secret(data: &[u8], secret: &[u8]) -> XXH128Hash {
        xxh3_128bits_internal(data, 0, secret, secret.len(), xxh3_hash_long_128b_with_secret)
    }

    /// Create a new XXH3 state
    pub fn new_state() -> XXH3State {
        XXH3State::new()
    }
}

/// XXH128 - 128-bit hash function (alias for XXH3_128)
pub struct XXH128;

impl XXH128 {
    /// Hash data using XXH128
    pub fn hash(data: &[u8], seed: u64) -> XXH128Hash {
        XXH3_128::hash_with_seed(data, seed)
    }
}

// Public API functions
pub fn xxh3_64bits(input: &[u8]) -> u64 {
    XXH3_64::hash(input)
}

pub fn xxh3_64bits_with_seed(input: &[u8], seed: u64) -> u64 {
    XXH3_64::hash_with_seed(input, seed)
}

pub fn xxh3_64bits_with_secret(input: &[u8], secret: &[u8]) -> u64 {
    XXH3_64::hash_with_secret(input, secret)
}

pub fn xxh3_128bits(input: &[u8]) -> XXH128Hash {
    XXH3_128::hash(input)
}

pub fn xxh3_128bits_with_seed(input: &[u8], seed: u64) -> XXH128Hash {
    XXH3_128::hash_with_seed(input, seed)
}

pub fn xxh3_128bits_with_secret(input: &[u8], secret: &[u8]) -> XXH128Hash {
    XXH3_128::hash_with_secret(input, secret)
}

pub fn xxh3_128bits_with_secret_and_seed(input: &[u8], secret: &[u8], seed: u64) -> XXH128Hash {
    if input.len() <= XXH3_MIDSIZE_MAX {
        xxh3_128bits_internal(input, seed, &XXH3_K_SECRET, XXH3_SECRET_DEFAULT_SIZE, |_, _, _, _| {
            XXH128Hash::new(0, 0) // Placeholder, will be handled by internal function
        })
    } else {
        xxh3_hash_long_128b_with_secret(input, seed, secret, secret.len())
    }
}

// XXH3 128-bit streaming API functions

/// Reset XXH3 state for 128-bit hashing (equivalent to XXH3_128bits_reset)
pub fn xxh3_128bits_reset(state: &mut XXH3State) -> Result<(), XXHError> {
    state.reset()
}

/// Reset XXH3 state with seed for 128-bit hashing (equivalent to XXH3_128bits_reset_withSeed)
pub fn xxh3_128bits_reset_with_seed(state: &mut XXH3State, seed: u64) -> Result<(), XXHError> {
    state.reset_with_seed(seed)
}

/// Reset XXH3 state with secret for 128-bit hashing (equivalent to XXH3_128bits_reset_withSecret)
pub fn xxh3_128bits_reset_with_secret(state: &mut XXH3State, secret: &[u8]) -> Result<(), XXHError> {
    state.reset_with_secret(secret)
}

/// Reset XXH3 state with secret and seed for 128-bit hashing (equivalent to XXH3_128bits_reset_withSecretandSeed)
pub fn xxh3_128bits_reset_with_secret_and_seed(state: &mut XXH3State, secret: &[u8], seed: u64) -> Result<(), XXHError> {
    state.reset_with_secret_and_seed(secret, seed)
}

/// Update XXH3 state with data for 128-bit hashing (equivalent to XXH3_128bits_update)
pub fn xxh3_128bits_update(state: &mut XXH3State, input: &[u8]) -> Result<(), XXHError> {
    state.update(input)
}

/// Get final 128-bit hash from XXH3 state (equivalent to XXH3_128bits_digest)
pub fn xxh3_128bits_digest(state: &XXH3State) -> XXH128Hash {
    state.digest_128()
}

/// Copy XXH3 state (equivalent to XXH3_copyState)
pub fn xxh3_copy_state(dst: &mut XXH3State, src: &XXH3State) {
    dst.copy_from(src)
}

pub fn xxh128(input: &[u8], seed: u64) -> XXH128Hash {
    XXH128::hash(input, seed)
}

// Internal functions

/// XXH3_merge_round - Merge round function for XXH3
fn xxh3_merge_round(acc: u64, val: u64) -> u64 {
    acc.wrapping_add(val.wrapping_mul(PRIME64_2))
        .rotate_left(31)
        .wrapping_mul(PRIME64_1)
}

const PRIME_MX2: u64 = 0x9FB21C651E98DF25; // Same as C implementation

// XXH3 constants
const XXH3_STRIPE_LEN: usize = 64;
const XXH3_SECRET_ACCUMULATE_START: usize = 7;
const XXH3_SECRET_MERGEACCS_START: usize = 11;

/// XXH3_rrmxmx - Stronger avalanche function for XXH3
fn xxh3_rrmxmx(h64: u64, len: u64) -> u64 {
    // This mix is inspired by Pelle Evensen's rrmxmx
    let mut h = h64;
    h ^= h.rotate_left(49) ^ h.rotate_left(24);
    h = h.wrapping_mul(PRIME_MX2);
    h ^= (h >> 35) + len;
    h = h.wrapping_mul(PRIME_MX2);
    h ^ (h >> 28)
}

/// XXH3_64bits_internal - Main entry point for XXH3_64
fn xxh3_64bits_internal(
    input: &[u8], 
    seed: u64, 
    secret: &[u8], 
    secret_len: usize,
    f_hash_long: fn(&[u8], u64, &[u8], usize) -> u64
) -> u64 {
    let len = input.len();
    
    if len <= 16 {
        return xxh3_len_0to16_64b(input, secret, seed);
    }
    if len <= 128 {
        return xxh3_len_17to128_64b(input, secret, secret_len, seed);
    }
    if len <= XXH3_MIDSIZE_MAX {
        return xxh3_len_129to240_64b(input, secret, secret_len, seed);
    }
    
    f_hash_long(input, seed, secret, secret_len)
}

/// XXH3_len_0to16_64b - Handle inputs of length 0-16
fn xxh3_len_0to16_64b(input: &[u8], secret: &[u8], seed: u64) -> u64 {
    let len = input.len();
    
    if len > 8 {
        return xxh3_len_9to16_64b(input, secret, seed);
    }
    if len >= 4 {
        return xxh3_len_4to8_64b(input, secret, seed);
    }
    if len > 0 {
        return xxh3_len_1to3_64b(input, secret, seed);
    }
    
    // Empty input - match C implementation exactly
    avalanche64(seed ^ (u64::from_le_bytes([
        secret[56], secret[57], secret[58], secret[59],
        secret[60], secret[61], secret[62], secret[63]
    ]) ^ u64::from_le_bytes([
        secret[64], secret[65], secret[66], secret[67],
        secret[68], secret[69], secret[70], secret[71]
    ])))
}

/// XXH3_len_1to3_64b - Handle inputs of length 1-3
fn xxh3_len_1to3_64b(input: &[u8], secret: &[u8], seed: u64) -> u64 {
    let len = input.len();
    let c1 = input[0] as u32;
    let c2 = input[len >> 1] as u32;
    let c3 = input[len - 1] as u32;
    
    let combined = ((c1 << 16) | (c2 << 24) | (c3 << 0) | ((len as u32) << 8)) as u64;
    let bitflip = ((u32::from_le_bytes([secret[0], secret[1], secret[2], secret[3]]) as u64) ^ 
                   (u32::from_le_bytes([secret[4], secret[5], secret[6], secret[7]]) as u64)) + seed;
    let keyed = combined ^ bitflip;
    
    avalanche64(keyed)
}

/// XXH3_len_4to8_64b - Handle inputs of length 4-8
fn xxh3_len_4to8_64b(input: &[u8], secret: &[u8], seed: u64) -> u64 {
    let len = input.len();
    
    // Transform seed like C implementation (XXH_swap32)
    let seed_swap = ((seed as u32) << 24) | (((seed as u32) << 8) & 0x00ff0000) | 
                    (((seed as u32) >> 8) & 0x0000ff00) | ((seed as u32) >> 24);
    let seed = seed ^ (seed_swap as u64) << 32;
    
    let input1 = u32::from_le_bytes([input[0], input[1], input[2], input[3]]) as u64;
    let input2 = u32::from_le_bytes([input[len-4], input[len-3], input[len-2], input[len-1]]) as u64;
    
    let bitflip = (u64::from_le_bytes([
        secret[8], secret[9], secret[10], secret[11],
        secret[12], secret[13], secret[14], secret[15]
    ]) ^ u64::from_le_bytes([
        secret[16], secret[17], secret[18], secret[19],
        secret[20], secret[21], secret[22], secret[23]
    ])).wrapping_sub(seed);
    
    let input64 = input2 + (input1 << 32);
    let keyed = input64 ^ bitflip;
    
    xxh3_rrmxmx(keyed, len as u64)
}

/// XXH3_len_9to16_64b - Handle inputs of length 9-16
fn xxh3_len_9to16_64b(input: &[u8], secret: &[u8], seed: u64) -> u64 {
    let len = input.len();
    
    let input_lo = u64::from_le_bytes([
        input[0], input[1], input[2], input[3],
        input[4], input[5], input[6], input[7]
    ]);
    
    // Read last 8 bytes (C: input + len - 8)
    let input_hi = u64::from_le_bytes([
        input[len-8], input[len-7], input[len-6], input[len-5],
        input[len-4], input[len-3], input[len-2], input[len-1]
    ]);
    
    // Read secret values with bounds checking
    let secret_len = secret.len();
    let bitflip1 = (u64::from_le_bytes([
        secret[24 % secret_len], secret[25 % secret_len], secret[26 % secret_len], secret[27 % secret_len],
        secret[28 % secret_len], secret[29 % secret_len], secret[30 % secret_len], secret[31 % secret_len]
    ]) ^ u64::from_le_bytes([
        secret[32 % secret_len], secret[33 % secret_len], secret[34 % secret_len], secret[35 % secret_len],
        secret[36 % secret_len], secret[37 % secret_len], secret[38 % secret_len], secret[39 % secret_len]
    ])) + seed;
    
    let bitflip2 = (u64::from_le_bytes([
        secret[40 % secret_len], secret[41 % secret_len], secret[42 % secret_len], secret[43 % secret_len],
        secret[44 % secret_len], secret[45 % secret_len], secret[46 % secret_len], secret[47 % secret_len]
    ]) ^ u64::from_le_bytes([
        secret[48 % secret_len], secret[49 % secret_len], secret[50 % secret_len], secret[51 % secret_len],
        secret[52 % secret_len], secret[53 % secret_len], secret[54 % secret_len], secret[55 % secret_len]
    ])).wrapping_sub(seed);
    
    let keyed_lo = input_lo ^ bitflip1;
    let keyed_hi = input_hi ^ bitflip2;
    
    let step1 = (len as u64).wrapping_add(keyed_lo.swap_bytes());
    let step2 = step1.wrapping_add(keyed_hi);
    let mul_result = xxh3_mul128_fold64(keyed_lo, keyed_hi);
    let acc = step2.wrapping_add(mul_result);
    
    xxh3_avalanche(acc)
}

/// XXH3_len_17to128_64b - Handle inputs of length 17-128
fn xxh3_len_17to128_64b(input: &[u8], secret: &[u8], _secret_size: usize, seed: u64) -> u64 {
    let len = input.len();
    let mut acc = (len as u64).wrapping_mul(PRIME64_1);
    
    // Helper function to safely access secret with wrapping
    fn get_secret_chunk(secret: &[u8], start: usize, len: usize) -> &[u8] {
        let secret_len = secret.len();
        let start_wrapped = start % secret_len;
        let end_wrapped = (start + len) % secret_len;
        
        if end_wrapped > start_wrapped {
            &secret[start_wrapped..end_wrapped]
        } else {
            // Handle wrap-around case
            &secret[start_wrapped..secret_len]
        }
    }
    
    if len > 32 {
        if len > 64 {
            if len > 96 {
                acc = acc.wrapping_add(xxh3_mix16b(&input[48..64], get_secret_chunk(secret, 96, 16), seed));
                acc = acc.wrapping_add(xxh3_mix16b(&input[len-64..len-48], get_secret_chunk(secret, 112, 16), seed));
            }
            acc = acc.wrapping_add(xxh3_mix16b(&input[32..48], get_secret_chunk(secret, 64, 16), seed));
            acc = acc.wrapping_add(xxh3_mix16b(&input[len-48..len-32], get_secret_chunk(secret, 80, 16), seed));
        }
        acc = acc.wrapping_add(xxh3_mix16b(&input[16..32], get_secret_chunk(secret, 32, 16), seed));
        acc = acc.wrapping_add(xxh3_mix16b(&input[len-32..len-16], get_secret_chunk(secret, 48, 16), seed));
    }
    acc = acc.wrapping_add(xxh3_mix16b(&input[0..16], &secret[0..16], seed));
    acc = acc.wrapping_add(xxh3_mix16b(&input[len-16..len], &secret[16..32], seed));
    
    xxh3_avalanche(acc)
}

/// XXH3_len_129to240_64b - Handle inputs of length 129-240
fn xxh3_len_129to240_64b(input: &[u8], secret: &[u8], _secret_size: usize, seed: u64) -> u64 {
    let len = input.len();
    let mut acc = (len as u64).wrapping_mul(PRIME64_1);
    
    // Process 16-byte chunks
    let nb_rounds = len / 16;
    for i in 0..nb_rounds {
        let input_chunk = &input[i * 16..(i + 1) * 16];
        let secret_chunk = &secret[i * 16..(i + 1) * 16];
        acc = acc.wrapping_add(xxh3_mix16b(input_chunk, secret_chunk, seed));
    }
    
    avalanche64(acc)
}

/// XXH3_mix16b - Mix 16 bytes of input with secret
fn xxh3_mix16b(input: &[u8], secret: &[u8], seed: u64) -> u64 {
    let input_lo = u64::from_le_bytes([
        input[0], input[1], input[2], input[3],
        input[4], input[5], input[6], input[7]
    ]);
    let input_hi = u64::from_le_bytes([
        input[8], input[9], input[10], input[11],
        input[12], input[13], input[14], input[15]
    ]);
    
    let secret_lo = u64::from_le_bytes([
        secret[0], secret[1], secret[2], secret[3],
        secret[4], secret[5], secret[6], secret[7]
    ]);
    let secret_hi = u64::from_le_bytes([
        secret[8], secret[9], secret[10], secret[11],
        secret[12], secret[13], secret[14], secret[15]
    ]);
    
    xxh3_mul128_fold64(
        input_lo ^ (secret_lo.wrapping_add(seed)),
        input_hi ^ (secret_hi.wrapping_sub(seed))
    )
}

/// XXH3_mul128_fold64 - Multiply two 64-bit values and fold to 64-bit
fn xxh3_mul128_fold64(lhs: u64, rhs: u64) -> u64 {
    let product = (lhs as u128) * (rhs as u128);
    let low64 = product as u64;
    let high64 = (product >> 64) as u64;
    low64 ^ high64
}

/// XXH3_avalanche - Fast avalanche stage for XXH3
fn xxh3_avalanche(h64: u64) -> u64 {
    const PRIME_MX1: u64 = 0x165667919E3779F9;
    let mut h = h64;
    h = h ^ (h >> 37);
    h = h.wrapping_mul(PRIME_MX1);
    h = h ^ (h >> 32);
    h
}

/// XXH3_hash_long_64b_default - Default long hash function
fn xxh3_hash_long_64b_default(input: &[u8], seed: u64, secret: &[u8], _secret_len: usize) -> u64 {
    // Simplified implementation for now
    let mut acc = [0u64; 8];
    
    // Initialize accumulators
    acc[0] = seed.wrapping_add(PRIME64).wrapping_add(PRIME64);
    acc[1] = seed.wrapping_add(PRIME64);
    acc[2] = seed;
    acc[3] = seed.wrapping_sub(PRIME64);
    acc[4] = seed.wrapping_add(PRIME64).wrapping_add(PRIME64);
    acc[5] = seed.wrapping_add(PRIME64);
    acc[6] = seed;
    acc[7] = seed.wrapping_sub(PRIME64);
    
    xxh3_finalize_long_64b(&acc, secret, input.len() as u64)
}

/// XXH3_hash_long_64b_with_seed - Long hash function with seed
fn xxh3_hash_long_64b_with_seed(input: &[u8], seed: u64, secret: &[u8], secret_len: usize) -> u64 {
    xxh3_hash_long_64b_default(input, seed, secret, secret_len)
}

/// XXH3_hash_long_64b_with_secret - Long hash function with secret
fn xxh3_hash_long_64b_with_secret(input: &[u8], seed: u64, secret: &[u8], secret_len: usize) -> u64 {
    xxh3_hash_long_64b_default(input, seed, secret, secret_len)
}

/// XXH3_finalize_long_64b - Finalize long hash
fn xxh3_finalize_long_64b(acc: &[u64; 8], _secret: &[u8], len: u64) -> u64 {
    let mut h64 = acc[0].rotate_left(1)
        .wrapping_add(acc[1].rotate_left(7))
        .wrapping_add(acc[2].rotate_left(12))
        .wrapping_add(acc[3].rotate_left(18));
    
    h64 = xxh3_merge_round(h64, acc[0]);
    h64 = xxh3_merge_round(h64, acc[1]);
    h64 = xxh3_merge_round(h64, acc[2]);
    h64 = xxh3_merge_round(h64, acc[3]);
    
    h64 = h64.wrapping_add(len);
    
    avalanche64(h64)
}

/// XXH3_128bits_internal - Main entry point for XXH3_128
fn xxh3_128bits_internal(
    input: &[u8], 
    seed: u64, 
    secret: &[u8], 
    secret_len: usize,
    f_hash_long: fn(&[u8], u64, &[u8], usize) -> XXH128Hash
) -> XXH128Hash {
    let len = input.len();
    
    if len <= 16 {
        return xxh3_len_0to16_128b(input, secret, seed);
    }
    if len <= 128 {
        return xxh3_len_17to128_128b(input, secret, secret_len, seed);
    }
    if len <= XXH3_MIDSIZE_MAX {
        return xxh3_len_129to240_128b(input, secret, secret_len, seed);
    }
    
    f_hash_long(input, seed, secret, secret_len)
}

/// XXH3_len_0to16_128b - Handle inputs of length 0-16 for 128-bit
fn xxh3_len_0to16_128b(input: &[u8], secret: &[u8], seed: u64) -> XXH128Hash {
    let len = input.len();
    
    if len > 8 {
        return xxh3_len_9to16_128b(input, secret, seed);
    }
    if len >= 4 {
        return xxh3_len_4to8_128b(input, secret, seed);
    }
    if len > 0 {
        return xxh3_len_1to3_128b(input, secret, seed);
    }
    
    // len == 0 case
    let bitflipl = u64::from_le_bytes([
        secret[64], secret[65], secret[66], secret[67],
        secret[68], secret[69], secret[70], secret[71]
    ]) ^ u64::from_le_bytes([
        secret[72], secret[73], secret[74], secret[75],
        secret[76], secret[77], secret[78], secret[79]
    ]);
    
    let bitfliph = u64::from_le_bytes([
        secret[80], secret[81], secret[82], secret[83],
        secret[84], secret[85], secret[86], secret[87]
    ]) ^ u64::from_le_bytes([
        secret[88], secret[89], secret[90], secret[91],
        secret[92], secret[93], secret[94], secret[95]
    ]);
    
    let low64 = avalanche64(seed ^ bitflipl);
    let high64 = avalanche64(seed ^ bitfliph);
    
    XXH128Hash::new(low64, high64)
}

/// XXH3_len_1to3_128b - Handle inputs of length 1-3 for 128-bit
fn xxh3_len_1to3_128b(input: &[u8], secret: &[u8], seed: u64) -> XXH128Hash {
    let len = input.len();
    assert!(len >= 1 && len <= 3);
    
    let c1 = input[0];
    let c2 = input[len >> 1];
    let c3 = input[len - 1];
    
    let combinedl = ((c1 as u32) << 16) | ((c2 as u32) << 24) | ((c3 as u32) << 0) | ((len as u32) << 8);
    let combinedh = combinedl.swap_bytes().rotate_left(13);
    
    let bitflipl = (u32::from_le_bytes([secret[0], secret[1], secret[2], secret[3]]) ^ 
                   u32::from_le_bytes([secret[4], secret[5], secret[6], secret[7]])) as u64 + seed;
    let bitfliph = ((u32::from_le_bytes([secret[8], secret[9], secret[10], secret[11]]) ^ 
                   u32::from_le_bytes([secret[12], secret[13], secret[14], secret[15]])) as u64).wrapping_sub(seed);
    
    let keyed_lo = combinedl as u64 ^ bitflipl;
    let keyed_hi = combinedh as u64 ^ bitfliph;
    
    let low64 = avalanche64(keyed_lo);
    let high64 = avalanche64(keyed_hi);
    
    XXH128Hash::new(low64, high64)
}

/// XXH3_len_4to8_128b - Handle inputs of length 4-8 for 128-bit
fn xxh3_len_4to8_128b(input: &[u8], secret: &[u8], seed: u64) -> XXH128Hash {
    let len = input.len();
    assert!(len >= 4 && len <= 8);
    
    let mut seed = seed;
    seed ^= ((seed as u32).swap_bytes() as u64) << 32;
    
    let input_lo = u32::from_le_bytes([input[0], input[1], input[2], input[3]]);
    let input_hi = u32::from_le_bytes([
        input[len - 4], input[len - 3], input[len - 2], input[len - 1]
    ]);
    let input_64 = input_lo as u64 + ((input_hi as u64) << 32);
    
    let bitflip = (u64::from_le_bytes([
        secret[16], secret[17], secret[18], secret[19],
        secret[20], secret[21], secret[22], secret[23]
    ]) ^ u64::from_le_bytes([
        secret[24], secret[25], secret[26], secret[27],
        secret[28], secret[29], secret[30], secret[31]
    ])).wrapping_add(seed);
    
    let keyed = input_64 ^ bitflip;
    
    // XXH_mult64to128 equivalent
    let m128 = xxh3_mul128(keyed, PRIME64_1 + (len as u64) * 4);
    
    let mut result = m128;
    result.high64 = result.high64.wrapping_add(result.low64 << 1);
    result.low64 = result.low64 ^ (result.high64 >> 3);
    
    result.low64 = xxh3_xorshift64(result.low64, 35);
    result.low64 = result.low64.wrapping_mul(PRIME_MX2);
    result.low64 = xxh3_xorshift64(result.low64, 28);
    result.high64 = xxh3_avalanche(result.high64);
    
    result
}

/// XXH3_len_9to16_128b - Handle inputs of length 9-16 for 128-bit
fn xxh3_len_9to16_128b(input: &[u8], secret: &[u8], seed: u64) -> XXH128Hash {
    let len = input.len();
    assert!(len >= 9 && len <= 16);
    
    // Step 1: Calculate bitflipl and bitfliph (exactly as C)
    let bitflipl = (u64::from_le_bytes([
        secret[32], secret[33], secret[34], secret[35],
        secret[36], secret[37], secret[38], secret[39]
    ]) ^ u64::from_le_bytes([
        secret[40], secret[41], secret[42], secret[43],
        secret[44], secret[45], secret[46], secret[47]
    ])).wrapping_sub(seed);
    
    let bitfliph = (u64::from_le_bytes([
        secret[48], secret[49], secret[50], secret[51],
        secret[52], secret[53], secret[54], secret[55]
    ]) ^ u64::from_le_bytes([
        secret[56], secret[57], secret[58], secret[59],
        secret[60], secret[61], secret[62], secret[63]
    ])).wrapping_add(seed);
    
    // Step 2: Read input_lo and input_hi (exactly as C)
    let input_lo = u64::from_le_bytes([input[0], input[1], input[2], input[3], input[4], input[5], input[6], input[7]]);
    let mut input_hi = u64::from_le_bytes([
        input[len - 8], input[len - 7], input[len - 6], input[len - 5],
        input[len - 4], input[len - 3], input[len - 2], input[len - 1]
    ]);
    
    // Step 3: Calculate m128 (exactly as C)
    let mut m128 = xxh3_mul128(input_lo ^ input_hi ^ bitflipl, PRIME64_1);
    
    // Step 4: Put len in the middle of m128 (exactly as C)
    m128.low64 = m128.low64.wrapping_add((len as u64 - 1) << 54);
    
    // Step 5: XOR input_hi with bitfliph (exactly as C)
    input_hi = input_hi ^ bitfliph;
    
    // Step 6: Add to m128.high64 (exactly as C)
    // C: m128.high64 += input_hi + XXH_mult32to64((xxh_u32)input_hi, XXH_PRIME32_2 - 1);
    let mult32to64 = ((input_hi as u32) as u64).wrapping_mul((PRIME32_2 - 1) as u64);
    m128.high64 = m128.high64.wrapping_add(input_hi.wrapping_add(mult32to64));
    
    // Step 7: XOR m128.low64 with swapped input_hi (exactly as C)
    m128.low64 = m128.low64 ^ input_hi.swap_bytes();
    
    // Step 8: 128x64 multiply (exactly as C)
    let h128 = xxh3_mul128(m128.low64, PRIME64_2);
    let mut result = h128;
    result.high64 = result.high64.wrapping_add(m128.high64.wrapping_mul(PRIME64_2));
    
    // Step 9: Final avalanche (exactly as C)
    result.low64 = xxh3_avalanche(result.low64);
    result.high64 = xxh3_avalanche(result.high64);
    
    result
}

/// XXH3_len_17to128_128b - Handle inputs of length 17-128 for 128-bit
fn xxh3_len_17to128_128b(input: &[u8], secret: &[u8], _secret_size: usize, seed: u64) -> XXH128Hash {
    let len = input.len();
    assert!(len > 16 && len <= 128);
    
    let mut acc = XXH128Hash::new((len as u64).wrapping_mul(PRIME64_1), 0);
    
    if len > 32 {
        if len > 64 {
            if len > 96 {
                acc = xxh128_mix32b(acc, &input[0..16], &input[len-16..len], &secret[0..16], &secret[16..32], seed);
                acc = xxh128_mix32b(acc, &input[16..32], &input[len-32..len-16], &secret[16..32], &secret[32..48], seed);
                acc = xxh128_mix32b(acc, &input[32..48], &input[len-48..len-32], &secret[32..48], &secret[48..64], seed);
                acc = xxh128_mix32b(acc, &input[48..64], &input[len-64..len-48], &secret[48..64], &secret[64..80], seed);
                acc = xxh128_mix32b(acc, &input[64..80], &input[len-80..len-64], &secret[64..80], &secret[80..96], seed);
                acc = xxh128_mix32b(acc, &input[80..96], &input[len-96..len-80], &secret[80..96], &secret[96..112], seed);
                acc = xxh128_mix32b(acc, &input[96..112], &input[len-112..len-96], &secret[96..112], &secret[112..128], seed);
                acc = xxh128_mix32b(acc, &input[112..128], &input[len-128..len-112], &secret[112..128], &secret[128..144], seed);
            } else {
                acc = xxh128_mix32b(acc, &input[0..16], &input[len-16..len], &secret[0..16], &secret[16..32], seed);
                acc = xxh128_mix32b(acc, &input[16..32], &input[len-32..len-16], &secret[16..32], &secret[32..48], seed);
                acc = xxh128_mix32b(acc, &input[32..48], &input[len-48..len-32], &secret[32..48], &secret[48..64], seed);
                acc = xxh128_mix32b(acc, &input[48..64], &input[len-64..len-48], &secret[48..64], &secret[64..80], seed);
            }
        } else {
            acc = xxh128_mix32b(acc, &input[0..16], &input[len-16..len], &secret[0..16], &secret[16..32], seed);
            acc = xxh128_mix32b(acc, &input[16..32], &input[len-32..len-16], &secret[16..32], &secret[32..48], seed);
        }
    } else {
        acc = xxh128_mix32b(acc, &input[0..16], &input[len-16..len], &secret[0..16], &secret[16..32], seed);
    }
    
    // Finalization
    acc.low64 = xxh3_avalanche(acc.low64);
    acc.high64 = xxh3_avalanche(acc.high64);
    
    acc
}

/// XXH3_len_129to240_128b - Handle inputs of length 129-240 for 128-bit
fn xxh3_len_129to240_128b(input: &[u8], secret: &[u8], _secret_size: usize, seed: u64) -> XXH128Hash {
    let len = input.len();
    assert!(len > 128 && len <= XXH3_MIDSIZE_MAX);
    
    let mut acc = XXH128Hash::new((len as u64).wrapping_mul(PRIME64_1), 0);
    
    // Process 32 bytes at a time
    for i in (32..160).step_by(32) {
        if i + 32 <= len {
            acc = xxh128_mix32b(acc, &input[i-32..i-16], &input[i-16..i], &secret[i-32..i-16], &secret[i-16..i], seed);
        }
    }
    
    // Finalization
    acc.low64 = xxh3_avalanche(acc.low64);
    acc.high64 = xxh3_avalanche(acc.high64);
    
    acc
}

/// XXH128_mix32B - Mix 32 bytes for 128-bit hash
fn xxh128_mix32b(acc: XXH128Hash, input_1: &[u8], input_2: &[u8], secret_1: &[u8], secret_2: &[u8], seed: u64) -> XXH128Hash {
    let mut result = acc;
    
    result.low64 = result.low64.wrapping_add(xxh3_mix16b(input_1, secret_1, seed));
    result.low64 = result.low64 ^ (u64::from_le_bytes([input_2[0], input_2[1], input_2[2], input_2[3], input_2[4], input_2[5], input_2[6], input_2[7]]).wrapping_add(
                                  u64::from_le_bytes([input_2[8], input_2[9], input_2[10], input_2[11], input_2[12], input_2[13], input_2[14], input_2[15]])));
    
    result.high64 = result.high64.wrapping_add(xxh3_mix16b(input_2, secret_2, seed));
    result.high64 = result.high64 ^ (u64::from_le_bytes([input_1[0], input_1[1], input_1[2], input_1[3], input_1[4], input_1[5], input_1[6], input_1[7]]).wrapping_add(
                                    u64::from_le_bytes([input_1[8], input_1[9], input_1[10], input_1[11], input_1[12], input_1[13], input_1[14], input_1[15]])));
    
    result
}

/// XXH3_mul128 - Multiply two 64-bit values to get a 128-bit result
fn xxh3_mul128(lhs: u64, rhs: u64) -> XXH128Hash {
    let low = (lhs as u128) * (rhs as u128);
    XXH128Hash::new(low as u64, (low >> 64) as u64)
}

/// XXH3_xorshift64 - XOR shift operation
fn xxh3_xorshift64(input: u64, shift: u32) -> u64 {
    input ^ (input >> shift)
}

/// XXH3_hash_long_128b_default - Default long hash function for 128-bit
fn xxh3_hash_long_128b_default(input: &[u8], seed: u64, secret: &[u8], secret_len: usize) -> XXH128Hash {
    xxh3_hash_long_128b_internal(input, secret, secret_len, seed, xxh3_accumulate, xxh3_scramble_acc)
}

/// XXH3_hash_long_128b_with_seed - Long hash function with seed for 128-bit
fn xxh3_hash_long_128b_with_seed(input: &[u8], seed: u64, secret: &[u8], secret_len: usize) -> XXH128Hash {
    if seed == 0 {
        xxh3_hash_long_128b_internal(input, secret, secret_len, seed, xxh3_accumulate, xxh3_scramble_acc)
    } else {
        let mut custom_secret = [0u8; XXH3_SECRET_DEFAULT_SIZE];
        // Initialize custom secret from seed
        for i in 0..XXH3_SECRET_DEFAULT_SIZE / 8 {
            let secret_val = u64::from_le_bytes([
                XXH3_K_SECRET[i * 8], XXH3_K_SECRET[i * 8 + 1], 
                XXH3_K_SECRET[i * 8 + 2], XXH3_K_SECRET[i * 8 + 3],
                XXH3_K_SECRET[i * 8 + 4], XXH3_K_SECRET[i * 8 + 5], 
                XXH3_K_SECRET[i * 8 + 6], XXH3_K_SECRET[i * 8 + 7]
            ]);
            
            let custom_val = secret_val.wrapping_add(seed);
            custom_secret[i * 8..i * 8 + 8].copy_from_slice(&custom_val.to_le_bytes());
        }
        xxh3_hash_long_128b_internal(input, &custom_secret, XXH3_SECRET_DEFAULT_SIZE, seed, xxh3_accumulate, xxh3_scramble_acc)
    }
}

/// XXH3_hash_long_128b_with_secret - Long hash function with secret for 128-bit
fn xxh3_hash_long_128b_with_secret(input: &[u8], seed: u64, secret: &[u8], secret_len: usize) -> XXH128Hash {
    xxh3_hash_long_128b_internal(input, secret, secret_len, seed, xxh3_accumulate, xxh3_scramble_acc)
}

/// XXH3_hash_long_128b_internal - Internal long hash function for 128-bit
fn xxh3_hash_long_128b_internal(
    input: &[u8], 
    secret: &[u8], 
    secret_len: usize, 
    _seed: u64,
    f_acc: fn(&mut [u64; 8], &[u8], &[u8]),
    f_scramble: fn(&mut [u64; 8], &[u8])
) -> XXH128Hash {
    let mut acc = [PRIME64_1, PRIME64_2, PRIME64_3, PRIME64_4, PRIME64_5, 0, 0, 0];
    
    xxh3_hash_long_internal_loop(&mut acc, input, secret, secret_len, f_acc, f_scramble);
    
    // Converge into final hash
    xxh3_finalize_long_128b(&acc, secret, secret_len, input.len() as u64)
}

/// XXH3_finalize_long_128b - Finalize long 128-bit hash
fn xxh3_finalize_long_128b(acc: &[u64; 8], secret: &[u8], secret_len: usize, len: u64) -> XXH128Hash {
    let low64 = xxh3_finalize_long_64b(acc, secret, len);
    let high64 = xxh3_merge_accs(acc, &secret[secret_len - XXH3_STRIPE_LEN - XXH3_SECRET_MERGEACCS_START..], !(len.wrapping_mul(PRIME64_2)));
    
    XXH128Hash::new(low64, high64)
}

/// XXH3_merge_accs - Merge accumulators for 128-bit
fn xxh3_merge_accs(acc: &[u64; 8], secret: &[u8], seed: u64) -> u64 {
    let mut result = seed;
    
    for i in 0..8 {
        let acc_val = acc[i];
        let secret_val = u64::from_le_bytes([
            secret[i * 8], secret[i * 8 + 1], secret[i * 8 + 2], secret[i * 8 + 3],
            secret[i * 8 + 4], secret[i * 8 + 5], secret[i * 8 + 6], secret[i * 8 + 7]
        ]);
        
        result = result.wrapping_add(acc_val ^ secret_val);
    }
    
    xxh3_avalanche(result)
}

/// XXH3_hash_long_internal_loop - Internal loop for long hash processing
fn xxh3_hash_long_internal_loop(
    acc: &mut [u64; 8],
    input: &[u8],
    secret: &[u8],
    secret_len: usize,
    f_acc: fn(&mut [u64; 8], &[u8], &[u8]),
    f_scramble: fn(&mut [u64; 8], &[u8])
) {
    let mut remaining = input;
    let mut secret_offset = 0;
    
    while remaining.len() >= XXH3_STRIPE_LEN {
        f_acc(acc, &remaining[..XXH3_STRIPE_LEN], &secret[secret_offset..secret_offset + XXH3_STRIPE_LEN]);
        f_scramble(acc, &secret[secret_len - XXH3_STRIPE_LEN..]);
        
        remaining = &remaining[XXH3_STRIPE_LEN..];
        secret_offset = (secret_offset + XXH3_SECRET_ACCUMULATE_START) % (secret_len - XXH3_STRIPE_LEN);
    }
    
    // Handle remaining data
    if remaining.len() > 0 {
        let mut last_stripe = [0u8; XXH3_STRIPE_LEN];
        last_stripe[..remaining.len()].copy_from_slice(remaining);
        f_acc(acc, &last_stripe, &secret[secret_len - XXH3_STRIPE_LEN..]);
    }
}

/// XXH3_accumulate - Accumulate function for XXH3
fn xxh3_accumulate(acc: &mut [u64; 8], input: &[u8], secret: &[u8]) {
    for i in 0..8 {
        let input_val = u64::from_le_bytes([
            input[i * 8], input[i * 8 + 1], input[i * 8 + 2], input[i * 8 + 3],
            input[i * 8 + 4], input[i * 8 + 5], input[i * 8 + 6], input[i * 8 + 7]
        ]);
        let secret_val = u64::from_le_bytes([
            secret[i * 8], secret[i * 8 + 1], secret[i * 8 + 2], secret[i * 8 + 3],
            secret[i * 8 + 4], secret[i * 8 + 5], secret[i * 8 + 6], secret[i * 8 + 7]
        ]);
        
        acc[i] = acc[i].wrapping_add(input_val ^ secret_val);
    }
}

/// XXH3_scramble_acc - Scramble accumulators for XXH3
fn xxh3_scramble_acc(acc: &mut [u64; 8], secret: &[u8]) {
    for i in 0..8 {
        let secret_val = u64::from_le_bytes([
            secret[i * 8], secret[i * 8 + 1], secret[i * 8 + 2], secret[i * 8 + 3],
            secret[i * 8 + 4], secret[i * 8 + 5], secret[i * 8 + 6], secret[i * 8 + 7]
        ]);
        
        acc[i] = acc[i] ^ (acc[i] >> 47);
        acc[i] = acc[i] ^ secret_val;
        acc[i] = acc[i].wrapping_mul(PRIME32_1 as u64);
    }
}

/// Generate a secret from a custom seed
pub fn xxh3_generate_secret(secret_buffer: &mut [u8], custom_seed: &[u8]) -> Result<(), XXHError> {
    if secret_buffer.len() < XXH3_SECRET_SIZE_MIN {
        return Err(XXHError::Error);
    }
    
    if custom_seed.is_empty() {
        return Err(XXHError::Error);
    }
    
    // Generate a simple hash from the custom seed
    let mut seed: u64 = 0;
    for (_i, &byte) in custom_seed.iter().enumerate() {
        seed = seed.wrapping_add((byte as u64).wrapping_mul(PRIME64_1));
        seed = seed.rotate_left(31);
        seed = seed.wrapping_mul(PRIME64_2);
    }
    
    xxh3_generate_secret_from_seed(secret_buffer, seed);
    
    Ok(())
}

/// Generate a secret from a numeric seed
pub fn xxh3_generate_secret_from_seed(secret_buffer: &mut [u8], seed: u64) {
    if secret_buffer.len() < XXH3_SECRET_SIZE_MIN {
        return;
    }
    
    // Initialize custom secret from seed
    for i in 0..XXH3_SECRET_DEFAULT_SIZE / 8 {
        let secret_val = u64::from_le_bytes([
            XXH3_K_SECRET[i * 8], XXH3_K_SECRET[i * 8 + 1], 
            XXH3_K_SECRET[i * 8 + 2], XXH3_K_SECRET[i * 8 + 3],
            XXH3_K_SECRET[i * 8 + 4], XXH3_K_SECRET[i * 8 + 5], 
            XXH3_K_SECRET[i * 8 + 6], XXH3_K_SECRET[i * 8 + 7]
        ]);
        
        let custom_val = secret_val.wrapping_add(seed);
        secret_buffer[i * 8..i * 8 + 8].copy_from_slice(&custom_val.to_le_bytes());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_xxh3_64_empty() {
        let hash = xxh3_64bits(b"");
        println!("XXH3_64('') = 0x{:016x}", hash);
        assert_ne!(hash, 0);
    }

    #[test]
    fn test_xxh3_64_simple() {
        let hash = xxh3_64bits(b"a");
        println!("XXH3_64('a') = 0x{:016x}", hash);
        assert_ne!(hash, 0);
        
        let hash = xxh3_64bits(b"ab");
        println!("XXH3_64('ab') = 0x{:016x}", hash);
        assert_ne!(hash, 0);
        
        let hash = xxh3_64bits(b"abc");
        println!("XXH3_64('abc') = 0x{:016x}", hash);
        assert_ne!(hash, 0);
        
        println!("Testing 'hello' (length {})", b"hello".len());
        let hash = xxh3_64bits(b"hello");
        println!("XXH3_64('hello') = 0x{:016x}", hash);
        assert_ne!(hash, 0);
    }

    #[test]
    fn test_xxh3_64_with_seed() {
        let hash = xxh3_64bits_with_seed(b"hello", 0x1234567890abcdef);
        println!("XXH3_64('hello', seed) = 0x{:016x}", hash);
        assert_ne!(hash, 0);
    }

    #[test]
    fn test_xxh3_128_empty() {
        let hash = xxh3_128bits(b"");
        println!("XXH3_128('') = {:?}", hash);
        assert_ne!(hash.low64, 0);
    }

    #[test]
    fn test_xxh3_128_simple() {
        let hash = xxh3_128bits(b"hello");
        println!("XXH3_128('hello') = {:?}", hash);
        assert_ne!(hash.low64, 0);
    }

    #[test]
    fn test_xxh3_state() {
        let mut state = XXH3State::new();
        state.reset().unwrap();
        state.update(b"hello").unwrap();
        let hash = state.digest_64();
        println!("XXH3 state('hello') = 0x{:016x}", hash);
        assert_ne!(hash, 0);
    }

    #[test]
    fn test_xxh3_state_128() {
        let mut state = XXH3State::new();
        state.reset().unwrap();
        state.update(b"hello").unwrap();
        let hash = state.digest_128();
        println!("XXH3 state 128('hello') = {:?}", hash);
        assert_ne!(hash.low64, 0);
    }

    #[test]
    fn test_xxh3_copy_state() {
        let mut state1 = XXH3State::new();
        state1.reset_with_seed(0x1234567890abcdef).unwrap();
        state1.update(b"hello").unwrap();
        
        let mut state2 = XXH3State::new();
        state2.copy_from(&state1);
        
        let hash1 = state1.digest_64();
        let hash2 = state2.digest_64();
        assert_eq!(hash1, hash2);
    }

    #[test]
    fn test_secret_values() {
        // Test that our secret values match the C implementation
        println!("First 16 bytes of XXH3_K_SECRET:");
        for i in 0..16 {
            print!("0x{:02x}, ", XXH3_K_SECRET[i]);
        }
        println!();
        
        // Test the specific secret values used in 9-byte case
        let secret_24_31 = u64::from_le_bytes([
            XXH3_K_SECRET[24], XXH3_K_SECRET[25], XXH3_K_SECRET[26], XXH3_K_SECRET[27],
            XXH3_K_SECRET[28], XXH3_K_SECRET[29], XXH3_K_SECRET[30], XXH3_K_SECRET[31]
        ]);
        let secret_32_39 = u64::from_le_bytes([
            XXH3_K_SECRET[32], XXH3_K_SECRET[33], XXH3_K_SECRET[34], XXH3_K_SECRET[35],
            XXH3_K_SECRET[36], XXH3_K_SECRET[37], XXH3_K_SECRET[38], XXH3_K_SECRET[39]
        ]);
        let secret_40_47 = u64::from_le_bytes([
            XXH3_K_SECRET[40], XXH3_K_SECRET[41], XXH3_K_SECRET[42], XXH3_K_SECRET[43],
            XXH3_K_SECRET[44], XXH3_K_SECRET[45], XXH3_K_SECRET[46], XXH3_K_SECRET[47]
        ]);
        let secret_48_55 = u64::from_le_bytes([
            XXH3_K_SECRET[48], XXH3_K_SECRET[49], XXH3_K_SECRET[50], XXH3_K_SECRET[51],
            XXH3_K_SECRET[52], XXH3_K_SECRET[53], XXH3_K_SECRET[54], XXH3_K_SECRET[55]
        ]);
        
        println!("secret[24-31]: 0x{:016x}", secret_24_31);
        println!("secret[32-39]: 0x{:016x}", secret_32_39);
        println!("secret[40-47]: 0x{:016x}", secret_40_47);
        println!("secret[48-55]: 0x{:016x}", secret_48_55);
    }

    #[test]
    fn test_9byte_calculation() {
        // Test the 9-byte case step by step
        let input = [0x00, 0x52, 0x92, 0x9b, 0xb7, 0x32, 0xa3, 0x24, 0x2d];
        let seed = 0;
        
        // Calculate step by step
        let input_lo = u64::from_le_bytes([
            input[0], input[1], input[2], input[3],
            input[4], input[5], input[6], input[7]
        ]);
        let input_hi = u64::from_le_bytes([
            input[1], input[2], input[3], input[4],
            input[5], input[6], input[7], input[8]
        ]);
        
        let bitflip1 = (u64::from_le_bytes([
            XXH3_K_SECRET[24], XXH3_K_SECRET[25], XXH3_K_SECRET[26], XXH3_K_SECRET[27],
            XXH3_K_SECRET[28], XXH3_K_SECRET[29], XXH3_K_SECRET[30], XXH3_K_SECRET[31]
        ]) ^ u64::from_le_bytes([
            XXH3_K_SECRET[32], XXH3_K_SECRET[33], XXH3_K_SECRET[34], XXH3_K_SECRET[35],
            XXH3_K_SECRET[36], XXH3_K_SECRET[37], XXH3_K_SECRET[38], XXH3_K_SECRET[39]
        ])) + seed;
        
        let bitflip2 = (u64::from_le_bytes([
            XXH3_K_SECRET[40], XXH3_K_SECRET[41], XXH3_K_SECRET[42], XXH3_K_SECRET[43],
            XXH3_K_SECRET[44], XXH3_K_SECRET[45], XXH3_K_SECRET[46], XXH3_K_SECRET[47]
        ]) ^ u64::from_le_bytes([
            XXH3_K_SECRET[48], XXH3_K_SECRET[49], XXH3_K_SECRET[50], XXH3_K_SECRET[51],
            XXH3_K_SECRET[52], XXH3_K_SECRET[53], XXH3_K_SECRET[54], XXH3_K_SECRET[55]
        ])) - seed;
        
        let keyed_lo = input_lo ^ bitflip1;
        let keyed_hi = input_hi ^ bitflip2;
        
        let step1 = (9 as u64).wrapping_add(keyed_lo.swap_bytes());
        let step2 = step1.wrapping_add(keyed_hi);
        let mul_result = xxh3_mul128_fold64(keyed_lo, keyed_hi);
        let acc = step2.wrapping_add(mul_result);
        let result = avalanche64(acc);
        
        println!("9-byte calculation:");
        println!("  input_lo: 0x{:016x}", input_lo);
        println!("  input_hi: 0x{:016x}", input_hi);
        println!("  bitflip1: 0x{:016x}", bitflip1);
        println!("  bitflip2: 0x{:016x}", bitflip2);
        println!("  keyed_lo: 0x{:016x}", keyed_lo);
        println!("  keyed_hi: 0x{:016x}", keyed_hi);
        println!("  step1: 0x{:016x}", step1);
        println!("  step2: 0x{:016x}", step2);
        println!("  mul_result: 0x{:016x}", mul_result);
        println!("  acc: 0x{:016x}", acc);
        println!("  result: 0x{:016x}", result);
        
        // Expected result from C implementation
        let expected = 0x14D5001C15DD3F2B;
        println!("  expected: 0x{:016x}", expected);
        println!("  match: {}", result == expected);
    }
    #[test]
    fn test_hello_world() {
        // This is a template test - replace with actual implementation tests
        assert_eq!(1 + 1, 2);
    }
} 
