//! xxHash - Extremely Fast Hash algorithm
//! 
//! This is a Rust implementation of the xxHash algorithm, providing the same
//! functionality as the original C implementation.
//! 
//! xxHash is an extremely fast non-cryptographic hash algorithm, working at RAM speed limits.
//! 
//! It is proposed in four flavors, in three families:
//! 1. XXH32 - Classic 32-bit hash function
//! 2. XXH64 - Classic 64-bit adaptation of XXH32
//! 3. XXH3 - Modern 64-bit and 128-bit hash function family

pub mod xxh32;
pub mod xxh64;
pub mod xxh3;
pub mod common;

// Re-export main types for convenience
pub use xxh32::{
    XXH32, XXH32State, xxh32,
    XXH32Canonical, xxh32_canonical_from_hash, xxh32_hash_from_canonical,
};

pub use xxh64::{
    XXH64, XXH64State, xxh64,
    XXH64Canonical, xxh64_canonical_from_hash, xxh64_hash_from_canonical,
};

pub use xxh3::{
    XXH3_64, XXH3_128, XXH3State, XXH128,
    xxh3_64bits, xxh3_64bits_with_seed, xxh3_64bits_with_secret,
    xxh3_128bits, xxh3_128bits_with_seed, xxh3_128bits_with_secret,
    xxh128, xxh3_generate_secret, xxh3_generate_secret_from_seed,
};

pub use common::{
    XXH128Hash, XXH128Canonical, xxh128_canonical_from_hash, xxh128_hash_from_canonical,
    xxh128_is_equal, xxh128_cmp,
};

/// Error codes for xxHash operations
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XXHError {
    /// Operation completed successfully
    Ok,
    /// An error occurred during the operation
    Error,
}

impl From<XXHError> for Result<(), XXHError> {
    fn from(err: XXHError) -> Self {
        match err {
            XXHError::Ok => Ok(()),
            XXHError::Error => Err(XXHError::Error),
        }
    }
}

/// Version number of the xxHash library
pub const XXH_VERSION_NUMBER: u32 = 0x000B0000; // v0.11.0

/// Get the version number of the xxHash library
pub fn version_number() -> u32 {
    XXH_VERSION_NUMBER
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_version_number() {
        assert_eq!(version_number(), XXH_VERSION_NUMBER);
    }
    
    #[test]
    fn test_hello_world() {
        // This is a template test - replace with actual implementation tests
        assert_eq!(1 + 1, 2);
    }
} 
