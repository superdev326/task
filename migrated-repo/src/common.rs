//! Common utilities and constants for xxHash implementations

/// 32-bit hash type
pub type XXH32Hash = u32;

/// 64-bit hash type
pub type XXH64Hash = u64;

/// 128-bit hash type
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct XXH128Hash {
    pub low64: u64,
    pub high64: u64,
}

impl XXH128Hash {
    /// Create a new 128-bit hash from two 64-bit values
    pub fn new(low64: u64, high64: u64) -> Self {
        Self { low64, high64 }
    }

    /// Check if two 128-bit hashes are equal
    pub fn is_equal(&self, other: &XXH128Hash) -> bool {
        self.low64 == other.low64 && self.high64 == other.high64
    }

    /// Compare two 128-bit hashes
    pub fn cmp(&self, other: &XXH128Hash) -> std::cmp::Ordering {
        match self.high64.cmp(&other.high64) {
            std::cmp::Ordering::Equal => self.low64.cmp(&other.low64),
            other => other,
        }
    }
}

/// Prime constants
pub const PRIME32: u32 = 2654435761;
pub const PRIME64: u64 = 11400714785074694797;

/// XXH32 specific prime constants (matching original C implementation)
pub const PRIME32_1: u32 = 0x9E3779B1;
pub const PRIME32_2: u32 = 0x85EBCA77;
pub const PRIME32_3: u32 = 0xC2B2AE3D;
pub const PRIME32_4: u32 = 0x27D4EB2F;
pub const PRIME32_5: u32 = 0x165667B1;

/// XXH64 specific prime constants (matching original C implementation)
pub const PRIME64_1: u64 = 0x9E3779B185EBCA87;
pub const PRIME64_2: u64 = 0xC2B2AE3D27D4EB4F;
pub const PRIME64_3: u64 = 0x165667B19E3779F9;
pub const PRIME64_4: u64 = 0x85EBCA77C2B2AE63;
pub const PRIME64_5: u64 = 0x27D4EB2F165667C5;

/// Canonical representation of 32-bit hash
#[derive(Debug, Clone, Copy)]
pub struct XXH32Canonical {
    pub digest: [u8; 4],
}

/// Canonical representation of 64-bit hash
#[derive(Debug, Clone, Copy)]
pub struct XXH64Canonical {
    pub digest: [u8; 8],
}

/// Canonical representation of 128-bit hash
#[derive(Debug, Clone, Copy)]
pub struct XXH128Canonical {
    pub digest: [u8; 16],
}

impl XXH128Canonical {
    /// Create a new canonical representation from a hash
    pub fn from_hash(hash: XXH128Hash) -> Self {
        let mut canonical = Self { digest: [0; 16] };
        canonical.set_hash(hash);
        canonical
    }

    /// Set the hash value in big-endian format
    pub fn set_hash(&mut self, hash: XXH128Hash) {
        // Set high64 first (big-endian)
        self.digest[0] = ((hash.high64 >> 56) & 0xFF) as u8;
        self.digest[1] = ((hash.high64 >> 48) & 0xFF) as u8;
        self.digest[2] = ((hash.high64 >> 40) & 0xFF) as u8;
        self.digest[3] = ((hash.high64 >> 32) & 0xFF) as u8;
        self.digest[4] = ((hash.high64 >> 24) & 0xFF) as u8;
        self.digest[5] = ((hash.high64 >> 16) & 0xFF) as u8;
        self.digest[6] = ((hash.high64 >> 8) & 0xFF) as u8;
        self.digest[7] = (hash.high64 & 0xFF) as u8;
        
        // Set low64 second (big-endian)
        self.digest[8] = ((hash.low64 >> 56) & 0xFF) as u8;
        self.digest[9] = ((hash.low64 >> 48) & 0xFF) as u8;
        self.digest[10] = ((hash.low64 >> 40) & 0xFF) as u8;
        self.digest[11] = ((hash.low64 >> 32) & 0xFF) as u8;
        self.digest[12] = ((hash.low64 >> 24) & 0xFF) as u8;
        self.digest[13] = ((hash.low64 >> 16) & 0xFF) as u8;
        self.digest[14] = ((hash.low64 >> 8) & 0xFF) as u8;
        self.digest[15] = (hash.low64 & 0xFF) as u8;
    }

    /// Get the hash value from big-endian format
    pub fn get_hash(&self) -> XXH128Hash {
        let high64 = ((self.digest[0] as u64) << 56) |
                     ((self.digest[1] as u64) << 48) |
                     ((self.digest[2] as u64) << 40) |
                     ((self.digest[3] as u64) << 32) |
                     ((self.digest[4] as u64) << 24) |
                     ((self.digest[5] as u64) << 16) |
                     ((self.digest[6] as u64) << 8) |
                     (self.digest[7] as u64);
        
        let low64 = ((self.digest[8] as u64) << 56) |
                    ((self.digest[9] as u64) << 48) |
                    ((self.digest[10] as u64) << 40) |
                    ((self.digest[11] as u64) << 32) |
                    ((self.digest[12] as u64) << 24) |
                    ((self.digest[13] as u64) << 16) |
                    ((self.digest[14] as u64) << 8) |
                    (self.digest[15] as u64);
        
        XXH128Hash::new(low64, high64)
    }
}

impl Default for XXH128Canonical {
    fn default() -> Self {
        Self { digest: [0; 16] }
    }
}

/// Check if the system is little endian
pub fn is_little_endian() -> bool {
    #[cfg(target_endian = "little")]
    {
        true
    }
    #[cfg(target_endian = "big")]
    {
        false
    }
}

/// Read a 32-bit value from memory (little endian)
#[inline]
pub fn read_le32(ptr: &[u8]) -> u32 {
    if ptr.len() < 4 {
        return 0;
    }
    u32::from_le_bytes([ptr[0], ptr[1], ptr[2], ptr[3]])
}

/// Read a 64-bit value from memory (little endian)
#[inline]
pub fn read_le64(ptr: &[u8]) -> u64 {
    if ptr.len() < 8 {
        return 0;
    }
    u64::from_le_bytes([
        ptr[0], ptr[1], ptr[2], ptr[3], ptr[4], ptr[5], ptr[6], ptr[7]
    ])
}

/// Read a 32-bit value from memory (big endian)
#[inline]
pub fn read_be32(ptr: &[u8]) -> u32 {
    if ptr.len() < 4 {
        return 0;
    }
    u32::from_be_bytes([ptr[0], ptr[1], ptr[2], ptr[3]])
}

/// Read a 64-bit value from memory (big endian)
#[inline]
pub fn read_be64(ptr: &[u8]) -> u64 {
    if ptr.len() < 8 {
        return 0;
    }
    u64::from_be_bytes([
        ptr[0], ptr[1], ptr[2], ptr[3], ptr[4], ptr[5], ptr[6], ptr[7]
    ])
}

/// Write a 64-bit value to memory (little endian)
#[inline]
pub fn write_le64(dst: &mut [u8], value: u64) {
    if dst.len() >= 8 {
        let bytes = value.to_le_bytes();
        dst[..8].copy_from_slice(&bytes);
    }
}

/// Rotate left for 32-bit values
#[inline]
pub fn rotl32(x: u32, r: u32) -> u32 {
    x.rotate_left(r)
}

/// Rotate left for 64-bit values
#[inline]
pub fn rotl64(x: u64, r: u32) -> u64 {
    x.rotate_left(r)
}

/// 32-bit avalanche function
#[inline]
pub fn avalanche32(h32: u32) -> u32 {
    let mut h = h32;
    h ^= h >> 15;
    h = h.wrapping_mul(PRIME32_2);
    h ^= h >> 13;
    h = h.wrapping_mul(PRIME32_3);
    h ^= h >> 16;
    h
}

/// 64-bit avalanche function
#[inline]
pub fn avalanche64(h64: u64) -> u64 {
    let mut h = h64;
    h ^= h >> 33;
    h = h.wrapping_mul(PRIME64_2);
    h ^= h >> 29;
    h = h.wrapping_mul(PRIME64_3);
    h ^= h >> 32;
    h
}

/// Convert canonical 32-bit hash to regular hash
pub fn hash_from_canonical32(canonical: &XXH32Canonical) -> u32 {
    if is_little_endian() {
        read_le32(&canonical.digest)
    } else {
        read_be32(&canonical.digest)
    }
}

/// Convert canonical 64-bit hash to regular hash
pub fn hash_from_canonical64(canonical: &XXH64Canonical) -> u64 {
    if is_little_endian() {
        read_le64(&canonical.digest)
    } else {
        read_be64(&canonical.digest)
    }
}

/// Convert canonical 128-bit hash to regular hash
pub fn hash_from_canonical128(canonical: &XXH128Canonical) -> XXH128Hash {
    if is_little_endian() {
        XXH128Hash::new(
            read_le64(&canonical.digest[0..8]),
            read_le64(&canonical.digest[8..16])
        )
    } else {
        XXH128Hash::new(
            read_be64(&canonical.digest[0..8]),
            read_be64(&canonical.digest[8..16])
        )
    }
}

/// Convert 32-bit hash to canonical form
pub fn canonical_from_hash32(hash: u32) -> XXH32Canonical {
    let mut canonical = XXH32Canonical { digest: [0; 4] };
    if is_little_endian() {
        canonical.digest.copy_from_slice(&hash.to_le_bytes());
    } else {
        canonical.digest.copy_from_slice(&hash.to_be_bytes());
    }
    canonical
}

/// Convert 64-bit hash to canonical form
pub fn canonical_from_hash64(hash: u64) -> XXH64Canonical {
    let mut canonical = XXH64Canonical { digest: [0; 8] };
    if is_little_endian() {
        canonical.digest.copy_from_slice(&hash.to_le_bytes());
    } else {
        canonical.digest.copy_from_slice(&hash.to_be_bytes());
    }
    canonical
}

/// Convert 128-bit hash to canonical form
pub fn canonical_from_hash128(hash: &XXH128Hash) -> XXH128Canonical {
    let mut canonical = XXH128Canonical { digest: [0; 16] };
    if is_little_endian() {
        canonical.digest[0..8].copy_from_slice(&hash.low64.to_le_bytes());
        canonical.digest[8..16].copy_from_slice(&hash.high64.to_le_bytes());
    } else {
        canonical.digest[0..8].copy_from_slice(&hash.low64.to_be_bytes());
        canonical.digest[8..16].copy_from_slice(&hash.high64.to_be_bytes());
    }
    canonical
}

// Public API functions for canonical conversion
pub fn xxh128_canonical_from_hash(dst: &mut XXH128Canonical, hash: XXH128Hash) {
    dst.set_hash(hash);
}

pub fn xxh128_hash_from_canonical(src: &XXH128Canonical) -> XXH128Hash {
    src.get_hash()
}

// XXH128 utility functions
pub fn xxh128_is_equal(h1: XXH128Hash, h2: XXH128Hash) -> bool {
    h1.low64 == h2.low64 && h1.high64 == h2.high64
}

pub fn xxh128_cmp(h128_1: &XXH128Hash, h128_2: &XXH128Hash) -> i32 {
    if h128_1.high64 < h128_2.high64 {
        -1
    } else if h128_1.high64 > h128_2.high64 {
        1
    } else if h128_1.low64 < h128_2.low64 {
        -1
    } else if h128_1.low64 > h128_2.low64 {
        1
    } else {
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_endianness() {
        // This test just ensures the function doesn't panic
        let _ = is_little_endian();
    }

    #[test]
    fn test_read_le32() {
        let data = [0x12, 0x34, 0x56, 0x78];
        assert_eq!(read_le32(&data), 0x78563412);
    }

    #[test]
    fn test_read_le64() {
        let data = [0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0];
        assert_eq!(read_le64(&data), 0xf0debc9a78563412);
    }

    #[test]
    fn test_rotl32() {
        assert_eq!(rotl32(0x12345678, 8), 0x34567812);
    }

    #[test]
    fn test_rotl64() {
        assert_eq!(rotl64(0x123456789abcdef0, 8), 0x3456789abcdef012);
    }

    #[test]
    fn test_avalanche32() {
        let result = avalanche32(0x12345678);
        assert_ne!(result, 0x12345678);
    }

    #[test]
    fn test_avalanche64() {
        let result = avalanche64(0x123456789abcdef0);
        assert_ne!(result, 0x123456789abcdef0);
    }

    #[test]
    fn test_xxh128_hash() {
        let hash1 = XXH128Hash::new(0x123456789abcdef0, 0xfedcba9876543210);
        let hash2 = XXH128Hash::new(0x123456789abcdef0, 0xfedcba9876543210);
        let hash3 = XXH128Hash::new(0x123456789abcdef0, 0xfedcba9876543211);
        
        assert!(hash1.is_equal(&hash2));
        assert!(!hash1.is_equal(&hash3));
    }
} 