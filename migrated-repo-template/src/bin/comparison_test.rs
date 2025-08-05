use xxhash::{xxh32, xxh64, xxh3_64bits, xxh3_64bits_with_seed, xxh3_128bits, xxh3_128bits_with_seed, xxh3_64bits_with_secret, xxh3_128bits_with_secret, xxh3_generate_secret_from_seed};

fn main() {
    let test_strings = vec![
        "",
        "a",
        "ab",
        "abc",
        "abcd",
        "abcde",
        "abcdef",
        "abcdefg",
        "abcdefgh",
        "abcdefghi",
        "abcdefghij",
        "abcdefghijk",
        "abcdefghijkl",
        "abcdefghijklm",
        "abcdefghijklmn",
        "abcdefghijklmno",
        "abcdefghijklmnop",
        "hello world",
        "xxHash is a very fast hashing algorithm",
        "This is a longer test string to verify the implementation works correctly",
    ];

    let seed32: u32 = 0x12345678;
    let seed64: u64 = 0x123456789abcdef0;

    println!("=== xxHash Rust Implementation Test ===\n");

    println!("--- XXH32 Tests ---");
    for input in &test_strings {
        let hash = xxh32(input.as_bytes(), 0);
        println!("XXH32('{}', 0x{:08x}) = 0x{:08x}", input, 0, hash);
        let hash = xxh32(input.as_bytes(), seed32);
        println!("XXH32('{}', 0x{:08x}) = 0x{:08x}", input, seed32, hash);
    }

    println!("\n--- XXH64 Tests ---");
    for input in &test_strings {
        let hash = xxh64(input.as_bytes(), 0);
        println!("XXH64('{}', 0x{:016x}) = 0x{:016x}", input, 0, hash);
        let hash = xxh64(input.as_bytes(), seed64);
        println!("XXH64('{}', 0x{:016x}) = 0x{:016x}", input, seed64, hash);
    }

    println!("\n--- XXH3_64 Tests ---");
    for input in &test_strings {
        let hash = xxh3_64bits(input.as_bytes());
        println!("XXH3_64('{}') = 0x{:016x}", input, hash);
        let hash = xxh3_64bits_with_seed(input.as_bytes(), seed64);
        println!("XXH3_64('{}', 0x{:016x}) = 0x{:016x}", input, seed64, hash);
    }

    println!("\n--- XXH3_128 Tests ---");
    for input in &test_strings {
        let hash = xxh3_128bits(input.as_bytes());
        println!("XXH3_128('{}') = 0x{:016x}{:016x}", input, hash.high64, hash.low64);
        let hash = xxh3_128bits_with_seed(input.as_bytes(), seed64);
        println!("XXH3_128('{}', 0x{:016x}) = 0x{:016x}{:016x}", input, seed64, hash.high64, hash.low64);
    }

    println!("\n--- XXH3 Secret Tests ---");
    for input in &test_strings {
        // Create a custom secret based on the default secret
        let mut custom_secret = [0u8; 192];
        xxh3_generate_secret_from_seed(&mut custom_secret, 0);
        let hash = xxh3_64bits_with_secret(input.as_bytes(), &custom_secret);
        println!("XXH3_64_secret('{}') = 0x{:016x}", input, hash);
        
        let hash = xxh3_128bits_with_secret(input.as_bytes(), &custom_secret);
        println!("XXH3_128_secret('{}') = 0x{:016x}{:016x}", input, hash.high64, hash.low64);
    }

    println!("\n=== Test Complete ===");
} 