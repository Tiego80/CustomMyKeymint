//! OS-backed randomness for local SOTER material.
//!
//! BoringSSL's `RAND_bytes` is the only randomness source this crate links, so
//! it is used for the identifiers and session values that need to be
//! unguessable.

/// Fills `dest` with bytes from BoringSSL's CSPRNG and returns the first four
/// bytes as a little-endian word.
///
/// `RAND_bytes` answers a request larger than `i32::MAX` or without a working
/// entropy source with an error rather than short output; every caller here
/// passes a small fixed buffer, so a failure is fatal to the process state it
/// would otherwise have to invent.
fn fill(dest: &mut [u8]) {
    openssl::rand::rand_bytes(dest).expect("BoringSSL RAND_bytes failed");
}

/// A 32-bit value from the CSPRNG.
pub fn next_u32() -> u32 {
    let mut bytes = [0u8; 4];
    fill(&mut bytes);
    u32::from_le_bytes(bytes)
}

/// A 64-bit value from the CSPRNG.
pub fn next_u64() -> u64 {
    let mut bytes = [0u8; 8];
    fill(&mut bytes);
    u64::from_le_bytes(bytes)
}

/// Fills `dest` with bytes from the CSPRNG.
pub fn fill_bytes(dest: &mut [u8]) {
    fill(dest);
}
