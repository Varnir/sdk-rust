//! L1 destination validation, run by `send` before anything is looked up,
//! signed or sent (core contract section 5.2).
//!
//! One rule per address family, chosen by the NETWORK's registry family:
//! - `evm`: `0x` + 40 hex. A mixed-case address must carry a valid EIP-55
//!   checksum; all-lower or all-upper carries none and is accepted.
//! - `tron`: a base58check T-address (21 bytes, version byte `0x41`).
//! - `bitcoin`: btc-core's rules for the network ([`crate::bitcoin`]).
//!
//! Any other family FAILS CLOSED: it is refused, naming the family. Pinned by `tests/vectors/addresses.json`,
//! generated from the TypeScript reference. Keccak-256 (EIP-55 uses the
//! original Keccak padding, not NIST SHA-3) is a hash function, written out
//! here because the `sha2` crate this SDK uses does not have it.

use crate::bitcoin::{base58check_decode, decode_btc_address};
use crate::errors::VarnirError;
use crate::networks::registry_entry;

const RC: [u64; 24] = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808a, 0x8000000080008000,
    0x000000000000808b, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008a, 0x0000000000000088, 0x0000000080008009, 0x000000008000000a,
    0x000000008000808b, 0x800000000000008b, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800a, 0x800000008000000a,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
];
const ROT: [[u32; 5]; 5] = [
    [0, 36, 3, 41, 18],
    [1, 44, 10, 45, 2],
    [62, 6, 43, 15, 61],
    [28, 55, 25, 21, 56],
    [27, 20, 39, 8, 14],
];

fn keccak_f(a: &mut [[u64; 5]; 5]) {
    for rc in RC {
        let mut c = [0u64; 5];
        for x in 0..5 {
            c[x] = a[x][0] ^ a[x][1] ^ a[x][2] ^ a[x][3] ^ a[x][4];
        }
        let mut d = [0u64; 5];
        for x in 0..5 {
            d[x] = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
        }
        let mut b = [[0u64; 5]; 5];
        for x in 0..5 {
            for y in 0..5 {
                b[y][(2 * x + 3 * y) % 5] = (a[x][y] ^ d[x]).rotate_left(ROT[x][y]);
            }
        }
        for x in 0..5 {
            for y in 0..5 {
                a[x][y] = b[x][y] ^ (!b[(x + 1) % 5][y] & b[(x + 2) % 5][y]);
            }
        }
        a[0][0] ^= rc;
    }
}

/// Ethereum's Keccak-256 (original padding).
pub fn keccak256(data: &[u8]) -> [u8; 32] {
    const RATE: usize = 136;
    let mut padded = data.to_vec();
    padded.push(0x01);
    while padded.len() % RATE != 0 {
        padded.push(0);
    }
    let last = padded.len() - 1;
    padded[last] |= 0x80;
    let mut state = [[0u64; 5]; 5];
    for block in padded.chunks(RATE) {
        for i in 0..RATE / 8 {
            let mut lane = [0u8; 8];
            lane.copy_from_slice(&block[8 * i..8 * i + 8]);
            state[i % 5][i / 5] ^= u64::from_le_bytes(lane);
        }
        keccak_f(&mut state);
    }
    let mut out = [0u8; 32];
    for i in 0..4 {
        out[8 * i..8 * i + 8].copy_from_slice(&state[i % 5][i / 5].to_le_bytes());
    }
    out
}

fn is_evm_shape(address: &str) -> bool {
    address.len() == 42
        && address.starts_with("0x")
        && address[2..].bytes().all(|b| b.is_ascii_hexdigit())
}

fn evm_checksum_ok(address: &str) -> bool {
    let body = &address[2..];
    if body == body.to_lowercase() || body == body.to_uppercase() {
        return true;
    }
    let lower = body.to_lowercase();
    let digest = keccak256(lower.as_bytes());
    let expected: String = lower
        .chars()
        .enumerate()
        .map(|(i, c)| {
            let nibble = if i % 2 == 0 { digest[i / 2] >> 4 } else { digest[i / 2] & 0x0f };
            if nibble >= 8 { c.to_ascii_uppercase() } else { c }
        })
        .collect();
    expected == body
}

fn tron_ok(address: &str) -> bool {
    match base58check_decode(address) {
        Ok(payload) => payload.len() == 21 && payload[0] == 0x41 && address.len() == 34,
        Err(_) => false,
    }
}

/// Why `address` is not a valid destination on `network` (any registry code
/// or alias, enabled or not), or `None` when it is. An unknown network is
/// itself a problem.
pub fn l1_address_problem(network: &str, address: &str) -> Option<String> {
    let Some(entry) = registry_entry(network) else {
        return Some(format!("unknown chain {network:?}"));
    };
    if address.is_empty() {
        return Some("the address is empty".to_string());
    }
    match entry.family.as_str() {
        "evm" => {
            if !is_evm_shape(address) {
                return Some(format!(
                    "{address} is not an EVM address (0x and 40 hex characters) for {}",
                    entry.canonical
                ));
            }
            if !evm_checksum_ok(address) {
                return Some(format!("{address} fails its EIP-55 checksum"));
            }
            None
        }
        "tron" => (!tron_ok(address)).then(|| {
            format!(
                "{address} is not a valid Tron address (base58check, starts with T) for {}",
                entry.canonical
            )
        }),
        "bitcoin" => decode_btc_address(&entry.canonical, address).err().map(|e| {
            format!("{address} is not a valid Bitcoin address for {}: {}", entry.canonical, e.message)
        }),
        other => Some(format!(
            "{} is in the '{other}' address family, which has no destination rules; refusing rather than send unchecked",
            entry.canonical
        )),
    }
}

/// Whether `address` is a valid destination on `network`.
pub fn is_valid_l1_address(network: &str, address: &str) -> bool {
    l1_address_problem(network, address).is_none()
}

/// `Validation` error naming the problem; `Ok` when valid.
pub fn assert_valid_l1_address(network: &str, address: &str) -> Result<(), VarnirError> {
    match l1_address_problem(network, address) {
        Some(problem) => Err(VarnirError::validation(problem)),
        None => Ok(()),
    }
}
