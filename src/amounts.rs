//! Converting between human decimal amounts and the chain's smallest unit.
//!
//! Amounts are `&str`/`String` throughout, and there is deliberately no `f64`
//! entry point. A float cannot hold 18 decimal places; at wei scale the
//! rounding error is whole tokens, and an API that accepts one invites a
//! caller to lose precision before this code is reached. Every Varnir SDK
//! makes the same choice.
//!
//! The arithmetic is string-based rather than integer-based so that an
//! 18-decimal amount cannot overflow. `u128` would in fact hold these values,
//! but the moment someone raises the decimals or the balance the ceiling
//! arrives silently - and a silent wrong amount is the failure this whole
//! module exists to prevent.

use crate::VarnirError;

/// Converts a human decimal amount to the chain's smallest unit.
///
/// Excess precision is an ERROR rather than truncation: truncating moves a
/// different amount than the caller wrote, and does it quietly.
///
/// A LEADING DOT IS VALID. The reference accepts `".5"` and the shared vectors
/// pin it to `500000` at 6 decimals. The PHP port rejected it initially - a
/// divergence only the vectors caught, because every hand-written example
/// happens to carry a leading digit.
pub fn to_raw(amount: &str, decimals: u32) -> Result<String, VarnirError> {
    let trimmed = amount.trim();
    if trimmed.is_empty() {
        return Err(VarnirError::validation("amount must not be empty"));
    }
    if !is_plain_decimal(trimmed) {
        return Err(VarnirError::validation(format!(
            "{amount:?} is not a plain non-negative decimal amount"
        )));
    }

    let (whole, frac) = match trimmed.split_once('.') {
        Some((w, f)) => (w, f),
        None => (trimmed, ""),
    };

    let decimals = decimals as usize;
    if frac.len() > decimals {
        return Err(VarnirError::validation(format!(
            "{amount:?} has more precision than this asset's {decimals} decimals - refusing rather \
             than truncating, because truncating would move a different amount than you wrote"
        )));
    }

    let mut digits = String::with_capacity(whole.len() + decimals);
    digits.push_str(whole);
    digits.push_str(frac);
    for _ in 0..(decimals - frac.len()) {
        digits.push('0');
    }

    let trimmed_leading = digits.trim_start_matches('0');
    Ok(if trimmed_leading.is_empty() {
        "0".to_string()
    } else {
        trimmed_leading.to_string()
    })
}

/// Converts a smallest-unit integer back to a human decimal string, with no
/// trailing zeros and no trailing dot.
pub fn from_raw(raw: &str, decimals: u32) -> Result<String, VarnirError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(VarnirError::validation("raw amount must not be empty"));
    }
    if !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return Err(VarnirError::validation(format!(
            "{raw:?} is not a non-negative integer in smallest units"
        )));
    }

    let digits = trimmed.trim_start_matches('0');
    let digits = if digits.is_empty() { "0" } else { digits };
    let decimals = decimals as usize;
    if decimals == 0 {
        return Ok(digits.to_string());
    }

    let padded = if digits.len() <= decimals {
        format!("{}{}", "0".repeat(decimals - digits.len() + 1), digits)
    } else {
        digits.to_string()
    };

    let split = padded.len() - decimals;
    let whole = &padded[..split];
    let frac = padded[split..].trim_end_matches('0');

    Ok(if frac.is_empty() {
        whole.to_string()
    } else {
        format!("{whole}.{frac}")
    })
}

/// Digits with at most one dot - no sign, no exponent, no whitespace inside.
///
/// Exponential notation is the specific hazard: a caller who formats through a
/// float arrives with `"1e-7"`, which a looser parser would read as something
/// else entirely.
fn is_plain_decimal(s: &str) -> bool {
    if s.is_empty() || s == "." {
        return false;
    }
    let mut seen_dot = false;
    for c in s.chars() {
        match c {
            '0'..='9' => {}
            '.' if !seen_dot => seen_dot = true,
            _ => return false,
        }
    }
    true
}
