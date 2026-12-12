//! A JSON reader that keeps field order.
//!
//! Responses are read with `serde_json` everywhere else in this crate, and
//! that is the right tool: for a balance or a receipt, key order carries no
//! meaning. A RESTING ORDER is the exception. Its signature is verified
//! in-contract over the exact bytes the maker signed, so an order that comes
//! back off a gateway's book has to be re-emitted in the order it arrived in
//! or no order read from a book could ever be filled.
//!
//! `serde_json` sorts keys into a `BTreeMap` unless its crate-wide
//! `preserve_order` feature is on, and turning that on from a library changes
//! `serde_json` for everything else in the consumer's binary - upstream
//! declined to do it for exactly that reason (see `activeledger::canonical`).
//! So the round trip that must preserve order is parsed here instead, into
//! upstream's own ordered [`Value`], which is also what the transaction
//! builders and the canonical serialiser already speak.

use activeledger::canonical::{Object, Value};

use crate::VarnirError;

/// Parses JSON text into upstream's ordered value, keys in the order read.
pub fn parse_ordered(text: &str) -> Result<Value, VarnirError> {
    let bytes: Vec<char> = text.chars().collect();
    let mut parser = Parser { chars: &bytes, at: 0 };
    parser.skip_whitespace();
    let value = parser.value()?;
    parser.skip_whitespace();
    if parser.at != parser.chars.len() {
        return Err(bad("trailing characters after the JSON value"));
    }
    Ok(value)
}

fn bad(what: &str) -> VarnirError {
    VarnirError::validation(format!("could not read JSON: {what}"))
}

struct Parser<'a> {
    chars: &'a [char],
    at: usize,
}

impl Parser<'_> {
    fn peek(&self) -> Option<char> {
        self.chars.get(self.at).copied()
    }

    fn next(&mut self) -> Option<char> {
        let c = self.peek();
        if c.is_some() {
            self.at += 1;
        }
        c
    }

    fn skip_whitespace(&mut self) {
        while matches!(self.peek(), Some(' ' | '\t' | '\n' | '\r')) {
            self.at += 1;
        }
    }

    fn expect(&mut self, c: char) -> Result<(), VarnirError> {
        if self.next() == Some(c) {
            Ok(())
        } else {
            Err(bad(&format!("expected {c:?}")))
        }
    }

    fn literal(&mut self, word: &str) -> Result<(), VarnirError> {
        for want in word.chars() {
            if self.next() != Some(want) {
                return Err(bad(&format!("expected {word:?}")));
            }
        }
        Ok(())
    }

    fn value(&mut self) -> Result<Value, VarnirError> {
        match self.peek().ok_or_else(|| bad("ended early"))? {
            '{' => self.object(),
            '[' => self.array(),
            '"' => self.string().map(Value::String),
            't' => self.literal("true").map(|()| Value::Bool(true)),
            'f' => self.literal("false").map(|()| Value::Bool(false)),
            'n' => self.literal("null").map(|()| Value::Null),
            _ => self.number(),
        }
    }

    fn object(&mut self) -> Result<Value, VarnirError> {
        self.expect('{')?;
        let mut out = Object::new();
        self.skip_whitespace();
        if self.peek() == Some('}') {
            self.at += 1;
            return Ok(Value::Object(out));
        }
        loop {
            self.skip_whitespace();
            let key = self.string()?;
            self.skip_whitespace();
            self.expect(':')?;
            self.skip_whitespace();
            let value = self.value()?;
            out.insert(key, value);
            self.skip_whitespace();
            match self.next() {
                Some(',') => continue,
                Some('}') => return Ok(Value::Object(out)),
                _ => return Err(bad("expected ',' or '}' in an object")),
            }
        }
    }

    fn array(&mut self) -> Result<Value, VarnirError> {
        self.expect('[')?;
        let mut out = Vec::new();
        self.skip_whitespace();
        if self.peek() == Some(']') {
            self.at += 1;
            return Ok(Value::Array(out));
        }
        loop {
            self.skip_whitespace();
            out.push(self.value()?);
            self.skip_whitespace();
            match self.next() {
                Some(',') => continue,
                Some(']') => return Ok(Value::Array(out)),
                _ => return Err(bad("expected ',' or ']' in an array")),
            }
        }
    }

    fn string(&mut self) -> Result<String, VarnirError> {
        self.expect('"')?;
        let mut out = String::new();
        loop {
            match self.next().ok_or_else(|| bad("a string never closed"))? {
                '"' => return Ok(out),
                '\\' => match self.next().ok_or_else(|| bad("an escape never finished"))? {
                    '"' => out.push('"'),
                    '\\' => out.push('\\'),
                    '/' => out.push('/'),
                    'b' => out.push('\u{8}'),
                    'f' => out.push('\u{c}'),
                    'n' => out.push('\n'),
                    'r' => out.push('\r'),
                    't' => out.push('\t'),
                    'u' => out.push(self.unicode_escape()?),
                    other => return Err(bad(&format!("unknown escape \\{other}"))),
                },
                c => out.push(c),
            }
        }
    }

    /// A `\uXXXX` escape, joining a surrogate pair when it finds one.
    ///
    /// JavaScript emits a pair for anything above the basic plane, so a reader
    /// that took each half on its own would turn one emoji into two
    /// replacement characters - and the re-serialised order would no longer be
    /// the bytes the maker signed.
    fn unicode_escape(&mut self) -> Result<char, VarnirError> {
        let first = self.hex4()?;
        if (0xD800..0xDC00).contains(&first) {
            if self.peek() == Some('\\') {
                self.at += 1;
                self.expect('u')?;
                let second = self.hex4()?;
                let combined = 0x10000 + ((first - 0xD800) << 10) + (second - 0xDC00);
                return char::from_u32(combined).ok_or_else(|| bad("a surrogate pair is not a character"));
            }
            return Err(bad("a lone high surrogate"));
        }
        char::from_u32(first).ok_or_else(|| bad("not a character"))
    }

    fn hex4(&mut self) -> Result<u32, VarnirError> {
        let mut value = 0u32;
        for _ in 0..4 {
            let c = self.next().ok_or_else(|| bad("a \\u escape ended early"))?;
            let digit = c.to_digit(16).ok_or_else(|| bad("a \\u escape is not hex"))?;
            value = value * 16 + digit;
        }
        Ok(value)
    }

    /// A number, kept as an INTEGER whenever it is one.
    ///
    /// `$expire` and every amount that rides inside an order are integers, and
    /// routing them through an f64 would re-emit `1800000000000` as
    /// `1800000000000.0` at best and lose digits at worst - either way a
    /// different signed message.
    fn number(&mut self) -> Result<Value, VarnirError> {
        let start = self.at;
        if self.peek() == Some('-') {
            self.at += 1;
        }
        while matches!(self.peek(), Some(c) if c.is_ascii_digit() || matches!(c, '.' | 'e' | 'E' | '+' | '-')) {
            self.at += 1;
        }
        let text: String = self.chars[start..self.at].iter().collect();
        if text.is_empty() {
            return Err(bad("expected a value"));
        }
        if !text.contains(['.', 'e', 'E']) {
            if let Ok(i) = text.parse::<i64>() {
                return Ok(Value::Integer(i));
            }
        }
        text.parse::<f64>()
            .map(Value::Number)
            .map_err(|_| bad(&format!("{text} is not a number")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use activeledger::canonical;

    /// The property the whole module exists for: what went in comes back out
    /// byte for byte, keys in their original order rather than sorted.
    #[test]
    fn a_round_trip_preserves_field_order() {
        let text = r##"{"maker":"abc","give":{"network":"TRX-NILE","token":"#native","amount":"1500000"},"expire":1800000000000,"salt":"0f","domain":{"namespace":"varnir","contract":"c1"}}"##;
        let parsed = parse_ordered(text).unwrap();
        assert_eq!(canonical::to_string(&parsed).unwrap(), text);
    }

    #[test]
    fn escapes_and_nesting_survive() {
        let text = r#"{"a":["x\"y",null,true,-1.5,{}],"b":"A😀"}"#;
        let parsed = parse_ordered(text).unwrap();
        assert_eq!(
            canonical::to_string(&parsed).unwrap(),
            "{\"a\":[\"x\\\"y\",null,true,-1.5,{}],\"b\":\"A\u{1f600}\"}"
        );
    }

    #[test]
    fn rubbish_is_refused_rather_than_guessed() {
        assert!(parse_ordered("{\"a\":}").is_err());
        assert!(parse_ordered("").is_err());
        assert!(parse_ordered("{} {}").is_err());
    }
}
