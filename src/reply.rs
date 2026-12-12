//! The parser for a ledger node's reply to `POST /a/stream`.
//!
//! A node is untrusted, so this is not serde_json, for four reasons the port
//! spec (the tenant-tag and node-reads port spec, "Hostile replies")
//! requires and serde_json cannot give:
//!
//! - **Depth without recursion.** A value deeper than `max_level` is checked
//!   for being well-formed by an iterative scan and then kept as
//!   [`Node::TooDeep`]; it is never built. So the tree this returns is at most
//!   `max_level + 1` deep, and neither the parse, the walk over it, nor its
//!   drop can overflow a stack, however deep the text is. (Text that is deep
//!   AND well-formed silences only the id that holds it; text that is not JSON
//!   at all fails the whole reply.)
//! - **Numbers stay as the double they parse to.** `1e999` is a number
//!   (Infinity), kept as such so only the id holding it is silenced, instead
//!   of failing the whole reply as serde_json does.
//! - **Strings are UTF-16.** JavaScript keeps a lone surrogate (`"\ud800"`);
//!   a Rust `String` cannot, so strings are held as UTF-16 code units and two
//!   nodes that send the same lone surrogate agree, as they do in the reference.
//! - **Duplicate keys: the last wins** (`JSON.parse`), and object keys sort by
//!   UTF-16 code unit, which is how JavaScript sorts them.
//!
//! The grammar is RFC 8259 exactly: no `NaN`/`Infinity`/`+1`/`.5`/`1.`/`01`, no
//! trailing comma, no comments, no extra text after the value.

use std::collections::BTreeMap;

/// Most values (scalars, containers and object keys, counted together, also
/// inside a too-deep container) one reply may hold. The body is capped at 8 MB,
/// but `1,1,1,...` is two bytes a value: without a budget that body would
/// expand to hundreds of MB per node, four nodes at once. Past the budget the
/// whole reply is no answer. At about 32 bytes a node this is a worst case of
/// roughly 64 MB per node (vector growth included); an honest state document
/// is far below it.
pub(crate) const MAX_VALUES: usize = 1_000_000;

pub(crate) enum Node {
    Null,
    Bool(bool),
    /// The double the text parses to (possibly infinite). The text is not kept:
    /// an owned string per number would multiply the memory a body costs.
    Num { value: f64 },
    Str(Vec<u16>),
    Arr(Vec<Node>),
    Obj(BTreeMap<Vec<u16>, Node>),
    /// A container nested past the limit: well-formed, not stored.
    TooDeep,
}

impl Node {
    pub(crate) fn is_object(&self) -> bool {
        matches!(self, Node::Obj(_))
    }

    pub(crate) fn get(&self, key: &str) -> Option<&Node> {
        match self {
            Node::Obj(map) => map.get(&key.encode_utf16().collect::<Vec<u16>>()),
            _ => None,
        }
    }

    pub(crate) fn as_utf16(&self) -> Option<&[u16]> {
        match self {
            Node::Str(s) => Some(s),
            _ => None,
        }
    }
}

/// Parses `text`. The top-level value is level 0, its elements level 1 and so
/// on; a container at a level above `max_level` becomes [`Node::TooDeep`].
pub(crate) fn parse(text: &str, max_level: usize) -> Result<Node, String> {
    let mut p = Parser { s: text, at: 0, max_level, values: 0 };
    let node = p.value(0)?;
    p.ws();
    if p.at != p.s.len() {
        return Err(format!("unexpected text at byte {}", p.at));
    }
    Ok(node)
}

struct Parser<'a> {
    s: &'a str,
    at: usize,
    max_level: usize,
    /// Values and object keys seen so far, against [`MAX_VALUES`].
    values: usize,
}

impl Parser<'_> {
    fn peek(&self) -> Option<u8> {
        self.s.as_bytes().get(self.at).copied()
    }

    fn ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.at += 1;
        }
    }

    fn fail<T>(&self, what: &str) -> Result<T, String> {
        Err(format!("{what} at byte {}", self.at))
    }

    fn expect(&mut self, byte: u8) -> Result<(), String> {
        if self.peek() == Some(byte) {
            self.at += 1;
            Ok(())
        } else {
            self.fail(&format!("expected '{}'", byte as char))
        }
    }

    /// Recursion happens only here, and only down to `max_level + 1` frames.
    fn value(&mut self, level: usize) -> Result<Node, String> {
        self.count()?;
        self.ws();
        match self.peek() {
            Some(b'[') => {
                if level > self.max_level {
                    self.skip_container()?;
                    return Ok(Node::TooDeep);
                }
                self.at += 1;
                let mut items = Vec::new();
                self.ws();
                if self.peek() == Some(b']') {
                    self.at += 1;
                    return Ok(Node::Arr(items));
                }
                loop {
                    items.push(self.value(level + 1)?);
                    self.ws();
                    match self.peek() {
                        Some(b',') => self.at += 1,
                        Some(b']') => {
                            self.at += 1;
                            return Ok(Node::Arr(items));
                        }
                        _ => return self.fail("expected ',' or ']'"),
                    }
                }
            }
            Some(b'{') => {
                if level > self.max_level {
                    self.skip_container()?;
                    return Ok(Node::TooDeep);
                }
                self.at += 1;
                let mut map = BTreeMap::new();
                self.ws();
                if self.peek() == Some(b'}') {
                    self.at += 1;
                    return Ok(Node::Obj(map));
                }
                loop {
                    let key = self.key()?;
                    let value = self.value(level + 1)?;
                    map.insert(key, value); // the last duplicate wins
                    self.ws();
                    match self.peek() {
                        Some(b',') => self.at += 1,
                        Some(b'}') => {
                            self.at += 1;
                            return Ok(Node::Obj(map));
                        }
                        _ => return self.fail("expected ',' or '}'"),
                    }
                }
            }
            _ => self.scalar(),
        }
    }

    fn count(&mut self) -> Result<(), String> {
        self.values += 1;
        if self.values > MAX_VALUES {
            return Err(format!("reply holds more than {MAX_VALUES} values"));
        }
        Ok(())
    }

    fn key(&mut self) -> Result<Vec<u16>, String> {
        self.count()?;
        self.ws();
        let key = self.string()?;
        self.ws();
        self.expect(b':')?;
        Ok(key)
    }

    /// Validates one container (at `self.at`, which is its opening bracket)
    /// without storing it and without recursion: an explicit stack of the
    /// open brackets, one byte each.
    fn skip_container(&mut self) -> Result<(), String> {
        let mut open: Vec<u8> = Vec::new();
        loop {
            // A value is expected here.
            self.count()?;
            self.ws();
            let complete = match self.peek() {
                Some(b @ (b'[' | b'{')) => {
                    self.at += 1;
                    self.ws();
                    let close = if b == b'[' { b']' } else { b'}' };
                    if self.peek() == Some(close) {
                        self.at += 1;
                        true
                    } else {
                        open.push(b);
                        if b == b'{' {
                            self.key()?;
                        }
                        false
                    }
                }
                _ => {
                    self.scalar()?;
                    true
                }
            };
            if !complete {
                continue;
            }
            // A value just ended: close what it closes, or move to the next one.
            loop {
                let Some(&kind) = open.last() else { return Ok(()) };
                self.ws();
                match (kind, self.peek()) {
                    (b'[', Some(b',')) => {
                        self.at += 1;
                        break;
                    }
                    (b'{', Some(b',')) => {
                        self.at += 1;
                        self.key()?;
                        break;
                    }
                    (b'[', Some(b']')) | (b'{', Some(b'}')) => {
                        self.at += 1;
                        open.pop();
                    }
                    _ => return self.fail("expected ',' or a closing bracket"),
                }
            }
        }
    }

    fn scalar(&mut self) -> Result<Node, String> {
        match self.peek() {
            Some(b'"') => Ok(Node::Str(self.string()?)),
            Some(b't') => self.literal("true", Node::Bool(true)),
            Some(b'f') => self.literal("false", Node::Bool(false)),
            Some(b'n') => self.literal("null", Node::Null),
            Some(b'-' | b'0'..=b'9') => self.number(),
            Some(_) => self.fail("not a JSON value"),
            None => self.fail("the text ended"),
        }
    }

    fn literal(&mut self, word: &str, node: Node) -> Result<Node, String> {
        if self.s[self.at..].starts_with(word) {
            self.at += word.len();
            Ok(node)
        } else {
            self.fail("not a JSON value")
        }
    }

    fn digits(&mut self) -> usize {
        let start = self.at;
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.at += 1;
        }
        self.at - start
    }

    fn number(&mut self) -> Result<Node, String> {
        let start = self.at;
        if self.peek() == Some(b'-') {
            self.at += 1;
        }
        match self.peek() {
            Some(b'0') => self.at += 1, // a leading zero ends the integer part: `01` leaves a stray '1'
            Some(b'1'..=b'9') => {
                self.digits();
            }
            _ => return self.fail("not a JSON number"),
        }
        if self.peek() == Some(b'.') {
            self.at += 1;
            if self.digits() == 0 {
                return self.fail("a number needs digits after '.'");
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.at += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.at += 1;
            }
            if self.digits() == 0 {
                return self.fail("a number needs digits in its exponent");
            }
        }
        let text = &self.s[start..self.at];
        // Rust's parse is correctly rounded and gives infinity on overflow, never an error.
        let value = text.parse::<f64>().map_err(|e| e.to_string())?;
        Ok(Node::Num { value })
    }

    fn string(&mut self) -> Result<Vec<u16>, String> {
        self.expect(b'"')?;
        let mut out: Vec<u16> = Vec::new();
        loop {
            let Some(byte) = self.peek() else { return self.fail("a string was not closed") };
            match byte {
                b'"' => {
                    self.at += 1;
                    return Ok(out);
                }
                b'\\' => {
                    self.at += 1;
                    let Some(esc) = self.peek() else { return self.fail("a string was not closed") };
                    self.at += 1;
                    match esc {
                        b'"' => out.push(0x22),
                        b'\\' => out.push(0x5c),
                        b'/' => out.push(0x2f),
                        b'b' => out.push(0x08),
                        b'f' => out.push(0x0c),
                        b'n' => out.push(0x0a),
                        b'r' => out.push(0x0d),
                        b't' => out.push(0x09),
                        b'u' => {
                            let hex = self.s.as_bytes().get(self.at..self.at + 4);
                            let Some(hex) = hex.filter(|h| h.iter().all(u8::is_ascii_hexdigit)) else {
                                return self.fail("a \\u escape needs four hex digits");
                            };
                            // ASCII hex digits, so valid UTF-8; either case.
                            let unit = u16::from_str_radix(std::str::from_utf8(hex).unwrap_or("0"), 16).map_err(|e| e.to_string())?;
                            self.at += 4;
                            out.push(unit); // a lone surrogate is kept; a pair joins as UTF-16 does
                        }
                        _ => return self.fail("an invalid escape"),
                    }
                }
                0..=0x1f => return self.fail("a control character in a string"),
                0x20..=0x7f => {
                    out.push(byte as u16);
                    self.at += 1;
                }
                _ => {
                    // `at` is always on a char boundary: only whole chars and ASCII are consumed.
                    let Some(c) = self.s[self.at..].chars().next() else { return self.fail("a string was not closed") };
                    let mut buf = [0u16; 2];
                    out.extend_from_slice(c.encode_utf16(&mut buf));
                    self.at += c.len_utf8();
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grammar_is_strict_rfc_8259() {
        for bad in ["NaN", "Infinity", "-Infinity", "+1", ".5", "1.", "01", "[1,]", "[1] x", "", "[", "{\"a\":1,}", "[\"\u{1}\"]", "[1e]", "[-]"] {
            assert!(parse(bad, 512).is_err(), "{bad:?} must not parse");
        }
        for good in ["[]", " [1 , 2.5e-3, -0, \"a\", null, true, {\"a\":[{}]}] ", "1e999"] {
            assert!(parse(good, 512).is_ok(), "{good:?} must parse");
        }
    }

    #[test]
    fn deep_text_is_validated_but_not_built() {
        let deep = format!("{}{}", "[".repeat(300_000), "]".repeat(300_000));
        assert!(matches!(parse(&format!("[{deep}]"), 512), Ok(Node::Arr(_))));
        assert!(parse(&format!("[{}", "[".repeat(300_000)), 512).is_err(), "unclosed deep text is not JSON");
        assert!(parse(&format!("[{}]", "[1,]".repeat(2)), 512).is_err());
    }
}
