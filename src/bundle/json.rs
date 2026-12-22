//! Strict RFC 8259 recursive-descent JSON and JSONL parser.
//!
//! Rejects duplicate object keys, trailing tokens, invalid UTF-8, unescaped
//! control characters, lone UTF-16 surrogates, and non-RFC-8259 numbers.

use std::{collections::BTreeMap, fmt};

const MAX_DEPTH: usize = 128;

/// A parsed JSON value.
#[derive(Clone, Debug, PartialEq)]
pub enum Value {
    Null,
    Bool(bool),
    Number(Number),
    String(String),
    Array(Vec<Value>),
    Object(BTreeMap<String, Value>),
}

impl Value {
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(s) => Some(s),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            _ => None,
        }
    }

    pub fn as_number(&self) -> Option<&Number> {
        match self {
            Self::Number(n) => Some(n),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[Value]> {
        match self {
            Self::Array(items) => Some(items),
            _ => None,
        }
    }

    pub fn as_object(&self) -> Option<&BTreeMap<String, Value>> {
        match self {
            Self::Object(map) => Some(map),
            _ => None,
        }
    }
}

/// A validated RFC 8259 JSON number preserving its exact lexeme.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Number {
    raw: String,
}

impl Number {
    pub fn as_str(&self) -> &str {
        &self.raw
    }

    pub fn as_u64(&self) -> Option<u64> {
        self.raw.parse().ok()
    }

    pub fn as_i64(&self) -> Option<i64> {
        self.raw.parse().ok()
    }

    pub fn as_f64(&self) -> Option<f64> {
        self.raw.parse().ok()
    }
}

/// Classification of a strict JSON/JSONL parse failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum JsonErrorKind {
    InvalidUtf8,
    DuplicateKey,
    TrailingTokens,
    Syntax,
}

/// Error returned when parsing strict JSON or JSONL fails.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct JsonError {
    pub kind: JsonErrorKind,
    pub offset: usize,
    pub line: Option<usize>,
    pub message: String,
}

impl JsonError {
    fn new(kind: JsonErrorKind, offset: usize, message: impl Into<String>) -> Self {
        Self {
            kind,
            offset,
            line: None,
            message: message.into(),
        }
    }

    fn with_line(mut self, line: usize, offset: usize) -> Self {
        self.line = Some(line);
        self.offset = offset;
        self
    }
}

impl fmt::Display for JsonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "JSON error at byte {}: {}", self.offset, self.message)
    }
}

impl std::error::Error for JsonError {}

/// Parses a UTF-8 byte slice as a single strict RFC 8259 JSON value.
pub fn parse_bytes(bytes: &[u8]) -> Result<Value, JsonError> {
    let text = std::str::from_utf8(bytes)
        .map_err(|err| JsonError::new(JsonErrorKind::InvalidUtf8, err.valid_up_to(), "invalid UTF-8"))?;
    parse_str(text)
}

/// Parses a UTF-8 string slice as a single strict RFC 8259 JSON value.
pub fn parse_str(text: &str) -> Result<Value, JsonError> {
    let mut parser = Parser::new(text.as_bytes());
    parser.skip_ws();
    let value = parser.parse_value(0)?;
    parser.skip_ws();
    if !parser.is_eof() {
        return Err(JsonError::new(
            JsonErrorKind::TrailingTokens,
            parser.pos,
            "trailing tokens after JSON value",
        ));
    }
    Ok(value)
}

/// Parses UTF-8 bytes as newline-delimited JSON (JSONL).
///
/// A single trailing newline at EOF is permitted; empty or whitespace-only
/// lines anywhere else are rejected. Each line is parsed strictly as a single
/// JSON value.
pub fn parse_jsonl_bytes(bytes: &[u8]) -> Result<Vec<Value>, JsonError> {
    let text = std::str::from_utf8(bytes)
        .map_err(|err| JsonError::new(JsonErrorKind::InvalidUtf8, err.valid_up_to(), "invalid UTF-8"))?;
    if text.is_empty() {
        return Ok(Vec::new());
    }
    let trimmed = text
        .strip_suffix("\r\n")
        .or_else(|| text.strip_suffix('\n'))
        .unwrap_or(text);
    let mut values = Vec::new();
    let mut byte_offset = 0;
    for (line_idx, raw_line) in trimmed.split('\n').enumerate() {
        let line_num = line_idx + 1;
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if line.bytes().all(is_ws) {
            return Err(JsonError::new(
                JsonErrorKind::Syntax,
                byte_offset,
                format!("line {line_num}: empty or whitespace-only JSONL line"),
            )
            .with_line(line_num, byte_offset));
        }
        let value = parse_str(line).map_err(|err| {
            let offset = byte_offset + err.offset;
            let message = format!("line {line_num}: {}", err.message);
            JsonError::new(err.kind, offset, message).with_line(line_num, offset)
        })?;
        values.push(value);
        byte_offset += raw_line.len() + 1;
    }
    Ok(values)
}

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    fn is_eof(&self) -> bool {
        self.pos >= self.bytes.len()
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn bump(&mut self) -> Option<u8> {
        let b = self.peek()?;
        self.pos += 1;
        Some(b)
    }

    fn skip_ws(&mut self) {
        while let Some(b) = self.peek() {
            if is_ws(b) {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn parse_value(&mut self, depth: usize) -> Result<Value, JsonError> {
        if depth > MAX_DEPTH {
            return Err(JsonError::new(
                JsonErrorKind::Syntax,
                self.pos,
                "nesting depth exceeds limit",
            ));
        }
        let Some(b) = self.peek() else {
            return Err(JsonError::new(
                JsonErrorKind::Syntax,
                self.pos,
                "unexpected end of input",
            ));
        };
        match b {
            b'n' => self.parse_null(),
            b't' => self.parse_true(),
            b'f' => self.parse_false(),
            b'"' => self.parse_string().map(Value::String),
            b'[' => self.parse_array(depth),
            b'{' => self.parse_object(depth),
            b'-' | b'0'..=b'9' => self.parse_number().map(Value::Number),
            _ => Err(JsonError::new(
                JsonErrorKind::Syntax,
                self.pos,
                format!("unexpected byte 0x{b:02x}"),
            )),
        }
    }

    fn parse_null(&mut self) -> Result<Value, JsonError> {
        self.expect_bytes(b"null")?;
        Ok(Value::Null)
    }

    fn parse_true(&mut self) -> Result<Value, JsonError> {
        self.expect_bytes(b"true")?;
        Ok(Value::Bool(true))
    }

    fn parse_false(&mut self) -> Result<Value, JsonError> {
        self.expect_bytes(b"false")?;
        Ok(Value::Bool(false))
    }

    fn expect_bytes(&mut self, expected: &[u8]) -> Result<(), JsonError> {
        if self.bytes[self.pos..].starts_with(expected) {
            self.pos += expected.len();
            Ok(())
        } else {
            Err(JsonError::new(
                JsonErrorKind::Syntax,
                self.pos,
                format!(
                    "expected `{}`",
                    std::str::from_utf8(expected).unwrap_or("token")
                ),
            ))
        }
    }

    fn parse_array(&mut self, depth: usize) -> Result<Value, JsonError> {
        self.bump(); // '['
        self.skip_ws();
        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.bump();
            return Ok(Value::Array(items));
        }
        loop {
            self.skip_ws();
            items.push(self.parse_value(depth + 1)?);
            self.skip_ws();
            match self.bump() {
                Some(b',') => continue,
                Some(b']') => return Ok(Value::Array(items)),
                Some(other) => {
                    return Err(JsonError::new(
                        JsonErrorKind::Syntax,
                        self.pos - 1,
                        format!("expected `,` or `]`, found byte 0x{other:02x}"),
                    ))
                }
                None => {
                    return Err(JsonError::new(
                        JsonErrorKind::Syntax,
                        self.pos,
                        "unterminated array",
                    ))
                }
            }
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<Value, JsonError> {
        self.bump(); // '{'
        self.skip_ws();
        let mut map = BTreeMap::new();
        if self.peek() == Some(b'}') {
            self.bump();
            return Ok(Value::Object(map));
        }
        loop {
            self.skip_ws();
            let key_pos = self.pos;
            if self.peek() != Some(b'"') {
                return Err(JsonError::new(
                    JsonErrorKind::Syntax,
                    key_pos,
                    "expected string key in object",
                ));
            }
            let key = self.parse_string()?;
            self.skip_ws();
            match self.bump() {
                Some(b':') => {}
                Some(other) => {
                    return Err(JsonError::new(
                        JsonErrorKind::Syntax,
                        self.pos - 1,
                        format!("expected `:`, found byte 0x{other:02x}"),
                    ))
                }
                None => {
                    return Err(JsonError::new(
                        JsonErrorKind::Syntax,
                        self.pos,
                        "expected `:` after object key",
                    ))
                }
            }
            self.skip_ws();
            let value = self.parse_value(depth + 1)?;
            if map.insert(key.clone(), value).is_some() {
                return Err(JsonError::new(
                    JsonErrorKind::DuplicateKey,
                    key_pos,
                    format!("duplicate key `{key}` in object"),
                ));
            }
            self.skip_ws();
            match self.bump() {
                Some(b',') => continue,
                Some(b'}') => return Ok(Value::Object(map)),
                Some(other) => {
                    return Err(JsonError::new(
                        JsonErrorKind::Syntax,
                        self.pos - 1,
                        format!("expected `,` or `}}`, found byte 0x{other:02x}"),
                    ))
                }
                None => {
                    return Err(JsonError::new(
                        JsonErrorKind::Syntax,
                        self.pos,
                        "unterminated object",
                    ))
                }
            }
        }
    }

    fn parse_string(&mut self) -> Result<String, JsonError> {
        let start_quote = self.pos;
        if self.bump() != Some(b'"') {
            return Err(JsonError::new(
                JsonErrorKind::Syntax,
                start_quote,
                "expected `\"`",
            ));
        }
        let mut out = String::new();
        let mut chunk_start = self.pos;
        while let Some(b) = self.peek() {
            match b {
                b'"' => {
                    let slice = std::str::from_utf8(&self.bytes[chunk_start..self.pos])
                        .map_err(|_| {
                            JsonError::new(
                                JsonErrorKind::InvalidUtf8,
                                chunk_start,
                                "invalid UTF-8 in string",
                            )
                        })?;
                    out.push_str(slice);
                    self.pos += 1;
                    return Ok(out);
                }
                b'\\' => {
                    let slice = std::str::from_utf8(&self.bytes[chunk_start..self.pos])
                        .map_err(|_| {
                            JsonError::new(
                                JsonErrorKind::InvalidUtf8,
                                chunk_start,
                                "invalid UTF-8 in string",
                            )
                        })?;
                    out.push_str(slice);
                    self.pos += 1;
                    let ch = self.parse_escape()?;
                    out.push(ch);
                    chunk_start = self.pos;
                }
                0x00..=0x1f => {
                    return Err(JsonError::new(
                        JsonErrorKind::Syntax,
                        self.pos,
                        format!("unescaped control character 0x{b:02x} in string"),
                    ));
                }
                _ => {
                    self.pos += 1;
                }
            }
        }
        Err(JsonError::new(
            JsonErrorKind::Syntax,
            start_quote,
            "unterminated string",
        ))
    }

    fn parse_escape(&mut self) -> Result<char, JsonError> {
        let escape_pos = self.pos;
        let Some(b) = self.bump() else {
            return Err(JsonError::new(
                JsonErrorKind::Syntax,
                escape_pos,
                "unterminated escape sequence",
            ));
        };
        match b {
            b'"' => Ok('"'),
            b'\\' => Ok('\\'),
            b'/' => Ok('/'),
            b'b' => Ok('\u{0008}'),
            b'f' => Ok('\u{000C}'),
            b'n' => Ok('\n'),
            b'r' => Ok('\r'),
            b't' => Ok('\t'),
            b'u' => {
                let first = self.parse_hex4()?;
                if (0xD800..=0xDBFF).contains(&first) {
                    if self.bytes[self.pos..].starts_with(b"\\u") {
                        self.pos += 2;
                        let second = self.parse_hex4()?;
                        if !(0xDC00..=0xDFFF).contains(&second) {
                            return Err(JsonError::new(
                                JsonErrorKind::Syntax,
                                escape_pos,
                                "invalid low surrogate in \\u escape",
                            ));
                        }
                        let code = 0x10000
                            + (((u32::from(first) - 0xD800) << 10)
                                | (u32::from(second) - 0xDC00));
                        char::from_u32(code).ok_or_else(|| {
                            JsonError::new(
                                JsonErrorKind::Syntax,
                                escape_pos,
                                "invalid Unicode scalar value",
                            )
                        })
                    } else {
                        Err(JsonError::new(
                            JsonErrorKind::Syntax,
                            escape_pos,
                            "lone high surrogate in string",
                        ))
                    }
                } else if (0xDC00..=0xDFFF).contains(&first) {
                    Err(JsonError::new(
                        JsonErrorKind::Syntax,
                        escape_pos,
                        "lone low surrogate in string",
                    ))
                } else {
                    char::from_u32(u32::from(first)).ok_or_else(|| {
                        JsonError::new(
                            JsonErrorKind::Syntax,
                            escape_pos,
                            "invalid Unicode scalar value",
                        )
                    })
                }
            }
            _ => Err(JsonError::new(
                JsonErrorKind::Syntax,
                escape_pos,
                format!("invalid escape `\\{}`", b as char),
            )),
        }
    }

    fn parse_hex4(&mut self) -> Result<u16, JsonError> {
        let start = self.pos;
        if self.pos + 4 > self.bytes.len() {
            return Err(JsonError::new(
                JsonErrorKind::Syntax,
                start,
                "incomplete \\uXXXX escape",
            ));
        }
        let hex = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4]).map_err(|_| {
            JsonError::new(
                JsonErrorKind::InvalidUtf8,
                start,
                "invalid UTF-8 in \\uXXXX escape",
            )
        })?;
        self.pos += 4;
        u16::from_str_radix(hex, 16).map_err(|_| {
            JsonError::new(
                JsonErrorKind::Syntax,
                start,
                format!("invalid hex `{hex}` in \\uXXXX escape"),
            )
        })
    }

    fn parse_number(&mut self) -> Result<Number, JsonError> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => {
                self.pos += 1;
                if matches!(self.peek(), Some(b'0'..=b'9')) {
                    return Err(JsonError::new(
                        JsonErrorKind::Syntax,
                        self.pos,
                        "leading zero in number",
                    ));
                }
            }
            Some(b'1'..=b'9') => {
                self.pos += 1;
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return Err(JsonError::new(JsonErrorKind::Syntax, self.pos, "invalid number")),
        }
        if self.peek() == Some(b'.') {
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(JsonError::new(
                    JsonErrorKind::Syntax,
                    self.pos,
                    "expected digit after decimal point",
                ));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(JsonError::new(
                    JsonErrorKind::Syntax,
                    self.pos,
                    "expected digit in exponent",
                ));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        let raw = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| {
                JsonError::new(
                    JsonErrorKind::InvalidUtf8,
                    start,
                    "invalid UTF-8 in number",
                )
            })?
            .to_owned();
        Ok(Number { raw })
    }
}

const fn is_ws(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | b'\r')
}

#[cfg(test)]
mod tests {
    use super::{parse_bytes, parse_jsonl_bytes, parse_str, Value};

    #[test]
    fn parses_all_json_primitives_and_containers() {
        let val = parse_str(
            r#"{"n": null, "b": true, "i": -42, "f": 3.5e1, "s": "hi\n\"!", "a": [1, false]}"#,
        )
        .unwrap();
        let obj = val.as_object().unwrap();
        assert_eq!(obj["n"], Value::Null);
        assert_eq!(obj["b"], Value::Bool(true));
        assert_eq!(obj["i"].as_number().unwrap().as_i64(), Some(-42));
        assert_eq!(obj["f"].as_number().unwrap().as_f64(), Some(35.0));
        assert_eq!(obj["s"].as_str(), Some("hi\n\"!"));
        assert_eq!(obj["a"].as_array().unwrap().len(), 2);
    }

    #[test]
    fn rejects_duplicate_keys_in_object() {
        let err = parse_str(r#"{"a": 1, "b": 2, "a": 3}"#).unwrap_err();
        assert!(err.message.contains("duplicate key `a`"), "{err}");
    }

    #[test]
    fn rejects_duplicate_keys_in_nested_object() {
        let err = parse_str(r#"{"outer": {"x": 1, "x": 2}}"#).unwrap_err();
        assert!(err.message.contains("duplicate key `x`"), "{err}");
    }

    #[test]
    fn rejects_trailing_tokens() {
        let err = parse_str(r#"{"a": 1} 2"#).unwrap_err();
        assert!(err.message.contains("trailing"), "{err}");
    }

    #[test]
    fn rejects_invalid_utf8() {
        let err = parse_bytes(b"{\"a\": \"\xff\"}").unwrap_err();
        assert!(err.message.contains("UTF-8"), "{err}");
    }

    #[test]
    fn rejects_unescaped_control_characters() {
        let err = parse_str("{\"a\": \"line1\nline2\"}").unwrap_err();
        assert!(err.message.contains("control character"), "{err}");
    }

    #[test]
    fn decodes_surrogate_pairs_and_rejects_lone_surrogates() {
        let val = parse_str(r#""\uD83D\uDE00""#).unwrap();
        assert_eq!(val.as_str(), Some("😀"));
        assert!(parse_str(r#""\uD800""#).is_err());
        assert!(parse_str(r#""\uDC00""#).is_err());
    }

    #[test]
    fn rejects_non_rfc8259_numbers() {
        for bad in ["01", "+1", "1.", ".5", "1e", "NaN"] {
            assert!(parse_str(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn parses_jsonl_and_reports_line_numbers() {
        let values = parse_jsonl_bytes(b"{\"k\":1}\n{\"k\":2}\r\n").unwrap();
        assert_eq!(values.len(), 2);
        let err = parse_jsonl_bytes(b"{\"k\":1}\n{\"k\":1,\"k\":2}\n").unwrap_err();
        assert!(err.message.contains("line 2"), "{err}");
        assert_eq!(err.line, Some(2));
        assert_eq!(err.kind, super::JsonErrorKind::DuplicateKey);

        let empty_line = parse_jsonl_bytes(b"{\"k\":1}\n\n{\"k\":2}\n").unwrap_err();
        assert_eq!(empty_line.line, Some(2));
        assert_eq!(empty_line.kind, super::JsonErrorKind::Syntax);

        let multi_obj = parse_jsonl_bytes(b"{\"k\":1} {\"k\":2}\n").unwrap_err();
        assert_eq!(multi_obj.line, Some(1));
        assert_eq!(multi_obj.kind, super::JsonErrorKind::TrailingTokens);
    }
}
