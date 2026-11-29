//! A hand-rolled writer for one `hertz-report-v1` object.
//!
//! Hand-rolled because the crate's one dependency is `sha2`, and keeping it
//! that way is part of being independent of the thing it judges. The crate
//! already hand-rolls two harder encodings, the `case-v1`/`pin-v1` hash input
//! and the store's append-only record format, and writing JSON is the easiest
//! of the three.
//!
//! Note the asymmetry with input, which is why a recorded run arrives as
//! `hertz-run-v1` lines rather than as JSON. Writing one object shape is this
//! file; accepting arbitrary JSON safely means a real parser, which is the
//! work this file does not have to do.

use std::io::{self, Write};

/// The output format tag, the first field of every object.
pub(crate) const FORMAT: &str = "hertz-report-v1";

/// This binary's version, as every report carries it.
///
/// A verdict is only reproducible from the bytes handed in if you can also tell
/// which evaluator produced it. The report format version says what the object
/// looks like; this says what judged.
pub(crate) const VERSION: &str = env!("CARGO_PKG_VERSION");

/// One JSON object being written, which owns the comma between its fields.
///
/// The comma is the only state, and it is not reachable from outside, so
/// adding a field cannot produce a trailing comma or a missing one.
pub(crate) struct Object<'a> {
    out: &'a mut dyn Write,
    first: bool,
}

impl<'a> Object<'a> {
    pub(crate) fn new(out: &'a mut dyn Write) -> io::Result<Self> {
        out.write_all(b"{")?;
        Ok(Self { out, first: true })
    }

    pub(crate) fn text(&mut self, name: &str, value: &str) -> io::Result<()> {
        self.key(name)?;
        string(self.out, value)
    }

    pub(crate) fn number(&mut self, name: &str, value: u64) -> io::Result<()> {
        self.key(name)?;
        write!(self.out, "{value}")
    }

    pub(crate) fn boolean(&mut self, name: &str, value: bool) -> io::Result<()> {
        self.key(name)?;
        self.out.write_all(if value { b"true" } else { b"false" })
    }

    pub(crate) fn null(&mut self, name: &str) -> io::Result<()> {
        self.key(name)?;
        self.out.write_all(b"null")
    }

    /// Writes `name` as a number, or as `null` when there is no value.
    pub(crate) fn optional_number(&mut self, name: &str, value: Option<u64>) -> io::Result<()> {
        match value {
            Some(value) => self.number(name, value),
            None => self.null(name),
        }
    }

    /// Writes `name` as a string, or as `null` when there is no value.
    pub(crate) fn optional_text(&mut self, name: &str, value: Option<&str>) -> io::Result<()> {
        match value {
            Some(value) => self.text(name, value),
            None => self.null(name),
        }
    }

    pub(crate) fn strings(&mut self, name: &str, values: &[String]) -> io::Result<()> {
        self.key(name)?;
        self.out.write_all(b"[")?;
        for (index, value) in values.iter().enumerate() {
            if index > 0 {
                self.out.write_all(b",")?;
            }
            string(self.out, value)?;
        }
        self.out.write_all(b"]")
    }

    pub(crate) fn object(
        &mut self,
        name: &str,
        write: impl FnOnce(&mut Object<'_>) -> io::Result<()>,
    ) -> io::Result<()> {
        self.key(name)?;
        let mut nested = Object::new(&mut *self.out)?;
        write(&mut nested)?;
        nested.finish()
    }

    /// Writes an array of objects, each filled in by `write`.
    pub(crate) fn objects<T>(
        &mut self,
        name: &str,
        items: &[T],
        mut write: impl FnMut(&mut Object<'_>, &T) -> io::Result<()>,
    ) -> io::Result<()> {
        self.key(name)?;
        self.out.write_all(b"[")?;
        for (index, item) in items.iter().enumerate() {
            if index > 0 {
                self.out.write_all(b",")?;
            }
            let mut nested = Object::new(&mut *self.out)?;
            write(&mut nested, item)?;
            nested.finish()?;
        }
        self.out.write_all(b"]")
    }

    pub(crate) fn finish(self) -> io::Result<()> {
        self.out.write_all(b"}")
    }

    fn key(&mut self, name: &str) -> io::Result<()> {
        if !self.first {
            self.out.write_all(b",")?;
        }
        self.first = false;
        string(self.out, name)?;
        self.out.write_all(b":")
    }
}

/// Writes a JSON string literal.
///
/// Every string this tool emits goes through here. A case wording, a scorecard
/// name and a store error message are all arbitrary text that can hold a quote
/// or a newline.
fn string(out: &mut dyn Write, value: &str) -> io::Result<()> {
    out.write_all(b"\"")?;
    let bytes = value.as_bytes();
    let mut start = 0;
    for (index, byte) in bytes.iter().copied().enumerate() {
        let escape: Option<&[u8]> = match byte {
            b'"' => Some(b"\\\""),
            b'\\' => Some(b"\\\\"),
            b'\n' => Some(b"\\n"),
            b'\r' => Some(b"\\r"),
            b'\t' => Some(b"\\t"),
            0x00..=0x1f => None,
            _ => continue,
        };
        out.write_all(&bytes[start..index])?;
        match escape {
            Some(bytes) => out.write_all(bytes)?,
            None => write!(out, "\\u{byte:04x}")?,
        }
        start = index + 1;
    }
    out.write_all(&bytes[start..])?;
    out.write_all(b"\"")
}

#[cfg(test)]
mod tests {
    use super::{string, Object};

    fn written(write: impl FnOnce(&mut Object<'_>) -> std::io::Result<()>) -> String {
        let mut bytes = Vec::new();
        let mut object = Object::new(&mut bytes).unwrap();
        write(&mut object).unwrap();
        object.finish().unwrap();
        String::from_utf8(bytes).unwrap()
    }

    fn quoted(value: &str) -> String {
        let mut bytes = Vec::new();
        string(&mut bytes, value).unwrap();
        String::from_utf8(bytes).unwrap()
    }

    #[test]
    fn an_empty_object_is_two_braces() {
        assert_eq!(written(|_| Ok(())), "{}");
    }

    #[test]
    fn fields_are_separated_by_exactly_one_comma() {
        let json = written(|object| {
            object.text("a", "x")?;
            object.number("b", 2)?;
            object.boolean("c", true)?;
            object.null("d")
        });
        assert_eq!(json, r#"{"a":"x","b":2,"c":true,"d":null}"#);
    }

    #[test]
    fn a_nested_object_does_not_disturb_its_parents_commas() {
        let json = written(|object| {
            object.number("before", 1)?;
            object.object("inner", |inner| {
                inner.number("x", 1)?;
                inner.number("y", 2)
            })?;
            object.number("after", 3)
        });
        assert_eq!(json, r#"{"before":1,"inner":{"x":1,"y":2},"after":3}"#);
    }

    #[test]
    fn an_array_of_objects_separates_items_and_fields_independently() {
        let json = written(|object| {
            object.objects("items", &[1_u64, 2], |item, value| {
                item.number("n", *value)?;
                item.boolean("even", value % 2 == 0)
            })
        });
        assert_eq!(
            json,
            r#"{"items":[{"n":1,"even":false},{"n":2,"even":true}]}"#
        );
    }

    #[test]
    fn an_empty_array_of_objects_is_two_brackets() {
        let json = written(|object| {
            object.objects("items", &[] as &[u64], |item, value| {
                item.number("n", *value)
            })
        });
        assert_eq!(json, r#"{"items":[]}"#);
    }

    #[test]
    fn a_string_array_quotes_each_item() {
        let json = written(|object| {
            object.strings("tools", &["search".to_owned(), "re\"port".to_owned()])
        });
        assert_eq!(json, r#"{"tools":["search","re\"port"]}"#);
    }

    #[test]
    fn a_quote_a_backslash_and_a_newline_are_escaped() {
        assert_eq!(quoted("a\"b\\c\nd"), r#""a\"b\\c\nd""#);
    }

    #[test]
    fn a_tab_and_a_carriage_return_use_their_two_character_forms() {
        assert_eq!(quoted("a\tb\rc"), r#""a\tb\rc""#);
    }

    #[test]
    fn another_control_character_becomes_a_unicode_escape() {
        assert_eq!(quoted("a\u{0}b\u{1f}c"), r#""a\u0000b\u001fc""#);
    }

    #[test]
    fn multi_byte_text_is_written_verbatim() {
        assert_eq!(quoted("naïve — 日本"), "\"naïve — 日本\"");
    }

    #[test]
    fn an_empty_string_is_two_quotes() {
        assert_eq!(quoted(""), "\"\"");
    }
}
