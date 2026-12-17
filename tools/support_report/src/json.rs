// SPDX-License-Identifier: Apache-2.0
use std::collections::BTreeMap;

pub type Object = BTreeMap<String, Value>;
pub type Result<T> = std::result::Result<T, ()>;

#[derive(Debug)]
pub enum Value {
    Null,
    Other,
    Integer(i64),
    String(String),
    Object(Object),
    Array(Vec<Value>),
}

impl Value {
    pub fn object(&self) -> Result<&Object> {
        if let Self::Object(value) = self {
            Ok(value)
        } else {
            Err(())
        }
    }
    pub fn string(&self) -> Result<&str> {
        if let Self::String(value) = self {
            Ok(value)
        } else {
            Err(())
        }
    }
    pub fn integer(&self) -> Result<i64> {
        if let Self::Integer(value) = *self {
            Ok(value)
        } else {
            Err(())
        }
    }
    pub fn array(&self) -> Result<&[Value]> {
        if let Self::Array(value) = self {
            Ok(value)
        } else {
            Err(())
        }
    }
}

struct Parser<'a> {
    input: &'a str,
    pos: usize,
}

impl Parser<'_> {
    fn peek(&self) -> Option<u8> {
        self.input.as_bytes().get(self.pos).copied()
    }
    fn eat(&mut self, token: u8) -> bool {
        if self.peek() != Some(token) {
            return false;
        }
        self.pos += 1;
        true
    }
    fn expect(&mut self, token: u8) -> Result<()> {
        self.eat(token).then_some(()).ok_or(())
    }
    fn whitespace(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\n' | b'\r' | b'\t')) {
            self.pos += 1;
        }
    }
    fn literal(&mut self, token: &[u8], value: Value) -> Result<Value> {
        if !self.input.as_bytes()[self.pos..].starts_with(token) {
            return Err(());
        }
        self.pos += token.len();
        Ok(value)
    }
    fn digit(&mut self) -> bool {
        if matches!(self.peek(), Some(b'0'..=b'9')) {
            self.pos += 1;
            true
        } else {
            false
        }
    }
    fn digits(&mut self) -> Result<()> {
        if !self.digit() {
            return Err(());
        }
        while self.digit() {}
        Ok(())
    }
    fn number(&mut self) -> Result<Value> {
        let start = self.pos;
        self.eat(b'-');
        if !self.eat(b'0') {
            self.digits()?;
        }
        let mut integral = true;
        if self.eat(b'.') {
            self.digits()?;
            integral = false;
        }
        if self.eat(b'e') || self.eat(b'E') {
            if !self.eat(b'+') {
                self.eat(b'-');
            }
            self.digits()?;
            integral = false;
        }
        Ok(if integral {
            self.input
                .get(start..self.pos)
                .ok_or(())?
                .parse()
                .map_or(Value::Other, Value::Integer)
        } else {
            Value::Other
        })
    }
    fn hex4(&mut self) -> Result<u32> {
        let mut value = 0;
        for _ in 0..4 {
            value = 16 * value + char::from(self.peek().ok_or(())?).to_digit(16).ok_or(())?;
            self.pos += 1;
        }
        Ok(value)
    }
    fn string(&mut self) -> Result<String> {
        self.expect(b'"')?;
        let start = self.pos;
        let run = self.input.as_bytes()[start..]
            .iter()
            .position(|byte| matches!(byte, b'"' | b'\\' | 0..=31))
            .ok_or(())?;
        self.pos += run;
        let end = self.pos;
        let prefix = &self.input.as_bytes()[start..end];
        match self.peek() {
            Some(b'"') => {
                self.pos += 1;
                // Long literal strings would otherwise be validated twice.
                // The original document is UTF-8 and ASCII delimiters are boundaries.
                let value = if run >= 256 {
                    self.input.get(start..end).ok_or(())?
                } else {
                    std::str::from_utf8(prefix).map_err(|_| ())?
                };
                return Ok(value.to_owned());
            }
            Some(b'\\') => {}
            _ => return Err(()),
        }
        // Escaped data still takes the existing decoding and validation path.
        let mut text = prefix.to_vec();
        loop {
            let next = self.peek().ok_or(())?;
            self.pos += 1;
            match next {
                b'"' => return String::from_utf8(text).map_err(|_| ()),
                b'\\' => {
                    let escaped = self.peek().ok_or(())?;
                    self.pos += 1;
                    match escaped {
                        b'"' | b'\\' | b'/' => text.push(escaped),
                        b'b' => text.push(8),
                        b'f' => text.push(12),
                        b'n' => text.push(10),
                        b'r' => text.push(13),
                        b't' => text.push(9),
                        b'u' => {
                            let mut code = self.hex4()?;
                            if (0xd800..=0xdbff).contains(&code) {
                                self.expect(b'\\')?;
                                self.expect(b'u')?;
                                let low = self.hex4()?;
                                if !(0xdc00..=0xdfff).contains(&low) {
                                    return Err(());
                                }
                                code = 0x10000 + (code - 0xd800) * 1024 + low - 0xdc00;
                            }
                            let mut utf8 = [0; 4];
                            text.extend_from_slice(
                                char::from_u32(code)
                                    .ok_or(())?
                                    .encode_utf8(&mut utf8)
                                    .as_bytes(),
                            );
                        }
                        _ => return Err(()),
                    }
                }
                0..=31 => return Err(()),
                _ => text.push(next),
            }
        }
    }
    fn value(&mut self, depth: usize) -> Result<Value> {
        if depth == 64 {
            return Err(());
        }
        self.whitespace();
        match self.peek().ok_or(())? {
            b'n' => self.literal(b"null", Value::Null),
            b't' => self.literal(b"true", Value::Other),
            b'f' => self.literal(b"false", Value::Other),
            b'-' | b'0'..=b'9' => self.number(),
            b'"' => self.string().map(Value::String),
            b'{' => {
                self.pos += 1;
                self.whitespace();
                let mut object = Object::new();
                if !self.eat(b'}') {
                    loop {
                        self.whitespace();
                        let key = self.string()?;
                        self.whitespace();
                        self.expect(b':')?;
                        if object.insert(key, self.value(depth + 1)?).is_some() {
                            return Err(());
                        }
                        self.whitespace();
                        if self.eat(b'}') {
                            break;
                        }
                        self.expect(b',')?;
                    }
                }
                Ok(Value::Object(object))
            }
            b'[' => {
                self.pos += 1;
                self.whitespace();
                let mut array = Vec::new();
                if !self.eat(b']') {
                    loop {
                        array.push(self.value(depth + 1)?);
                        self.whitespace();
                        if self.eat(b']') {
                            break;
                        }
                        self.expect(b',')?;
                    }
                }
                Ok(Value::Array(array))
            }
            _ => Err(()),
        }
    }
}

pub fn parse(raw: &[u8]) -> Result<Value> {
    let input = std::str::from_utf8(raw).map_err(|_| ())?;
    let mut parser = Parser { input, pos: 0 };
    let result = parser.value(0)?;
    parser.whitespace();
    if parser.pos != raw.len() {
        return Err(());
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn strict_and_bounded() {
        for input in [
            br#"{"a":1,"\u0061":2}"#.as_slice(),
            b"[1,]",
            b"1 2",
            b"0.1e",
            b"01",
            b"\xff",
            br#""\ud800""#,
        ] {
            assert!(parse(input).is_err(), "{input:?}");
        }
        assert!(parse(format!("{}0{}", "[".repeat(64), "]".repeat(64)).as_bytes()).is_err());
        assert_eq!(parse(br#""\ud83d\udc08""#).unwrap().string(), Ok("🐈"));
    }

    #[test]
    fn plain_and_escaped_strings_share_strict_boundaries() {
        for (raw, expected) in [
            (br#""""#.as_slice(), ""),
            (br#""ordinary string""#, "ordinary string"),
            ("\"Türkçe 🐈\"".as_bytes(), "Türkçe 🐈"),
            (br#""before\u0061after""#, "beforeaafter"),
            (br#""a\/b\t\uD83D\uDC08\n""#, "a/b\t🐈\n"),
            (br#""\\\"quoted""#, "\\\"quoted"),
        ] {
            assert_eq!(parse(raw).unwrap().string(), Ok(expected));
        }
        for raw in [
            b"\"prefix\0tail\"".as_slice(),
            b"\"prefix\n\"",
            b"\"unterminated",
            b"\"unterminated\\",
            b"\"\xff\"",
            br#""prefix\uDFFF""#,
            br#""prefix\uD800\u1234""#,
            br#""prefix\ud800""#,
            r#"{"Türkçe":1,"T\u00fcrkçe":2}"#.as_bytes(),
        ] {
            assert!(parse(raw).is_err(), "{raw:?}");
        }
    }
    #[test]
    fn escaped_strings_keep_long_utf8_runs_and_reject_dangling_suffixes() {
        let middle = "Türkçe / 🐈".repeat(256);
        let row = format!(r#""head\n{middle}\uD83D\uDC08{middle}\tend""#);
        let expected = format!("head\n{middle}🐈{middle}\tend");
        assert_eq!(
            parse(row.as_bytes()).unwrap().string(),
            Ok(expected.as_str())
        );
        for ending in ["", "\\", "\n\"", "\\uD800\""] {
            assert!(parse(format!("\"head\\n{middle}{ending}").as_bytes()).is_err());
        }
    }
}
