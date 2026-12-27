//! The canonical JSON bytes of the reference's `canonical_json`.
//!
//! The reference walks the value first and refuses a value deeper than 64 (NESTING_DEPTH_EXCEEDED), then writes it
//! with sorted keys, no spaces, non-ASCII text as UTF-8 and no non-finite number, and refuses what cannot be written
//! (CANONICAL_JSON_INVALID): NaN, an infinity, a lone surrogate. Floats are written as Python's repr writes them. An
//! integer is written as the digits it holds, so a `Number::Int` built by hand must hold them in the form the reader
//! gives them: no leading zero, no plus sign and no "-0".

use crate::json::{Number, Value};

pub const MAX_NESTING_DEPTH: usize = 64;

#[derive(Debug, Clone, PartialEq)]
pub struct CanonicalError(pub &'static str);

pub fn canonical_json(value: &Value) -> Result<Vec<u8>, CanonicalError> {
    check_depth(value, 0)?;
    let mut out = Vec::new();
    write(value, &mut out)?;
    Ok(out)
}

fn check_depth(value: &Value, depth: usize) -> Result<(), CanonicalError> {
    if depth > MAX_NESTING_DEPTH {
        return Err(CanonicalError("NESTING_DEPTH_EXCEEDED"));
    }
    match value {
        Value::Array(items) => items.iter().try_for_each(|item| check_depth(item, depth + 1)),
        Value::Object(members) => members.iter().try_for_each(|(_, item)| check_depth(item, depth + 1)),
        _ => Ok(()),
    }
}

fn write(value: &Value, out: &mut Vec<u8>) -> Result<(), CanonicalError> {
    match value {
        Value::Null => out.extend_from_slice(b"null"),
        Value::Bool(true) => out.extend_from_slice(b"true"),
        Value::Bool(false) => out.extend_from_slice(b"false"),
        Value::Number(Number::Int(digits)) => out.extend_from_slice(digits.as_bytes()),
        Value::Number(Number::Float(number)) => {
            if !number.is_finite() {
                return Err(CanonicalError("CANONICAL_JSON_INVALID"));
            }
            out.extend_from_slice(python_float_repr(*number).as_bytes());
        }
        Value::Str(text) => write_string(text, out)?,
        Value::Array(items) => {
            out.push(b'[');
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    out.push(b',');
                }
                write(item, out)?;
            }
            out.push(b']');
        }
        Value::Object(members) => {
            // Byte order of UTF-8 is code point order, which is how Python sorts str keys.
            let mut sorted: Vec<&(Vec<u8>, Value)> = members.iter().collect();
            sorted.sort_by(|left, right| left.0.cmp(&right.0));
            out.push(b'{');
            for (index, (key, item)) in sorted.into_iter().enumerate() {
                if index > 0 {
                    out.push(b',');
                }
                write_string(key, out)?;
                out.push(b':');
                write(item, out)?;
            }
            out.push(b'}');
        }
    }
    Ok(())
}

fn write_string(text: &[u8], out: &mut Vec<u8>) -> Result<(), CanonicalError> {
    // WTF-8 holding a surrogate is not UTF-8: the reference fails to encode it.
    let text = std::str::from_utf8(text).map_err(|_| CanonicalError("CANONICAL_JSON_INVALID"))?;
    out.push(b'"');
    for character in text.chars() {
        match character {
            '"' => out.extend_from_slice(b"\\\""),
            '\\' => out.extend_from_slice(b"\\\\"),
            '\n' => out.extend_from_slice(b"\\n"),
            '\r' => out.extend_from_slice(b"\\r"),
            '\t' => out.extend_from_slice(b"\\t"),
            '\u{8}' => out.extend_from_slice(b"\\b"),
            '\u{c}' => out.extend_from_slice(b"\\f"),
            other if (other as u32) < 0x20 => out.extend_from_slice(format!("\\u{:04x}", other as u32).as_bytes()),
            other => {
                let mut buffer = [0u8; 4];
                out.extend_from_slice(other.encode_utf8(&mut buffer).as_bytes());
            }
        }
    }
    out.push(b'"');
    Ok(())
}

/// Python's repr of a finite float: the shortest digits that read back, in fixed notation when the decimal point
/// falls after more than -4 and at most 16 digits, else as d.ddde+XX with at least two exponent digits. Of two such
/// texts equally far from the value it is the one whose last digit is even.
pub fn python_float_repr(value: f64) -> String {
    if value == 0.0 {
        return if value.is_sign_negative() { "-0.0".to_string() } else { "0.0".to_string() };
    }
    let magnitude = value.abs();
    let mut shortest = format!("{magnitude:e}");
    // Rust takes the larger of two such texts here and the even one when it rounds to a given length, so the number is
    // written once more at the length just found. A text that does not read back is not taken.
    let places = shortest.find('e').map_or(0, |end| end.saturating_sub(2));
    let rounded = format!("{magnitude:.places$e}");
    if rounded.parse() == Ok(magnitude) {
        shortest = rounded;
    }
    let (mantissa, exponent) = shortest.split_once('e').expect("LowerExp writes an exponent");
    let exponent: i32 = exponent.parse().expect("LowerExp writes a decimal exponent");
    let digits: String = mantissa.chars().filter(|character| *character != '.').collect();
    let point = exponent + 1;
    let mut text = String::new();
    if value.is_sign_negative() {
        text.push('-');
    }
    if point > -4 && point <= 16 {
        if point <= 0 {
            text.push_str("0.");
            text.push_str(&"0".repeat((-point) as usize));
            text.push_str(&digits);
        } else if (point as usize) < digits.len() {
            text.push_str(&digits[..point as usize]);
            text.push('.');
            text.push_str(&digits[point as usize..]);
        } else {
            text.push_str(&digits);
            text.push_str(&"0".repeat(point as usize - digits.len()));
            text.push_str(".0");
        }
    } else {
        text.push_str(&digits[..1]);
        if digits.len() > 1 {
            text.push('.');
            text.push_str(&digits[1..]);
        }
        let shown = point - 1;
        text.push('e');
        text.push(if shown < 0 { '-' } else { '+' });
        text.push_str(&format!("{:02}", shown.abs()));
    }
    text
}

#[cfg(test)]
mod tests {
    use super::python_float_repr;

    #[test]
    fn float_repr_matches_python() {
        let cases = [
            (1.0, "1.0"),
            (-2.5, "-2.5"),
            (0.0001, "0.0001"),
            (0.00001, "1e-05"),
            (1e15, "1000000000000000.0"),
            (1e16, "1e+16"),
            (1.5e-7, "1.5e-07"),
            (123.456, "123.456"),
            (1e100, "1e+100"),
            (5e-324, "5e-324"),
            (-0.0, "-0.0"),
            (0.1 + 0.2, "0.30000000000000004"),
            (618914218023524.25, "618914218023524.2"),
            (618914218023524.75, "618914218023524.8"),
            (2421317257008.78125, "2421317257008.7812"),
            (2f64.powi(-44), "5.684341886080802e-14"),
        ];
        for (value, expected) in cases {
            assert_eq!(python_float_repr(value), expected, "{value}");
        }
    }
}
