// SPDX-License-Identifier: Apache-2.0
#![forbid(unsafe_code)]

fn digits(text: &str, min: usize, max: usize) -> bool {
    (min..=max).contains(&text.len()) && text.bytes().all(|b| b.is_ascii_digit())
}

pub fn catalog(raw: &str) -> Option<Vec<&str>> {
    if raw.len() > 8192 {
        return None;
    }
    // The checked-in catalog has a fixed schema and ASCII, unescaped labels.
    // Reject other shapes, not an approximation that searches for substrings.
    let label_shape = |label: &str| -> Option<()> {
        let (android, kernel) = label.strip_prefix("android")?.split_once('-')?;
        let (major, minor) = kernel.split_once('.')?;
        (digits(android, 2, 2) && digits(major, 1, 2) && digits(minor, 1, 2)).then_some(())
    };
    let (head, labels) = raw
        .trim()
        .strip_prefix('{')?
        .strip_suffix('}')?
        .split_once('[')?;
    let (schema, name) = head.trim().strip_suffix(':')?.rsplit_once(',')?;
    let (key, version) = schema.split_once(':')?;
    if key.trim() != "\"schema\"" || version.trim() != "1" || name.trim() != "\"targets\"" {
        return None;
    }
    let mut out = Vec::new();
    for token in labels.trim().strip_suffix(']')?.split(',') {
        let label = token.trim().strip_prefix('"')?.strip_suffix('"')?;
        label_shape(label)?;
        if out.len() == 64 || out.last().copied() >= Some(label) {
            return None;
        }
        out.push(label);
    }
    Some(out)
}
