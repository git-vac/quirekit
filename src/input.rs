use std::fmt;
use std::fs::{self, Metadata};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, ensure};
use serde::de::{self, Deserialize, MapAccess, Visitor};
use serde_json::value::RawValue;
use serde_json::{Map, Number, Value};

pub fn id(value: &str) -> Result<()> {
    let mut bytes = value.bytes();
    let alphanumeric = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    ensure!(
        bytes.next().is_some_and(alphanumeric)
            && bytes.all(|b| alphanumeric(b) || matches!(b, b'_' | b'-'))
            && !device_name(value),
        "invalid portable ID {value:?}"
    );
    Ok(())
}

fn device_name(value: &str) -> bool {
    let stem = value
        .split('.')
        .next()
        .unwrap_or_default()
        .to_ascii_uppercase();
    matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        || (stem.len() == 4
            && (stem.starts_with("COM") || stem.starts_with("LPT"))
            && stem.as_bytes()[3].is_ascii_digit())
}

pub fn portable_path(value: &str) -> Result<()> {
    for part in value.split('/') {
        ensure!(
            !part.is_empty()
                && !part.ends_with('.')
                && !device_name(part)
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')),
            "invalid portable relative path {value:?}"
        );
    }
    Ok(())
}

fn is_link(meta: &Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        // All reparse points are excluded, including junctions and mounted directories.
        meta.file_attributes() & 0x400 != 0
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

pub fn checked_entry(path: &Path, directory: bool) -> Result<Metadata> {
    let meta =
        fs::symlink_metadata(path).with_context(|| format!("accessing {}", path.display()))?;
    ensure!(
        !is_link(&meta),
        "links and reparse points are not allowed: {}",
        path.display()
    );
    ensure!(
        if directory {
            meta.is_dir()
        } else {
            meta.is_file()
        },
        "expected a regular {}: {}",
        if directory { "directory" } else { "file" },
        path.display()
    );
    Ok(meta)
}

pub fn resolve(root: &Path, value: &str, directory: bool) -> Result<PathBuf> {
    portable_path(value)?;
    let mut path = root.to_path_buf();
    let mut parts = value.split('/').peekable();
    while let Some(part) = parts.next() {
        path.push(part);
        checked_entry(&path, parts.peek().is_some() || directory)?;
    }
    let path = path
        .canonicalize()
        .with_context(|| format!("resolving {}", path.display()))?;
    ensure!(
        path.starts_with(root),
        "path leaves its intended root: {value:?}"
    );
    Ok(path)
}

pub fn pointer_tokens(pointer: &str) -> Result<Vec<String>> {
    if pointer.is_empty() {
        return Ok(Vec::new());
    }
    let tail = pointer
        .strip_prefix('/')
        .context("JSON Pointer must be empty or begin with '/'")?;
    tail.split('/')
        .map(|part| {
            let mut decoded = String::new();
            let mut chars = part.chars();
            while let Some(ch) = chars.next() {
                decoded.push(match ch {
                    '~' => match chars.next() {
                        Some('0') => '~',
                        Some('1') => '/',
                        _ => anyhow::bail!("invalid JSON Pointer escape in {pointer:?}"),
                    },
                    _ => ch,
                });
            }
            Ok(decoded)
        })
        .collect()
}

pub fn select<'a>(mut value: &'a Value, pointer: &str) -> Result<&'a Value> {
    for token in pointer_tokens(pointer)? {
        value = match value {
            Value::Object(object) => object.get(&token),
            Value::Array(array)
                if !token.is_empty()
                    && (token.len() == 1 || !token.starts_with('0'))
                    && token.bytes().all(|b| b.is_ascii_digit()) =>
            {
                token
                    .parse::<usize>()
                    .ok()
                    .and_then(|index| array.get(index))
            }
            _ => None,
        }
        .with_context(|| format!("JSON Pointer {pointer:?} does not resolve"))?;
    }
    Ok(value)
}

struct Members<'a>(std::collections::BTreeMap<String, &'a RawValue>);

impl<'de> Deserialize<'de> for Members<'de> {
    fn deserialize<D: de::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_map(ObjectVisitor).map(Members)
    }
}

struct ObjectVisitor;

impl<'de> Visitor<'de> for ObjectVisitor {
    type Value = std::collections::BTreeMap<String, &'de RawValue>;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a JSON object with unique keys")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut object = Self::Value::new();
        while let Some((key, value)) = map.next_entry()? {
            if object.insert(key, value).is_some() {
                return Err(de::Error::custom("duplicate JSON object key"));
            }
        }
        Ok(object)
    }
}

// Select from unambiguous objects and keep recorded decimal values out of a floating-point conversion.
fn parse_value(raw: &RawValue, depth: usize) -> Result<Value> {
    ensure!(depth <= 128, "evidence JSON is nested more than 128 levels");
    let text = raw.get();
    match text.as_bytes()[0] {
        b'{' => {
            let Members(members) = serde_json::from_str(text)?;
            let object = members
                .into_iter()
                .map(|(key, value)| Ok((key, parse_value(value, depth + 1)?)))
                .collect::<Result<Map<_, _>>>()?;
            Ok(Value::Object(object))
        }
        b'[' => {
            let members: Vec<&RawValue> = serde_json::from_str(text)?;
            let values = members
                .into_iter()
                .map(|value| parse_value(value, depth + 1))
                .collect::<Result<Vec<_>>>()?;
            Ok(Value::Array(values))
        }
        b'-' | b'0'..=b'9' => Ok(Value::Number(text.parse::<Number>()?)),
        _ => Ok(serde_json::from_str(text)?),
    }
}

pub fn json(bytes: &[u8]) -> Result<Value> {
    parse_value(serde_json::from_slice(bytes)?, 0)
}
