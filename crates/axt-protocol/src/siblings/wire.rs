//! The messages between the devices of a set as bytes: building and signing them, and
//! reading their bodies (AXT `spec/sync.md`, sections 8, 9, 11 and 18).

use serde_json::Value as Json;
use sha2::{Digest, Sha256};

use crate::device_sets::Key;
use crate::ed25519;
use crate::envelope::{self, Envelope, Kind, RecordRef};
use crate::error::{Error, ErrorCode};
use crate::keys::SigningSeed;
use crate::records::record_key;
use crate::schema::Schema;
use crate::schemas::axt_schema;
use crate::signing::signed_bytes_of_live_message;
use crate::value::Value;

use super::{Hash, Id};

/// The SHA-256 by which a device names a message (section 20.1).
pub(super) fn sha(data: &[u8]) -> Hash {
    Sha256::digest(data).into()
}

/// An id as its 128-bit value; `None` for a text that is no UUID, and for the nil and
/// the max UUID (`spec/records.md`, section 2).
pub(super) fn uuid_key(text: &str) -> Option<Id> {
    let key = record_key(text)?;
    let digits: String = key.chars().filter(|c| *c != '-').collect();
    u128::from_str_radix(&digits, 16).ok()
}

/// A 128-bit value as a UUID in lower-case text form.
pub(super) fn uuid_text(key: Id) -> String {
    let digits = format!("{key:032x}");
    let mut out = String::with_capacity(36);
    for (i, c) in digits.chars().enumerate() {
        if matches!(i, 8 | 12 | 16 | 20) {
            out.push('-');
        }
        out.push(c);
    }
    out
}

/// The failure of a message the device cannot write, which no input of a device that
/// follows the specification causes.
pub(super) fn unwritable(why: impl Into<String>) -> Error {
    Error::axt(ErrorCode::InvalidMessage, why)
}

/// The body `value` of the specification's schema `name`, in single-object encoding.
pub(super) fn body(name: &str, value: &Value) -> Result<Vec<u8>, Error> {
    axt_schema(name)
        .ok_or_else(|| unwritable(format!("the schema {name} is missing")))?
        .encode_single_object(value)
        .map_err(unwritable)
}

/// The body of the specification's schema `name` in the JSON form of
/// `spec/conformance.md`, section 3.3, in single-object encoding.
pub(super) fn body_json(name: &str, json: &Json) -> Result<Vec<u8>, Error> {
    let schema = axt_schema(name).ok_or_else(|| unwritable(format!("no schema {name}")))?;
    let value = schema.datum_of_json(json).map_err(unwritable)?;
    schema.encode_single_object(&value).map_err(unwritable)
}

/// A live message of envelope format 1 of `kind`, signed with `seed`.
pub(super) fn message(
    seed: &SigningSeed,
    kind: Kind,
    record: Option<(&str, i64)>,
    body: Vec<u8>,
) -> Result<Vec<u8>, Error> {
    let mut message = envelope::encode_message(&Envelope {
        kind,
        sender: ed25519::public_key_of(seed),
        record: record.map(|(id, version)| RecordRef {
            id: id.to_owned(),
            version,
        }),
        body,
        signature: [0; 64],
    })?;
    let signed = signed_bytes_of_live_message(&message)
        .ok_or_else(|| unwritable("the message is too short"))?;
    let signature = ed25519::sign(seed, &signed);
    if let Some((_, last)) = message.split_last_chunk_mut::<64>() {
        *last = signature;
    }
    Ok(message)
}

/// The value of the field `name` of a decoded record; `None` for `null` or no such field.
pub(super) fn field<'a>(value: &'a Value, name: &str) -> Option<&'a Value> {
    value.field(name).filter(|v| **v != Value::Null)
}

/// The string `name` of a decoded record.
pub(super) fn text<'a>(value: &'a Value, name: &str) -> Option<&'a str> {
    match field(value, name)? {
        Value::String(text) => Some(text),
        Value::Enum { symbol, .. } => Some(symbol),
        _ => None,
    }
}

/// The long or int `name` of a decoded record.
pub(super) fn long(value: &Value, name: &str) -> Option<i64> {
    match field(value, name)? {
        Value::Long(n) => Some(*n),
        Value::Int(n) => Some(i64::from(*n)),
        _ => None,
    }
}

/// The boolean `name` of a decoded record.
pub(super) fn boolean(value: &Value, name: &str) -> Option<bool> {
    match field(value, name)? {
        Value::Boolean(b) => Some(*b),
        _ => None,
    }
}

/// The bytes or the fixed `name` of a decoded record.
pub(super) fn bytes<'a>(value: &'a Value, name: &str) -> Option<&'a [u8]> {
    match field(value, name)? {
        Value::Bytes(b) | Value::Fixed(b) => Some(b),
        _ => None,
    }
}

/// The fixed of `N` bytes `name` of a decoded record.
pub(super) fn fixed<const N: usize>(value: &Value, name: &str) -> Option<[u8; N]> {
    bytes(value, name)?.try_into().ok()
}

/// The key `name` of a decoded record.
pub(super) fn key(value: &Value, name: &str) -> Option<Key> {
    fixed::<32>(value, name)
}

/// The array `name` of a decoded record; empty for another value.
pub(super) fn list<'a>(value: &'a Value, name: &str) -> &'a [Value] {
    match field(value, name) {
        Some(Value::Array(items)) => items,
        _ => &[],
    }
}

/// The body of a message of `kind`, decoded; `None` for a body that is not its kind's.
pub(super) fn read_body(kind: Kind, body: &[u8]) -> Option<Value> {
    envelope::decode_body(kind, body).ok()
}

/// The full name of the record schema of `text`; `None` for text that is no record
/// schema.
pub(super) fn full_name(text: &str) -> Option<String> {
    Schema::parse(text).ok()?.record_name()
}

/// The `axt.version` of a writer schema (`spec/types.md`, section 3.2), or 0 without one.
pub(super) fn schema_version(text: Option<&str>) -> i64 {
    text.and_then(|t| serde_json::from_str::<Json>(t).ok())
        .and_then(|j| j.get("axt.version").and_then(Json::as_i64))
        .unwrap_or(0)
}
