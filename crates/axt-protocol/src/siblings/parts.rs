//! The values of field states: a field, the order part and the element parts of a list
//! merged per element, and a part within an extension (AXT `spec/sync.md`, sections
//! 3.1, 8.3, 13.4, 25.2 and 25.9).

use std::collections::BTreeMap;

use crate::element_parts::{element_problem, key_text};
use crate::error::ErrorCode;
use crate::limits::TYPES_DATA_DEPTH;
use crate::record_decoder::{check_value, depth, field_path};
use crate::records::{ElementKey, element_lists_of};
use crate::schema::Schema;
use crate::shown::split_value;
use crate::value::Value;

use super::Reject;

/// What a field state of a name holds under a schema.
pub(super) enum PartKind {
    /// A top-level field, with the schema of its type.
    Field(Schema),
    /// The order part of a list merged per element: an array of strings.
    Order,
    /// An element part: a union of `null`, for the element's removal, and the item type.
    Element(Schema, ElementKey),
    /// A part within an extension: one field of the extension's record.
    Within(Schema),
}

/// Whether `key` is a key text of section 25.1: a UUID in lower case, or a full name.
fn is_key_text(key: ElementKey, text: &str) -> bool {
    match key {
        ElementKey::Id => {
            text.len() == 36
                && text.bytes().enumerate().all(|(i, b)| match i {
                    8 | 13 | 18 | 23 => b == b'-',
                    _ => b.is_ascii_digit() || (b'a'..=b'f').contains(&b),
                })
        }
        ElementKey::Name => {
            let parts: Vec<&str> = text.split('.').collect();
            parts.len() > 1
                && parts.iter().all(|p| {
                    let mut chars = p.chars();
                    chars
                        .next()
                        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
                        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
                })
        }
    }
}

/// The list and the key of a part's name, or the name alone for a field (section 25.2).
pub(super) fn part_of(name: &str) -> (&str, Option<&str>) {
    match name.split_once('/') {
        None => (name, None),
        Some((field, rest)) => (field, Some(rest.split('/').next().unwrap_or(rest))),
    }
}

/// Whether `name` is that of a part within an extension.
pub(super) fn is_within(name: &str) -> bool {
    name.matches('/').count() == 2
}

/// What the field state `name` holds under `schema`; `None` for a name the schema has no
/// field state of.
pub(super) fn part_kind(schema: &Schema, name: &str) -> Option<PartKind> {
    let segments: Vec<&str> = name.split('/').collect();
    let lists = element_lists_of(schema);
    match segments.as_slice() {
        [field] => match lists.get(*field) {
            Some(_) => Some(PartKind::Order),
            None => Some(PartKind::Field(schema.field_schema(field)?)),
        },
        [field, key] => {
            let element_key = *lists.get(*field)?;
            if !is_key_text(element_key, key) {
                return None;
            }
            let items = schema.field_schema(field)?.items_schema()?;
            Some(PartKind::Element(items, element_key))
        }
        [_, key, sub] => {
            if schema.record_name().as_deref() != Some(*key) {
                return None;
            }
            Some(PartKind::Within(schema.field_schema(sub)?))
        }
        _ => None,
    }
}

/// The schema of an order part.
fn order_schema() -> Option<Schema> {
    Schema::parse(r#"{"type":"array","items":"string"}"#).ok()
}

/// The one datum of `schema` that `bytes` hold whole.
fn exact(schema: &Schema, bytes: &[u8]) -> Result<Value, String> {
    if schema.datum_length(bytes) != Some(bytes.len()) {
        return Err("the bytes are no one value of the type".into());
    }
    schema.decode_datum(bytes)
}

/// The value of the field state `name` of `kind` with `bytes`, `None` for the removal
/// mark of an element; `UNDECODABLE` for bytes that are no value of its type or that nest
/// deeper than `types.data_depth` (section 8.3, step 11).
pub(super) fn decode_part(
    kind: &PartKind,
    name: &str,
    bytes: &[u8],
) -> Result<Option<Value>, Reject> {
    let undecodable = |why: String| Reject::new(ErrorCode::Undecodable, format!("{name}: {why}"));
    let value = match kind {
        PartKind::Field(schema) | PartKind::Within(schema) => {
            Some(exact(schema, bytes).map_err(undecodable)?)
        }
        PartKind::Order => {
            let order = order_schema().ok_or_else(|| undecodable("no order schema".into()))?;
            Some(exact(&order, bytes).map_err(undecodable)?)
        }
        PartKind::Element(items, _) => match bytes.split_first() {
            Some((0, [])) => None,
            Some((2, rest)) => Some(exact(items, rest).map_err(undecodable)?),
            _ => return Err(undecodable("no union of an element".into())),
        },
    };
    let deep = value.as_ref().map_or(0, depth).saturating_add(1);
    if deep > TYPES_DATA_DEPTH {
        return Err(undecodable(format!("deeper than {TYPES_DATA_DEPTH}")));
    }
    Ok(value)
}

/// `VALUE_INVALID` for the field state `name` of `kind` whose value is `value`: a time
/// value, a relation or an extension that is not valid, or an element part that holds
/// the element of another key (section 8.3, step 12; section 25.5).
pub(super) fn check_part(kind: &PartKind, name: &str, value: &Value) -> Result<(), Reject> {
    let invalid = |path: String, why: &str| Reject {
        field: field_path(&path),
        ..Reject::new(ErrorCode::ValueInvalid, format!("{path}: {why}"))
    };
    match kind {
        PartKind::Field(schema) | PartKind::Within(schema) => {
            check_value(schema, value, name, 1).map_err(Reject::of)
        }
        PartKind::Order => Ok(()),
        PartKind::Element(_, element_key) => {
            let key = part_of(name).1.unwrap_or_default();
            match element_problem(*element_key, name, key, value) {
                Some(path) if key_text(*element_key, value) != key => {
                    Err(invalid(path, "the key of another element"))
                }
                Some(path) => Err(invalid(path, "breaks a rule")),
                None => Ok(()),
            }
        }
    }
}

/// The order part of the keys `order`.
pub(super) fn order_value(order: &[String]) -> Vec<u8> {
    let keys = Value::Array(order.iter().cloned().map(Value::String).collect());
    order_schema()
        .and_then(|s| s.encode_datum(&keys).ok())
        .unwrap_or_else(|| vec![0])
}

/// The parts of the owner's change of the list merged per element `name` of `writer`
/// from the sender's value `theirs` to `mine` (sections 21.2 and 25.7): the element parts
/// that `mine` adds or changes, the removal mark of each element of `theirs` that `mine`
/// lacks, and the order part; none where the two are the same. `VALUE_INVALID` for an
/// element whose key or content breaks the rules of its type (section 25.5).
pub(super) fn list_change(
    writer: &Schema,
    name: &str,
    key: ElementKey,
    theirs: Option<&[u8]>,
    mine: &[u8],
) -> Result<BTreeMap<String, Vec<u8>>, Reject> {
    let mut out = BTreeMap::new();
    if theirs == Some(mine) {
        return Ok(out);
    }
    let invalid = |why: &str| Reject::new(ErrorCode::ValueInvalid, format!("{name}: {why}"));
    let mine =
        split_value(writer, name, key, mine).ok_or_else(|| invalid("no list of its type"))?;
    let theirs: BTreeMap<String, Vec<u8>> = theirs
        .and_then(|t| split_value(writer, name, key, t))
        .unwrap_or_default()
        .into_iter()
        .collect();
    for (element, item) in &mine {
        if theirs.get(element) == Some(item) {
            continue;
        }
        let part_name = format!("{name}/{element}");
        let mut part = vec![2];
        part.extend(item);
        let kind = part_kind(writer, &part_name)
            .ok_or_else(|| invalid("an element without a valid key"))?;
        if let Some(value) = decode_part(&kind, &part_name, &part)? {
            check_part(&kind, &part_name, &value)?;
        }
        out.insert(part_name, part);
    }
    for element in theirs.keys() {
        if mine.iter().all(|(k, _)| k != element) {
            out.insert(format!("{name}/{element}"), vec![0]);
        }
    }
    let order: Vec<String> = mine.into_iter().map(|(k, _)| k).collect();
    out.insert(name.to_owned(), order_value(&order));
    Ok(out)
}

/// The bytes of each top-level field of the body of a `DATA` written with `writer`, in
/// the order of its fields; `UNDECODABLE` or `VALUE_INVALID` for a body that fails the
/// steps 8 and 9 of `spec/protocol.md`, section 6.2.
pub(super) fn record_values(
    writer: &Schema,
    body: &[u8],
) -> Result<Vec<(String, Vec<u8>)>, Reject> {
    let undecodable = |why: &str| Reject::new(ErrorCode::Undecodable, why);
    let (_, payload) = crate::avro::split_single_object(body)
        .ok_or_else(|| undecodable("no single-object encoding"))?;
    let value = writer.decode_datum(payload).map_err(|e| undecodable(&e))?;
    let Value::Record(fields) = &value else {
        return Err(undecodable("the body is no record"));
    };
    let mut rest = payload;
    let mut out = Vec::with_capacity(fields.len());
    for (name, _) in fields {
        let one = writer
            .field_schema(name)
            .ok_or_else(|| undecodable("a field without a schema"))?;
        let length = one
            .datum_length(rest)
            .ok_or_else(|| undecodable("a field that does not decode"))?;
        let (bytes, after) = rest
            .split_at_checked(length)
            .ok_or_else(|| undecodable("a field that does not decode"))?;
        out.push((name.clone(), bytes.to_vec()));
        rest = after;
    }
    if !rest.is_empty() {
        return Err(undecodable("bytes left over after the record"));
    }
    check_value(writer, &value, "", 0).map_err(Reject::of)?;
    Ok(out)
}

/// The values of the field states of a record whose fields have `values`, as a `DATA`
/// of `writer` carries them: a list merged per element as its parts (section 25.6).
pub(super) fn record_parts(
    writer: &Schema,
    values: &[(String, Vec<u8>)],
) -> BTreeMap<String, Vec<u8>> {
    let lists = element_lists_of(writer);
    let mut out = BTreeMap::new();
    for (name, value) in values {
        match lists
            .get(name)
            .and_then(|key| split_value(writer, name, *key, value))
        {
            Some(elements) => {
                let order: Vec<String> = elements.iter().map(|(k, _)| k.clone()).collect();
                for (key, item) in elements {
                    let mut part = vec![2];
                    part.extend(item);
                    out.insert(format!("{name}/{key}"), part);
                }
                out.insert(name.clone(), order_value(&order));
            }
            None => {
                out.insert(name.clone(), value.clone());
            }
        }
    }
    out
}
