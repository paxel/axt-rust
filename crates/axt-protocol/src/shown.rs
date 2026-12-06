//! What a device of a set shows of a record received from another app, from the
//! sender's layer and the owner's layer (AXT `spec/sync.md`, sections 21.1, 22.1, 25.7
//! and 25.9). The library uses its keep and the bytes of a list; the conformance adapter asks for the rest.

#[cfg(feature = "conformance")]
use std::collections::{BTreeMap, HashMap};

use crate::device_sets::Key;
#[cfg(feature = "conformance")]
use crate::records::{ElementKey, element_lists_of, set_field};
use crate::schema::Schema;
#[cfg(feature = "conformance")]
use crate::schemas::axt_schema;
#[cfg(feature = "conformance")]
use crate::sync::{FieldState, SchemaPrint, State};
use crate::value::Value;

/// The keep of an owner's layer (section 21.1): the owner keeps the record against a
/// deletion by its sender whose version is not above `version`, or gave that up.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize,
)]
pub(crate) struct Keep {
    pub(crate) stamp: i64,
    pub(crate) device: Key,
    pub(crate) version: i64,
    pub(crate) given_up: bool,
}

impl Keep {
    /// Whether this keep is later than `other` (section 21.1): the higher version, then
    /// the higher stamp, then the higher device key, then the one given up.
    pub(crate) fn later_than(&self, other: &Self) -> bool {
        (self.version, self.stamp, &self.device, self.given_up)
            > (other.version, other.stamp, &other.device, other.given_up)
    }
}

/// The owner's layer of a received record: a state with its keep.
#[cfg(feature = "conformance")]
#[derive(Debug, Clone, Default)]
pub(crate) struct Layer {
    pub(crate) state: State,
    pub(crate) keep: Option<Keep>,
}

/// The values of a record message: the bytes of each top-level field and the
/// fingerprint of their writer schema.
#[cfg(feature = "conformance")]
#[derive(Debug, Clone)]
pub(crate) struct Body {
    pub(crate) values: BTreeMap<String, Vec<u8>>,
    pub(crate) schema: SchemaPrint,
}

/// The sender's layer of a received record.
#[cfg(feature = "conformance")]
#[derive(Debug, Clone)]
pub(crate) enum SenderLayer {
    /// It ends in a `DATA`.
    There(Body),
    /// It ends in a `DELETE` of `version`, maybe with the `DATA` beside the tombstone.
    Tombstone { version: i64, beside: Option<Body> },
}

/// What a device shows of a received record (section 22.1).
#[cfg(feature = "conformance")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Shown {
    None,
    There,
    DeletedByOwner,
    DeletedBySender,
    Kept,
}

#[cfg(feature = "conformance")]
impl Shown {
    pub(crate) const fn code(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::There => "there",
            Self::DeletedByOwner => "deleted_by_owner",
            Self::DeletedBySender => "deleted_by_sender",
            Self::Kept => "kept",
        }
    }
}

/// The value of a field that a device shows, and the layer it comes from.
#[cfg(feature = "conformance")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ShownField {
    pub(crate) value: Vec<u8>,
    pub(crate) schema: SchemaPrint,
    /// Whether it comes from the owner's layer.
    pub(crate) owner: bool,
}

/// The schemas a device holds: every writer schema by its fingerprint, and its own
/// schema of each extension type it knows by full name.
#[cfg(feature = "conformance")]
#[derive(Debug, Clone, Default)]
pub(crate) struct Held {
    pub(crate) writers: HashMap<SchemaPrint, Schema>,
    pub(crate) own: HashMap<String, Schema>,
}

/// The record a device shows from the two layers alone, by the rules 0 to 3b of section
/// 22.1, and for each field that has a value its bytes, their schema and their layer.
#[cfg(feature = "conformance")]
pub(crate) fn shown(
    sender: Option<&SenderLayer>,
    layer: Option<&Layer>,
    held: &Held,
) -> (Shown, BTreeMap<String, ShownField>) {
    let none = BTreeMap::new();
    let Some(sender) = sender else {
        return (Shown::None, none);
    };
    if layer.is_some_and(|l| l.state.removal.is_some_and(|r| r.stands)) {
        return (Shown::DeletedByOwner, none);
    }
    let own: BTreeMap<&str, &FieldState> = layer
        .map(|l| {
            l.state
                .fields
                .iter()
                .filter(|(_, f)| f.value.is_some())
                .map(|(n, f)| (n.as_str(), f))
                .collect()
        })
        .unwrap_or_default();
    let (body, shown) = match sender {
        SenderLayer::There(body) => (body, Shown::There),
        SenderLayer::Tombstone { version, beside } => {
            let kept = layer
                .and_then(|l| l.keep)
                .is_some_and(|k| !k.given_up && k.version >= *version);
            match beside {
                Some(body) if kept && !own.is_empty() => (body, Shown::Kept),
                _ => return (Shown::DeletedBySender, none),
            }
        }
    };
    let writer = held.writers.get(&body.schema);
    let lists = writer.map(element_lists_of).unwrap_or_default();
    let mut out = BTreeMap::new();
    for (name, value) in &body.values {
        let from_sender = ShownField {
            value: value.clone(),
            schema: body.schema,
            owner: false,
        };
        let field = match (writer, lists.get(name)) {
            (Some(writer), Some(key)) => {
                match owner_elements(writer, name, *key, value, &own, held) {
                    Some((sender_items, items)) if items != sender_items => ShownField {
                        value: list_bytes(&items),
                        schema: body.schema,
                        owner: true,
                    },
                    _ => from_sender,
                }
            }
            _ => match own
                .get(name.as_str())
                .and_then(|f| Some((f.value.clone()?, f)))
            {
                Some((value, f)) => ShownField {
                    value,
                    schema: f.schema,
                    owner: true,
                },
                None => from_sender,
            },
        };
        out.insert(name.clone(), field);
    }
    (shown, out)
}

/// A zig-zag varint `long` at the start of `bytes`, and the bytes after it.
#[cfg(feature = "conformance")]
fn long(bytes: &[u8]) -> Option<(i64, &[u8])> {
    let mut value: u64 = 0;
    for (i, b) in bytes.iter().enumerate() {
        let shift = u32::try_from(i.checked_mul(7)?).ok()?;
        value |= u64::from(b & 0x7f).checked_shl(shift)?;
        if b & 0x80 == 0 {
            let signed =
                i64::try_from(value >> 1).ok()? ^ i64::try_from(value & 1).ok()?.wrapping_neg();
            return Some((signed, bytes.get(i.checked_add(1)?..)?));
        }
    }
    None
}

/// The keys and the items' bytes of the elements of `value`, a list merged per element
/// of `field` of `writer`, cut out of it in their order (section 25.6).
#[cfg(feature = "conformance")]
pub(crate) fn split_value(
    writer: &Schema,
    field: &str,
    key: ElementKey,
    value: &[u8],
) -> Option<Vec<(String, Vec<u8>)>> {
    let items = writer.field_schema(field)?.items_schema()?;
    let mut rest = value;
    let mut out = Vec::new();
    loop {
        let (count, after) = long(rest)?;
        rest = after;
        if count == 0 {
            return rest.is_empty().then_some(out);
        }
        if count < 0 {
            rest = long(rest)?.1;
        }
        for _ in 0..count.unsigned_abs() {
            let length = items.datum_length(rest)?;
            let (item, after) = rest.split_at_checked(length)?;
            let element = items.decode_datum(item).ok()?;
            out.push((crate::records::element_key(key, &element), item.to_vec()));
            rest = after;
        }
    }
}

/// The value of an array with the items' bytes, in one block.
pub(crate) fn list_bytes(items: &[Vec<u8>]) -> Vec<u8> {
    if items.is_empty() {
        return vec![0];
    }
    let mut zigzag = u64::try_from(items.len())
        .unwrap_or(u64::MAX)
        .saturating_mul(2);
    let mut out = Vec::new();
    while zigzag >= 0x80 {
        out.push(u8::try_from(zigzag & 0x7f).unwrap_or(0) | 0x80);
        zigzag >>= 7;
    }
    out.push(u8::try_from(zigzag).unwrap_or(0));
    for item in items {
        out.extend_from_slice(item);
    }
    out.push(0);
    out
}

/// The key texts of an order part.
pub(crate) fn order_of(bytes: &[u8]) -> Vec<String> {
    let order = Schema::parse(r#"{"type":"array","items":"string"}"#)
        .ok()
        .and_then(|s| s.decode_datum(bytes).ok());
    match order {
        Some(Value::Array(keys)) => keys
            .into_iter()
            .filter_map(|k| match k {
                Value::String(k) => Some(k),
                _ => None,
            })
            .collect(),
        _ => Vec::new(),
    }
}

/// Whether the owner's element part of `key` is a copy (section 25.7): a part within it
/// has its stamp and its device key.
#[cfg(feature = "conformance")]
fn is_copy(own: &BTreeMap<&str, &FieldState>, field: &str, key: &str) -> bool {
    let element = format!("{field}/{key}");
    let prefix = format!("{element}/");
    own.get(element.as_str()).is_some_and(|e| {
        own.iter().any(|(n, f)| {
            n.starts_with(&prefix)
                && n.matches('/').count() == 2
                && (f.stamp, f.device) == (e.stamp, e.device)
        })
    })
}

/// The bytes of the items of a list.
#[cfg(feature = "conformance")]
type Items = Vec<Vec<u8>>;

/// The sender's elements of the list `field` of `value` and those the device shows with
/// the owner's parts over them (section 25.7), as the items' bytes.
#[cfg(feature = "conformance")]
fn owner_elements(
    writer: &Schema,
    field: &str,
    key: ElementKey,
    value: &[u8],
    own: &BTreeMap<&str, &FieldState>,
    held: &Held,
) -> Option<(Items, Items)> {
    let theirs = split_value(writer, field, key, value)?;
    let sender: Vec<Vec<u8>> = theirs.iter().map(|(_, item)| item.clone()).collect();
    let part = |k: &str| {
        own.get(format!("{field}/{k}").as_str())
            .and_then(|f| f.value.clone())
    };
    let mut shown: Vec<(String, Vec<u8>)> = theirs
        .iter()
        .map(|(k, item)| {
            let mut whole = vec![2];
            whole.extend_from_slice(item);
            let part = if is_copy(own, field, k) {
                None
            } else {
                part(k)
            };
            (k.clone(), part.unwrap_or(whole))
        })
        .collect();
    let in_order = |k: &str| theirs.iter().any(|(t, _)| t == k);
    let mine = own
        .get(field)
        .and_then(|f| f.value.as_deref())
        .map(order_of)
        .unwrap_or_default();
    let prefix = format!("{field}/");
    let mut added: Vec<String> = own
        .keys()
        .filter_map(|n| n.strip_prefix(&prefix))
        .filter(|k| !k.contains('/') && !in_order(k))
        .map(str::to_owned)
        .collect();
    added.sort();
    let mut seen: Vec<String> = Vec::new();
    for k in mine.into_iter().filter(|k| !in_order(k)).chain(added) {
        if seen.contains(&k) {
            continue;
        }
        if let Some(p) = part(&k) {
            shown.push((k.clone(), p));
        }
        seen.push(k);
    }
    let items = shown
        .iter()
        .filter_map(|(k, p)| match p.split_first() {
            Some((2, item)) => Some(element_within(field, k, item, own, held)),
            _ => None,
        })
        .take(256)
        .collect();
    Some((sender, items))
}

/// The element `item` of `key` in the list `field`, an extension composed with the
/// owner's parts within it (section 25.9), or as it is.
#[cfg(feature = "conformance")]
fn element_within(
    field: &str,
    key: &str,
    item: &[u8],
    own: &BTreeMap<&str, &FieldState>,
    held: &Held,
) -> Vec<u8> {
    let element_name = format!("{field}/{key}");
    let prefix = format!("{element_name}/");
    let element = if is_copy(own, field, key) {
        None
    } else {
        own.get(element_name.as_str()).copied()
    };
    let on_top: Vec<(&str, &FieldState)> = own
        .iter()
        .filter_map(|(n, f)| Some((n.strip_prefix(&prefix)?, *f)))
        .filter(|(sub, f)| {
            !sub.contains('/')
                && f.value.is_some()
                && element.is_none_or(|e| (f.stamp, f.device) > (e.stamp, e.device))
        })
        .collect();
    if on_top.is_empty() {
        return item.to_vec();
    }
    within_extension(item, &on_top, held).unwrap_or_else(|| item.to_vec())
}

/// The extension `item` with the values of the parts `on_top` in the place of their
/// fields, encoded with the device's own schema of the extension's type; `None` for an
/// extension of a type the device does not know.
#[cfg(feature = "conformance")]
pub(crate) fn within_extension(
    item: &[u8],
    on_top: &[(&str, &FieldState)],
    held: &Held,
) -> Option<Vec<u8>> {
    let extension_schema = axt_schema("axt.Extension")?;
    let extension = extension_schema.decode_datum(item).ok()?;
    let (Some(Value::String(name)), Some(Value::Bytes(data))) =
        (extension.field("name"), extension.field("data"))
    else {
        return None;
    };
    let (print, payload) = crate::avro::split_single_object(data)?;
    let writer = held
        .writers
        .get(&print)
        .filter(|w| w.record_name().as_deref() == Some(name))?;
    let own = held.own.get(name)?;
    let mut record = writer
        .decode_datum_as(&writer.resolution(own).ok()?, payload)
        .ok()?;
    for (field, part) in on_top {
        let written = held
            .writers
            .get(&part.schema)
            .filter(|w| w.record_name().as_deref() == Some(name));
        let (Some(one), Some(mine), Some(bytes)) = (
            written.and_then(|w| w.field_schema(field)),
            own.field_schema(field),
            part.value.as_deref(),
        ) else {
            continue;
        };
        let value = one
            .decode_datum_as(&one.resolution(&mine).ok()?, bytes)
            .ok()?;
        set_field(&mut record, field, value);
    }
    let data = own.encode_single_object(&record).ok()?;
    extension_schema
        .encode_datum(&Value::Record(vec![
            ("name".to_owned(), Value::String(name.clone())),
            ("data".to_owned(), Value::Bytes(data)),
        ]))
        .ok()
}

#[cfg(all(test, feature = "conformance"))]
mod tests {
    use super::*;

    #[test]
    fn varints_and_lists() {
        assert_eq!(long(&[0x04, 9]), Some((2, &[9][..])));
        assert_eq!(long(&[0x03]), Some((-2, &[][..])));
        assert_eq!(long(&[0x80, 0x01]), Some((64, &[][..])));
        assert_eq!(list_bytes(&[]), vec![0]);
        assert_eq!(list_bytes(&[vec![7], vec![8]]), vec![4, 7, 8, 0]);
    }
}
