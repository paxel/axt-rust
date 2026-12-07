//! What a set gets from other apps: the messages a sibling forwards (AXT `spec/sync.md`,
//! sections 18 and 19), the messages the device takes from the other app itself (sections
//! 17.2 and 22.2), the owner's layer of a received record (section 21), and forgetting a
//! sender (section 20.5).

use std::collections::BTreeMap;
use std::collections::BTreeSet;

use serde_json::Value as Json;
#[cfg(feature = "conformance")]
use serde_json::{Map, json};

use crate::device_sets::{Key, KnownSender, Try};
use crate::envelope::{self, Envelope, Kind, RecordRef};
use crate::error::ErrorCode;
use crate::limits::{ENVELOPE_SCHEMA, ENVELOPE_SCHEMA_DEPTH};
use crate::manifest::check_manifest;
use crate::node::next_stamp;
use crate::records::element_lists_of;
use crate::schema::Schema;
use crate::schemas::axt_schema;
use crate::shown::{self, Keep};
use crate::signing::verify_live_message;
use crate::sync::SchemaPrint;
use crate::sync::{FieldState, Removal, State, can_begin_change};
use crate::value::Value;
#[cfg(feature = "conformance")]
use crate::value::hex;

use super::senders::{Received, Sender, keep_record, kind_of};
use super::wire::{self, read_body, sha, uuid_key};
use super::{AckEntry, Device, Early, Fault, Held, Id, Part, Receipt, Ref, Reject, parts, reject};
use super::{Full, OnDelete, Sent};

/// The kinds of messages a sibling forwards (section 18.2).
const FORWARDED: [Kind; 7] = [
    Kind::Manifest,
    Kind::Data,
    Kind::Delete,
    Kind::Withdraw,
    Kind::Proposal,
    Kind::DeviceAdd,
    Kind::DeviceRemove,
];

/// The record messages (`spec/records.md`, section 1).
const RECORD_MESSAGES: [Kind; 3] = [Kind::Data, Kind::Delete, Kind::Withdraw];

/// The marker of the single-object encoding.
const MARKER: [u8; 2] = [0xC3, 0x01];

/// The specification's schema of the body of a forwarded message of `kind`.
fn inner_body(kind: Kind) -> Option<&'static str> {
    match kind {
        Kind::Manifest => Some("axt.Manifest"),
        Kind::DeviceAdd => Some("axt.DeviceAdd"),
        Kind::DeviceRemove => Some("axt.DeviceRemove"),
        Kind::Withdraw => Some("axt.Withdraw"),
        Kind::Proposal => Some("axt.Proposal"),
        _ => None,
    }
}

/// The fingerprint of the specification's schema `name`.
fn spec_print(name: &str) -> Option<SchemaPrint> {
    axt_schema(name).map(|s| s.fingerprint().0)
}

/// The fingerprint in the head of single-object bytes.
fn head_print(bytes: &[u8]) -> Option<SchemaPrint> {
    bytes.get(2..10).and_then(|p| p.try_into().ok())
}

/// The depth of `json` as `spec/envelope.md`, section 8, counts it: objects and arrays
/// each add one, and a scalar in one counts one more.
fn json_depth(json: &Json) -> usize {
    let deepest = |values: &mut dyn Iterator<Item = &Json>| {
        values.map(json_depth).max().unwrap_or(0).saturating_add(1)
    };
    match json {
        Json::Object(members) => deepest(&mut members.values()),
        Json::Array(items) => deepest(&mut items.iter()),
        _ => 1,
    }
}

/// Sets the member `name` of the JSON object `out`.
#[cfg(feature = "conformance")]
fn set(out: &mut Json, name: &str, value: Json) {
    if let Some(object) = out.as_object_mut() {
        object.insert(name.to_owned(), value);
    }
}

/// The message inside a `FORWARD`.
struct Inner {
    raw: Vec<u8>,
    envelope: Envelope,
    schema: Option<Schema>,
    text: Option<String>,
}

/// The message inside the `FORWARD` `m`, as it was signed, and for a `DATA` the text
/// of its writer schema; `None` for any other message.
pub(crate) fn forwarded(m: &[u8]) -> Option<(Vec<u8>, Option<String>)> {
    let envelope = envelope::decode_message(m).ok()?;
    if envelope.kind != Kind::Forward {
        return None;
    }
    let d = read_body(Kind::Forward, &envelope.body)?;
    let inner = inner_message(&d).ok()?;
    Some((inner.raw, inner.text))
}

/// Steps 7 to 11 of section 18.3 on the body of a `FORWARD`: the envelope of the message
/// inside, and for a `DATA` the schema that `schema` holds.
fn inner_message(d: &Value) -> Result<Inner, Fault> {
    let raw = wire::bytes(d, "message").unwrap_or_default().to_vec();
    if raw.len() < 10 || raw.get(..2) != Some(&MARKER[..]) {
        return Err(reject(
            ErrorCode::InvalidMessage,
            "message is no single-object encoding",
        ));
    }
    if head_print(&raw) != spec_print("axt.Envelope") {
        return Err(Fault::Reject(
            Reject::new(ErrorCode::FormatUnsupported, "").with_fingerprint(head_print(&raw)),
        ));
    }
    let envelope = envelope::decode_message(&raw)
        .map_err(|e| reject(ErrorCode::InvalidMessage, &format!("message: {e}")))?;
    let kind = envelope.kind;
    let body = &envelope.body;
    let text = wire::text(d, "schema").map(str::to_owned);
    if !FORWARDED.contains(&kind) {
        return Err(reject(
            ErrorCode::InvalidMessage,
            &format!("a {} is never forwarded", kind.symbol()),
        ));
    }
    let with_record = matches!(
        kind,
        Kind::Data | Kind::Delete | Kind::Withdraw | Kind::Proposal
    );
    if envelope.record.is_none() == with_record {
        return Err(reject(
            ErrorCode::InvalidMessage,
            "message: record present or missing",
        ));
    }
    match kind {
        Kind::Delete if !body.is_empty() => {
            return Err(reject(
                ErrorCode::InvalidMessage,
                "message: a DELETE with a body",
            ));
        }
        Kind::Delete => {}
        Kind::Data => {
            if body.len() < 10 || body.get(..2) != Some(&MARKER[..]) {
                return Err(reject(
                    ErrorCode::InvalidMessage,
                    "message: the body is no single-object encoding",
                ));
            }
        }
        _ => {
            let own = inner_body(kind).and_then(spec_print);
            if body.get(..2) != Some(&MARKER[..]) || own.is_none() || head_print(body) != own {
                return Err(reject(
                    ErrorCode::InvalidMessage,
                    "message: the body is not its kind's",
                ));
            }
        }
    }
    if text.is_none() == (kind == Kind::Data) {
        return Err(reject(
            ErrorCode::InvalidMessage,
            "schema is a string for a DATA, and null for every other kind",
        ));
    }
    let Some(t) = &text else {
        return Ok(Inner {
            raw,
            envelope,
            schema: None,
            text,
        });
    };
    // Step 10.
    if t.len() > ENVELOPE_SCHEMA {
        return Err(reject(ErrorCode::TooLarge, "a schema above 256 KiB"));
    }
    let json: Json = match serde_json::from_str(t) {
        Ok(json) => json,
        Err(e) if e.to_string().contains("recursion limit") => {
            return Err(reject(
                ErrorCode::TooLarge,
                "a schema nested deeper than 64",
            ));
        }
        Err(_) => return Err(reject(ErrorCode::InvalidMessage, "schema is no JSON text")),
    };
    if json_depth(&json) > ENVELOPE_SCHEMA_DEPTH {
        return Err(reject(
            ErrorCode::TooLarge,
            "a schema nested deeper than 64",
        ));
    }
    // Step 11.
    let schema = Schema::parse(t)
        .ok()
        .filter(|s| s.record_name().is_some() && Some(s.fingerprint().0) == head_print(body))
        .ok_or_else(|| {
            reject(
                ErrorCode::InvalidMessage,
                "schema is no schema of a record with the fingerprint of the body",
            )
        })?;
    Ok(Inner {
        raw,
        envelope,
        schema: Some(schema),
        text,
    })
}

/// The `axt.version` of a writer schema, or 0.
fn schema_version(text: Option<&str>) -> i64 {
    wire::schema_version(text)
}

/// Whether a record message with the id and version of the kept one, in other bytes,
/// stands over it (section 20.1).
fn stands_over(raw: &[u8], text: Option<&str>, kept: &Received) -> bool {
    let (mine, theirs) = (schema_version(text), schema_version(kept.schema.as_deref()));
    if mine != theirs {
        return mine > theirs;
    }
    sha(raw) > sha(&kept.message)
}

/// The field states of an owner's layer that hold an owner's value (section 17.1).
fn owner_values(layer: Option<&Full>) -> BTreeMap<String, FieldState> {
    layer
        .map(|l| {
            l.state
                .fields
                .iter()
                .filter(|(_, f)| f.value.is_some())
                .map(|(n, f)| (n.clone(), f.clone()))
                .collect()
        })
        .unwrap_or_default()
}

/// Whether the owner's removal stands (section 21.1).
fn owner_deleted(layer: Option<&Full>) -> bool {
    layer.is_some_and(|l| l.state.removal.is_some_and(|r| r.stands))
}

/// Whether two values of a field are the same value, each decoded with the schema it
/// was written with (section 22.2).
fn same_value(name: &str, a: &[u8], a_schema: &Schema, b: &[u8], b_schema: &Schema) -> bool {
    let (Some(one), Some(other)) = (a_schema.field_schema(name), b_schema.field_schema(name))
    else {
        return false;
    };
    match (one.decode_datum(a), other.decode_datum(b)) {
        (Ok(x), Ok(y)) => x == y,
        _ => false,
    }
}

/// What a device shows of a received record for the app: the full name of its type, and
/// the value it shows with its writer schema, `None` for a deleted record.
pub(crate) struct ShownRecord {
    pub(crate) type_name: Option<String>,
    pub(crate) value: Option<(Schema, Value)>,
}

/// A message of another app taken by the device itself: what it did with it.
#[cfg_attr(
    not(feature = "conformance"),
    expect(
        dead_code,
        reason = "the node's own path gives the outcome in live use"
    )
)]
pub(crate) enum Taken {
    /// An addition, a removal, a `MANIFEST` or a `PROPOSAL`: whether it took it.
    Kept(bool),
    /// A record message: the outcome it owes the other app and the fields it kept.
    Record {
        outcome: &'static str,
        kept_fields: Vec<String>,
    },
}

/// A change of the user to the owner's layer of a received record (section 21.2).
#[derive(Debug, Clone)]
pub(crate) enum LayerAction {
    Set(BTreeMap<String, Vec<u8>>),
    Discard(Vec<String>),
    Delete,
    TakeBack,
    Keep,
    GiveUp,
}

impl Device {
    /// The schemas a device holds to show a received record: its own, and those of the
    /// record's messages.
    fn shown_schemas(&self, extra: &[(SchemaPrint, &str)]) -> shown::Held {
        let mut held = shown::Held::default();
        let mut own: BTreeMap<String, ((i64, SchemaPrint), Schema)> = BTreeMap::new();
        for (print, text) in self
            .schemas
            .iter()
            .map(|(p, t)| (*p, t.as_str()))
            .chain(super::EXAMPLE_SCHEMAS.iter().map(|(p, t)| (*p, t.as_str())))
            .chain(extra.iter().copied())
        {
            if let Ok(schema) = Schema::parse(text) {
                if let Some(name) = schema.record_name() {
                    let rank = (wire::schema_version(Some(text)), print);
                    if own.get(&name).is_none_or(|(r, _)| rank > *r) {
                        own.insert(name, (rank, schema.clone()));
                    }
                }
                held.writers.entry(print).or_insert(schema);
            }
        }
        held.own = own.into_iter().map(|(n, (_, s))| (n, s)).collect();
        held
    }

    /// Whether the sibling has the removal of that key (section 19.2).
    fn has_removal(&self, sibling: &Key, serial: u64, key: &Key) -> bool {
        let Some(s) = self.sib.get(sibling) else {
            return false;
        };
        if s.fremovals.contains(key) {
            return true;
        }
        self.senders.get(&serial).is_some_and(|sender| {
            sender.chain.iter().any(|m| {
                let h = sha(m);
                s.fdelivered.contains(&h) && self.removal_of(&h).as_ref() == Some(key)
            })
        })
    }

    /// Steps 4 to 16 of section 18.3: a `FORWARD` of a sibling.
    pub(super) fn on_forward(
        &mut self,
        sender: &Key,
        rec: &RecordRef,
        d: &Value,
    ) -> Result<Receipt, Fault> {
        if uuid_key(&rec.id).is_none() {
            return Err(reject(ErrorCode::RecordIdInvalid, "the id is no UUID"));
        }
        if rec.version < 1 {
            return Err(reject(ErrorCode::VersionInvalid, "a version below 1"));
        }
        if rec.version != 1 {
            return Err(reject(
                ErrorCode::InvalidMessage,
                "the version of a forward is 1",
            ));
        }
        let inner = inner_message(d)?;
        let signer = inner.envelope.sender;
        if !verify_live_message(&inner.raw, &signer) {
            return Err(reject(
                ErrorCode::SignatureInvalid,
                "the signature of the message inside",
            ));
        }
        let kind = inner.envelope.kind;
        let device = match kind {
            Kind::DeviceAdd | Kind::DeviceRemove => {
                read_body(kind, &inner.envelope.body).and_then(|b| wire::key(&b, "device"))
            }
            _ => None,
        };
        if kind == Kind::DeviceRemove
            && let (Some(device), Some(s)) = (device, self.sib.get_mut(sender))
        {
            // The sibling has forwarded a removal of that key.
            s.fremovals.insert(device);
        }
        if signer == self.key || self.siblings.contains(&signer) || self.removed.contains(&signer) {
            return Err(reject(
                ErrorCode::InvalidMessage,
                "a message of the device's own set",
            ));
        }
        let mut named = vec![signer];
        named.extend(device);
        let before: BTreeSet<u64> = self.senders.keys().copied().collect();
        let receipt = self.forward_known(sender, rec, &inner, &named)?;
        // A sender that a forward made known is known by forwards of that sibling; each
        // sibling that forwards a message of a sender known by forwards is one more.
        let new: Vec<u64> = self
            .senders
            .keys()
            .filter(|n| !before.contains(n))
            .copied()
            .collect();
        for serial in new {
            if let Some(s) = self.senders.get_mut(&serial) {
                s.known_by = Some([*sender].into_iter().collect());
            }
        }
        if let Some(serial) = self.sender_of(&signer)
            && let Some(known_by) = self
                .senders
                .get_mut(&serial)
                .and_then(|s| s.known_by.as_mut())
        {
            known_by.insert(*sender);
        }
        Ok(receipt)
    }

    /// A forgotten key that the inner message names makes its sender known again
    /// (section 20.5).
    fn forward_known(
        &mut self,
        sender: &Key,
        rec: &RecordRef,
        inner: &Inner,
        named: &[Key],
    ) -> Result<Receipt, Fault> {
        let back = self
            .forgotten
            .iter()
            .position(|(_, current, _)| named.iter().any(|k| current.contains(k)));
        let Some(back) = back else {
            return self.forward_inner(sender, rec, inner);
        };
        let state = (
            self.book.clone(),
            self.senders.clone(),
            self.serial,
            self.forgotten.clone(),
        );
        let (first, current, removed) = self.forgotten.remove(back);
        for k in &removed {
            self.book.refused.remove(k);
        }
        self.serial = self.serial.saturating_add(1);
        self.book.senders.push(KnownSender {
            name: self.serial.to_string(),
            current: current.into_iter().collect(),
            removed: removed.into_iter().collect(),
            ..KnownSender::default()
        });
        self.senders.insert(self.serial, Sender::new(first));
        match self.forward_inner(sender, rec, inner) {
            Ok(mut receipt) => {
                // It must ask that sibling for everything again.
                receipt.sent.extend(self.ask(sender)?);
                Ok(receipt)
            }
            Err(e) => {
                (self.book, self.senders, self.serial, self.forgotten) = state;
                Err(e)
            }
        }
    }

    /// Steps 14 to 16 of section 18.3.
    fn forward_inner(
        &mut self,
        sender: &Key,
        rec: &RecordRef,
        inner: &Inner,
    ) -> Result<Receipt, Fault> {
        let signer = inner.envelope.sender;
        let kind = inner.envelope.kind;
        let chain = matches!(kind, Kind::DeviceAdd | Kind::DeviceRemove);
        if self.book.refused.contains(&signer) && !chain {
            return Err(reject(ErrorCode::NotAccepted, "a refused key"));
        }
        if RECORD_MESSAGES.contains(&kind)
            && let Some(serial) = self.sender_of(&signer)
            && self
                .keys_of(serial)
                .is_some_and(|k| k.removed.contains(&signer))
            && !self.has_removal(sender, serial, &signer)
        {
            return Err(reject(
                ErrorCode::NotAccepted,
                "a removed key whose removal the sibling has not shown to have",
            ));
        }
        let took = match kind {
            Kind::DeviceAdd | Kind::DeviceRemove => self.chain_message(
                kind == Kind::DeviceAdd,
                &inner.raw,
                &inner.envelope.body,
                Some(*sender),
            )?,
            Kind::Manifest => self.manifest_of(
                signer,
                &inner.envelope.body,
                &inner.raw,
                Some(*sender),
                false,
            )?,
            Kind::Proposal => self.forwarded_proposal(signer, &inner.envelope, &inner.raw)?,
            _ => self.forwarded_record(signer, inner, *sender)?,
        };
        let outcome = if took { "APPLIED" } else { "DUPLICATE" };
        if kind == Kind::DeviceRemove
            && let Some(removed) =
                read_body(kind, &inner.envelope.body).and_then(|b| wire::key(&b, "device"))
        {
            if let Some(s) = self.sib.get_mut(sender) {
                s.facked.insert(removed);
            }
            // What NOT_ACCEPTED had settled is due again, after the acknowledgement of
            // this forward (section 20.2).
            self.after_acks.push((*sender, removed));
        }
        let h = sha(&inner.raw);
        if self.kept_hashes().contains(&h)
            && let Some(s) = self.sib.get_mut(sender)
        {
            // The device keeps exactly these bytes, so they are delivered to that sibling.
            s.fdelivered.insert(h);
        }
        if let Some(s) = self.sib.get_mut(sender) {
            s.acks.push(AckEntry::of_one(&rec.id, outcome));
        }
        Ok(Receipt {
            outcome: Some(outcome),
            sent: self.send_due()?,
        })
    }

    /// Whether the table rejects a `DEVICE_ADD` only because its signer is a removed key
    /// of its sender (section 19.3).
    fn signer_removed(&self, add: bool, signer: &Key, device: &Key) -> bool {
        let s = self.book.sender_of_key(signer);
        let t = self.book.sender_of_key(device);
        let Some(s) = s.filter(|s| add && s.removed.contains(signer)) else {
            return false;
        };
        if self.book.refused.contains(device) {
            return false;
        }
        t.is_none_or(|t| t.name != s.name && t.has_one_key())
    }

    /// The names of the known senders.
    fn names(&self) -> BTreeSet<u64> {
        self.book
            .senders
            .iter()
            .filter_map(|k| k.name.parse().ok())
            .collect()
    }

    /// A `DEVICE_ADD` or a `DEVICE_REMOVE` of another app by the steps of
    /// `spec/keys.md`, section 5.5, and for a forwarded one (`sibling`) with the
    /// differences of section 19.3: whether the device applied it, or keeps a forwarded
    /// removal to try it again.
    fn chain_message(
        &mut self,
        add: bool,
        raw: &[u8],
        body: &[u8],
        sibling: Option<Key>,
    ) -> Result<bool, Fault> {
        let forwarded = sibling.is_some();
        let kind = if add {
            Kind::DeviceAdd
        } else {
            Kind::DeviceRemove
        };
        let d = read_body(kind, body)
            .ok_or_else(|| reject(ErrorCode::InvalidMessage, "the body is not its kind's"))?;
        let device = wire::key(&d, "device").unwrap_or_default();
        let change = crate::device_sets::DeviceChange::decode(raw)
            .map_err(|e| reject(ErrorCode::InvalidMessage, &e.to_string()))?;
        if !change.signature_verifies() || !change.device_verifies() {
            return Err(reject(
                ErrorCode::DeviceRejected,
                "step 2 of spec/keys.md, section 5.5",
            ));
        }
        let signer = change.signer;
        // In a forwarded addition or removal a refused key counts as a key of no known
        // sender, and stops being refused when the message is applied or kept.
        let was_refused: Vec<Key> = [signer, device]
            .into_iter()
            .filter(|k| forwarded && self.book.refused.contains(k))
            .collect();
        for k in &was_refused {
            self.book.refused.remove(k);
        }
        let before = self.names();
        let mut result = self.book.place(add, signer, device);
        let mut fresh = None;
        if result == Try::NotPlaced && forwarded {
            // The signer becomes the first key of a new known sender.
            let name = self.serial.saturating_add(1).to_string();
            self.book.senders.push(KnownSender {
                name: name.clone(),
                current: [signer].into_iter().collect(),
                ..KnownSender::default()
            });
            fresh = Some(name);
            result = self.book.place(add, signer, device);
        }
        if result == Try::Rejected && forwarded && self.signer_removed(add, &signer, &device) {
            // A chain out of order: kept and tried again like a kept removal.
            self.early.push(Early {
                message: raw.to_vec(),
                signer,
                device,
                add,
                sibling,
            });
            return Ok(true);
        }
        if matches!(result, Try::Rejected | Try::NotPlaced | Try::Refused) {
            if let Some(name) = fresh {
                self.book.senders.retain(|k| k.name != name);
            }
            self.book.refused.extend(was_refused);
            return Err(reject(
                ErrorCode::DeviceRejected,
                "the table of spec/keys.md, section 5.5",
            ));
        }
        self.follow(&before, signer);
        let Some(serial) = self.sender_of(&signer) else {
            return Ok(false);
        };
        if result == Try::Applied {
            self.applied(serial, add, device, raw);
            return Ok(true);
        }
        let early = !add
            && self
                .keys_of(serial)
                .is_some_and(|k| k.current.contains(&signer));
        if forwarded && early && self.sender_of(&device) != Some(serial) {
            self.early.push(Early {
                message: raw.to_vec(),
                signer,
                device,
                add,
                sibling,
            });
            return Ok(true);
        }
        self.book.refused.extend(was_refused);
        Ok(false)
    }

    /// An addition or a removal that the device applied is a kept message of its sender
    /// (section 20.1). The kept manifest of a removed key is deleted; after an addition,
    /// the removals that the device keeps are tried again (section 19.3).
    fn applied(&mut self, serial: u64, add: bool, device: Key, raw: &[u8]) {
        if let Some(sender) = self.senders.get_mut(&serial) {
            sender.chain.push(raw.to_vec());
            if !add {
                sender.manifests.remove(&device);
                sender.live.remove(&device);
                return;
            }
        }
        let mut again = true;
        while again {
            again = false;
            let mut i = 0;
            while let Some(item) = self.early.get(i).cloned() {
                let before = self.names();
                if self.book.place(item.add, item.signer, item.device) == Try::Applied {
                    self.early.remove(i);
                    self.follow(&before, item.signer);
                    if let Some(of) = self
                        .sender_of(&item.signer)
                        .and_then(|n| self.senders.get_mut(&n))
                    {
                        of.chain.push(item.message.clone());
                        if !item.add {
                            of.manifests.remove(&item.device);
                        }
                    }
                    if let Some(s) = item.sibling.and_then(|k| self.sib.get_mut(&k)) {
                        // It counts as delivered to the sibling that forwarded it.
                        s.fdelivered.insert(sha(&item.message));
                    }
                    again = true;
                } else {
                    i = i.saturating_add(1);
                }
            }
        }
    }

    /// Brings what the device keeps of each sender in step with their keys: a new known
    /// sender, whose first key is `signer`, or two senders that joined (section 23.4).
    fn follow(&mut self, _before: &BTreeSet<u64>, signer: Key) {
        let names = self.names();
        for serial in names
            .iter()
            .filter(|n| !self.senders.contains_key(n))
            .copied()
            .collect::<Vec<_>>()
        {
            self.serial = self.serial.max(serial);
            self.senders.insert(serial, Sender::new(signer));
        }
        let gone: Vec<u64> = self
            .senders
            .keys()
            .filter(|n| !names.contains(n))
            .copied()
            .collect();
        for serial in gone {
            let Some(gone) = self.senders.remove(&serial) else {
                continue;
            };
            let Some(stay) = self
                .book
                .sender_of_key(&gone.first)
                .and_then(|k| k.name.parse::<u64>().ok())
            else {
                continue;
            };
            self.join(stay, serial, gone);
        }
    }

    /// Two senders join (section 23.4): the kept messages of the second are kept as
    /// those of the sender that stays; of a record both hold, the copy with the higher
    /// version stays; their owner's layers merge.
    fn join(&mut self, stay: u64, gone_serial: u64, gone: Sender) {
        let layer_ids: Vec<Id> = self
            .layers
            .keys()
            .filter(|(s, _)| *s == gone_serial)
            .map(|(_, id)| *id)
            .collect();
        let mut keys: BTreeSet<Id> = gone.records.keys().copied().collect();
        keys.extend(gone.ids.keys().copied());
        keys.extend(layer_ids);
        if let Some(staying) = self.senders.get_mut(&stay) {
            staying.chain.extend(gone.chain.iter().cloned());
            staying.manifests.extend(gone.manifests.clone());
            staying.live.extend(gone.live.iter().copied());
            for (print, text) in &gone.schemas {
                staying
                    .schemas
                    .entry(*print)
                    .or_insert_with(|| text.clone());
            }
        }
        for key in keys {
            if let Some(staying) = self.senders.get_mut(&stay) {
                staying
                    .ids
                    .entry(key)
                    .or_insert_with(|| gone.ids.get(&key).cloned().unwrap_or_default());
                if let Some(theirs) = gone.records.get(&key)
                    && staying
                        .records
                        .get(&key)
                        .is_none_or(|mine| theirs.version > mine.version)
                {
                    staying.records.insert(key, theirs.clone());
                }
            }
            let (r, old) = (Ref::Layer(stay, key), Ref::Layer(gone_serial, key));
            let other = self.layers.remove(&(gone_serial, key));
            for sibling in self.siblings.clone() {
                self.kept.remove(&(sibling, old));
            }
            self.later.remove(&(gone_serial, key));
            let Some(other) = other else {
                continue;
            };
            let held = self.layers.get(&(stay, key)).cloned();
            let own = held.as_ref().map(|h| &h.full);
            let took = own.is_none_or(|o| super::takes(o, &other.full));
            let r0 = if took { self.draw() } else { 0 };
            let done = super::device_merge(
                own,
                &other.full,
                (self.now_ms, self.highest, r0),
                (None, None),
            );
            self.highest = done.highest;
            let before = super::parts_of(held.as_ref());
            let entry = self.layers.entry((stay, key)).or_insert_with(|| Held {
                type_name: other.type_name.clone(),
                ..Held::default()
            });
            entry.full = done.full.clone();
            if took {
                let due: BTreeSet<Part> = done.full.parts().difference(&before).cloned().collect();
                self.due_for(r, &due, None);
                self.layer_moved((stay, key));
            }
        }
        for s in self.sib.values_mut() {
            for f in s.forwards.values_mut() {
                if f.serial == gone_serial {
                    f.serial = stay;
                }
            }
        }
    }

    /// A `MANIFEST` of another app (section 19.4): whether it becomes the kept manifest
    /// of its key.
    fn manifest_of(
        &mut self,
        signer: Key,
        body: &[u8],
        raw: &[u8],
        sibling: Option<Key>,
        live: bool,
    ) -> Result<bool, Fault> {
        let manifest = check_manifest(body, 1)
            .map_err(|e| reject(ErrorCode::ManifestInvalid, &e.to_string()))?;
        let serial = self.sender_of(&signer);
        if let Some(serial) = serial
            && self
                .keys_of(serial)
                .is_some_and(|k| k.removed.contains(&signer))
        {
            return Ok(false); // a removed key has no kept manifest
        }
        let revision = wire::long(&manifest, "revision").unwrap_or(0);
        let kept = serial
            .and_then(|n| self.senders.get(&n))
            .and_then(|s| s.manifests.get(&signer).cloned());
        if let Some((kept_revision, kept_message)) = kept {
            let not_newer = if live {
                revision == kept_revision
            } else {
                revision <= kept_revision
            };
            if not_newer {
                if let Some(sibling) = sibling
                    && revision < kept_revision
                {
                    // The sibling evidently does not hold the kept one.
                    self.undeliver(&sibling, &sha(&kept_message));
                }
                return Ok(false);
            }
        }
        if sibling.is_some()
            && serial
                .and_then(|n| self.senders.get(&n))
                .is_some_and(|s| s.live.contains(&signer))
        {
            return Ok(false); // a forwarded MANIFEST never takes the place of one taken live
        }
        let serial = match serial {
            Some(serial) => serial,
            None => self.new_sender(signer),
        };
        if let Some(s) = self.senders.get_mut(&serial) {
            s.manifests.insert(signer, (revision, raw.to_vec()));
            if live {
                s.live.insert(signer);
            } else if sibling.is_none() {
                s.live.remove(&signer);
            }
        }
        Ok(true)
    }

    /// A forwarded `DATA`, `DELETE` or `WITHDRAW` by the steps of section 19.5: whether
    /// the device took it into the sender's layer.
    fn forwarded_record(
        &mut self,
        signer: Key,
        inner: &Inner,
        sibling: Key,
    ) -> Result<bool, Fault> {
        let kind = inner.envelope.kind;
        let Some(rec) = &inner.envelope.record else {
            return Err(reject(ErrorCode::InvalidMessage, "record missing"));
        };
        if kind == Kind::Withdraw {
            let d = read_body(Kind::Withdraw, &inner.envelope.body)
                .ok_or_else(|| reject(ErrorCode::InvalidMessage, "message: no axt.Withdraw"))?;
            let to = wire::key(&d, "to").unwrap_or_default();
            if to != self.key && !self.siblings.contains(&to) && !self.removed.contains(&to) {
                return Err(reject(
                    ErrorCode::InvalidMessage,
                    "a WITHDRAW for a key of no device of the set",
                ));
            }
        }
        let key = uuid_key(&rec.id)
            .ok_or_else(|| reject(ErrorCode::RecordIdInvalid, "the id of the message inside"))?;
        if rec.version < 1 {
            return Err(reject(
                ErrorCode::VersionInvalid,
                "the version of the message inside",
            ));
        }
        let serial = self.sender_of(&signer);
        let held = serial
            .and_then(|n| self.senders.get(&n))
            .and_then(|s| s.records.get(&key))
            .cloned();
        let layer_type = serial
            .and_then(|n| self.layers.get(&(n, key)))
            .map(|l| l.type_name.clone());
        let name = inner.schema.as_ref().and_then(Schema::record_name);
        let mut before: BTreeSet<String> = held
            .as_ref()
            .and_then(|h| h.type_name.clone())
            .into_iter()
            .chain(layer_type)
            .collect();
        if let Some(name) = &name {
            before.remove(name);
        }
        if kind == Kind::Data
            && let Some(first) = before.first()
        {
            return Err(reject(
                ErrorCode::TypeChanged,
                &format!("{first} before, {} now", name.unwrap_or_default()),
            ));
        }
        if let (Some(held), Some(serial)) = (&held, serial)
            && rec.version <= held.version
        {
            return self.at_or_below(serial, key, kind, rec.version, inner, Some(sibling));
        }
        let values = match &inner.schema {
            None => Vec::new(),
            Some(schema) => parts::record_values(schema, &inner.envelope.body)?,
        };
        let serial = match serial {
            Some(serial) => serial,
            None => self.new_sender(signer),
        };
        if let Some(s) = self.senders.get_mut(&serial) {
            keep_record(
                s,
                key,
                rec,
                kind,
                name,
                (inner.raw.clone(), inner.text.clone()),
                values,
            );
        }
        Ok(true)
    }

    /// Step 7 of section 19.5 for a record message whose version is equal to or below
    /// the receiver's version, in a `FORWARD` of `sibling` or from the sender itself:
    /// whether the device takes it all the same, by one of the five cases.
    fn at_or_below(
        &mut self,
        serial: u64,
        key: Id,
        kind: Kind,
        version: i64,
        inner: &Inner,
        sibling: Option<Key>,
    ) -> Result<bool, Fault> {
        let Some(held) = self
            .senders
            .get(&serial)
            .and_then(|s| s.records.get(&key))
            .cloned()
        else {
            return Ok(false);
        };
        let (raw, text) = (&inner.raw, inner.text.as_deref());
        let beside = held.beside.as_deref();
        let held_kind = kind_of(&held.message);
        let mut case = None;
        if version < held.version {
            if kind == Kind::Data && !held.there {
                match beside {
                    None => case = Some(1),
                    Some(b) if b.version < version => case = Some(1),
                    Some(b)
                        if b.version == version
                            && *raw != b.message
                            && stands_over(raw, text, b) =>
                    {
                        case = Some(4);
                    }
                    Some(b) => {
                        if let Some(sibling) = sibling
                            && version < b.version
                        {
                            self.undeliver(&sibling, &sha(&b.message));
                        }
                    }
                }
            } else if let Some(sibling) = sibling {
                self.undeliver(&sibling, &sha(&held.message));
            }
        } else if kind == Kind::Delete && held.there {
            case = Some(3);
        } else if kind == Kind::Withdraw && held_kind != Some(Kind::Withdraw) {
            case = Some(5);
        } else if Some(kind) == held_kind && *raw != held.message && stands_over(raw, text, &held) {
            case = Some(2);
        }
        let Some(case) = case else {
            return Ok(false);
        };
        let values = match &inner.schema {
            None => Vec::new(),
            Some(schema) => match parts::record_values(schema, &inner.envelope.body) {
                Ok(values) => values,
                Err(e) if sibling.is_some() => return Err(Fault::Reject(e)),
                Err(_) => return Ok(false),
            },
        };
        let name = inner.schema.as_ref().and_then(Schema::record_name);
        let Some(sender) = self.senders.get_mut(&serial) else {
            return Ok(false);
        };
        if let (Some(t), Some(schema)) = (&inner.text, &inner.schema) {
            sender
                .schemas
                .entry(schema.fingerprint().0)
                .or_insert_with(|| t.clone());
        }
        let received = |type_name, there, values, beside| Received {
            type_name,
            version,
            there,
            message: raw.clone(),
            schema: if there { inner.text.clone() } else { None },
            values,
            beside,
        };
        let new = match case {
            1 | 4 => Received {
                beside: Some(Box::new(received(name, true, values, None))),
                ..held
            },
            3 => received(held.type_name.clone(), false, Vec::new(), None),
            5 => {
                let beside_now = if held.there {
                    Some(Box::new(held.clone()))
                } else {
                    held.beside.clone()
                };
                received(held.type_name.clone(), false, Vec::new(), beside_now)
            }
            _ => Received {
                message: raw.clone(),
                schema: inner.text.clone(),
                values,
                ..held
            },
        };
        sender.records.insert(key, new);
        Ok(true)
    }

    /// A message of another app that reaches the device from that app itself, in a live
    /// connection or, with `file`, in a file of that app; `text` is the writer schema of
    /// a `DATA`. What the device did with it, and what it sends its siblings.
    pub(crate) fn take(
        &mut self,
        m: &[u8],
        text: Option<&str>,
        file: bool,
    ) -> Result<(Taken, Sent), Fault> {
        let envelope = envelope::decode_message(m)
            .map_err(|e| reject(ErrorCode::InvalidMessage, &e.to_string()))?;
        let signer = envelope.sender;
        let kind = envelope.kind;
        if matches!(kind, Kind::DeviceAdd | Kind::DeviceRemove) {
            let applied = self
                .chain_message(kind == Kind::DeviceAdd, m, &envelope.body, None)
                .unwrap_or(false);
            return Ok((Taken::Kept(applied), self.send_due()?));
        }
        let Some(serial) = self.sender_of(&signer) else {
            return Err(reject(
                ErrorCode::NotAccepted,
                "no current key of a known sender",
            ));
        };
        if kind == Kind::Manifest {
            let took = self.manifest_of(signer, &envelope.body, m, None, !file)?;
            return Ok((Taken::Kept(took), self.send_due()?));
        }
        // The node keeps a `PROPOSAL` it took in live use with `keep_taken` (axtrs-35).
        #[cfg(feature = "conformance")]
        if kind == Kind::Proposal {
            return self.take_proposal(m, serial);
        }
        let Some(rec) = envelope.record.clone() else {
            return Err(reject(ErrorCode::InvalidMessage, "record missing"));
        };
        let key = uuid_key(&rec.id).ok_or_else(|| reject(ErrorCode::RecordIdInvalid, "no UUID"))?;
        let version = rec.version;
        let schema = text.and_then(|t| Schema::parse(t).ok());
        let inner = Inner {
            raw: m.to_vec(),
            envelope,
            schema,
            text: text.map(str::to_owned),
        };
        let held = self
            .senders
            .get(&serial)
            .and_then(|s| s.records.get(&key))
            .cloned();
        let mut kept_fields = Vec::new();
        let outcome = match held {
            Some(held) if version <= held.version => {
                let case5 = kind == Kind::Withdraw
                    && version == held.version
                    && kind_of(&held.message) != Some(Kind::Withdraw);
                self.at_or_below(serial, key, kind, version, &inner, None)?;
                if case5 {
                    // Case 5: the device decides on the owner's changes as for a WITHDRAW
                    // with a higher version; the outcome stays DUPLICATE.
                    self.owner_decides((serial, key), self.on_withdraw)?;
                }
                if version == held.version {
                    "DUPLICATE"
                } else {
                    "STALE"
                }
            }
            _ => {
                let values = match &inner.schema {
                    None => Vec::new(),
                    Some(schema) => parts::record_values(schema, &inner.envelope.body)?,
                };
                let name = inner.schema.as_ref().and_then(Schema::record_name);
                let own = self.layers.get(&(serial, key)).map(|l| l.full.clone());
                self.later.remove(&(serial, key));
                let outcome = if kind == Kind::Data {
                    let (outcome, fields) = self.answered(serial, &values, &inner, own.as_ref());
                    kept_fields = fields;
                    if let Some(s) = self.senders.get_mut(&serial) {
                        keep_record(
                            s,
                            key,
                            &rec,
                            kind,
                            name,
                            (m.to_vec(), inner.text.clone()),
                            values,
                        );
                    }
                    outcome
                } else {
                    if let Some(s) = self.senders.get_mut(&serial) {
                        keep_record(
                            s,
                            key,
                            &rec,
                            kind,
                            name,
                            (m.to_vec(), inner.text.clone()),
                            values,
                        );
                    }
                    let choice = if kind == Kind::Withdraw {
                        self.on_withdraw
                    } else {
                        self.on_delete
                    };
                    if self.owner_decides((serial, key), choice)? {
                        "KEPT"
                    } else if kind == Kind::Withdraw {
                        "WITHDRAWN"
                    } else {
                        "APPLIED"
                    }
                };
                if outcome == "KEPT" {
                    self.later
                        .insert((serial, key), (signer, rec.id.clone(), version, kind));
                }
                outcome
            }
        };
        if !file {
            let receiver_version = self
                .senders
                .get(&serial)
                .and_then(|s| s.records.get(&key))
                .map_or(version, |r| r.version);
            self.app_acks.entry(signer).or_default().push(AckEntry {
                id: rec.id.clone(),
                version,
                outcome: outcome.to_owned(),
                receiver_version,
                kept_fields: kept_fields.clone(),
            });
        }
        Ok((
            Taken::Record {
                outcome,
                kept_fields,
            },
            self.send_due()?,
        ))
    }

    /// The outcome that the answering device reports for a `DATA` with a higher version
    /// than its receiver's version, and the names of the fields it kept (section 22.2).
    fn answered(
        &self,
        serial: u64,
        values: &[(String, Vec<u8>)],
        inner: &Inner,
        own: Option<&Full>,
    ) -> (&'static str, Vec<String>) {
        if owner_deleted(own) {
            return ("KEPT", Vec::new());
        }
        let Some(written) = &inner.schema else {
            return ("APPLIED", Vec::new());
        };
        let print = written.fingerprint().0;
        let mine = owner_values(own);
        let mut extra: Vec<(SchemaPrint, &str)> = self
            .senders
            .get(&serial)
            .map(|s| s.schemas.iter().map(|(p, t)| (*p, t.as_str())).collect())
            .unwrap_or_default();
        if let Some(t) = inner.text.as_deref() {
            extra.push((print, t));
        }
        let held = self.shown_schemas(&extra);
        let lists = element_lists_of(written);
        let body = shown::Body {
            values: values.iter().cloned().collect(),
            schema: print,
        };
        let layer = own.map(|o| shown::Layer {
            state: o.state.clone(),
            keep: o.keep,
        });
        let (_, shown_fields) = shown::shown(
            Some(&shown::SenderLayer::There(body)),
            layer.as_ref(),
            &held,
        );
        let mut kept = Vec::new();
        for (name, value) in values {
            if lists.contains_key(name) {
                if shown_fields.get(name).is_some_and(|f| f.owner) {
                    kept.push(name.clone());
                }
            } else if let Some(f) = mine.get(name) {
                let theirs = held.writers.get(&f.schema);
                let same = theirs.is_some_and(|s| {
                    same_value(
                        name,
                        f.value.as_deref().unwrap_or_default(),
                        s,
                        value,
                        written,
                    )
                });
                if !same {
                    kept.push(name.clone());
                }
            }
        }
        (if kept.is_empty() { "APPLIED" } else { "MERGED" }, kept)
    }

    /// What the answering device does with the owner's changes when a `DELETE` or a
    /// `WITHDRAW` meets them (section 22.2): it sets a keep, or tidies the layer. Whether
    /// it set the keep.
    fn owner_decides(&mut self, r: (u64, Id), choice: OnDelete) -> Result<bool, Fault> {
        let own = self.layers.get(&r).map(|l| l.full.clone());
        let mine = owner_values(own.as_ref());
        if mine.is_empty() || owner_deleted(own.as_ref()) {
            return Ok(false);
        }
        let beside = self
            .senders
            .get(&r.0)
            .and_then(|s| s.records.get(&r.1))
            .is_some_and(|rec| rec.beside.is_some());
        if choice == OnDelete::Keep && beside {
            return Ok(self.layer_step(r, &LayerAction::Keep));
        }
        self.layer_step(r, &LayerAction::Discard(mine.into_keys().collect()));
        Ok(false)
    }

    /// A change or a merge has given an owner's layer a new state stamp: a layer that
    /// waited for a sibling goes again (section 21.5).
    pub(super) fn layer_moved(&mut self, r: (u64, Id)) {
        for sibling in self.siblings.clone() {
            let kept = self
                .kept
                .entry((sibling, Ref::Layer(r.0, r.1)))
                .or_default();
            if kept.waiting {
                kept.waiting = false;
                kept.want = true;
                kept.unknowns = 0;
            }
        }
    }

    /// A change of the user to a record of the sender that has the key `signer`: whether
    /// the device makes it, and what it sends.
    pub(crate) fn layer_change(
        &mut self,
        signer: &Key,
        id: &str,
        action: &LayerAction,
    ) -> Result<(bool, Sent), Fault> {
        let (Some(serial), Some(key)) = (self.sender_of(signer), uuid_key(id)) else {
            return Err(reject(
                ErrorCode::InvalidMessage,
                "a record of no known sender",
            ));
        };
        let made = self.layer_step((serial, key), action);
        let sent = if made { self.send_due()? } else { Vec::new() };
        Ok((made, sent))
    }

    /// One change of section 21.2 to the owner's layer of a received record, with its two
    /// stamps; whether the device could make it.
    fn layer_step(&mut self, r: (u64, Id), action: &LayerAction) -> bool {
        let rec = self
            .senders
            .get(&r.0)
            .and_then(|s| s.records.get(&r.1))
            .cloned();
        let layer = self.layers.get(&r).cloned();
        let full = layer.as_ref().map(|l| l.full.clone()).unwrap_or_default();
        match action {
            LayerAction::Keep => {
                let beside = rec.as_ref().is_some_and(|x| !x.there && x.beside.is_some());
                if !beside || owner_values(Some(&full)).is_empty() {
                    return false;
                }
            }
            LayerAction::GiveUp if full.keep.is_none_or(|k| k.given_up) => return false,
            _ => {}
        }
        let rs = [self.draw(), self.draw()];
        if !can_begin_change(self.now_ms, self.highest) {
            return false;
        }
        let Some(first) = next_stamp(self.highest, self.now_ms, rs[0]) else {
            return false;
        };
        let mut fields = full.state.fields.clone();
        let mut removal = full.state.removal;
        let mut keep = full.keep;
        match action {
            LayerAction::Set(values) => {
                let writer = rec.as_ref().and_then(|x| {
                    let text = if x.there {
                        x.schema.as_deref()
                    } else {
                        x.beside.as_ref().and_then(|b| b.schema.as_deref())
                    };
                    text.and_then(|t| Schema::parse(t).ok())
                        .map(|s| s.fingerprint().0)
                });
                for (name, value) in values {
                    let mut schema = writer
                        .or_else(|| fields.get(name).map(|f| f.schema))
                        .unwrap_or_default();
                    if parts::is_within(name) {
                        // A part within an extension: the device's own writer schema of the
                        // extension (section 25.9).
                        if let Some(own) =
                            self.own_extension(parts::part_of(name).1.unwrap_or_default())
                        {
                            schema = own;
                        }
                    }
                    fields.insert(
                        name.clone(),
                        FieldState {
                            value: Some(value.clone()),
                            schema,
                            stamp: first,
                            device: self.key,
                        },
                    );
                }
            }
            LayerAction::Discard(names) => {
                for name in names {
                    let schema = fields.get(name).map(|f| f.schema).unwrap_or_default();
                    fields.insert(
                        name.clone(),
                        FieldState {
                            value: None,
                            schema,
                            stamp: first,
                            device: self.key,
                        },
                    );
                }
            }
            LayerAction::Delete => {
                removal = Some(Removal {
                    stamp: first,
                    device: self.key,
                    stands: true,
                });
            }
            LayerAction::TakeBack => {
                removal = Some(Removal {
                    stamp: first,
                    device: self.key,
                    stands: false,
                });
            }
            LayerAction::Keep => {
                let version = rec
                    .as_ref()
                    .map_or(0, |x| x.version)
                    .max(keep.map_or(0, |k| k.version));
                keep = Some(Keep {
                    stamp: first,
                    device: self.key,
                    version,
                    given_up: false,
                });
            }
            LayerAction::GiveUp => {
                keep = keep.map(|k| Keep {
                    stamp: first,
                    device: self.key,
                    version: k.version,
                    given_up: true,
                });
            }
        }
        if let LayerAction::Set(values) = action {
            self.copy_extensions(r, &full, rec.as_ref(), values, &mut fields, first);
        }
        let Some(second) = next_stamp(first, self.now_ms, rs[1]) else {
            return false;
        };
        self.highest = second;
        let new = Full {
            state: State {
                fields,
                removal,
                state_stamp: Some(second),
            },
            keep,
        };
        let before = full.parts();
        let type_name = rec.and_then(|x| x.type_name).unwrap_or_default();
        let entry = self.layers.entry(r).or_insert_with(|| Held {
            type_name,
            ..Held::default()
        });
        entry.full = new.clone();
        let id = self.id_text(Ref::Layer(r.0, r.1));
        if let Some(s) = self.senders.get_mut(&r.0) {
            s.ids.entry(r.1).or_insert(id);
        }
        let due: BTreeSet<Part> = new.parts().difference(&before).cloned().collect();
        self.due_for(Ref::Layer(r.0, r.1), &due, None);
        self.layer_moved(r);
        self.later_ack(r);
        true
    }

    /// The device's own writer schema of the extension type `name`: of the schemas with
    /// the full name, the one of the highest `axt.version`, then of the highest
    /// fingerprint.
    fn own_extension(&self, name: &str) -> Option<SchemaPrint> {
        self.schemas
            .iter()
            .filter(|(_, t)| wire::full_name(t).as_deref() == Some(name))
            .max_by_key(|(p, t)| (wire::schema_version(Some(t)), **p))
            .map(|(p, _)| *p)
    }

    /// The owner's first change within an extension: the extension as the record shows
    /// it after the change, as a copy in its element part, which stays if the sender
    /// removes it (section 25.7).
    fn copy_extensions(
        &self,
        r: (u64, Id),
        before: &Full,
        rec: Option<&Received>,
        values: &BTreeMap<String, Vec<u8>>,
        fields: &mut BTreeMap<String, FieldState>,
        stamp: i64,
    ) {
        let Some(rec) = rec.filter(|x| x.there) else {
            return;
        };
        let Some(text) = rec.schema.as_deref() else {
            return;
        };
        let Ok(writer) = Schema::parse(text) else {
            return;
        };
        let print = writer.fingerprint().0;
        let mut extra: Vec<(SchemaPrint, &str)> = self
            .senders
            .get(&r.0)
            .map(|s| s.schemas.iter().map(|(p, t)| (*p, t.as_str())).collect())
            .unwrap_or_default();
        extra.push((print, text));
        let held = self.shown_schemas(&extra);
        for name in values.keys().filter(|n| parts::is_within(n)) {
            let (field, key) = parts::part_of(name);
            let key = key.unwrap_or_default();
            let element = format!("{field}/{key}");
            if before.state.fields.contains_key(&element) {
                continue;
            }
            let Some(item) = rec
                .values
                .iter()
                .find(|(n, _)| n == field)
                .and_then(|(_, v)| {
                    shown::split_value(&writer, field, crate::records::ElementKey::Name, v)
                })
                .and_then(|elements| elements.into_iter().find(|(k, _)| k == key))
                .map(|(_, item)| item)
            else {
                continue;
            };
            let prefix = format!("{element}/");
            let on_top: Vec<(&str, &FieldState)> = fields
                .iter()
                .filter_map(|(n, f)| Some((n.strip_prefix(&prefix)?, f)))
                .filter(|(_, f)| f.value.is_some())
                .collect();
            let composed = shown::within_extension(&item, &on_top, &held).unwrap_or(item);
            let mut value = vec![2];
            value.extend(composed);
            fields.insert(
                element,
                FieldState {
                    value: Some(value),
                    schema: print,
                    stamp,
                    device: self.key,
                },
            );
        }
    }

    /// The further `ACK` with `APPLIED` of section 22.3: for a message for which the
    /// device reported `KEPT`, once the owner's layer shows that it is taken after all.
    pub(super) fn later_ack(&mut self, r: (u64, Id)) {
        let Some((signer, id, version, kind)) = self.later.get(&r).cloned() else {
            return;
        };
        let rec_version = self
            .senders
            .get(&r.0)
            .and_then(|s| s.records.get(&r.1))
            .map(|x| x.version);
        let Some(layer) = self.layers.get(&r).filter(|_| rec_version == Some(version)) else {
            self.later.remove(&r);
            return;
        };
        let taken = if kind == Kind::Data {
            layer.full.state.removal.is_some_and(|x| !x.stands)
        } else {
            layer.full.keep.is_some_and(|k| k.given_up)
        };
        if taken {
            self.later.remove(&r);
            let outcome = if kind == Kind::Withdraw {
                "WITHDRAWN"
            } else {
                "APPLIED"
            };
            self.app_acks.entry(signer).or_default().push(AckEntry {
                id,
                version,
                outcome: outcome.to_owned(),
                receiver_version: version,
                kept_fields: Vec::new(),
            });
        }
    }

    /// The record the device shows of the record `key` of the sender `serial` (section
    /// 22.1), its fields, the schemas it holds to show it, and the fingerprint of the
    /// body the fields come from.
    fn shown_of(
        &self,
        serial: u64,
        key: Id,
    ) -> (
        shown::Shown,
        BTreeMap<String, shown::ShownField>,
        shown::Held,
        Option<SchemaPrint>,
    ) {
        let sender = self.senders.get(&serial);
        let rec = sender.and_then(|s| s.records.get(&key));
        let layer = self.layers.get(&(serial, key));
        let body_of = |r: &Received| -> Option<shown::Body> {
            let schema = Schema::parse(r.schema.as_deref()?).ok()?;
            Some(shown::Body {
                values: r.values.iter().cloned().collect(),
                schema: schema.fingerprint().0,
            })
        };
        let sender_layer = rec.map(|rec| {
            if rec.there {
                shown::SenderLayer::There(body_of(rec).unwrap_or(shown::Body {
                    values: BTreeMap::new(),
                    schema: [0; 8],
                }))
            } else {
                shown::SenderLayer::Tombstone {
                    version: rec.version,
                    beside: rec.beside.as_deref().and_then(body_of),
                }
            }
        });
        let mut extra: Vec<(SchemaPrint, &str)> = sender
            .map(|s| s.schemas.iter().map(|(p, t)| (*p, t.as_str())).collect())
            .unwrap_or_default();
        for r in rec.into_iter().chain(rec.and_then(|r| r.beside.as_deref())) {
            if let Some(t) = r.schema.as_deref()
                && let Ok(s) = Schema::parse(t)
            {
                extra.push((s.fingerprint().0, t));
            }
        }
        let held = self.shown_schemas(&extra);
        let shown_layer = layer.map(|l| shown::Layer {
            state: l.full.state.clone(),
            keep: l.full.keep,
        });
        let (state, fields) = shown::shown(sender_layer.as_ref(), shown_layer.as_ref(), &held);
        let base = match &sender_layer {
            Some(shown::SenderLayer::There(body)) => Some(body.schema),
            Some(shown::SenderLayer::Tombstone { beside, .. }) => beside.as_ref().map(|b| b.schema),
            None => None,
        };
        (state, fields, held, base)
    }

    /// What the device shows of the record `id` of the sender whose first key is
    /// `origin`, for the app: `None` for a record of no known sender, or one it shows
    /// nothing of.
    pub(crate) fn shown_received(&self, origin: &Key, id: &str) -> Option<ShownRecord> {
        let serial = self.sender_of(origin)?;
        let key = uuid_key(id)?;
        let (state, fields, held, base) = self.shown_of(serial, key);
        let type_name = self
            .senders
            .get(&serial)
            .and_then(|s| s.records.get(&key))
            .and_then(|r| r.type_name.clone())
            .or_else(|| self.layers.get(&(serial, key)).map(|l| l.type_name.clone()));
        let value = match state {
            shown::Shown::None => return None,
            shown::Shown::DeletedByOwner | shown::Shown::DeletedBySender => None,
            shown::Shown::There | shown::Shown::Kept => {
                let print = base?;
                let writer = held.writers.get(&print)?;
                let mut datum = Vec::new();
                for name in writer.field_names() {
                    let f = fields.get(&name)?;
                    if f.schema == print {
                        datum.extend_from_slice(&f.value);
                    } else {
                        let from = held.writers.get(&f.schema)?.field_schema(&name)?;
                        let to = writer.field_schema(&name)?;
                        datum.extend(to.encode_datum(&from.decode_datum(&f.value).ok()?).ok()?);
                    }
                }
                Some((writer.clone(), writer.decode_datum(&datum).ok()?))
            }
        };
        Some(ShownRecord { type_name, value })
    }

    /// The key `key` of another app, which the app accepted (`spec/keys.md`, section
    /// 3.2), becomes a known sender of the device if it is not one yet; the device learns
    /// the rest of that sender's keys from its chain messages (as axt-dart's `meet`).
    pub(crate) fn meet(&mut self, key: &Key) {
        if self.sender_of(key).is_none() {
            self.new_sender(*key);
        }
    }

    /// Whether `key` is a current or a removed key of a known sender of the device.
    pub(crate) fn knows(&self, key: &Key) -> bool {
        self.sender_of(key).is_some()
    }

    /// The node gives the outcomes toward other apps itself: what the device would
    /// acknowledge to them is dropped (axtrs-29).
    pub(crate) fn drop_app_acks(&mut self) {
        self.app_acks.clear();
    }

    /// What the device owes other apps, taken out: for each entry the key of the app it
    /// goes to, the record's id, the version and the outcome. Outside the device's own
    /// answers, which [`Device::drop_app_acks`] drops, these are the further `ACK`s of
    /// section 22.3 (axtrs-34).
    pub(crate) fn take_app_acks(&mut self) -> Vec<(Key, String, i64, String)> {
        std::mem::take(&mut self.app_acks)
            .into_iter()
            .flat_map(|(to, entries)| {
                entries
                    .into_iter()
                    .map(move |e| (to, e.id, e.version, e.outcome))
            })
            .collect()
    }

    /// The device answered `KEPT` for the record message `m` of another app, but the node
    /// did not report it, as for one from a file: no further `ACK` is owed for it
    /// (section 22.3; axtrs-34).
    pub(crate) fn not_kept(&mut self, m: &[u8]) {
        let Ok(envelope) = envelope::decode_message(m) else {
            return;
        };
        let serial = self.sender_of(&envelope.sender);
        let key = envelope.record.and_then(|r| uuid_key(&r.id));
        if let (Some(serial), Some(key)) = (serial, key) {
            self.later.remove(&(serial, key));
        }
    }

    /// The fields of the received record `id` of the sender that has the key `signer`
    /// that hold an owner's value (section 21.1); `None` for a record the device does not
    /// hold.
    pub(crate) fn owner_fields(&self, signer: &Key, id: &str) -> Option<BTreeSet<String>> {
        let r = (self.sender_of(signer)?, uuid_key(id)?);
        self.senders.get(&r.0)?.records.get(&r.1)?;
        Some(
            owner_values(self.layers.get(&r).map(|l| &l.full))
                .into_keys()
                .collect(),
        )
    }

    /// The owner gives the received record `id` of the sender that has the key `signer`
    /// the value `value`, of the writer schema of the sender's layer: the fields whose
    /// values differ from the sender's become the owner's values (section 21.2); of a list
    /// merged per element, the order part and the element parts that differ from the
    /// sender's (section 25.7). Whether the device made a change, and what it sends.
    pub(crate) fn owner_set(
        &mut self,
        signer: &Key,
        id: &str,
        value: &Value,
    ) -> Result<(bool, Sent), Fault> {
        let (Some(serial), Some(key)) = (self.sender_of(signer), uuid_key(id)) else {
            return Err(reject(
                ErrorCode::RecordIdInvalid,
                "a record of no known sender",
            ));
        };
        let Some(rec) = self
            .senders
            .get(&serial)
            .and_then(|s| s.records.get(&key))
            .filter(|r| r.there)
            .cloned()
        else {
            return Err(reject(
                ErrorCode::RecordIdInvalid,
                "the record is not there",
            ));
        };
        let writer = rec
            .schema
            .as_deref()
            .and_then(|t| Schema::parse(t).ok())
            .ok_or_else(|| reject(ErrorCode::SchemaUnknown, "no writer schema of the record"))?;
        let lists = element_lists_of(&writer);
        let mut changed = BTreeMap::new();
        for name in writer.field_names() {
            let (Some(field), Some(schema)) = (value.field(&name), writer.field_schema(&name))
            else {
                continue;
            };
            let bytes = schema
                .encode_datum(field)
                .map_err(|e| reject(ErrorCode::ValueInvalid, &format!("{name}: {e}")))?;
            let theirs = rec.values.iter().find(|(n, _)| *n == name).map(|(_, v)| v);
            if let Some(key) = lists.get(&name) {
                let theirs = theirs.map(Vec::as_slice);
                changed.extend(parts::list_change(&writer, &name, *key, theirs, &bytes)?);
            } else if theirs != Some(&bytes) {
                changed.insert(name, bytes);
            }
        }
        if changed.is_empty() {
            return Ok((false, Vec::new()));
        }
        self.layer_change(signer, id, &LayerAction::Set(changed))
    }

    /// The user forgets a known sender (section 20.5).
    #[cfg(feature = "conformance")]
    pub(crate) fn forget(&mut self, key: &Key) -> Sent {
        let Some(serial) = self.sender_of(key) else {
            return Vec::new();
        };
        let name = serial.to_string();
        let Some(position) = self.book.senders.iter().position(|k| k.name == name) else {
            return Vec::new();
        };
        let known = self.book.senders.remove(position);
        self.book.refused.extend(known.removed.iter().copied());
        let first = self
            .senders
            .remove(&serial)
            .map(|s| s.first)
            .unwrap_or_default();
        self.forgotten.push((
            first,
            known.current.iter().copied().collect(),
            known.removed.iter().copied().collect(),
        ));
        self.layers.retain(|(s, _), _| *s != serial);
        self.later.retain(|(s, _), _| *s != serial);
        self.kept
            .retain(|(_, r), _| !matches!(r, Ref::Layer(s, _) if *s == serial));
        self.early
            .retain(|e| !known.current.contains(&e.signer) && !known.removed.contains(&e.signer));
        let kept_now = self.kept_hashes();
        for s in self.sib.values_mut() {
            s.sent
                .retain(|_, (_, _, r)| !matches!(r, Ref::Layer(n, _) if *n == serial));
            s.left
                .retain(|r| !matches!(r, Ref::Layer(n, _) if *n == serial));
            s.forwards.retain(|_, f| f.serial != serial);
            for table in [
                &mut s.fdelivered,
                &mut s.fsettled,
                &mut s.fgone,
                &mut s.frefused,
                &mut s.fretried,
            ] {
                table.retain(|h| kept_now.contains(h));
            }
        }
        Vec::new()
    }

    /// What the device holds of the sender that has the key, and of its record with the
    /// id, in the form of `spec/conformance.md`, section 5.14.
    #[cfg(feature = "conformance")]
    pub(crate) fn query_received(&self, key: &Key, id: Option<&str>) -> Json {
        let requests: Map<String, Json> = self
            .requests
            .iter()
            .map(|(k, (id, _))| (hex(k), json!(id)))
            .collect();
        let sorted = |keys: &mut dyn Iterator<Item = &Key>| {
            let mut out: Vec<String> = keys.map(|k| hex(k)).collect();
            out.sort();
            out
        };
        let mut forgotten: Vec<Json> = self
            .forgotten
            .iter()
            .map(|(origin, current, removed)| {
                json!({
                    "origin": hex(origin),
                    "current": sorted(&mut current.iter()),
                    "removed": sorted(&mut removed.iter()),
                })
            })
            .collect();
        forgotten.sort_by_key(|f| f["origin"].as_str().map(str::to_owned));
        let mut out = json!({
            "sender": null,
            "refused": sorted(&mut self.book.refused.iter()),
            "forgotten": forgotten,
            "highest": self.highest.to_string(),
            "requests": requests,
        });
        let Some(serial) = self.sender_of(key) else {
            return out;
        };
        let (Some(sender), Some(known)) = (self.senders.get(&serial), self.keys_of(serial)) else {
            return out;
        };
        let kept: Vec<Json> = sender
            .kept()
            .iter()
            .map(|(m, _)| {
                let h = sha(m);
                let delivered: Vec<String> = self
                    .siblings
                    .iter()
                    .filter(|s| self.sib.get(*s).is_some_and(|x| x.fdelivered.contains(&h)))
                    .map(|s| hex(s))
                    .collect();
                json!({"message_hash": hex(&h), "delivered": delivered})
            })
            .collect();
        let known_by = match &sender.known_by {
            None => json!("user"),
            Some(k) => json!(sorted(&mut k.iter())),
        };
        set(
            &mut out,
            "sender",
            json!({
                "origin": hex(&sender.first),
                "known_by": known_by,
                "current": sorted(&mut known.current.iter()),
                "removed": sorted(&mut known.removed.iter()),
                "kept": kept,
            }),
        );
        let Some(record_key) = id.and_then(uuid_key) else {
            return out;
        };
        let rec = sender.records.get(&record_key);
        let layer = self.layers.get(&(serial, record_key));
        set(
            &mut out,
            "received",
            rec.map_or(Json::Null, |rec| {
                let state = if rec.there {
                    "there"
                } else if kind_of(&rec.message) == Some(Kind::Withdraw) {
                    "withdrawn"
                } else {
                    "tombstone"
                };
                json!({
                    "type": rec.type_name,
                    "version": rec.version.to_string(),
                    "state": state,
                    "message_hash": hex(&sha(&rec.message)),
                    "beside": rec.beside.as_ref().map(|b| json!({
                        "version": b.version.to_string(),
                        "message_hash": hex(&sha(&b.message)),
                    })),
                })
            }),
        );
        set(&mut out, "layer", layer.map_or(Json::Null, |layer| {
            let r = Ref::Layer(serial, record_key);
            let siblings: Map<String, Json> = self
                .siblings_of(r, layer)
                .into_iter()
                .map(|(sibling, known, mut delivered, removal, keep)| {
                    delivered.sort();
                    (
                        hex(&sibling),
                        json!({"known": known, "delivered": delivered, "removal": removal, "keep": keep}),
                    )
                })
                .collect();
            json!({
                "type": layer.type_name,
                "state": super::state_json(&layer.full, true),
                "siblings": siblings,
            })
        }));
        let (state, fields, _, _) = self.shown_of(serial, record_key);
        let fields: Map<String, Json> = fields
            .into_iter()
            .map(|(name, f)| {
                let from = if f.owner { "owner" } else { "sender" };
                (
                    name,
                    json!({"value": hex(&f.value), "schema": hex(&f.schema), "from": from}),
                )
            })
            .collect();
        set(
            &mut out,
            "shown",
            json!({"record": state.code(), "fields": fields}),
        );
        out
    }
}
