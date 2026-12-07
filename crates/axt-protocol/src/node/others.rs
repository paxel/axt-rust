//! What the devices of the app's own set do with the records of other apps in the node
//! (`spec/sync.md`, sections 17 to 24): a message of another app goes, beside the node's
//! own path, to the device of the set, which keeps it and forwards it to the siblings; a
//! forwarded message goes through the node's own record handling; and the owner's
//! changes of a received record travel as the owner's layer.

use std::collections::{BTreeSet, HashMap};

use serde_json::{Value as Json, json};

use super::set::{DeviceContext, Stepped, in_device};
use super::{
    AxtNode, RecordChange, RecordChangeKind, Store, index, list_json, load_held, load_own_set,
    load_receiver, save_held, save_senders, write_json,
};
use crate::connection::Callbacks;
use crate::device_sets::{Key, KeyState, KnownSender};
use crate::envelope::{self, Kind};
use crate::error::{Error, ErrorCode};
use crate::live_session::AckEntry;
use crate::record_decoder::decode_record;
use crate::records::{
    HeldState, Outcome, RecordKind, RecordMessage, RecordPolicy, apply_record_message,
    element_merge_of, record_key,
};
use crate::schema::Schema;
use crate::siblings::{Device, Fault, LayerAction, ShownRecord, Taken};
use crate::type_description::TypeDescription;
use crate::value::{Value, hex};

/// The kinds of messages of another app that the device of the set takes beside the
/// node's own path (`spec/sync.md`, section 17.2).
pub(crate) const TAKEN: [Kind; 6] = [
    Kind::Data,
    Kind::Delete,
    Kind::Withdraw,
    Kind::Manifest,
    Kind::DeviceAdd,
    Kind::DeviceRemove,
];

/// The device of the set takes `messages` of a known sender of the node, in a live
/// connection or, with `file`, from a file, each with the writer schema of a `DATA`; the
/// signer of each becomes a known sender of the device first if it is not one yet. The
/// node's own path has decided the outcome toward the other app, so what the device
/// would answer is dropped; it keeps the message and forwards it to its siblings. Only
/// when the node reported `KEPT` for a record message, `kept`, can a further `ACK` be
/// owed for it later (`spec/sync.md`, section 22.3). Nothing happens once the app's key
/// is removed from its set.
pub(crate) fn take_in_device<S: Store>(
    store: &mut S,
    context: &DeviceContext,
    messages: &[(Vec<u8>, Option<String>)],
    (file, kept): (bool, bool),
) -> Result<Option<Stepped>, Error> {
    if load_own_set(store, &context.public_key())?
        .removed
        .contains(&context.public_key())
    {
        return Ok(None);
    }
    let ((), stepped) = in_device(store, context, |_, device, _| {
        let mut sent = Vec::new();
        for (m, text) in messages {
            if let Ok(envelope) = envelope::decode_message(m) {
                device.meet(&envelope.sender);
            }
            match device.take(m, text.as_deref(), file) {
                Ok((taken, more)) => {
                    // A KEPT the node did not report owes no further ACK.
                    if !kept
                        && matches!(
                            taken,
                            Taken::Record {
                                outcome: "KEPT",
                                ..
                            }
                        )
                    {
                        device.not_kept(m);
                    }
                    sent.extend(more);
                }
                // The node's own path decided on the message.
                Err(Fault::Reject(_)) => {}
                Err(Fault::Fail(e)) => return Err(e),
            }
        }
        device.drop_app_acks();
        Ok(((), sent))
    })?;
    Ok(Some(stepped))
}

/// The store key of the further `ACK` owed to the sender `sender` for its record `key`.
fn later_key(sender: &str, key: &str) -> String {
    format!("later/{sender}/{key}")
}

/// Keeps the further `ACK`s that the device owes other apps (`spec/sync.md`, section
/// 22.3) in the store, per sender at `later/<sender>/<record key>`, for the next live
/// connection with that sender (axtrs-34).
pub(crate) fn owe_later<S: Store>(store: &mut S, device: &mut Device) -> Result<(), Error> {
    let owed = device.take_app_acks();
    if owed.is_empty() {
        return Ok(());
    }
    let receiver = load_receiver(store)?;
    for (to, id, version, outcome) in owed {
        let (Some(sender), Some(key)) = (receiver.sender_of_key(&to), record_key(&id)) else {
            continue;
        };
        write_json(
            store,
            &later_key(&sender.name, &key),
            &json!({"id": id, "version": version, "outcome": outcome}),
        )?;
    }
    Ok(())
}

/// The further `ACK`s owed to the sender `sender`, taken out of the store: those of the
/// records whose held version is still the version of the message the device reported
/// `KEPT` for; the others are dropped (`spec/sync.md`, section 22.3; axtrs-34).
pub(crate) fn take_later<S: Store>(store: &mut S, sender: &str) -> Result<Vec<AckEntry>, Error> {
    let mut out = Vec::new();
    for (stored, json) in list_json(store, &format!("later/{sender}/"))? {
        store.delete(&stored).map_err(Error::store)?;
        let (Some(id), Some(version), Some(outcome)) = (
            json.get("id").and_then(Json::as_str),
            json.get("version").and_then(Json::as_i64),
            json.get("outcome").and_then(Json::as_str),
        ) else {
            continue;
        };
        let Some(key) = record_key(id) else {
            continue;
        };
        if load_held(store, sender, &key)?.is_none_or(|held| held.version != version) {
            continue;
        }
        out.push(AckEntry {
            id: id.to_owned(),
            version,
            outcome: if outcome == "WITHDRAWN" {
                Outcome::Withdrawn
            } else {
                Outcome::Applied
            },
            receiver_version: version,
            kept_fields: Vec::new(),
        });
    }
    Ok(out)
}

/// The name of the known sender of the node that has the key `key`, current or removed;
/// a key of no known sender becomes the first key of a new one, without a question
/// (`spec/sync.md`, section 19.2). `None` for a refused key.
fn sender_name_of<S: Store>(store: &mut S, key: &Key) -> Result<Option<String>, Error> {
    let mut receiver = load_receiver(store)?;
    match receiver.state_of(key) {
        KeyState::Refused => Ok(None),
        KeyState::Current | KeyState::Removed => {
            Ok(receiver.sender_of_key(key).map(|s| s.name.clone()))
        }
        KeyState::Unknown => {
            let name = hex(key);
            receiver.senders.push(KnownSender {
                name: name.clone(),
                current: BTreeSet::from([*key]),
                ..KnownSender::default()
            });
            save_senders(store, &receiver)?;
            Ok(Some(name))
        }
    }
}

/// What a sibling forwarded and the device processed to `APPLIED`, `raw` with the text
/// of the writer schema of a `DATA`, through the node's own path: a chain message goes
/// into the known senders, a record message into the records of its sender, and to
/// `on_record` with the node's outcome when it changes what the app holds, and the signer
/// of a `PROPOSAL` into the known senders (`spec/sync.md`, section 19). Nothing goes to
/// the inner sender. A record message the node cannot take, such as one of a type it
/// cannot read, stays with the device alone.
pub(crate) fn take_forwarded<S: Store>(
    store: &mut S,
    readers: &std::collections::BTreeMap<String, TypeDescription>,
    policy: &RecordPolicy,
    callbacks: &mut Callbacks<S>,
    (raw, text): (&[u8], Option<&str>),
) -> Result<(), Error> {
    let Ok(envelope) = envelope::decode_message(raw) else {
        return Ok(());
    };
    let kind = match envelope.kind {
        Kind::DeviceAdd | Kind::DeviceRemove => {
            let mut receiver = load_receiver(store)?;
            if receiver.sender_of_key(&envelope.sender).is_some() {
                receiver.receive_chain(&[raw.to_vec()]);
                save_senders(store, &receiver)?;
            }
            return Ok(());
        }
        // A PROPOSAL makes its signer a known sender, whose proposals the node's own
        // path shows (section 19.2; `spec/shares.md`, section 17.1; axtrs-31).
        Kind::Proposal => return sender_name_of(store, &envelope.sender).map(|_| ()),
        Kind::Data => RecordKind::Data,
        Kind::Delete => RecordKind::Delete,
        Kind::Withdraw => RecordKind::Withdraw,
        _ => return Ok(()),
    };
    let Some(record) = envelope.record.clone() else {
        return Ok(());
    };
    let Some(key) = record_key(&record.id) else {
        return Ok(());
    };
    let Some(sender) = sender_name_of(store, &envelope.sender)? else {
        return Ok(());
    };
    let held = load_held(store, &sender, &key)?;
    let current = if held.as_ref().is_some_and(|h| h.state == HeldState::There) {
        (callbacks.current_value)(store, &sender, &key)?
    } else {
        None
    };
    let mut decoded = None;
    if kind == RecordKind::Data {
        let Some(writer) = text.and_then(|t| Schema::parse(t).ok()) else {
            return Ok(());
        };
        let Some(type_name) = writer.record_name() else {
            return Ok(());
        };
        let reader = readers.get(&type_name).map(TypeDescription::schema);
        let Ok(value) = decode_record(&writer, reader, &envelope.body, false) else {
            return Ok(());
        };
        let own: HashMap<String, Schema> = readers
            .iter()
            .map(|(name, r)| (name.clone(), r.schema().clone()))
            .collect();
        let elements = element_merge_of(reader.unwrap_or(&writer), [&writer], own);
        decoded = Some((
            type_name,
            value,
            elements,
            reader.cloned().unwrap_or(writer),
        ));
    }
    let default_elements = crate::records::ElementMerge::default();
    let applied = apply_record_message(
        held.as_ref(),
        current.as_ref(),
        RecordMessage {
            kind,
            version: record.version,
            type_name: decoded.as_ref().map(|(name, ..)| name.as_str()),
            value: decoded.as_ref().map(|(_, value, ..)| value),
        },
        policy,
        decoded
            .as_ref()
            .map_or(&default_elements, |(_, _, elements, _)| elements),
    );
    let Ok(applied) = applied else {
        return Ok(());
    };
    save_held(store, &sender, &key, &applied.held)?;
    let schema = decoded.as_ref().map(|(.., schema)| schema).or_else(|| {
        applied
            .held
            .type_name
            .as_deref()
            .and_then(|name| readers.get(name))
            .map(TypeDescription::schema)
    });
    index(store, &sender, &key, applied.value.as_ref(), schema)?;
    if matches!(
        applied.outcome,
        Outcome::Applied | Outcome::Merged | Outcome::Withdrawn
    ) {
        (callbacks.on_record)(
            store,
            RecordChange {
                sender,
                id: record.id,
                type_name: applied.held.type_name,
                kind: if applied.outcome == Outcome::Withdrawn {
                    RecordChangeKind::Withdrawn
                } else if applied.value.is_some() {
                    RecordChangeKind::Changed
                } else {
                    RecordChangeKind::Deleted
                },
                value: applied.value,
                outcome: applied.outcome,
            },
        )?;
    }
    Ok(())
}

/// The origin and the id of a `CHANGE` of an owner's layer: one with a key in `origin`
/// (`spec/sync.md`, section 21.3).
pub(crate) fn change_of_layer(m: &[u8]) -> Option<(Key, String)> {
    let envelope = envelope::decode_message(m).ok()?;
    if envelope.kind != Kind::Change {
        return None;
    }
    let body = envelope::decode_body(Kind::Change, &envelope.body).ok()?;
    let origin = match body.field("origin")? {
        Value::Union { value, .. } => match &**value {
            Value::Fixed(key) => Key::try_from(key.as_slice()).ok()?,
            _ => return None,
        },
        Value::Fixed(key) => Key::try_from(key.as_slice()).ok()?,
        _ => return None,
    };
    Some((origin, envelope.record?.id))
}

/// What a device shows of the received record `id` of the sender `origin`, as the app
/// gets it: the value read with the app's reader of its type, if it has one.
fn shown_value(
    device: &Device,
    origin: &Key,
    id: &str,
    readers: &std::collections::BTreeMap<String, TypeDescription>,
) -> Option<(Option<String>, Option<Value>)> {
    let ShownRecord { type_name, value } = device.shown_received(origin, id)?;
    let value = match value {
        None => None,
        Some((writer, value)) => match type_name.as_deref().and_then(|n| readers.get(n)) {
            Some(reader) if reader.fingerprint().0 != writer.fingerprint().0 => {
                let datum = writer.encode_datum(&value).ok()?;
                Some(
                    writer
                        .decode_datum_as(&writer.resolution(reader.schema()).ok()?, &datum)
                        .ok()?,
                )
            }
            _ => Some(value),
        },
    };
    Some((type_name, value))
}

/// The owner's layer of the received record `id` of the sender `origin` came from a
/// sibling: what the device shows of it before, `before`, and now. Gives the app the
/// record it shows now, with the outcome `Applied` and the kind `Changed` or `Deleted`,
/// when it differs (`spec/sync.md`, section 22.1).
pub(crate) fn layer_changed<S: Store>(
    store: &mut S,
    device: &Device,
    readers: &std::collections::BTreeMap<String, TypeDescription>,
    callbacks: &mut Callbacks<S>,
    (origin, id): (&Key, &str),
    before: Option<(Option<String>, Option<Value>)>,
) -> Result<(), Error> {
    let after = shown_value(device, origin, id, readers);
    if after == before {
        return Ok(());
    }
    let Some((type_name, value)) = after else {
        return Ok(());
    };
    let Some(sender) = sender_name_of(store, origin)? else {
        return Ok(());
    };
    (callbacks.on_record)(
        store,
        RecordChange {
            sender,
            id: id.to_owned(),
            type_name,
            kind: if value.is_some() {
                RecordChangeKind::Changed
            } else {
                RecordChangeKind::Deleted
            },
            value,
            outcome: Outcome::Applied,
        },
    )
}

/// The shown record before a `CHANGE` of an owner's layer, for [`layer_changed`].
pub(crate) fn layer_before(
    device: &Device,
    readers: &std::collections::BTreeMap<String, TypeDescription>,
    (origin, id): (&Key, &str),
) -> Option<(Option<String>, Option<Value>)> {
    shown_value(device, origin, id, readers)
}

impl<S: Store> AxtNode<S> {
    /// The app's user changes the received record `id` of `sender` (by the name
    /// [`RecordChange::sender`] gives it) to `value`, of the type the record has: the
    /// fields whose value differs from the sender's become the owner's values of the
    /// record, which go to the other devices of the app's own set (`spec/sync.md`,
    /// section 21). A value that changes no field changes nothing. The fields are those of
    /// the writer schema of the sender's last `DATA`; a list merged per element goes as
    /// its parts, the order and the elements that differ from the sender's (section 25.7),
    /// so that the sender's later changes of other elements still show.
    ///
    /// # Errors
    ///
    /// `RECORD_ID_INVALID` for an id that is no UUID, of a sender the library does not
    /// know or of a record it does not hold, or one that is not there;
    /// `VALUE_INVALID` for a field value that is no datum of its field's type;
    /// `DEVICE_REJECTED` once the app's key is removed from its set (see
    /// [`AxtNode::is_removed`]); and [`Error::Store`] when the store fails or holds no
    /// AXT state the library can read; the transaction is then rolled back.
    pub fn change_received(&mut self, sender: &str, id: &str, value: &Value) -> Result<(), Error> {
        let known = self.known_sender(sender)?;
        self.device_step(|_, device, _| {
            let key = signer_of(&known, device)?;
            let (_, sent) = device
                .owner_set(&key, id, value)
                .map_err(Fault::into_error)?;
            Ok(((), sent))
        })
    }

    /// The app's user deletes the received record `id` of `sender` (by the name
    /// [`RecordChange::sender`] gives it): the owner's deletion, which goes to the other
    /// devices of the app's own set (`spec/sync.md`, section 21.2).
    ///
    /// # Errors
    ///
    /// `RECORD_ID_INVALID` for an id that is no UUID or of a sender the library does not
    /// know, `VERSION_INVALID` when no stamps are left for a change, and
    /// `DEVICE_REJECTED` and [`Error::Store`] as for [`AxtNode::change_received`].
    pub fn delete_received(&mut self, sender: &str, id: &str) -> Result<(), Error> {
        let known = self.known_sender(sender)?;
        self.device_step(|_, device, _| {
            let key = signer_of(&known, device)?;
            let (made, sent) = device
                .layer_change(&key, id, &LayerAction::Delete)
                .map_err(Fault::into_error)?;
            if !made {
                return Err(Error::axt(
                    ErrorCode::VersionInvalid,
                    "no stamps are left for a change",
                ));
            }
            Ok(((), sent))
        })
    }

    /// The app's user goes back to what `sender` (by the name [`RecordChange::sender`]
    /// gives it) sent for the fields `fields` of the received record `id`: the owner's
    /// discard, which goes to the other devices of the app's own set (`spec/sync.md`,
    /// section 21.2). A field the user did not change is passed over; with none, nothing
    /// happens.
    ///
    /// # Errors
    ///
    /// As for [`AxtNode::undelete_received`].
    pub fn discard_received(
        &mut self,
        sender: &str,
        id: &str,
        fields: &[&str],
    ) -> Result<(), Error> {
        self.owner_step(sender, id, true, |owner| {
            let names: Vec<String> = fields
                .iter()
                .filter(|name| owner.contains(**name))
                .map(|name| (*name).to_owned())
                .collect();
            (!names.is_empty()).then_some(LayerAction::Discard(names))
        })
    }

    /// The app's user takes back their deletion of the received record `id` of `sender`
    /// (by the name [`RecordChange::sender`] gives it), which goes to the other devices
    /// of the app's own set (`spec/sync.md`, section 21.2).
    ///
    /// # Errors
    ///
    /// `RECORD_ID_INVALID` for an id that is no UUID or of a sender or a record the
    /// library does not know, `VERSION_INVALID` when no stamps are left for a change,
    /// `DEVICE_REJECTED` once the app's key is removed from its set (see
    /// [`AxtNode::is_removed`]), and [`Error::Store`] when the store fails or holds no
    /// AXT state the library can read; the transaction is then rolled back.
    pub fn undelete_received(&mut self, sender: &str, id: &str) -> Result<(), Error> {
        self.owner_step(sender, id, true, |_| Some(LayerAction::TakeBack))
    }

    /// The app's user keeps the received record `id` of `sender` (by the name
    /// [`RecordChange::sender`] gives it) although its sender deleted or withdrew it,
    /// which goes to the other devices of the app's own set (`spec/sync.md`, section
    /// 21.2). Nothing happens for a record its sender did not delete or withdraw, or
    /// that holds no change of the user.
    ///
    /// # Errors
    ///
    /// As for [`AxtNode::undelete_received`], without `VERSION_INVALID`.
    pub fn keep_received(&mut self, sender: &str, id: &str) -> Result<(), Error> {
        self.owner_step(sender, id, false, |_| Some(LayerAction::Keep))
    }

    /// The app's user gives up keeping the received record `id` of `sender` (by the
    /// name [`RecordChange::sender`] gives it), so that its sender's deletion or
    /// withdrawal is taken after all; this goes to the other devices of the app's own
    /// set (`spec/sync.md`, section 21.2). Nothing happens without a keep.
    ///
    /// # Errors
    ///
    /// As for [`AxtNode::keep_received`].
    pub fn give_up_received(&mut self, sender: &str, id: &str) -> Result<(), Error> {
        self.owner_step(sender, id, false, |_| Some(LayerAction::GiveUp))
    }

    /// A change of the app's user to the received record `id` of `sender`: the action
    /// that `action` gives for the fields that hold an owner's value, none for no
    /// change. With `stamps`, a change the device cannot make is out of stamps.
    fn owner_step(
        &mut self,
        sender: &str,
        id: &str,
        stamps: bool,
        action: impl FnOnce(BTreeSet<String>) -> Option<LayerAction>,
    ) -> Result<(), Error> {
        let known = self.known_sender(sender)?;
        self.device_step(|_, device, _| {
            let key = signer_of(&known, device)?;
            let Some(owner) = device.owner_fields(&key, id) else {
                return Err(Error::axt(
                    ErrorCode::RecordIdInvalid,
                    format!("{id}: no record of {sender}"),
                ));
            };
            let Some(action) = action(owner) else {
                return Ok(((), Vec::new()));
            };
            let (made, sent) = device
                .layer_change(&key, id, &action)
                .map_err(Fault::into_error)?;
            if !made && stamps {
                return Err(Error::axt(
                    ErrorCode::VersionInvalid,
                    "no stamps are left for a change",
                ));
            }
            Ok(((), sent))
        })
    }

    /// Another app reported `STALE` with the receiver's version `receiver_version` for
    /// the record `id` of the set, which takes a new state stamp when that version is
    /// above the highest it knows (`spec/sync.md`, section 5.3).
    pub(crate) fn stale(&mut self, id: &str, receiver_version: i64) -> Result<(), Error> {
        if self.is_removed()? {
            return Ok(());
        }
        self.device_step(|_, device, _| Ok(((), device.stale_of(id, receiver_version)?)))
    }

    /// The known sender of the node by its name.
    fn known_sender(&self, sender: &str) -> Result<KnownSender, Error> {
        self.not_removed()?;
        load_receiver(&self.store)?
            .senders
            .into_iter()
            .find(|s| s.name == sender)
            .ok_or_else(|| {
                Error::axt(
                    ErrorCode::RecordIdInvalid,
                    format!("{sender}: no known sender"),
                )
            })
    }
}

/// A key of the known sender `known` by which `device` finds it, a current one first.
fn signer_of(known: &KnownSender, device: &Device) -> Result<Key, Error> {
    known
        .current
        .iter()
        .chain(&known.removed)
        .find(|k| device.knows(k))
        .copied()
        .ok_or_else(|| Error::axt(ErrorCode::RecordIdInvalid, "a sender the set does not know"))
}
