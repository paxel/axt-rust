//! The device of the app's own set in the node (`spec/sync.md`, sections 7 to 13): the
//! records of the set and the bookkeeping of its exchange, kept in the app's store, and
//! the messages it sends to the devices of the set with which it has a live connection.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::mpsc::Sender;

use super::{
    AxtNode, RecordChange, RecordChangeKind, Signer, Store, axt_body, load_own_set, now_ms,
    own_chain, revised_manifest, written_with,
};
use crate::connection::Callbacks;
use crate::device_sets::Key;
use crate::envelope::{self, Kind};
use crate::error::{Error, ErrorCode};
use crate::keys::SigningSeed;
use crate::records::{Outcome, element_lists_of};
use crate::schema::Schema;
use crate::shown::{list_bytes, order_of};
use crate::siblings::{Channel, Device, Held, Transient, addressee};
use crate::sync::SchemaPrint;
use crate::type_description::TypeDescription;
use crate::value::{Value, hex};

/// The live connections to devices of the app's own set: the offers of each channel,
/// and where the messages for each device go.
#[derive(Default)]
pub(crate) struct SetLinks {
    channels: BTreeMap<Key, Channel>,
    /// Where the messages for each device go, with the number of its connection.
    outboxes: BTreeMap<Key, (u64, Sender<Vec<u8>>)>,
    /// The number of the last connection.
    last: u64,
}

impl SetLinks {
    /// Hands the messages of a step to the connections of their devices.
    fn route(&self, sent: Vec<Vec<u8>>, passed: Vec<(Key, Vec<u8>)>) {
        let addressed = sent
            .into_iter()
            .filter_map(|m| Some((addressee(&m)?, m)))
            .chain(passed);
        for (to, m) in addressed {
            if let Some((_, outbox)) = self.outboxes.get(&to) {
                // A connection that has just ended takes nothing; what was due stays due.
                let _ = outbox.send(m);
            }
        }
    }
}

/// The value of the field `name` of `writer` with the bytes `bytes` of a field state
/// written with `from`, as bytes of `writer`.
fn recoded(bytes: &[u8], from: Option<&Schema>, to: &Schema) -> Option<Vec<u8>> {
    match from {
        None => Some(bytes.to_vec()),
        Some(from) => to.encode_datum(&from.decode_datum(bytes).ok()?).ok(),
    }
}

/// The record that the state `held` of a record of the set holds, as `reader` reads it,
/// or as the type it was last written with; `None` for a record held incompletely or
/// whose schemas the device does not hold.
fn record_value(held: &Held, device: &Device, reader: Option<&TypeDescription>) -> Option<Value> {
    let base_print = written_with(held);
    let base = Schema::parse(&device.schema(&base_print)?).ok()?;
    let mut writers: BTreeMap<SchemaPrint, Schema> = BTreeMap::new();
    let mut writer_of = |print: SchemaPrint| -> Option<Option<Schema>> {
        if print == base_print {
            return Some(None);
        }
        if let Some(w) = writers.get(&print) {
            return Some(Some(w.clone()));
        }
        let w = Schema::parse(&device.schema(&print)?).ok()?;
        writers.insert(print, w.clone());
        Some(Some(w))
    };
    let fields = &held.full.state.fields;
    let lists = element_lists_of(&base);
    let mut datum = Vec::new();
    for name in base.field_names() {
        let field_schema = base.field_schema(&name)?;
        let state = fields.get(&name)?;
        let bytes = state.value.as_deref()?;
        if lists.contains_key(&name) {
            let items = field_schema.items_schema()?;
            let mut out = Vec::new();
            for key in order_of(bytes) {
                let Some(part) = fields.get(&format!("{name}/{key}")) else {
                    continue;
                };
                let Some((2, item)) = part.value.as_deref().and_then(<[u8]>::split_first) else {
                    continue;
                };
                let from = match writer_of(part.schema)? {
                    Some(w) => Some(w.field_schema(&name)?.items_schema()?),
                    None => None,
                };
                out.push(recoded(item, from.as_ref(), &items)?);
            }
            datum.extend(list_bytes(&out));
        } else {
            let from = match writer_of(state.schema)? {
                Some(w) => Some(w.field_schema(&name)?),
                None => None,
            };
            datum.extend(recoded(bytes, from.as_ref(), &field_schema)?);
        }
    }
    match reader.filter(|r| r.fingerprint().0 != base_print) {
        Some(reader) => base
            .decode_datum_as(&base.resolution(reader.schema()).ok()?, &datum)
            .ok(),
        None => base.decode_datum(&datum).ok(),
    }
}

/// What the app gets for the record `id` of the set whose state was `before` and is
/// `after` now, or `None` when nothing it shows changed: a record that arrives deleted
/// or changes while deleted is no change for the app.
fn record_change(
    sender: &str,
    id: &str,
    before: Option<&Held>,
    after: &Held,
    value: impl FnOnce() -> Option<Value>,
) -> Option<RecordChange> {
    let changed = before.is_none_or(|b| {
        b.full.state.fields != after.full.state.fields
            || b.full.state.removal != after.full.state.removal
    });
    let was_deleted = before.map(|b| b.full.state.deleted());
    let kind = match (was_deleted, after.full.state.deleted()) {
        _ if !changed => return None,
        (Some(false), true) => RecordChangeKind::Deleted,
        (Some(true), false) => RecordChangeKind::Undeleted,
        (_, false) => RecordChangeKind::Changed,
        (None | Some(true), true) => return None,
    };
    Some(RecordChange {
        sender: sender.to_owned(),
        id: id.to_owned(),
        type_name: Some(after.type_name.clone()),
        value: (kind != RecordChangeKind::Deleted).then(value).flatten(),
        outcome: if before.is_none() {
            Outcome::Applied
        } else {
            Outcome::Merged
        },
        kind,
    })
}

/// The error of a call that would sign once the app's key is removed from its set.
fn removed() -> Error {
    Error::axt(
        ErrorCode::DeviceRejected,
        "this device was removed from its set: it signs nothing more",
    )
}

/// The id of the record of the set that a `CHANGE` without an `origin` carries.
fn change_of_record(m: &[u8]) -> Option<String> {
    let envelope = envelope::decode_message(m).ok()?;
    if envelope.kind != Kind::Change {
        return None;
    }
    let body = crate::envelope::decode_body(Kind::Change, &envelope.body).ok()?;
    match body.field("origin") {
        None | Some(Value::Null) => {}
        Some(Value::Union { value, .. }) if **value == Value::Null => {}
        Some(_) => return None,
    }
    Some(envelope.record?.id)
}

impl<S: Store> AxtNode<S> {
    /// Whether another device of the app's set removed the app's key
    /// (`spec/keys.md`, section 5.3). A removed node signs nothing more: every call that
    /// would sign fails with `DEVICE_REJECTED`, [`AxtNode::listen`] and [`AxtNode::connect`]
    /// open no connection, and its live connections end with
    /// [`crate::ConnectionEvent::Removed`]. The library's state and the app's data stay.
    /// To come back, the app opens the node with a new signing seed and joins the set
    /// again.
    ///
    /// # Errors
    ///
    /// [`Error::Store`] when the store fails or holds no AXT state the library can read.
    pub fn is_removed(&self) -> Result<bool, Error> {
        Ok(self.removed
            || load_own_set(&self.store, &self.public_key)?
                .removed
                .contains(&self.public_key))
    }

    /// `DEVICE_REJECTED` once the app's key is removed from its set: it signs no further
    /// message (`spec/keys.md`, section 5.3).
    ///
    /// # Errors
    ///
    /// `DEVICE_REJECTED` as above; [`Error::Store`] when the store fails.
    pub(crate) fn not_removed(&self) -> Result<(), Error> {
        if self.is_removed()? {
            return Err(removed());
        }
        Ok(())
    }

    /// Whether the node has seen the removal of the app's key, without asking the store:
    /// for the live connections, which end on it.
    pub(crate) fn removed_seen(&self) -> bool {
        self.removed
    }

    /// Runs `step` on the device of the app's own set in one transaction of the store:
    /// the device as the store holds it, following the own set, what the step changes
    /// written back, and the messages it gives sent to the connected devices of the set
    /// once the transaction is committed. A failed step changes and sends nothing.
    pub(crate) fn device_step<T>(
        &mut self,
        step: impl FnOnce(
            &mut S,
            &mut Device,
            &BTreeMap<String, TypeDescription>,
        ) -> Result<(T, Vec<Vec<u8>>), Error>,
    ) -> Result<T, Error> {
        let seed = SigningSeed::new(*self.signing_seed.as_bytes());
        let now = now_ms((self.clock)());
        let channels = self.set.channels.clone();
        let open: BTreeSet<Key> = channels
            .iter()
            .filter(|(_, c)| c.is_open())
            .map(|(k, _)| *k)
            .collect();
        let readers = &self.readers;
        let public_key = self.public_key;
        let (value, sent, passed, channels) = self.store.transaction(|store| {
            let own = load_own_set(store, &public_key)?;
            if own.removed.contains(&public_key) {
                return Err(removed());
            }
            let (mut device, snapshot) = Device::load(store, Transient::live(seed, now, channels))?;
            device.follow_set(&own.current, &own.removed, &open);
            // The device offers the descriptions of extension types among the readers
            // as well (`spec/fields.md`, section 12.2).
            for reader in readers.values() {
                device.hold_description(reader);
            }
            let (value, sent) = step(store, &mut device, readers)?;
            device.save(store, &snapshot)?;
            let passed = device.take_passed();
            Ok((value, sent, passed, device.into_transient().channels))
        })?;
        self.set.channels = channels;
        self.set.route(sent, passed);
        Ok(value)
    }

    /// Whether `key` is a current device of the app's own set other than its own.
    pub(crate) fn is_sibling(&self, key: &Key) -> Result<bool, Error> {
        let own = load_own_set(&self.store, &self.public_key)?;
        Ok(*key != self.public_key && own.current.contains(key))
    }

    /// A live connection to the device `peer` of the app's own set has opened, whose
    /// messages go to `outbox`: its chain and `MANIFEST` go first (`spec/protocol.md`,
    /// section 3.1), then the kept manifests of the other devices of the set and what is
    /// due for it (`spec/sync.md`, sections 7.2, 10.3 and 13.2). Gives the number of the
    /// connection, for [`AxtNode::close_sibling`]; a later connection to `peer` takes the
    /// place of an earlier one.
    pub(crate) fn open_sibling(
        &mut self,
        peer: Key,
        outbox: Sender<Vec<u8>>,
    ) -> Result<u64, Error> {
        let mut first = own_chain(&self.store)?;
        first.push(self.manifest_message()?);
        for m in first {
            // The connection's thread holds the receiver.
            let _ = outbox.send(m);
        }
        let number = self.set.last.saturating_add(1);
        self.set.last = number;
        self.set.outboxes.insert(peer, (number, outbox));
        self.set.channels.insert(peer, Channel::opened());
        let opened = self.device_step(|_, device, _| Ok(((), device.connected(&peer)?)));
        if let Err(e) = opened {
            self.close_sibling(&peer, number);
            return Err(e);
        }
        Ok(number)
    }

    /// The live connection `number` to the device `peer` of the app's own set has
    /// ended: what is due for it waits for the next one (`spec/sync.md`, section 10.3).
    /// Nothing changes when a later connection to `peer` has taken its place.
    pub(crate) fn close_sibling(&mut self, peer: &Key, number: u64) {
        if self
            .set
            .outboxes
            .get(peer)
            .is_some_and(|(n, _)| *n == number)
        {
            self.set.outboxes.remove(peer);
            self.set.channels.remove(peer);
        }
    }

    /// The app's own `MANIFEST` as a live message.
    fn manifest_message(&mut self) -> Result<Vec<u8>, Error> {
        let Self {
            store, manifest, ..
        } = self;
        let manifest = store.transaction(|store| revised_manifest(store, manifest))?;
        let body = axt_body("axt.Manifest", &manifest, ErrorCode::ManifestInvalid)?;
        let signer = Signer {
            seed: &self.signing_seed,
            public_key: self.public_key,
        };
        signer.message(Kind::Manifest, None, body)
    }

    /// Processes one message of the device `peer` of the app's own set in its live
    /// connection, in one transaction of the store: a record it changes goes to
    /// `on_record`, and the acknowledgements it owes go out once the transaction is
    /// committed. A record the app rejects with an AXT error is reported to `peer` with
    /// an `ERROR` of its code instead; a failure of the store is the caller's.
    pub(crate) fn sibling_message(
        &mut self,
        peer: Key,
        m: &[u8],
        callbacks: &mut Callbacks<S>,
    ) -> Result<(), Error> {
        let own_name = hex(&self.public_key);
        let mut rejected = false;
        let result = self.device_step(|store, device, readers| {
            let id = change_of_record(m);
            let before = id.as_deref().and_then(|id| device.record(id).cloned());
            let receipt = device.receive(m, Some(peer))?;
            let mut sent = receipt.sent;
            if let (Some(id), Some(_)) = (&id, receipt.outcome)
                && let Some(after) = device.record(id)
            {
                let reader = readers.get(&after.type_name);
                let change = record_change(&own_name, id, before.as_ref(), after, || {
                    record_value(after, device, reader)
                });
                if let Some(change) = change
                    && let Err(e) = (callbacks.on_record)(store, change)
                {
                    rejected = matches!(e, Error::Axt { .. });
                    return Err(e);
                }
            }
            sent.extend(device.flush_acks()?);
            Ok(((), sent))
        });
        match result {
            Err(Error::Axt {
                code,
                message,
                field,
            }) if rejected => self.device_step(|_, device, _| {
                Ok(((), vec![device.report_rejection(code, &message, field, m)?]))
            }),
            result => result,
        }
    }
}
