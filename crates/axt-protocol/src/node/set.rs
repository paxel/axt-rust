//! The device of the app's own set in the node (`spec/sync.md`, sections 7 to 13): the
//! records of the set and the bookkeeping of its exchange, kept in the app's store, and
//! the messages it sends to the devices of the set with which it has a live connection.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::mpsc::Sender;

use super::others::{change_of_layer, layer_before, layer_changed, owe_later, take_forwarded};
use super::proposals::showable;
use super::{
    AxtNode, ProposalHandlers, RecordChange, RecordChangeKind, Signer, Store, axt_body,
    load_own_set, now_ms, own_chain, revised_manifest, written_with,
};
use crate::connection::Callbacks;
use crate::device_sets::Key;
use crate::envelope::{self, Kind};
use crate::error::{Error, ErrorCode};
use crate::keys::SigningSeed;
use crate::records::{DeleteWithLocalChanges, Outcome, element_lists_of};
use crate::schema::Schema;
use crate::shown::{list_bytes, order_of};
use crate::siblings::{Channel, Device, Held, OnDelete, Transient, addressee, forwarded};
use crate::sync::SchemaPrint;
use crate::type_description::TypeDescription;
use crate::value::{Value, hex};

/// Where the messages of one live connection go, with the number of the connection.
type Outbox = (u64, Sender<Vec<u8>>);

/// The live connections to devices of the app's own set: the offers of each channel,
/// and where the messages for each device go.
#[derive(Default)]
pub(crate) struct SetLinks {
    channels: BTreeMap<Key, Channel>,
    /// Where the messages for each device go, with the number of its connection: of the
    /// open connections to it, the newest one, which is the last.
    outboxes: BTreeMap<Key, Vec<Outbox>>,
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
            if let Some((_, outbox)) = self.outboxes.get(&to).and_then(|o| o.last()) {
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
pub(super) fn record_value(
    held: &Held,
    device: &Device,
    reader: Option<&TypeDescription>,
) -> Option<Value> {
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

/// What a step of the device of the app's own set needs of the node (see
/// [`AxtNode::device_context`]).
pub(crate) struct DeviceContext {
    seed: [u8; 32],
    public_key: Key,
    now: i64,
    channels: BTreeMap<Key, Channel>,
    readers: BTreeMap<String, TypeDescription>,
    on_delete: OnDelete,
    on_withdraw: OnDelete,
}

impl DeviceContext {
    /// The app's own key.
    pub(crate) fn public_key(&self) -> Key {
        self.public_key
    }
}

/// What a step of the device leaves for after the transaction: the messages it sends,
/// the manifests it passes on, and its channels.
pub(crate) struct Stepped {
    sent: Vec<Vec<u8>>,
    passed: Vec<(Key, Vec<u8>)>,
    channels: BTreeMap<Key, Channel>,
}

/// The number of the day of `now_ms`, counted from 1970-01-01.
fn day_of(now_ms: i64) -> i64 {
    now_ms.div_euclid(MS_PER_DAY)
}

/// Milliseconds in a day.
const MS_PER_DAY: i64 = 86_400_000;

/// Runs `step` on the device of the app's own set inside a transaction of the store
/// that the caller holds: the device as the store holds it, following the own set, with
/// the days that passed on the node's clock since its last step; and what the step
/// changes written back. `DEVICE_REJECTED` once the app's key is removed from its set.
pub(crate) fn in_device<S: Store, T>(
    store: &mut S,
    context: &DeviceContext,
    step: impl FnOnce(
        &mut S,
        &mut Device,
        &BTreeMap<String, TypeDescription>,
    ) -> Result<(T, Vec<Vec<u8>>), Error>,
) -> Result<(T, Stepped), Error> {
    let own = load_own_set(store, &context.public_key)?;
    if own.removed.contains(&context.public_key) {
        return Err(removed());
    }
    let open: BTreeSet<Key> = context
        .channels
        .iter()
        .filter(|(_, c)| c.is_open())
        .map(|(k, _)| *k)
        .collect();
    let mut transient = Transient::live(
        SigningSeed::new(context.seed),
        context.now,
        context.channels.clone(),
    );
    transient.on_delete = context.on_delete;
    transient.on_withdraw = context.on_withdraw;
    let (mut device, snapshot) = Device::load(store, transient)?;
    device.follow_set(&own.current, &own.removed, &open);
    // The device offers the descriptions of extension types among the readers
    // as well (`spec/fields.md`, section 12.2).
    for reader in context.readers.values() {
        device.hold_description(reader);
    }
    let mut sent = device.pass_days_to(day_of(context.now))?;
    let (value, more) = step(store, &mut device, &context.readers)?;
    sent.extend(more);
    // The node acknowledges the messages of other apps itself; the further ACKs owed
    // to them wait in the store for the next live connection (axtrs-34).
    owe_later(store, &mut device)?;
    device.save(store, &snapshot)?;
    let passed = device.take_passed();
    Ok((
        value,
        Stepped {
            sent,
            passed,
            channels: device.into_transient().channels,
        },
    ))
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

    /// What a step of the device of the app's own set needs of the node, taken before
    /// the store's transaction begins.
    pub(crate) fn device_context(&self) -> DeviceContext {
        let on = |choice: DeleteWithLocalChanges| match choice {
            DeleteWithLocalChanges::Delete => OnDelete::Delete,
            DeleteWithLocalChanges::Keep => OnDelete::Keep,
        };
        DeviceContext {
            seed: *self.signing_seed.as_bytes(),
            public_key: self.public_key,
            now: now_ms((self.clock)()),
            channels: self.set.channels.clone(),
            readers: self.readers.clone(),
            on_delete: on(self.policy.delete_with_local_changes),
            on_withdraw: on(self.policy.withdraw_policy()),
        }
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
        let context = self.device_context();
        let (value, stepped) = self
            .store
            .transaction(|store| in_device(store, &context, step))?;
        self.stepped(stepped);
        Ok(value)
    }

    /// After the transaction of a step of the device is committed: its channels, and
    /// the messages it gives sent to the connected devices of the set.
    pub(crate) fn stepped(&mut self, stepped: Stepped) {
        self.set.channels = stepped.channels;
        self.set.route(stepped.sent, stepped.passed);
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
    /// connection, for [`AxtNode::close_sibling`]; messages go to the newest open
    /// connection to `peer`.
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
        self.set
            .outboxes
            .entry(peer)
            .or_default()
            .push((number, outbox));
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
    /// Messages go to the newest open connection to a device: when the newest ends while
    /// an earlier one is open, that one takes its place, as one that has just opened.
    pub(crate) fn close_sibling(&mut self, peer: &Key, number: u64) {
        let Some(outboxes) = self.set.outboxes.get_mut(peer) else {
            return;
        };
        let newest = outboxes.last().is_some_and(|(n, _)| *n == number);
        outboxes.retain(|(n, _)| *n != number);
        if outboxes.is_empty() {
            self.set.outboxes.remove(peer);
            self.set.channels.remove(peer);
        } else if newest {
            self.set.channels.insert(*peer, Channel::opened());
            // A failed step leaves what is due for the next one.
            let _ = self.device_step(|_, device, _| Ok(((), device.connected(peer)?)));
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
    /// an `ERROR` of its code instead; a failure of the store is the caller's. A kept
    /// proposal of another app that the step makes one to show goes to the `on_proposal`
    /// of `proposals` after the transaction (`spec/shares.md`, section 17.1).
    pub(crate) fn sibling_message(
        &mut self,
        peer: Key,
        m: &[u8],
        callbacks: &mut Callbacks<S>,
        proposals: Option<&ProposalHandlers<S>>,
    ) -> Result<(), Error> {
        let own_name = hex(&self.public_key);
        let policy = self.policy;
        let mut rejected = false;
        let result = self.device_step(|store, device, readers| {
            let shown_before: BTreeSet<Vec<u8>> = match proposals {
                Some(handlers) => showable(store, device, readers, handlers)?
                    .into_iter()
                    .map(|(raw, _)| raw)
                    .collect(),
                None => BTreeSet::new(),
            };
            let id = change_of_record(m);
            let layer = change_of_layer(m);
            let forwarded = forwarded(m);
            let before = id.as_deref().and_then(|id| device.record(id).cloned());
            let layer_before = layer
                .as_ref()
                .and_then(|(origin, id)| layer_before(device, readers, (origin, id)));
            let receipt = device.receive(m, Some(peer))?;
            let mut sent = receipt.sent;
            let app = || -> Result<(), Error> {
                if let (Some(id), Some(_)) = (&id, receipt.outcome)
                    && let Some(after) = device.record(id)
                {
                    let reader = readers.get(&after.type_name);
                    let change = record_change(&own_name, id, before.as_ref(), after, || {
                        record_value(after, device, reader)
                    });
                    if let Some(change) = change {
                        (callbacks.on_record)(store, change)?;
                    }
                }
                // A message of another app that a sibling forwarded goes through the
                // node's own path (`spec/sync.md`, section 19.1).
                if let (Some((raw, text)), Some("APPLIED")) = (&forwarded, receipt.outcome) {
                    take_forwarded(store, readers, &policy, callbacks, (raw, text.as_deref()))?;
                }
                if let (Some((origin, id)), Some(_)) = (&layer, receipt.outcome) {
                    layer_changed(
                        store,
                        device,
                        readers,
                        callbacks,
                        (origin, id),
                        layer_before,
                    )?;
                }
                Ok(())
            };
            if let Err(e) = app() {
                rejected = matches!(e, Error::Axt { .. });
                return Err(e);
            }
            // The further ACKs owed to other apps wait for a live connection with
            // them (axtrs-34).
            owe_later(store, device)?;
            sent.extend(device.flush_acks()?);
            // The proposals shown from now on: those whose record or forward the step
            // brought, and a copy that took the place of the one held.
            let shown_now = match proposals {
                Some(handlers) => showable(store, device, readers, handlers)?
                    .into_iter()
                    .filter(|(raw, _)| !shown_before.contains(raw))
                    .map(|(_, proposal)| proposal)
                    .collect(),
                None => Vec::new(),
            };
            Ok((shown_now, sent))
        });
        match result {
            Ok(shown_now) => {
                if let Some(handlers) = proposals {
                    for proposal in &shown_now {
                        (handlers.on_proposal)(proposal);
                    }
                }
                Ok(())
            }
            Err(Error::Axt {
                code,
                message,
                field,
            }) if rejected => self.device_step(|_, device, _| {
                Ok(((), vec![device.report_rejection(code, &message, field, m)?]))
            }),
            Err(e) => Err(e),
        }
    }
}
