//! What a device keeps in the app's store, "with its data and through every restart"
//! (section 10.1), and what it holds only while it runs.
//!
//! The store holds one entry for each thing the device keeps, so that a step writes
//! only what it changed:
//!
//! | Key                            | What                                                         |
//! | ------------------------------ | ------------------------------------------------------------ |
//! | `stamp`                        | the highest stamp the device has taken or seen (section 2.2) |
//! | `state/<id>`                   | a record of the set: its state and what is kept beside it    |
//! | `schema/<fingerprint>`         | the text of a schema the device holds (section 7.3)          |
//! | `description/<fingerprint>`    | the description of a type it holds, only ever added          |
//! | `set/device`                   | its own set and the keys it follows                          |
//! | `set/known/<n>`                | the known senders of the other apps, in their order          |
//! | `set/sender/<serial>`          | what it keeps of another app in order to forward it          |
//! | `set/layer/<serial>/<id>`      | an owner's layer of a received record (section 21.1)         |
//! | `set/others`                   | acknowledgements owed to other apps, shares and proposals    |
//! | `set/sibling/<key>`            | what it keeps for one sibling, its request and its manifest  |
//! | `set/kept/<key>/<record>`      | what it keeps for one sibling and one record (section 10.1)  |
//!
//! The offers of a channel are no part of it: they end with the channel (section 7.2).

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};

use serde::{Deserialize, Serialize};
use serde_json::Value as Json;

use crate::device_sets::{DeviceSetReceiver, Key, KnownSender};
use crate::ed25519;
use crate::envelope::Kind;
use crate::error::Error;
use crate::keys::SigningSeed;
use crate::node::Store;
use crate::sync::{SchemaPrint, unhex};
use crate::type_description::TypeDescription;
use crate::value::hex;

use super::{AckEntry, Day, Device, Early, Hash, Held, Id, Kept, OnDelete, Ref, Sibling, wire};

/// A map whose keys are no strings, kept as a list of pairs.
pub(crate) mod pairs {
    use std::collections::BTreeMap;

    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub(crate) fn serialize<S: Serializer, K: Serialize, V: Serialize>(
        map: &BTreeMap<K, V>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(map.iter())
    }

    pub(crate) fn deserialize<'de, D, K, V>(deserializer: D) -> Result<BTreeMap<K, V>, D::Error>
    where
        D: Deserializer<'de>,
        K: Deserialize<'de> + Ord,
        V: Deserialize<'de>,
    {
        Ok(Vec::<(K, V)>::deserialize(deserializer)?
            .into_iter()
            .collect())
    }
}

/// The entries of a device as the store last held them, by key.
pub(crate) type Snapshot = BTreeMap<String, Vec<u8>>;

/// The prefixes of the entries a device owns: an entry under them that the device no
/// longer holds is removed.
const OWNED: [&str; 3] = ["set/", "state/", "schema/"];

/// The current offers of a channel with one sibling, which end with it (section 7.2).
#[derive(Debug, Clone, Default)]
pub(crate) struct Channel {
    open: bool,
    offered: BTreeMap<SchemaPrint, String>,
    accepted: BTreeSet<SchemaPrint>,
    declined: BTreeSet<SchemaPrint>,
    pending: BTreeMap<Id, (SchemaPrint, String)>,
    fgone: BTreeSet<Hash>,
}

impl Channel {
    /// A channel that has just opened.
    pub(crate) fn opened() -> Self {
        Self {
            open: true,
            ..Self::default()
        }
    }

    /// Whether it is open.
    pub(crate) fn is_open(&self) -> bool {
        self.open
    }
}

/// What a device holds only while it runs: its signing key and its choices, the ids and
/// random parts it draws, the manifests it passes on in the step, and its channels.
pub(crate) struct Transient {
    pub(crate) seed: SigningSeed,
    pub(crate) on_delete: OnDelete,
    pub(crate) on_withdraw: OnDelete,
    pub(crate) offer_ids: VecDeque<String>,
    pub(crate) request_ids: VecDeque<String>,
    pub(crate) forward_ids: VecDeque<String>,
    pub(crate) r: VecDeque<u16>,
    pub(crate) now_ms: i64,
    pub(crate) passing: Vec<(Key, Vec<u8>)>,
    pub(crate) channels: BTreeMap<Key, Channel>,
    /// Whether the device takes new ids and random parts itself.
    pub(crate) fresh: bool,
}

impl Transient {
    /// A device of `seed` that takes its own ids and random parts, at the clock
    /// `now_ms`, with the channels `channels`.
    pub(crate) fn live(seed: SigningSeed, now_ms: i64, channels: BTreeMap<Key, Channel>) -> Self {
        Self {
            seed,
            on_delete: OnDelete::Delete,
            on_withdraw: OnDelete::Delete,
            offer_ids: VecDeque::new(),
            request_ids: VecDeque::new(),
            forward_ids: VecDeque::new(),
            r: VecDeque::new(),
            now_ms,
            passing: Vec::new(),
            channels,
            fresh: true,
        }
    }
}

/// `set/device`.
#[derive(Serialize, Deserialize, Default)]
struct DeviceEntry {
    siblings: BTreeSet<Key>,
    relay: BTreeSet<Key>,
    removed: BTreeSet<Key>,
    gone: BTreeSet<Key>,
    refused: BTreeSet<Key>,
    joined_into: BTreeMap<String, String>,
    others: Vec<Key>,
    forgotten: Vec<(Key, Vec<Key>, Vec<Key>)>,
    intro_waits: BTreeSet<u64>,
    early: Vec<Early>,
    after_acks: Vec<(Key, Key)>,
    serial: u64,
    asked: Option<Day>,
    answered: bool,
    restored: bool,
    day: Day,
    #[serde(default)]
    clock_day: Option<Day>,
}

/// An acknowledgement an owner's layer waits for: the key, the id, the version and
/// the symbol of the kind.
type LaterEntry = (Key, String, i64, String);

/// `set/others`.
#[derive(Serialize, Deserialize, Default)]
struct OthersEntry {
    /// The acknowledgements an owner's layer waits for, with the symbol of the kind.
    later: Vec<((u64, Id), LaterEntry)>,
    app_acks: Vec<(Key, Vec<AckEntry>)>,
    shares: Vec<(Id, BTreeSet<u64>)>,
    answers: Vec<((u64, Id), String)>,
    stopped: BTreeSet<(u64, Option<Id>)>,
    answered_records: Vec<((u64, Id), (String, i64))>,
}

/// `set/sibling/<key>`.
#[derive(Serialize, Deserialize)]
struct SiblingEntry {
    sibling: Option<Sibling>,
    request: Option<(String, Day)>,
    manifest: Option<(i64, Vec<u8>)>,
}

/// `state/<id>`.
#[derive(Serialize, Deserialize)]
struct RecordEntry {
    id: String,
    held: Held,
}

/// The JSON bytes of `value`.
fn bytes_of<T: Serialize>(value: &T) -> Result<Vec<u8>, Error> {
    serde_json::to_vec(value).map_err(|e| wire::unwritable(format!("not kept: {e}")))
}

/// The value the store keeps at `key` as `bytes`.
fn read_as<T: for<'de> Deserialize<'de>>(key: &str, bytes: &[u8]) -> Result<T, Error> {
    serde_json::from_slice(bytes).map_err(|e| {
        Error::store(std::io::Error::other(format!(
            "the store holds no AXT state at {key}: {e}"
        )))
    })
}

/// The id of a record as the hexadecimal text of a key.
fn id_hex(id: Id) -> String {
    format!("{id:032x}")
}

/// The id of hexadecimal text.
fn id_of_hex(text: &str) -> Option<Id> {
    Id::from_str_radix(text, 16).ok()
}

/// A key of hexadecimal text.
fn key_of_hex(text: &str) -> Option<Key> {
    unhex(text)?.try_into().ok()
}

/// A record or layer as the last part of a key.
fn ref_text(r: Ref) -> String {
    match r {
        Ref::Record(id) => format!("r/{}", id_hex(id)),
        Ref::Layer(serial, id) => format!("l/{serial}/{}", id_hex(id)),
    }
}

/// The record or layer of [`ref_text`].
fn ref_of(text: &str) -> Option<Ref> {
    match text.split_once('/')? {
        ("r", id) => Some(Ref::Record(id_of_hex(id)?)),
        ("l", rest) => {
            let (serial, id) = rest.split_once('/')?;
            Some(Ref::Layer(serial.parse().ok()?, id_of_hex(id)?))
        }
        _ => None,
    }
}

/// The failure of a key the device cannot read.
fn bad_key(key: &str) -> Error {
    Error::store(std::io::Error::other(format!(
        "the store holds no AXT state at {key}"
    )))
}

/// The entries of the store under `prefix`.
fn listed<S: Store>(store: &S, prefix: &str) -> Result<Vec<(String, Vec<u8>)>, Error> {
    let mut keys = store.list(prefix).map_err(Error::store)?;
    keys.sort();
    let mut out = Vec::new();
    for key in keys {
        if let Some(bytes) = store.read(&key).map_err(Error::store)? {
            out.push((key, bytes));
        }
    }
    Ok(out)
}

impl Device {
    /// Ends the channel state of every sibling and gives it, to be put back by
    /// [`Device::load`].
    fn take_channels(&mut self) -> BTreeMap<Key, Channel> {
        self.sib
            .iter_mut()
            .map(|(key, s)| {
                let channel = Channel {
                    open: s.open,
                    offered: std::mem::take(&mut s.offered),
                    accepted: std::mem::take(&mut s.accepted),
                    declined: std::mem::take(&mut s.declined),
                    pending: std::mem::take(&mut s.pending),
                    fgone: std::mem::take(&mut s.fgone),
                };
                s.open = false;
                (*key, channel)
            })
            .collect()
    }

    /// What the device holds only while it runs, once it is saved.
    pub(crate) fn into_transient(mut self) -> Transient {
        let channels = self.take_channels();
        Transient {
            seed: self.seed,
            on_delete: self.on_delete,
            on_withdraw: self.on_withdraw,
            offer_ids: self.offer_ids,
            request_ids: self.request_ids,
            forward_ids: self.forward_ids,
            r: self.r,
            now_ms: self.now_ms,
            passing: self.passing,
            channels,
            fresh: self.fresh,
        }
    }

    /// Holds the description `d` of a type its user writes with (section 7.3).
    pub(crate) fn hold_description(&mut self, d: &TypeDescription) {
        self.schemas
            .entry(d.fingerprint().0)
            .or_insert_with(|| d.schema_text().to_owned());
        self.descriptions
            .entry(d.schema_text().to_owned())
            .or_insert_with(|| d.datum().clone());
    }

    /// What the device holds of the record `id` of the set.
    pub(crate) fn record(&self, id: &str) -> Option<&Held> {
        self.records.get(&wire::uuid_key(id)?)
    }

    /// The entries the store holds for the device.
    fn entries(&self) -> Result<Snapshot, Error> {
        let mut out = Snapshot::new();
        out.insert("stamp".into(), bytes_of(&self.highest)?);
        out.insert(
            "set/device".into(),
            bytes_of(&DeviceEntry {
                siblings: self.siblings.clone(),
                relay: self.relay.clone(),
                removed: self.removed.clone(),
                gone: self.gone.clone(),
                refused: self.book.refused.clone(),
                joined_into: self.book.joined_into.clone(),
                others: self.others.clone(),
                forgotten: self.forgotten.clone(),
                intro_waits: self.intro_waits.clone(),
                early: self.early.clone(),
                after_acks: self.after_acks.clone(),
                serial: self.serial,
                asked: self.asked,
                answered: self.answered,
                restored: self.restored,
                day: self.day,
                clock_day: self.clock_day,
            })?,
        );
        for (i, known) in self.book.senders.iter().enumerate() {
            out.insert(format!("set/known/{i:08}"), bytes_of(known)?);
        }
        for (serial, sender) in &self.senders {
            out.insert(format!("set/sender/{serial}"), bytes_of(sender)?);
        }
        for ((serial, id), held) in &self.layers {
            out.insert(
                format!("set/layer/{serial}/{}", id_hex(*id)),
                bytes_of(held)?,
            );
        }
        out.insert(
            "set/others".into(),
            bytes_of(&OthersEntry {
                later: self
                    .later
                    .iter()
                    .map(|(r, (key, id, version, kind))| {
                        (*r, (*key, id.clone(), *version, kind.symbol().to_owned()))
                    })
                    .collect(),
                app_acks: self.app_acks.iter().map(|(k, v)| (*k, v.clone())).collect(),
                shares: self.shares.iter().map(|(k, v)| (*k, v.clone())).collect(),
                answers: self.answers.iter().map(|(k, v)| (*k, v.clone())).collect(),
                stopped: self.stopped.clone(),
                answered_records: self
                    .answered_records
                    .iter()
                    .map(|(k, v)| (*k, v.clone()))
                    .collect(),
            })?,
        );
        let keys: BTreeSet<Key> = self
            .sib
            .keys()
            .chain(self.requests.keys())
            .chain(self.manifests.keys())
            .copied()
            .collect();
        for key in keys {
            out.insert(
                format!("set/sibling/{}", hex(&key)),
                bytes_of(&SiblingEntry {
                    sibling: self.sib.get(&key).cloned(),
                    request: self.requests.get(&key).cloned(),
                    manifest: self.manifests.get(&key).cloned(),
                })?,
            );
        }
        for ((key, r), kept) in &self.kept {
            out.insert(
                format!("set/kept/{}/{}", hex(key), ref_text(*r)),
                bytes_of(kept)?,
            );
        }
        for (id, held) in &self.records {
            let text = self
                .ids
                .get(id)
                .cloned()
                .unwrap_or_else(|| wire::uuid_text(*id));
            out.insert(
                format!("state/{}", wire::uuid_text(*id)),
                bytes_of(&RecordEntry {
                    id: text,
                    held: held.clone(),
                })?,
            );
        }
        for (print, text) in &self.schemas {
            out.insert(format!("schema/{}", hex(print)), bytes_of(text)?);
        }
        for datum in self.descriptions.values() {
            if let Ok(d) = TypeDescription::from_datum(datum.clone()) {
                out.insert(
                    format!("description/{}", hex(&d.fingerprint().0)),
                    bytes_of(&d.to_json())?,
                );
            }
        }
        Ok(out)
    }

    /// Writes into `store` what changed since `before`, which the store held: the new
    /// and changed entries, and the removal of those the device no longer holds. Gives
    /// what the store holds now.
    pub(crate) fn save<S: Store>(
        &self,
        store: &mut S,
        before: &Snapshot,
    ) -> Result<Snapshot, Error> {
        let now = self.entries()?;
        for (key, bytes) in &now {
            if before.get(key) == Some(bytes) {
                continue;
            }
            if key.starts_with("description/") && store.read(key).map_err(Error::store)?.is_some() {
                continue;
            }
            store.write(key, bytes).map_err(Error::store)?;
        }
        for key in before.keys() {
            if !now.contains_key(key) && OWNED.iter().any(|p| key.starts_with(p)) {
                store.delete(key).map_err(Error::store)?;
            }
        }
        Ok(now)
    }

    /// The device that `store` holds, with what it holds only while it runs; and what
    /// the store holds of it.
    pub(crate) fn load<S: Store>(store: &S, t: Transient) -> Result<(Self, Snapshot), Error> {
        let mut snapshot = Snapshot::new();
        let highest = match store.read("stamp").map_err(Error::store)? {
            Some(bytes) => {
                let highest = read_as("stamp", &bytes)?;
                snapshot.insert("stamp".into(), bytes);
                highest
            }
            None => 0,
        };
        let mut device = Self {
            key: ed25519::public_key_of(&t.seed),
            seed: t.seed,
            siblings: BTreeSet::new(),
            relay: BTreeSet::new(),
            removed: BTreeSet::new(),
            gone: BTreeSet::new(),
            book: DeviceSetReceiver::default(),
            senders: BTreeMap::new(),
            serial: 0,
            others: Vec::new(),
            forward_ids: t.forward_ids,
            forgotten: Vec::new(),
            intro_waits: BTreeSet::new(),
            on_delete: t.on_delete,
            on_withdraw: t.on_withdraw,
            later: BTreeMap::new(),
            layers: BTreeMap::new(),
            early: Vec::new(),
            sib: BTreeMap::new(),
            after_acks: Vec::new(),
            app_acks: BTreeMap::new(),
            shares: BTreeMap::new(),
            answers: BTreeMap::new(),
            stopped: BTreeSet::new(),
            answered_records: BTreeMap::new(),
            schemas: BTreeMap::new(),
            descriptions: HashMap::new(),
            offer_ids: t.offer_ids,
            request_ids: t.request_ids,
            highest,
            records: BTreeMap::new(),
            ids: BTreeMap::new(),
            kept: BTreeMap::new(),
            requests: BTreeMap::new(),
            asked: None,
            answered: false,
            restored: false,
            manifests: BTreeMap::new(),
            passing: t.passing,
            day: 0,
            clock_day: None,
            now_ms: t.now_ms,
            r: t.r,
            fresh: t.fresh,
        };
        for prefix in OWNED.iter().chain(&["description/"]) {
            for (key, bytes) in listed(store, prefix)? {
                device.take_entry(&key, &bytes)?;
                snapshot.insert(key, bytes);
            }
        }
        for (key, channel) in t.channels {
            if let Some(s) = device.sib.get_mut(&key) {
                s.open = channel.open;
                s.offered = channel.offered;
                s.accepted = channel.accepted;
                s.declined = channel.declined;
                s.pending = channel.pending;
                s.fgone = channel.fgone;
            }
        }
        Ok((device, snapshot))
    }

    /// Takes the entry `key` of the store, `bytes`, into the device.
    fn take_entry(&mut self, key: &str, bytes: &[u8]) -> Result<(), Error> {
        let bad = || bad_key(key);
        let (head, rest) = key.split_once('/').ok_or_else(bad)?;
        match head {
            "state" => {
                let id = wire::uuid_key(rest).ok_or_else(bad)?;
                let entry: RecordEntry = read_as(key, bytes)?;
                self.records.insert(id, entry.held);
                self.ids.insert(id, entry.id);
            }
            "schema" => {
                let print: SchemaPrint = unhex(rest)
                    .and_then(|b| b.try_into().ok())
                    .ok_or_else(bad)?;
                self.schemas.insert(print, read_as(key, bytes)?);
            }
            "description" => {
                let json: Json = read_as(key, bytes)?;
                let d = TypeDescription::from_json(&json).map_err(|_| bad())?;
                self.descriptions
                    .entry(d.schema_text().to_owned())
                    .or_insert_with(|| d.datum().clone());
            }
            "set" => self.take_set_entry(key, rest, bytes)?,
            _ => return Err(bad()),
        }
        Ok(())
    }

    /// Takes the entry `set/<rest>` of the store into the device.
    fn take_set_entry(&mut self, key: &str, rest: &str, bytes: &[u8]) -> Result<(), Error> {
        let bad = || bad_key(key);
        let (kind, name) = rest.split_once('/').unwrap_or((rest, ""));
        match kind {
            "device" => {
                let d: DeviceEntry = read_as(key, bytes)?;
                self.siblings = d.siblings;
                self.relay = d.relay;
                self.removed = d.removed;
                self.gone = d.gone;
                self.book.refused = d.refused;
                self.book.joined_into = d.joined_into;
                self.others = d.others;
                self.forgotten = d.forgotten;
                self.intro_waits = d.intro_waits;
                self.early = d.early;
                self.after_acks = d.after_acks;
                self.serial = d.serial;
                self.asked = d.asked;
                self.answered = d.answered;
                self.restored = d.restored;
                self.day = d.day;
                self.clock_day = d.clock_day;
            }
            // The keys sort in the order of the senders.
            "known" => self.book.senders.push(read_as::<KnownSender>(key, bytes)?),
            "sender" => {
                let serial = name.parse().map_err(|_| bad())?;
                self.senders.insert(serial, read_as(key, bytes)?);
            }
            "layer" => {
                let (serial, id) = name.split_once('/').ok_or_else(bad)?;
                let serial = serial.parse().map_err(|_| bad())?;
                let id = id_of_hex(id).ok_or_else(bad)?;
                self.layers.insert((serial, id), read_as(key, bytes)?);
            }
            "others" => {
                let o: OthersEntry = read_as(key, bytes)?;
                for (r, (k, id, version, kind)) in o.later {
                    let kind = Kind::from_symbol(&kind).map_err(|_| bad())?;
                    self.later.insert(r, (k, id, version, kind));
                }
                self.app_acks = o.app_acks.into_iter().collect();
                self.shares = o.shares.into_iter().collect();
                self.answers = o.answers.into_iter().collect();
                self.stopped = o.stopped;
                self.answered_records = o.answered_records.into_iter().collect();
            }
            "sibling" => {
                let k = key_of_hex(name).ok_or_else(bad)?;
                let s: SiblingEntry = read_as(key, bytes)?;
                if let Some(sibling) = s.sibling {
                    self.sib.insert(k, sibling);
                }
                if let Some(request) = s.request {
                    self.requests.insert(k, request);
                }
                if let Some(manifest) = s.manifest {
                    self.manifests.insert(k, manifest);
                }
            }
            "kept" => {
                let (k, r) = name.split_once('/').ok_or_else(bad)?;
                let k = key_of_hex(k).ok_or_else(bad)?;
                let r = ref_of(r).ok_or_else(bad)?;
                self.kept.insert((k, r), read_as::<Kept>(key, bytes)?);
            }
            _ => return Err(bad()),
        }
        Ok(())
    }
}

/// The key of the record `id`, a record key.
fn record_entry_key(id: &str) -> String {
    format!("state/{id}")
}

/// What the store holds of the record `id` of the set, a record key, or `None`.
pub(crate) fn read_record<S: Store>(store: &S, id: &str) -> Result<Option<Held>, Error> {
    let key = record_entry_key(id);
    match store.read(&key).map_err(Error::store)? {
        Some(bytes) => Ok(Some(read_as::<RecordEntry>(&key, &bytes)?.held)),
        None => Ok(None),
    }
}

/// Keeps `held` as what the store holds of the record `id` of the set, a record key that
/// the store holds already.
pub(crate) fn write_record<S: Store>(store: &mut S, id: &str, held: &Held) -> Result<(), Error> {
    let key = record_entry_key(id);
    let bytes = store
        .read(&key)
        .map_err(Error::store)?
        .ok_or_else(|| bad_key(&key))?;
    let mut entry: RecordEntry = read_as(&key, &bytes)?;
    entry.held = held.clone();
    store.write(&key, &bytes_of(&entry)?).map_err(Error::store)
}
