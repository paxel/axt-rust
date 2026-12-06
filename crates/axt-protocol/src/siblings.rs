//! One device of a set and its siblings: what it does with a `CHANGE`, an `ACK`, a
//! `RESYNC`, an `ERROR`, an offer and a `MANIFEST` of a sibling, and which messages it
//! sends to which sibling (AXT `spec/sync.md`, sections 7 to 13); what it keeps of the
//! other apps its set knows and forwards to its siblings (sections 17 to 24); and the
//! proposals of other apps it keeps for its set (`spec/shares.md`, section 17.1).
//!
//! The device is driven step by step: a message that reaches it, a change of its user,
//! a connection that opens, days that pass. Each step gives back the messages it sends.
//! Between two steps the app's store keeps it (`stored`): the node reads it at the
//! beginning of each step and writes back what changed in the step's transaction, and
//! the conformance adapter (`siblings`) does the same after each step of a session. The
//! node takes the changes of its user, the messages of the live connections to the
//! other devices of its set, the messages of other apps that its own path processed, and
//! the owner's changes of their records; proposals of other apps and the owner's
//! discard, taking back, keep and giving up are taken in the adapter only so far.

mod others;
mod parts;
mod proposals;
mod senders;
mod stored;
mod wire;

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::sync::LazyLock;

use serde_json::json;

use crate::device_sets::{DeviceSetReceiver, Key, KeyState};
#[cfg(feature = "conformance")]
use crate::ed25519;
use crate::envelope::{self, Kind, MAX_MESSAGE_BYTES};
use crate::error::{Error, ErrorCode};
use crate::keys::SigningSeed;
use crate::limits::{
    PROTOCOL_ACK_RECORDS, PROTOCOL_ERROR_RECORD_ID, PROTOCOL_OFFER_TYPES, SYNC_CHANGE_FIELD_NAME,
    SYNC_CHANGE_FIELDS, SYNC_CHANGE_TYPE,
};
use crate::limits::{TRANSPORTS_HOLDING, TRANSPORTS_LONGEST_HOLDING};
use crate::manifest::check_manifest;
use crate::node::next_stamp;
use crate::records::element_lists_of;
use crate::schema::Schema;
use crate::shown::Keep;
use crate::signing::verify_live_message;
use crate::sync::{
    self, Action, FieldState, Refused, Removal, SchemaPrint, Stamping, State, kept_to_pass,
};
use crate::type_description::TypeDescription;
use crate::value::{Value, hex};

#[cfg(feature = "conformance")]
pub(crate) use others::Taken;
pub(crate) use others::{LayerAction, ShownRecord, forwarded};
use senders::Sender;
#[cfg(feature = "conformance")]
pub(crate) use senders::{KeptInput, KnownInput, LayerInput};
pub(crate) use stored::{Channel, Transient, read_record, write_record};
use wire::{body, body_json, message, read_body, sha, uuid_key};

/// A record's id as its 128-bit value.
pub(crate) type Id = u128;

/// The SHA-256 of a message.
pub(crate) type Hash = [u8; 32];

/// A day of the device, counted from the start of its session.
type Day = i64;

/// A seconds-long day (section 10.1).
const DAY_SECONDS: i64 = 86_400;

/// How many days a device keeps a `CHANGE` or a `FORWARD` it sent (section 10.1).
const KEEP_DAYS: i64 = TRANSPORTS_LONGEST_HOLDING / DAY_SECONDS;

/// The holding time of a relay in days.
const HOLDING_DAYS: i64 = TRANSPORTS_HOLDING / DAY_SECONDS;

/// A record of the set by its id, or an owner's layer by the serial of its sender and
/// its id.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize,
)]
pub(crate) enum Ref {
    Record(Id),
    Layer(u64, Id),
}

/// One part of a state, as a device keeps what is delivered to a sibling (section 10.1):
/// a field state whole, the removal, or the keep of an owner's layer.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize)]
pub(crate) enum Part {
    Field(String, FieldState),
    Removal(Removal),
    Keep(Keep),
}

/// A state with the keep that an owner's layer holds (section 21.1).
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) struct Full {
    pub(crate) state: State,
    pub(crate) keep: Option<Keep>,
}

impl Full {
    /// Its parts.
    fn parts(&self) -> BTreeSet<Part> {
        let mut parts: BTreeSet<Part> = self
            .state
            .fields
            .iter()
            .map(|(n, f)| Part::Field(n.clone(), f.clone()))
            .collect();
        parts.extend(self.state.removal.map(Part::Removal));
        parts.extend(self.keep.map(Part::Keep));
        parts
    }

    /// The highest stamp it holds (section 4.4, step 1).
    fn seen(&self) -> i64 {
        self.state.seen().max(self.keep.map_or(0, |k| k.stamp))
    }
}

/// The result of a merge on one device (section 4.4).
struct DeviceMerge {
    full: Full,
    highest: i64,
    sibling_stamp: Option<i64>,
    to_pass: Option<i64>,
}

/// Sections 4.1 to 4.4, and the keep of section 21.1, on a device that holds `own`.
fn device_merge(
    own: Option<&Full>,
    other: &Full,
    stamping: (i64, i64, u16),
    (sibling_stamp, to_pass): (Option<i64>, Option<i64>),
) -> DeviceMerge {
    let (now_ms, highest, r) = stamping;
    let merged = sync::merge(own.map(|o| &o.state), &other.state);
    let own_keep = own.and_then(|o| o.keep);
    let keep_taken = other
        .keep
        .is_some_and(|theirs| own_keep.is_none_or(|mine| theirs.later_than(&mine)));
    let keep = if keep_taken { other.keep } else { own_keep };
    let took = merged.took() || keep_taken;
    let after = sync::after_merge(
        own.map(|o| o.state.state_stamp),
        took,
        other.seen(),
        other.state.state_stamp,
        now_ms,
        highest,
        r,
        (sibling_stamp, to_pass),
    );
    DeviceMerge {
        full: Full {
            state: State {
                fields: merged.fields,
                removal: merged.removal,
                state_stamp: after.state_stamp,
            },
            keep,
        },
        highest: after.highest,
        sibling_stamp: after.sibling_stamp,
        to_pass: after.to_pass,
    }
}

/// A record of the set or an owner's layer on the device, and what it keeps beside its
/// state (section 3).
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub(crate) struct Held {
    /// The full name of its type.
    pub(crate) type_name: String,
    /// Its state, with the keep of a layer.
    pub(crate) full: Full,
    /// The highest state stamp of the record seen from a sibling.
    pub(crate) sibling_stamp: Option<i64>,
    /// The version to pass.
    pub(crate) to_pass: Option<i64>,
    /// Whether the device holds it incompletely (section 4.3).
    pub(crate) incomplete: bool,
    /// No `CHANGE` of it has gone since a restore (section 3.3, occasion 7).
    pub(crate) restored: bool,
    /// The field states never stamped that it held when the device restored a backup.
    pub(crate) unstamped: BTreeMap<String, FieldState>,
    /// The fingerprint of the type its user last wrote it with.
    #[serde(default)]
    pub(crate) description: Option<SchemaPrint>,
}

/// What a `CHANGE` of a record carries besides its state stamp (section 10.2).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct Content {
    whole: bool,
    removal: Option<Removal>,
    fields: BTreeMap<String, FieldState>,
    keep: Option<Keep>,
}

impl Content {
    /// The parts as a device keeps them for a `CHANGE` it sent (section 10.1).
    fn marks(&self) -> BTreeSet<Part> {
        let mut marks: BTreeSet<Part> = self
            .fields
            .iter()
            .map(|(n, f)| Part::Field(n.clone(), f.clone()))
            .collect();
        marks.extend(self.removal.map(Part::Removal));
        marks.extend(self.keep.map(Part::Keep));
        marks
    }
}

/// What a device keeps for one sibling and one record (section 10.1), and what it needs
/// to follow sections 10.2, 10.3 and 21.5.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub(crate) struct Kept {
    /// Whether the record is known to the sibling.
    pub(crate) known: bool,
    /// The parts delivered to it.
    pub(crate) delivered: BTreeSet<Part>,
    /// The `CHANGE` last sent, with the state stamp it went under.
    last: Option<(i64, Content)>,
    /// The id and version of the `CHANGE` last sent.
    flight: Option<(Id, i64)>,
    /// Whether the device has a reason of section 10.3 to send a `CHANGE`.
    want: bool,
    /// The state stamp at which an error settled the last `CHANGE` (section 9.3).
    settled: Option<i64>,
    /// `RECORD_UNKNOWN` for a record the device holds incompletely (section 10.2).
    barred: bool,
    /// No `CHANGE` of it has gone since a `RESYNC` of the sibling (section 3.3).
    fresh: bool,
    /// `RECORD_UNKNOWN` for an owner's layer: it waits (section 21.5).
    waiting: bool,
    /// `RECORD_UNKNOWN` for an owner's layer in a row.
    unknowns: u32,
}

impl Default for Kept {
    fn default() -> Self {
        Self {
            known: false,
            delivered: BTreeSet::new(),
            last: None,
            flight: None,
            want: true,
            settled: None,
            barred: false,
            fresh: false,
            waiting: false,
            unknowns: 0,
        }
    }
}

/// An entry of an `ACK` the device owes.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct AckEntry {
    id: String,
    version: i64,
    outcome: String,
    receiver_version: i64,
    kept_fields: Vec<String>,
}

impl AckEntry {
    /// The entry of a request, a forward or another message of version 1 (section 11.2).
    fn of_one(id: &str, outcome: &'static str) -> Self {
        Self {
            id: id.to_owned(),
            version: 1,
            outcome: outcome.to_owned(),
            receiver_version: 1,
            kept_fields: Vec::new(),
        }
    }
}

/// Where the device stands with a request of a sibling (section 11.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
enum Acted {
    Answering,
    Answered,
    Acknowledged,
}

/// A forward the device sent: the hash of its kept message, the day it last went, its id
/// as text and the serial of its sender.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct Forward {
    hash: Hash,
    day: Day,
    id: String,
    serial: u64,
}

/// What the device keeps for one sibling.
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
struct Sibling {
    /// Whether the device has a channel to it now: a live connection, or in the
    /// conformance adapter every channel the session models.
    #[serde(skip)]
    open: bool,
    /// The schemas of its current offers, by fingerprint.
    #[serde(skip)]
    offered: BTreeMap<SchemaPrint, String>,
    /// The fingerprints of the device's own offers it accepted.
    #[serde(skip)]
    accepted: BTreeSet<SchemaPrint>,
    /// Those it declined.
    #[serde(skip)]
    declined: BTreeSet<SchemaPrint>,
    /// The device's open offers: fingerprint and full name, by offer id.
    #[serde(skip)]
    pending: BTreeMap<Id, (SchemaPrint, String)>,
    /// The `CHANGE` messages without an outcome: their parts, the day they last went and
    /// their record.
    #[serde(with = "stored::pairs")]
    sent: BTreeMap<(Id, i64), (BTreeSet<Part>, Day, Ref)>,
    /// The acknowledgements it owes.
    acks: Vec<AckEntry>,
    /// The requests of the sibling it acted on.
    #[serde(with = "stored::pairs")]
    acted: BTreeMap<Id, Acted>,
    /// Those not yet answered, with their ids as text.
    #[serde(with = "stored::pairs")]
    answering: BTreeMap<Id, String>,
    /// The records an answer still lacks.
    left: BTreeSet<Ref>,
    /// The revisions of the manifests passed on to it, by the key they are of.
    #[serde(with = "stored::pairs")]
    passed: BTreeMap<Key, i64>,
    /// The kept messages delivered to it (section 20.2).
    fdelivered: BTreeSet<Hash>,
    /// Those for which an error settled a forward.
    fsettled: BTreeSet<Hash>,
    /// Those that went in the channel and wait for an outcome there.
    #[serde(skip)]
    fgone: BTreeSet<Hash>,
    /// The forwards without an outcome, by id.
    #[serde(with = "stored::pairs")]
    forwards: BTreeMap<Id, Forward>,
    /// Whether forwards of an answer are to go.
    fanswer: bool,
    /// The keys of which it forwarded a removal whose signature verified.
    fremovals: BTreeSet<Key>,
    /// The keys of which the device acknowledged such a forward.
    facked: BTreeSet<Key>,
    /// The kept messages for which `NOT_ACCEPTED` settled a forward.
    frefused: BTreeSet<Hash>,
    /// Those forwarded once more after one.
    fretried: BTreeSet<Hash>,
}

impl Sibling {
    /// A sibling with a channel.
    #[cfg(feature = "conformance")]
    fn open() -> Self {
        Self {
            open: true,
            ..Self::default()
        }
    }

    /// Forgets what the device kept of the messages of other apps for the sibling.
    fn forget_forwards(&mut self) {
        self.fdelivered.clear();
        self.fsettled.clear();
        self.fgone.clear();
        self.forwards.clear();
        self.fanswer = false;
        self.fremovals.clear();
        self.facked.clear();
        self.frefused.clear();
        self.fretried.clear();
    }
}

/// A message that fails a check, with the error that reports it.
#[derive(Debug, Clone)]
pub(crate) struct Reject {
    code: ErrorCode,
    detail: String,
    fingerprint: Option<SchemaPrint>,
    field: Option<String>,
    report: bool,
}

impl Reject {
    fn new(code: ErrorCode, detail: impl Into<String>) -> Self {
        Self {
            code,
            detail: detail.into(),
            fingerprint: None,
            field: None,
            report: true,
        }
    }

    /// The rejection of an error of the library's checks.
    fn of(e: Error) -> Self {
        match e {
            Error::Axt {
                code,
                message,
                field,
            } => Self {
                field,
                ..Self::new(code, message)
            },
            e @ Error::Store(_) => Self::new(ErrorCode::InvalidMessage, e.to_string()),
        }
    }

    /// The same rejection, not reported.
    fn silent(self) -> Self {
        Self {
            report: false,
            ..self
        }
    }

    fn with_fingerprint(self, fingerprint: Option<SchemaPrint>) -> Self {
        Self {
            fingerprint,
            ..self
        }
    }
}

/// Why a step does not go on: a rejected message, or a failure of the device itself.
#[derive(Debug)]
pub(crate) enum Fault {
    Reject(Reject),
    Fail(Error),
}

impl From<Error> for Fault {
    fn from(e: Error) -> Self {
        Self::Fail(e)
    }
}

impl Fault {
    /// The error of the library that the fault is for the app: a rejection as an AXT
    /// error of its code.
    pub(crate) fn into_error(self) -> Error {
        match self {
            Self::Fail(e) => e,
            Self::Reject(r) => Error::Axt {
                code: r.code,
                message: r.detail,
                field: r.field,
            },
        }
    }
}

impl From<Reject> for Fault {
    fn from(r: Reject) -> Self {
        Self::Reject(r)
    }
}

/// A rejection with `code` and `detail`.
fn reject(code: ErrorCode, detail: &str) -> Fault {
    Fault::Reject(Reject::new(code, detail))
}

/// What the set does with a `DELETE` or a `WITHDRAW` of another app that meets owner's
/// values (`spec/records.md`, section 6.4; section 22.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OnDelete {
    Delete,
    Keep,
}

/// The descriptions of the example types, by the text of their derived schemas, which a
/// device offers for a schema it holds the text of.
static EXAMPLE_DESCRIPTIONS: LazyLock<HashMap<String, Value>> = LazyLock::new(|| {
    use crate::examples as e;
    [
        e::Appointment::DESCRIPTION,
        e::Car::DESCRIPTION,
        e::Document::DESCRIPTION,
        e::Measurement::DESCRIPTION,
        e::Note::DESCRIPTION,
        e::Person::DESCRIPTION,
        e::Pet::DESCRIPTION,
        e::Task::DESCRIPTION,
    ]
    .iter()
    .filter_map(|text| TypeDescription::from_json_text(text).ok())
    .map(|d| (d.schema_text().to_owned(), d.datum().clone()))
    .collect()
});

/// The schemas of the example types by their fingerprints, which a device holds to show
/// a received record.
static EXAMPLE_SCHEMAS: LazyLock<BTreeMap<SchemaPrint, String>> = LazyLock::new(|| {
    EXAMPLE_DESCRIPTIONS
        .keys()
        .filter_map(|text| Some((Schema::parse(text).ok()?.fingerprint().0, text.clone())))
        .collect()
});

/// Whether merging `other` into `own` takes something (section 4.4).
fn takes(own: &Full, other: &Full) -> bool {
    sync::merge(Some(&own.state), &other.state).took()
        || other
            .keep
            .is_some_and(|theirs| own.keep.is_none_or(|mine| theirs.later_than(&mine)))
}

/// A state in the form of `spec/conformance.md`, section 5.14, with its keep for an
/// owner's layer.
#[cfg(feature = "conformance")]
pub(crate) fn state_json(full: &Full, layer: bool) -> serde_json::Value {
    let mut json = full.state.to_json(true);
    if layer && let Some(object) = json.as_object_mut() {
        object.insert(
            "keep".into(),
            full.keep.map_or(serde_json::Value::Null, |k| {
                json!({
                    "stamp": k.stamp.to_string(),
                    "device": hex(&k.device),
                    "version": k.version.to_string(),
                    "given_up": k.given_up,
                })
            }),
        );
    }
    json
}

/// The key a message of a device is addressed to, by the `to` of its body.
pub(crate) fn addressee(m: &[u8]) -> Option<Key> {
    let envelope = envelope::decode_message(m).ok()?;
    wire::key(&read_body(envelope.kind, &envelope.body)?, "to")
}

/// What a change of the device's user comes to.
pub(crate) enum UserStep {
    /// It is made: the messages the device sends.
    Made(Sent),
    /// The record does not allow it.
    Refused(Refused),
    /// No stamps are left for it (section 2.3).
    NotMade,
}

/// What a step of the device gives back: the messages it sends.
pub(crate) type Sent = Vec<Vec<u8>>;

/// The answer to a message that reaches the device.
pub(crate) struct Receipt {
    /// The outcome of a `CHANGE` or a `FORWARD` processed to one.
    pub(crate) outcome: Option<&'static str>,
    /// The messages the device sends.
    pub(crate) sent: Sent,
}

/// The input of a device: its keys, schemas, ids, and what it knows of its siblings.
#[cfg(feature = "conformance")]
pub(crate) struct DeviceInput {
    pub(crate) seed: SigningSeed,
    pub(crate) highest: i64,
    pub(crate) siblings: Vec<Key>,
    pub(crate) removed: Vec<Key>,
    pub(crate) others: Vec<Key>,
    pub(crate) gone: Vec<Key>,
    pub(crate) refused: Vec<Key>,
    pub(crate) descriptions: Vec<TypeDescription>,
    pub(crate) offer_ids: Vec<String>,
    pub(crate) request_ids: Vec<String>,
    pub(crate) forward_ids: Vec<String>,
    pub(crate) relay: Vec<Key>,
    pub(crate) on_delete: OnDelete,
    pub(crate) on_withdraw: OnDelete,
}

/// What the device holds of a record when it begins, with what it keeps for each
/// sibling: whether the record is known to it, the names of the field states delivered
/// to it, and whether the removal is.
#[cfg(feature = "conformance")]
pub(crate) struct RecordInput {
    pub(crate) id: String,
    pub(crate) held: Held,
    pub(crate) siblings: Vec<(Key, bool, Vec<String>, bool)>,
}

/// One device of a set.
pub(crate) struct Device {
    seed: SigningSeed,
    key: Key,
    siblings: BTreeSet<Key>,
    relay: BTreeSet<Key>,
    removed: BTreeSet<Key>,
    gone: BTreeSet<Key>,
    book: DeviceSetReceiver,
    senders: BTreeMap<u64, Sender>,
    serial: u64,
    others: Vec<Key>,
    forward_ids: VecDeque<String>,
    forgotten: Vec<(Key, Vec<Key>, Vec<Key>)>,
    intro_waits: BTreeSet<u64>,
    on_delete: OnDelete,
    on_withdraw: OnDelete,
    later: BTreeMap<(u64, Id), (Key, String, i64, Kind)>,
    layers: BTreeMap<(u64, Id), Held>,
    early: Vec<Early>,
    sib: BTreeMap<Key, Sibling>,
    after_acks: Vec<(Key, Key)>,
    app_acks: BTreeMap<Key, Vec<AckEntry>>,
    shares: BTreeMap<Id, BTreeSet<u64>>,
    answers: BTreeMap<(u64, Id), String>,
    stopped: BTreeSet<(u64, Option<Id>)>,
    answered_records: BTreeMap<(u64, Id), (String, i64)>,
    schemas: BTreeMap<SchemaPrint, String>,
    descriptions: HashMap<String, Value>,
    offer_ids: VecDeque<String>,
    request_ids: VecDeque<String>,
    highest: i64,
    records: BTreeMap<Id, Held>,
    ids: BTreeMap<Id, String>,
    kept: BTreeMap<(Key, Ref), Kept>,
    requests: BTreeMap<Key, (String, Day)>,
    asked: Option<Day>,
    answered: bool,
    pub(crate) restored: bool,
    manifests: BTreeMap<Key, (i64, Vec<u8>)>,
    passing: Vec<(Key, Vec<u8>)>,
    day: Day,
    /// The day of the node's clock, counted from 1970-01-01, up to which days have
    /// passed for the device; `None` before the first step of the node.
    clock_day: Option<Day>,
    now_ms: i64,
    r: VecDeque<u16>,
    /// Whether the device takes new ids and random parts where its queues are empty;
    /// the conformance adapter gives them instead.
    fresh: bool,
}

/// A forwarded addition or removal kept to be tried again (section 19.3): the message,
/// its signer and device, whether it adds, and the sibling that forwarded it.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct Early {
    message: Vec<u8>,
    signer: Key,
    device: Key,
    add: bool,
    sibling: Option<Key>,
}

/// The parts of a held record or layer.
fn parts_of(held: Option<&Held>) -> BTreeSet<Part> {
    held.map(|h| h.full.parts()).unwrap_or_default()
}

/// The highest stamp in the body of a `CHANGE`: its `record.version` (section 8.1).
fn change_version(stamp: i64, content: &Content) -> i64 {
    content
        .fields
        .values()
        .map(|f| f.stamp)
        .chain(content.removal.map(|r| r.stamp))
        .chain(content.keep.map(|k| k.stamp))
        .fold(stamp, i64::max)
}

impl Device {
    /// A device of `input`.
    #[cfg(feature = "conformance")]
    pub(crate) fn new(input: DeviceInput) -> Self {
        let key = ed25519::public_key_of(&input.seed);
        let mut descriptions = HashMap::new();
        let mut schemas = BTreeMap::new();
        for d in &input.descriptions {
            descriptions
                .entry(d.schema_text().to_owned())
                .or_insert_with(|| d.datum().clone());
            schemas.insert(d.fingerprint().0, d.schema_text().to_owned());
        }
        let refused: std::collections::BTreeSet<Key> =
            input.refused.iter().chain(&input.gone).copied().collect();
        let mut device = Self {
            seed: input.seed,
            key,
            siblings: input.siblings.iter().copied().collect(),
            relay: input.relay.iter().copied().collect(),
            removed: input.removed.iter().copied().collect(),
            gone: input.gone.iter().copied().collect(),
            book: DeviceSetReceiver {
                refused,
                ..DeviceSetReceiver::default()
            },
            senders: BTreeMap::new(),
            serial: 0,
            others: input.others.clone(),
            forward_ids: input.forward_ids.into(),
            forgotten: Vec::new(),
            intro_waits: BTreeSet::new(),
            on_delete: input.on_delete,
            on_withdraw: input.on_withdraw,
            later: BTreeMap::new(),
            layers: BTreeMap::new(),
            early: Vec::new(),
            sib: input
                .siblings
                .iter()
                .map(|s| (*s, Sibling::open()))
                .collect(),
            after_acks: Vec::new(),
            app_acks: BTreeMap::new(),
            shares: BTreeMap::new(),
            answers: BTreeMap::new(),
            stopped: BTreeSet::new(),
            answered_records: BTreeMap::new(),
            schemas,
            descriptions,
            offer_ids: input.offer_ids.into(),
            request_ids: input.request_ids.into(),
            highest: input.highest,
            records: BTreeMap::new(),
            ids: BTreeMap::new(),
            kept: BTreeMap::new(),
            requests: BTreeMap::new(),
            asked: None,
            answered: false,
            restored: false,
            manifests: BTreeMap::new(),
            passing: Vec::new(),
            day: 0,
            clock_day: None,
            now_ms: 0,
            r: VecDeque::new(),
            fresh: false,
        };
        for other in input.others {
            device.new_sender(other);
        }
        device
    }

    /// A sender the user forgot before the device begins: its first key, its current
    /// and its removed keys.
    #[cfg(feature = "conformance")]
    pub(crate) fn forgot(&mut self, origin: Key, current: Vec<Key>, removed: Vec<Key>) {
        self.forgotten.push((origin, current, removed));
    }

    /// The clock and the random parts of the stamps the device takes in this step.
    #[cfg(feature = "conformance")]
    pub(crate) fn at(&mut self, now_ms: i64, r: Vec<u16>) {
        self.now_ms = now_ms;
        self.r = r.into();
    }

    /// The next random part.
    fn draw(&mut self) -> u16 {
        match self.r.pop_front() {
            Some(r) => r,
            None if self.fresh => {
                let mut bytes = [0; 2];
                // Without random bytes the part is 0, which section 2.2 allows.
                let _ = getrandom::fill(&mut bytes);
                u16::from_le_bytes(bytes)
            }
            None => 0,
        }
    }

    /// Makes sure that `queue` holds an id when the device takes fresh ones.
    fn top_up(fresh: bool, queue: &mut VecDeque<String>) -> Result<(), Error> {
        if fresh && queue.is_empty() {
            queue.push_back(crate::node::new_record_id().map_err(Error::store)?);
        }
        Ok(())
    }

    /// An offer of the device accepted by `sibling` in the channel when it begins.
    #[cfg(feature = "conformance")]
    pub(crate) fn accept_offered(&mut self, sibling: &Key, print: SchemaPrint) {
        if let Some(s) = self.sib.get_mut(sibling) {
            s.accepted.insert(print);
        }
    }

    /// The kept `MANIFEST` of a sibling when the device begins.
    #[cfg(feature = "conformance")]
    pub(crate) fn keep_manifest(&mut self, sibling: Key, message: Vec<u8>) {
        if let Some(revision) = manifest_revision(&message) {
            self.manifests.insert(sibling, (revision, message));
        }
    }

    /// The revision of the manifest of `of` passed on to `to` when the device begins.
    #[cfg(feature = "conformance")]
    pub(crate) fn passed_on(&mut self, to: &Key, of: Key, revision: i64) {
        if let Some(s) = self.sib.get_mut(to) {
            s.passed.insert(of, revision);
        }
    }

    /// The siblings with which the device has a channel now: it sends only to those,
    /// and what is due for another waits for its next channel (section 10.3).
    fn open_siblings(&self) -> Vec<Key> {
        self.siblings
            .iter()
            .filter(|k| self.sib.get(*k).is_some_and(|s| s.open))
            .copied()
            .collect()
    }

    fn sibling(&mut self, key: &Key) -> Option<&mut Sibling> {
        self.sib.get_mut(key)
    }

    // --- schemas (section 7.3) ---

    /// The text of a schema the device holds, by its fingerprint.
    pub(crate) fn schema(&self, print: &SchemaPrint) -> Option<String> {
        self.schemas.get(print).cloned().or_else(|| {
            self.sib
                .values()
                .find_map(|s| s.offered.get(print).cloned())
        })
    }

    /// The text of a schema stays as long as a field state written with it (section 7.3).
    fn keep_schemas(&mut self, state: &State) {
        for f in state.fields.values() {
            if !self.schemas.contains_key(&f.schema)
                && let Some(text) = self.schema(&f.schema)
            {
                self.schemas.insert(f.schema, text);
            }
        }
    }

    /// The description the device offers for the schema of `text`.
    fn description_of(&self, text: &str) -> Option<Value> {
        self.descriptions
            .get(text)
            .or_else(|| EXAMPLE_DESCRIPTIONS.get(text))
            .cloned()
    }

    // --- records and layers ---

    /// The records of the set in the order of their ids, then the owner's layers sender
    /// by sender, in the order of the keys by which the device first knew them.
    fn refs(&self) -> Vec<Ref> {
        let mut layers: Vec<(Key, Id, u64)> = self
            .layers
            .keys()
            .map(|(serial, id)| {
                let first = self
                    .senders
                    .get(serial)
                    .map(|s| s.first)
                    .unwrap_or_default();
                (first, *id, *serial)
            })
            .collect();
        layers.sort();
        self.records
            .keys()
            .map(|id| Ref::Record(*id))
            .chain(
                layers
                    .into_iter()
                    .map(|(_, id, serial)| Ref::Layer(serial, id)),
            )
            .collect()
    }

    fn held(&self, r: Ref) -> Option<&Held> {
        match r {
            Ref::Record(id) => self.records.get(&id),
            Ref::Layer(serial, id) => self.layers.get(&(serial, id)),
        }
    }

    fn held_mut(&mut self, r: Ref) -> Option<&mut Held> {
        match r {
            Ref::Record(id) => self.records.get_mut(&id),
            Ref::Layer(serial, id) => self.layers.get_mut(&(serial, id)),
        }
    }

    /// The id of a record or layer as text.
    fn id_text(&self, r: Ref) -> String {
        let text = match r {
            Ref::Record(id) => self.ids.get(&id).cloned(),
            Ref::Layer(serial, id) => self
                .senders
                .get(&serial)
                .and_then(|s| s.ids.get(&id).cloned()),
        };
        text.unwrap_or_else(|| {
            wire::uuid_text(match r {
                Ref::Record(id) | Ref::Layer(_, id) => id,
            })
        })
    }

    /// The text of the schema that a field state of the record or layer names.
    fn text_of(&self, r: Ref, print: &SchemaPrint) -> Option<String> {
        match r {
            Ref::Record(_) => self.schema(print),
            Ref::Layer(serial, _) => self
                .senders
                .get(&serial)
                .and_then(|s| s.schemas.get(print).cloned()),
        }
    }

    /// A record the device holds when it begins.
    #[cfg(feature = "conformance")]
    pub(crate) fn hold(&mut self, record: RecordInput) {
        let Some(key) = uuid_key(&record.id) else {
            return;
        };
        let all = record.held.full.parts();
        for (sibling, known, names, removal) in &record.siblings {
            let mut parts: BTreeSet<Part> = names
                .iter()
                .filter_map(|n| {
                    let f = record.held.full.state.fields.get(n)?;
                    Some(Part::Field(n.clone(), f.clone()))
                })
                .collect();
            if *removal {
                parts.extend(record.held.full.state.removal.map(Part::Removal));
            }
            let want = !known || parts != all;
            self.kept.insert(
                (*sibling, Ref::Record(key)),
                Kept {
                    known: *known,
                    delivered: parts,
                    want,
                    ..Kept::default()
                },
            );
        }
        self.records.insert(key, record.held);
        self.ids.insert(key, record.id);
    }

    /// What a `CHANGE` of the record to a sibling carries (section 10.2), or `None` if
    /// nothing is sent.
    fn content(held: &Held, kept: &Kept) -> Option<Content> {
        let fields = &held.full.state.fields;
        let whole = !held.incomplete;
        if !kept.known {
            return Some(Content {
                whole,
                removal: held.full.state.removal,
                fields: fields.clone(),
                keep: held.full.keep,
            });
        }
        let due: BTreeMap<String, FieldState> = fields
            .iter()
            .filter(|(n, f)| {
                !kept
                    .delivered
                    .contains(&Part::Field((*n).clone(), (*f).clone()))
            })
            .map(|(n, f)| (n.clone(), f.clone()))
            .collect();
        let removal = held
            .full
            .state
            .removal
            .filter(|r| !kept.delivered.contains(&Part::Removal(*r)));
        let keep = held
            .full
            .keep
            .filter(|k| !kept.delivered.contains(&Part::Keep(*k)));
        if due.is_empty() && removal.is_none() && keep.is_none() {
            return None;
        }
        Some(Content {
            whole: due.len() == fields.len() && whole,
            removal,
            fields: due,
            keep,
        })
    }

    /// Parts that the state of a record has got are due for every sibling to which they
    /// are not delivered: a reason to send (section 10.3).
    fn due_for(&mut self, r: Ref, parts: &BTreeSet<Part>, but: Option<&Key>) {
        let siblings: Vec<Key> = self.siblings.iter().copied().collect();
        for sibling in siblings {
            let kept = self.kept.entry((sibling, r)).or_default();
            if Some(&sibling) != but && !parts.is_subset(&kept.delivered) {
                kept.want = true;
            }
        }
    }

    /// The offers and the `CHANGE` messages the device sends now, until nothing more is
    /// to send (sections 7.2, 10.2, 10.3 and 11.2).
    fn send_due(&mut self) -> Result<Sent, Error> {
        let mut out = Vec::new();
        loop {
            let sent = self.send_once()?;
            if sent.is_empty() {
                return Ok(out);
            }
            out.extend(sent);
        }
    }

    fn send_once(&mut self) -> Result<Sent, Error> {
        let mut out = Vec::new();
        let siblings = self.open_siblings();
        for sibling in siblings {
            let mut lacking: BTreeMap<SchemaPrint, (i64, String)> = BTreeMap::new();
            out.extend(self.forward_due(&sibling)?);
            for r in self.refs() {
                let mut kept = self.kept.remove(&(sibling, r)).unwrap_or_default();
                let sent = self.send_ref(&sibling, r, &mut kept, &mut lacking);
                self.kept.insert((sibling, r), kept);
                out.extend(sent?);
            }
            for (print, (count, text)) in lacking {
                let open = self
                    .sib
                    .get(&sibling)
                    .is_some_and(|s| s.pending.values().any(|(p, _)| *p == print));
                if open {
                    continue;
                }
                out.push(self.offer(&sibling, print, &text, count)?);
            }
            let Some(s) = self.sibling(&sibling) else {
                continue;
            };
            if !s.answering.is_empty() && s.left.is_empty() {
                // The end of the answer: the request is acknowledged after its last
                // CHANGE (section 11.2).
                let answering = std::mem::take(&mut s.answering);
                for (request, rid) in answering {
                    s.acks.push(AckEntry::of_one(&rid, "APPLIED"));
                    s.acted.insert(request, Acted::Answered);
                }
            }
        }
        Ok(out)
    }

    /// An `OFFER` of the schema `text` with the next offer id.
    fn offer(
        &mut self,
        sibling: &Key,
        print: SchemaPrint,
        text: &str,
        count: i64,
    ) -> Result<Vec<u8>, Error> {
        Self::top_up(self.fresh, &mut self.offer_ids)?;
        let offer_id = self
            .offer_ids
            .pop_front()
            .ok_or_else(|| wire::unwritable("no id for an offer is left"))?;
        let description = self
            .description_of(text)
            .ok_or_else(|| wire::unwritable("no description of a schema to offer"))?;
        let name = wire::full_name(text).unwrap_or_default();
        if let (Some(s), Some(offer_key)) = (self.sib.get_mut(sibling), uuid_key(&offer_id)) {
            s.pending.insert(offer_key, (print, name));
        }
        let value = Value::Record(vec![
            ("to".into(), Value::Fixed(sibling.to_vec())),
            ("offer_id".into(), Value::String(offer_id)),
            (
                "types".into(),
                Value::Array(vec![Value::Record(vec![
                    ("description".into(), description),
                    ("count".into(), Value::Long(count)),
                ])]),
            ),
        ]);
        message(&self.seed, Kind::Offer, None, body("axt.Offer", &value)?)
    }

    /// The `CHANGE` of one record or layer that is due for `sibling` now, if one is.
    fn send_ref(
        &mut self,
        sibling: &Key,
        r: Ref,
        kept: &mut Kept,
        lacking: &mut BTreeMap<SchemaPrint, (i64, String)>,
    ) -> Result<Option<Vec<u8>>, Error> {
        let Some(held) = self.held(r).cloned() else {
            return Ok(None);
        };
        let left = self.sib.get(sibling).is_some_and(|s| s.left.contains(&r));
        if self.requests.contains_key(sibling) && !left {
            // No CHANGE while its own request is open, apart from an answer (11.3).
            return Ok(None);
        }
        let stamp = held.full.state.state_stamp;
        if kept.settled.is_some() && kept.settled != stamp {
            kept.want = true;
            kept.settled = None;
        }
        if !kept.want || kept.waiting {
            return Ok(None);
        }
        let content = match stamp {
            None => None,
            Some(_) if kept.barred && held.incomplete => None,
            Some(_) => Self::content(&held, kept),
        };
        let (Some(content), Some(mut stamp)) = (content, stamp) else {
            self.leave(sibling, r);
            kept.want = kept.want && (held.incomplete || stamp.is_none());
            return Ok(None);
        };
        let named: BTreeSet<SchemaPrint> = content.fields.values().map(|f| f.schema).collect();
        let (declined, missing): (bool, Vec<SchemaPrint>) = match self.sib.get(sibling) {
            Some(s) => (
                !named.is_disjoint(&s.declined),
                named.difference(&s.accepted).copied().collect(),
            ),
            None => (false, Vec::new()),
        };
        if declined {
            return Ok(None);
        }
        if missing.is_empty() {
            self.lack_extensions(sibling, &content, lacking);
        } else {
            for print in missing {
                let text = self
                    .text_of(r, &print)
                    .ok_or_else(|| wire::unwritable("no text of a schema to offer"))?;
                let entry = lacking.entry(print).or_insert((0, text));
                entry.0 = entry.0.saturating_add(1);
            }
            return Ok(None);
        }
        let differs = kept
            .last
            .as_ref()
            .is_some_and(|(s, c)| *s == stamp && *c != content);
        if differs || kept.fresh || held.restored {
            // A new state stamp first (section 3.3, occasions 5, 6 and 7).
            let r0 = self.draw();
            let Some(new) = next_stamp(self.highest, self.now_ms, r0) else {
                self.leave(sibling, r);
                return Ok(None);
            };
            self.highest = new;
            stamp = new;
            if let Some(h) = self.held_mut(r) {
                h.full.state.state_stamp = Some(new);
                h.to_pass = kept_to_pass(h.to_pass, Some(new));
            }
        }
        let origin = match r {
            Ref::Record(_) => None,
            Ref::Layer(serial, _) => self.senders.get(&serial).map(|s| s.first),
        };
        let version = change_version(stamp, &content);
        let id = self.id_text(r);
        let m = self.change_message(
            sibling,
            origin,
            &held.type_name,
            stamp,
            &content,
            (&id, version),
        )?;
        if m.len() > MAX_MESSAGE_BYTES {
            self.leave(sibling, r);
            return Ok(None);
        }
        let id_key = match r {
            Ref::Record(id) | Ref::Layer(_, id) => id,
        };
        let name = (id_key, version);
        let marks = content.marks();
        kept.last = Some((stamp, content));
        kept.flight = Some(name);
        kept.want = false;
        kept.fresh = false;
        if let Some(h) = self.held_mut(r) {
            h.restored = false;
        }
        let day = self.day;
        if let Some(s) = self.sibling(sibling) {
            s.sent.insert(name, (marks, day, r));
            s.left.remove(&r);
        }
        Ok(Some(m))
    }

    /// The schemas of the extensions in the element parts of `content` that the device
    /// holds with their description and that `sibling` has not answered, each lacking
    /// with a count of 0 (`spec/fields.md`, section 12.2): the `CHANGE` does not name
    /// them, so it does not wait for them.
    fn lack_extensions(
        &self,
        sibling: &Key,
        content: &Content,
        lacking: &mut BTreeMap<SchemaPrint, (i64, String)>,
    ) {
        let Some(extension) = crate::schemas::axt_schema("axt.Extension") else {
            return;
        };
        for (name, field) in &content.fields {
            let (Some(key), false) = (parts::part_of(name).1, parts::is_within(name)) else {
                continue;
            };
            let Some(datum) = field.value.as_deref().and_then(|v| v.strip_prefix(&[2])) else {
                continue;
            };
            let Some((extension_name, print)) = extension
                .decode_datum(datum)
                .ok()
                .and_then(|v| crate::node::extensions::extension_print(&v))
                .filter(|(n, _)| n == key)
            else {
                continue;
            };
            let answered = self
                .sib
                .get(sibling)
                .is_some_and(|s| s.accepted.contains(&print) || s.declined.contains(&print));
            let Some(text) = self.schema(&print) else {
                continue;
            };
            if answered
                || wire::full_name(&text).as_deref() != Some(extension_name.as_str())
                || self.description_of(&text).is_none()
            {
                continue;
            }
            lacking.entry(print).or_insert((0, text));
        }
    }

    /// The record is no part of an answer to `sibling` any more.
    fn leave(&mut self, sibling: &Key, r: Ref) {
        if let Some(s) = self.sibling(sibling) {
            s.left.remove(&r);
        }
    }

    /// A `CHANGE` of `content` under the state stamp `stamp`.
    fn change_message(
        &self,
        sibling: &Key,
        origin: Option<Key>,
        type_name: &str,
        stamp: i64,
        content: &Content,
        (id, version): (&str, i64),
    ) -> Result<Vec<u8>, Error> {
        let fields: Vec<_> = content
            .fields
            .iter()
            .map(|(name, f)| {
                json!({
                    "name": name,
                    "schema": hex(&f.schema),
                    "value": f.value.as_deref().map(hex),
                    "stamp": f.stamp,
                    "device": hex(&f.device),
                })
            })
            .collect();
        let datum = json!({
            "to": hex(sibling),
            "origin": origin.map(|o| hex(&o)),
            "type": type_name,
            "state": stamp,
            "whole": content.whole,
            "removal": content.removal.map(|r| json!({
                "stamp": r.stamp, "device": hex(&r.device), "stands": r.stands,
            })),
            "keep": content.keep.map(|k| json!({
                "stamp": k.stamp, "device": hex(&k.device), "version": k.version,
                "given_up": k.given_up,
            })),
            "fields": fields,
        });
        message(
            &self.seed,
            Kind::Change,
            Some((id, version)),
            body_json("axt.Change", &datum)?,
        )
    }

    // --- what its user does (section 3.5) ---

    /// A change of the user to a record of the set: whether the device makes it, and
    /// what it sends.
    #[cfg(feature = "conformance")]
    pub(crate) fn user_change(
        &mut self,
        id: &str,
        type_name: &str,
        action: Action,
        schema: SchemaPrint,
    ) -> Result<(bool, Sent), Error> {
        Ok(match self.user_step(id, type_name, action, schema)? {
            UserStep::Made(sent) => (true, sent),
            UserStep::Refused(_) | UserStep::NotMade => (false, Vec::new()),
        })
    }

    /// A change of the user to the record `id` of the type `type_name`, written with the
    /// schema `schema`: the messages it sends, or why it is not made. A record id that
    /// is no UUID is refused as [`Refused::Unknown`].
    pub(crate) fn user_step(
        &mut self,
        id: &str,
        type_name: &str,
        action: Action,
        schema: SchemaPrint,
    ) -> Result<UserStep, Error> {
        let r = [self.draw(), self.draw()];
        let Some(key) = uuid_key(id) else {
            return Ok(UserStep::Refused(Refused::Unknown));
        };
        let sets_fields = matches!(action, Action::Create(_) | Action::Set(_));
        let held = self.records.get(&key);
        let stamping = Stamping {
            now_ms: self.now_ms,
            now_ms_state: self.now_ms,
            highest: self.highest,
            r,
        };
        let done = match sync::change(
            held.map(|h| &h.full.state),
            &self.key,
            action,
            schema,
            stamping,
            held.and_then(|h| h.to_pass),
        ) {
            Ok(done) => done,
            Err(why) => return Ok(UserStep::Refused(why)),
        };
        let Some(state) = done.state.filter(|_| done.made) else {
            return Ok(UserStep::NotMade);
        };
        let before = parts_of(held);
        let held = self.records.entry(key).or_insert_with(|| Held {
            type_name: type_name.to_owned(),
            ..Held::default()
        });
        held.full.state = state;
        held.to_pass = done.to_pass;
        if sets_fields {
            held.description = Some(schema);
        }
        let now = held.full.parts();
        self.ids.entry(key).or_insert_with(|| id.to_owned());
        self.highest = done.highest;
        let due: BTreeSet<Part> = now.difference(&before).cloned().collect();
        self.due_for(Ref::Record(key), &due, None);
        Ok(UserStep::Made(self.send_due()?))
    }

    // --- requests (section 11.3) ---

    /// Opens a request toward a sibling, unless one is open, and sends its `RESYNC`.
    fn ask(&mut self, sibling: &Key) -> Result<Sent, Error> {
        if self.requests.contains_key(sibling) {
            return Ok(Vec::new());
        }
        Self::top_up(self.fresh, &mut self.request_ids)?;
        let id = self
            .request_ids
            .pop_front()
            .ok_or_else(|| wire::unwritable("no id for a request is left"))?;
        if self.requests.is_empty() {
            self.asked = Some(self.day);
            self.answered = false;
        }
        self.requests.insert(*sibling, (id, self.day));
        Ok(vec![self.resync(sibling)?])
    }

    fn resync(&mut self, sibling: &Key) -> Result<Vec<u8>, Error> {
        let day = self.day;
        let id = match self.requests.get_mut(sibling) {
            Some(request) => {
                request.1 = day;
                request.0.clone()
            }
            None => return Err(wire::unwritable("no open request")),
        };
        message(
            &self.seed,
            Kind::Resync,
            Some((&id, 1)),
            body_json("axt.Resync", &json!({"to": hex(sibling)}))?,
        )
    }

    // --- manifests (section 13.2) ---

    /// Each sibling gets the kept `MANIFEST` of every other current device of the set,
    /// once for each kept one.
    fn pass_on(&mut self) {
        let siblings = self.open_siblings();
        for to in siblings {
            for (of, (revision, m)) in &self.manifests {
                if *of == to || !self.siblings.contains(of) {
                    continue;
                }
                let Some(s) = self.sib.get_mut(&to) else {
                    continue;
                };
                if s.passed.get(of) != Some(revision) {
                    s.passed.insert(*of, *revision);
                    self.passing.push((to, m.clone()));
                }
            }
        }
    }

    /// The manifests the device passed on since this was last asked, each with the
    /// sibling it is for.
    pub(crate) fn take_passed(&mut self) -> Vec<(Key, Vec<u8>)> {
        std::mem::take(&mut self.passing)
    }

    /// A `MANIFEST` of a sibling, from `connection` (section 13.2).
    fn sibling_manifest(&mut self, sender: Key, m: &[u8], body: &[u8], connection: Key) {
        if !self.siblings.contains(&sender) {
            return;
        }
        let Ok(manifest) = check_manifest(body, 1) else {
            return;
        };
        let Some(revision) = wire::long(&manifest, "revision") else {
            return;
        };
        let own = connection == sender && !self.relay.contains(&sender);
        let kept = self.manifests.get(&sender).map_or(0, |(r, _)| *r);
        if (own && revision == kept) || (!own && revision <= kept) {
            return;
        }
        self.manifests.insert(sender, (revision, m.to_vec()));
        if connection != sender
            && let Some(s) = self.sib.get_mut(&connection)
        {
            s.passed.insert(sender, revision);
        }
        self.pass_on();
    }

    // --- its siblings (section 12) ---

    /// A device has joined the set and has a channel to this one (section 12.3).
    #[cfg(feature = "conformance")]
    pub(crate) fn add(&mut self, sibling: Key) -> Result<Sent, Error> {
        self.siblings.insert(sibling);
        self.sib.insert(sibling, Sibling::open());
        let mut out = Vec::new();
        if self.restored {
            // A restored device that learns of a device its backup did not hold acts
            // toward it as after a restore (section 12.1).
            self.unknown_age();
            out = self.ask(&sibling)?;
        }
        self.pass_on();
        out.extend(self.send_due()?);
        Ok(out)
    }

    /// Follows the app's own set, whose current keys are `current` and whose removed keys
    /// are `removed` (section 7.1): a key that became current is a sibling, with a
    /// channel when it is among `open`; a removed one is not any more (section 12.2).
    pub(crate) fn follow_set(
        &mut self,
        current: &BTreeSet<Key>,
        removed: &BTreeSet<Key>,
        open: &BTreeSet<Key>,
    ) {
        for key in current {
            if *key != self.key && !removed.contains(key) && self.siblings.insert(*key) {
                self.sib.insert(
                    *key,
                    Sibling {
                        open: open.contains(key),
                        ..Sibling::default()
                    },
                );
            }
        }
        let gone: Vec<Key> = self
            .siblings
            .iter()
            .filter(|k| removed.contains(*k) || !current.contains(*k))
            .copied()
            .collect();
        for key in gone {
            self.remove(&key, false);
        }
    }

    /// The device applies the removal of a sibling (sections 12.2 and 23.2): the
    /// messages it sends, and the origins of the known senders to which it sends its
    /// chain and its `MANIFEST` now (section 17.2).
    pub(crate) fn remove(&mut self, sibling: &Key, moved: bool) -> (Sent, Vec<Key>) {
        self.siblings.remove(sibling);
        self.removed.insert(*sibling);
        self.relay.remove(sibling);
        self.sib.remove(sibling);
        self.requests.remove(sibling);
        self.manifests.remove(sibling);
        for s in self.sib.values_mut() {
            s.passed.remove(sibling);
        }
        self.kept.retain(|(s, _), _| s != sibling);
        let mut now = Vec::new();
        for (serial, sender) in &self.senders {
            let only = sender
                .known_by
                .as_ref()
                .is_some_and(|k| k.len() == 1 && k.contains(sibling));
            if only && !moved {
                self.intro_waits.insert(*serial);
            } else {
                now.push(sender.first);
            }
        }
        now.sort_unstable();
        (Vec::new(), now)
    }

    /// The user has seen the senders known only by forwards of a removed sibling and
    /// kept those it did not forget: the origins of those it introduces itself to now.
    #[cfg(feature = "conformance")]
    pub(crate) fn senders_kept(&mut self) -> Vec<Key> {
        let held = std::mem::take(&mut self.intro_waits);
        let mut out: Vec<Key> = held
            .iter()
            .filter_map(|n| self.senders.get(n).map(|s| s.first))
            .collect();
        out.sort_unstable();
        out
    }

    /// The live connection to a sibling ended and a new one stands (sections 7.2, 10.3
    /// and 11.3).
    pub(crate) fn reconnect(&mut self, sibling: &Key) -> Result<Sent, Error> {
        let in_flight: BTreeSet<(Id, i64)> = match self.sib.get_mut(sibling) {
            Some(s) => {
                s.offered.clear();
                s.pending.clear();
                s.accepted.clear();
                s.declined.clear();
                // A FORWARD without an outcome when its connection ends has not been
                // delivered (section 20.3).
                s.fgone.clear();
                s.sent.keys().copied().collect()
            }
            None => BTreeSet::new(),
        };
        for ((s, _), kept) in &mut self.kept {
            if s == sibling && kept.flight.is_some_and(|f| in_flight.contains(&f)) {
                kept.want = true;
            }
        }
        let mut out = Vec::new();
        if self.requests.contains_key(sibling) {
            out.push(self.resync(sibling)?);
        }
        out.extend(self.send_due()?);
        Ok(out)
    }

    /// A live connection to a sibling has opened: what [`Device::reconnect`] sends, and
    /// the kept manifests of the other devices of the set that the sibling lacks
    /// (section 13.2).
    pub(crate) fn connected(&mut self, sibling: &Key) -> Result<Sent, Error> {
        let sent = self.reconnect(sibling)?;
        self.pass_on();
        Ok(sent)
    }

    /// The device restored its data from a backup (sections 12.1 and 23.1).
    #[cfg(feature = "conformance")]
    pub(crate) fn restore(
        &mut self,
        highest: i64,
        records: Vec<RecordInput>,
        acted: &BTreeMap<Key, Vec<String>>,
        senders: Vec<KnownInput>,
        refused: &[Key],
    ) -> Result<Sent, Error> {
        self.highest = highest;
        self.records.clear();
        self.ids.clear();
        self.kept.clear();
        self.requests.clear();
        self.asked = None;
        self.restored = true;
        self.book = DeviceSetReceiver {
            refused: refused.iter().chain(&self.gone).copied().collect(),
            ..DeviceSetReceiver::default()
        };
        self.senders.clear();
        self.layers.clear();
        self.early.clear();
        self.app_acks.clear();
        self.later.clear();
        for other in self.others.clone() {
            self.new_sender(other);
        }
        for s in self.sib.values_mut() {
            s.forget_forwards();
        }
        for sender in senders {
            self.know(sender)?;
        }
        for layer in self.layers.values_mut() {
            layer.restored = true;
            layer.unstamped = layer
                .full
                .state
                .fields
                .iter()
                .filter(|(_, f)| f.stamp == 0)
                .map(|(n, f)| (n.clone(), f.clone()))
                .collect();
        }
        for (key, s) in &mut self.sib {
            s.acted = acted
                .get(key)
                .into_iter()
                .flatten()
                .map(|id| (uuid_key(id).unwrap_or_default(), Acted::Acknowledged))
                .collect();
            s.offered.clear();
            s.pending.clear();
            s.sent.clear();
            s.accepted.clear();
            s.declined.clear();
            s.acks.clear();
            s.answering.clear();
            s.left.clear();
        }
        for mut record in records {
            record.held.restored = true;
            record.held.unstamped = record
                .held
                .full
                .state
                .fields
                .iter()
                .filter(|(_, f)| f.stamp == 0)
                .map(|(n, f)| (n.clone(), f.clone()))
                .collect();
            self.hold(record);
        }
        if !self.siblings.is_empty() {
            self.unknown_age();
        }
        let mut out = Vec::new();
        let siblings: Vec<Key> = self.siblings.iter().copied().collect();
        for sibling in siblings {
            out.extend(self.ask(&sibling)?);
        }
        out.extend(self.send_due()?);
        Ok(out)
    }

    /// The field states never stamped that the device held when it restored, and still
    /// holds unchanged, get the stamp -1 (sections 4.6 and 12.1).
    #[cfg(feature = "conformance")]
    fn unknown_age(&mut self) {
        for r in self.refs() {
            let Some(held) = self.held_mut(r) else {
                continue;
            };
            let unstamped = std::mem::take(&mut held.unstamped);
            let mut fields = held.full.state.fields.clone();
            for (name, f) in unstamped {
                if fields.get(&name) == Some(&f)
                    && let Some(field) = fields.get_mut(&name)
                {
                    field.stamp = -1;
                }
            }
            if fields != held.full.state.fields {
                held.full.state.fields = fields;
                let parts = held.full.parts();
                self.due_for(r, &parts, None);
            }
        }
    }

    /// `n` days pass in which nothing reaches the device (sections 10.1, 10.3 and 11.3).
    pub(crate) fn days(&mut self, n: i64) -> Result<Sent, Error> {
        self.day = self.day.saturating_add(n);
        let day = self.day;
        for s in self.sib.values_mut() {
            s.sent
                .retain(|_, (_, went, _)| day.saturating_sub(*went) <= KEEP_DAYS);
            s.forwards
                .retain(|_, f| day.saturating_sub(f.day) <= KEEP_DAYS);
        }
        let mut out = Vec::new();
        let relayed: Vec<Key> = self.relay.intersection(&self.siblings).copied().collect();
        for sibling in relayed {
            // Through the relay, once the holding time has passed: the request, and each
            // CHANGE and each FORWARD without an outcome or a settling error.
            if self
                .requests
                .get(&sibling)
                .is_some_and(|(_, went)| day.saturating_sub(*went) >= HOLDING_DAYS)
            {
                out.push(self.resync(&sibling)?);
            }
            let due: BTreeSet<(Id, i64)> = match self.sib.get_mut(&sibling) {
                Some(s) => {
                    let gone: Vec<Hash> = s
                        .forwards
                        .values()
                        .filter(|f| day.saturating_sub(f.day) >= HOLDING_DAYS)
                        .map(|f| f.hash)
                        .collect();
                    for h in gone {
                        s.fgone.remove(&h);
                    }
                    s.sent
                        .iter()
                        .filter(|(_, (_, went, _))| day.saturating_sub(*went) >= HOLDING_DAYS)
                        .map(|(name, _)| *name)
                        .collect()
                }
                None => BTreeSet::new(),
            };
            for ((s, _), kept) in &mut self.kept {
                if *s == sibling && kept.flight.is_some_and(|f| due.contains(&f)) {
                    kept.want = true;
                }
            }
        }
        out.extend(self.send_due()?);
        Ok(out)
    }

    /// The node's clock is at the day `today`, counted from 1970-01-01: the whole days
    /// since its last step pass for the device (sections 10.1, 10.3 and 11.3). Its first
    /// step, and a clock that went back, pass none.
    pub(crate) fn pass_days_to(&mut self, today: Day) -> Result<Sent, Error> {
        let Some(last) = self.clock_day else {
            self.clock_day = Some(today);
            return Ok(Vec::new());
        };
        let n = today.saturating_sub(last);
        if n <= 0 {
            return Ok(Vec::new());
        }
        self.clock_day = Some(today);
        self.days(n)
    }

    /// Another app reports `STALE` with the receiver's version `receiver_version` for
    /// the record `id` of the set (section 5.3): the device counts it as a stamp it has
    /// seen, and when it is above the highest version the device knows of the record,
    /// takes a new state stamp for it at once, which goes to its siblings in a `CHANGE`;
    /// the next message to the other app carries it. Where it can take no stamp or may
    /// not send the record, it keeps the version to pass.
    pub(crate) fn stale_of(&mut self, id: &str, receiver_version: i64) -> Result<Sent, Error> {
        let Some(key) = uuid_key(id) else {
            return Ok(Vec::new());
        };
        let r = self.draw();
        let Some(held) = self.records.get(&key) else {
            return Ok(Vec::new());
        };
        let may_send = !held.incomplete && !self.held_back(held);
        let after = sync::stale(
            sync::Stale {
                receiver_version,
                state_stamp: held.full.state.state_stamp,
                sibling_stamp: held.sibling_stamp,
                to_pass: held.to_pass,
                counted: false,
                // The new state stamp is taken at once, as axt-dart does (axtrs-29).
                sibling: false,
                may_send,
            },
            self.now_ms,
            self.highest,
            r,
        );
        self.highest = after.highest;
        let Some(held) = self.records.get_mut(&key) else {
            return Ok(Vec::new());
        };
        held.to_pass = after.to_pass;
        let Some(stamp) = after.resend else {
            return Ok(Vec::new());
        };
        held.full.state.state_stamp = Some(stamp);
        let parts = held.full.parts();
        self.due_for(Ref::Record(key), &parts, None);
        self.send_due()
    }

    /// The acknowledgements the device owes, in `ACK` messages of up to 4,096 entries
    /// of which none holds an id and version twice (section 9.1).
    pub(crate) fn flush_acks(&mut self) -> Result<Sent, Error> {
        let mut out = Vec::new();
        let siblings: Vec<Key> = self.sib.keys().copied().collect();
        for sibling in siblings {
            let Some(s) = self.sib.get_mut(&sibling) else {
                continue;
            };
            let entries = std::mem::take(&mut s.acks);
            for state in s.acted.values_mut() {
                if *state == Acted::Answered {
                    *state = Acted::Acknowledged;
                }
            }
            for batch in batches(entries) {
                out.push(self.ack_message(&sibling, &batch)?);
            }
        }
        // What it owes the other apps whose record messages it answered (17.2).
        let apps = std::mem::take(&mut self.app_acks);
        for (app, entries) in apps {
            for batch in batches(entries) {
                out.push(self.ack_message(&app, &batch)?);
            }
        }
        // Once its acknowledgement of a forwarded removal has gone, what NOT_ACCEPTED of
        // that sibling had settled for the removed key goes again (section 20.2).
        let later = std::mem::take(&mut self.after_acks);
        for (sibling, key) in &later {
            if self.siblings.contains(sibling) {
                self.refused_again(sibling, key);
            }
        }
        if !later.is_empty() {
            out.extend(self.send_due()?);
        }
        Ok(out)
    }

    fn ack_message(&self, to: &Key, entries: &[AckEntry]) -> Result<Vec<u8>, Error> {
        let records: Vec<_> = entries
            .iter()
            .map(|e| {
                json!({
                    "id": e.id,
                    "version": e.version,
                    "outcome": e.outcome,
                    "receiver_version": e.receiver_version,
                    "kept_fields": e.kept_fields,
                })
            })
            .collect();
        message(
            &self.seed,
            Kind::Ack,
            None,
            body_json("axt.Ack", &json!({"to": hex(to), "records": records}))?,
        )
    }

    // --- a file of the device's own set (section 13.4) ---

    /// A record message of a file whose sender is the device's own set, with the writer
    /// schema of the file: whether the device takes the record, and what it sends.
    pub(crate) fn file_record(
        &mut self,
        m: &[u8],
        schema_text: &str,
    ) -> Result<(bool, Sent), Error> {
        let Ok(envelope) = envelope::decode_message(m) else {
            return Ok((false, Vec::new()));
        };
        let Some(record) = envelope.record.filter(|_| envelope.kind == Kind::Data) else {
            return Ok((false, Vec::new()));
        };
        let Some(key) = uuid_key(&record.id) else {
            return Ok((false, Vec::new()));
        };
        if record.version < 1 || self.records.contains_key(&key) {
            return Ok((false, Vec::new()));
        }
        let Ok(writer) = Schema::parse(schema_text) else {
            return Ok((false, Vec::new()));
        };
        let print = writer.fingerprint().0;
        let marked =
            crate::avro::split_single_object(&envelope.body).is_some_and(|(p, _)| p == print);
        if !marked {
            return Ok((false, Vec::new()));
        }
        let Ok(values) = parts::record_values(&writer, &envelope.body) else {
            return Ok((false, Vec::new()));
        };
        // Of unknown age; a list merged per element as its parts (section 25.6).
        let fields = parts::record_parts(&writer, &values)
            .into_iter()
            .map(|(name, value)| {
                (
                    name,
                    FieldState {
                        value: Some(value),
                        schema: print,
                        stamp: -1,
                        device: envelope.sender,
                    },
                )
            })
            .collect();
        let other = Full {
            state: State {
                fields,
                removal: None,
                state_stamp: Some(record.version),
            },
            keep: None,
        };
        let r = self.draw();
        let done = device_merge(None, &other, (self.now_ms, self.highest, r), (None, None));
        self.records.insert(
            key,
            Held {
                type_name: writer.record_name().unwrap_or_default(),
                full: done.full,
                sibling_stamp: done.sibling_stamp,
                ..Held::default()
            },
        );
        self.ids.insert(key, record.id);
        self.highest = done.highest;
        self.schemas
            .entry(print)
            .or_insert_with(|| schema_text.to_owned());
        Ok((true, self.send_due()?))
    }

    // --- receiving ---

    /// A message that reaches the device in the connection or from the mailbox of
    /// `connection`, or of its sender: the outcome of a `CHANGE` or a `FORWARD`
    /// processed to one, and the messages it sends, without the acknowledgements.
    pub(crate) fn receive(&mut self, m: &[u8], connection: Option<Key>) -> Result<Receipt, Error> {
        match self.receive_inner(m, connection) {
            Ok(receipt) => Ok(receipt),
            Err(Fault::Fail(e)) => Err(e),
            Err(Fault::Reject(e)) => {
                let mut sent = Vec::new();
                if e.report {
                    sent.push(self.report(&e, m)?);
                }
                // After NOT_ACCEPTED for a message of a removed key, the device's own
                // removal is due for that sibling and goes to it (section 19.2).
                if e.detail.starts_with("a removed key") {
                    sent.extend(self.send_due()?);
                }
                Ok(Receipt {
                    outcome: None,
                    sent,
                })
            }
        }
    }

    /// The `ERROR` with `code`, `detail` and `field` that reports the app's rejection of
    /// what `m` brought.
    pub(crate) fn report_rejection(
        &self,
        code: ErrorCode,
        detail: &str,
        field: Option<String>,
        m: &[u8],
    ) -> Result<Vec<u8>, Error> {
        let reject = Reject {
            field,
            ..Reject::new(code, detail)
        };
        self.report(&reject, m)
    }

    /// The `ERROR` that reports `e` about `m`.
    fn report(&self, e: &Reject, m: &[u8]) -> Result<Vec<u8>, Error> {
        let envelope = envelope::decode_message(m)?;
        let record = envelope
            .record
            .filter(|r| r.id.len() <= PROTOCOL_ERROR_RECORD_ID)
            .map(|r| json!({"id": r.id, "version": r.version}));
        let datum = json!({
            "to": hex(&envelope.sender),
            "code": e.code.as_str(),
            "message_hash": hex(&sha(m)),
            "record": record,
            "fingerprint": e.fingerprint.map(|f| hex(&f)),
            "field": e.field,
            "detail": e.detail,
        });
        message(
            &self.seed,
            Kind::Error,
            None,
            body_json("axt.Error", &datum)?,
        )
    }

    fn receive_inner(&mut self, m: &[u8], connection: Option<Key>) -> Result<Receipt, Fault> {
        let nothing = || Receipt {
            outcome: None,
            sent: Vec::new(),
        };
        // Step 1 of sections 8.3 and 11.1: the message and its envelope; a message that
        // fails here is dropped without a report.
        let Ok(envelope) = envelope::decode_message(m) else {
            return Ok(nothing());
        };
        let sender = envelope.sender;
        if !verify_live_message(m, &sender) {
            return Ok(nothing());
        }
        let kind = envelope.kind;
        if kind == Kind::Manifest {
            // Of a sibling, from itself or passed on by another; of any other key it is
            // ignored here.
            self.sibling_manifest(sender, m, &envelope.body, connection.unwrap_or(sender));
            return Ok(nothing());
        }
        let of_other = self.book.state_of(&sender);
        let needs_record = matches!(
            kind,
            Kind::Change
                | Kind::Resync
                | Kind::Forward
                | Kind::Data
                | Kind::Delete
                | Kind::Withdraw
                | Kind::Proposal
                | Kind::ProposalReply
        );
        if envelope.record.is_some() != needs_record {
            // Only a key the device exchanges with gets the report.
            let report = self.siblings.contains(&sender) || of_other == KeyState::Current;
            let r = Reject::new(ErrorCode::InvalidMessage, "record present or missing");
            return Err(Fault::Reject(if report { r } else { r.silent() }));
        }
        // Step 2: the sender, by the table of section 7.1.
        if sender == self.key || self.removed.contains(&sender) {
            return Ok(nothing());
        }
        if matches!(of_other, KeyState::Removed | KeyState::Refused) {
            return Ok(nothing());
        }
        if !self.siblings.contains(&sender) {
            if of_other == KeyState::Current {
                return Err(reject(
                    ErrorCode::InvalidMessage,
                    "a message of another sender",
                ));
            }
            return Ok(nothing());
        }
        let record = envelope.record.clone();
        match (kind, record) {
            (Kind::Withdraw, Some(rec)) => {
                // Step 1 of spec/shares.md, section 4.1: the body and the addressee.
                let body = read_body(Kind::Withdraw, &envelope.body).ok_or_else(|| {
                    reject(ErrorCode::InvalidMessage, "the body is no axt.Withdraw")
                })?;
                if wire::key(&body, "to") != Some(self.key) {
                    return Ok(nothing());
                }
                self.record_message(&sender, kind, &rec, &envelope.body)
            }
            (Kind::Data | Kind::Delete, Some(rec)) => {
                self.record_message(&sender, kind, &rec, &envelope.body)
            }
            (Kind::Proposal | Kind::ProposalReply, Some(rec)) => {
                self.proposal_of_sibling(kind, &rec, &envelope.body)
            }
            (
                Kind::Offer
                | Kind::Accept
                | Kind::Decline
                | Kind::Ack
                | Kind::Error
                | Kind::Change
                | Kind::Resync
                | Kind::Forward,
                rec,
            ) => {
                // Step 3: the body, and the addressee (spec/protocol.md, section 9.1).
                let body = read_body(kind, &envelope.body).ok_or_else(|| {
                    reject(ErrorCode::InvalidMessage, "the body is not its kind's")
                })?;
                if wire::key(&body, "to") != Some(self.key) {
                    return Ok(nothing());
                }
                match (kind, rec) {
                    (Kind::Change, Some(rec)) => self.on_change(&sender, &rec, &body),
                    (Kind::Forward, Some(rec)) => self.on_forward(&sender, &rec, &body),
                    (Kind::Resync, Some(rec)) => Ok(Receipt {
                        outcome: None,
                        sent: self.on_request(&sender, &rec)?,
                    }),
                    (Kind::Ack, _) => Ok(Receipt {
                        outcome: None,
                        sent: self.on_ack(&sender, &body)?,
                    }),
                    (Kind::Error, _) => Ok(Receipt {
                        outcome: None,
                        sent: self.on_error(&sender, &body)?,
                    }),
                    (Kind::Offer, _) => Ok(Receipt {
                        outcome: None,
                        sent: self.on_offer(&sender, &body)?,
                    }),
                    (Kind::Accept | Kind::Decline, _) => Ok(Receipt {
                        outcome: None,
                        sent: self.on_answer(&sender, kind, &body)?,
                    }),
                    _ => Ok(nothing()),
                }
            }
            _ => Ok(nothing()),
        }
    }

    /// A `DATA`, a `DELETE` or a `WITHDRAW` of a sibling: no accepted offer between
    /// siblings is one for a record message, so it fails step 5 of `spec/protocol.md`,
    /// section 6.2, if the steps before it pass (section 7.2).
    fn record_message(
        &self,
        sender: &Key,
        kind: Kind,
        rec: &envelope::RecordRef,
        body: &[u8],
    ) -> Result<Receipt, Fault> {
        if uuid_key(&rec.id).is_none() {
            return Err(reject(ErrorCode::RecordIdInvalid, "the id is no UUID"));
        }
        if rec.version < 1 {
            return Err(reject(ErrorCode::VersionInvalid, "a version below 1"));
        }
        if kind == Kind::Data {
            let print: Option<SchemaPrint> = body.get(2..10).and_then(|p| p.try_into().ok());
            let offered = crate::avro::split_single_object(body).is_some_and(|(p, _)| {
                self.sib
                    .get(sender)
                    .is_some_and(|s| s.offered.contains_key(&p))
            });
            if !offered {
                return Err(Fault::Reject(
                    Reject::new(ErrorCode::SchemaUnknown, "no offer of the schema")
                        .with_fingerprint(print),
                ));
            }
        }
        Err(reject(
            ErrorCode::NotAccepted,
            "siblings send each other no record messages",
        ))
    }

    /// Steps 4 to 13 of section 8.3, and for a message with a key in `origin`, which
    /// carries the owner's layer of a received record, with the differences of section
    /// 21.4.
    fn on_change(
        &mut self,
        sender: &Key,
        rec: &envelope::RecordRef,
        d: &Value,
    ) -> Result<Receipt, Fault> {
        let key = uuid_key(&rec.id)
            .ok_or_else(|| reject(ErrorCode::RecordIdInvalid, "the id is no UUID"))?;
        if rec.version < 1 {
            return Err(reject(ErrorCode::VersionInvalid, "a version below 1"));
        }
        let other = change_problem(d, rec.version)
            .map_err(|why| reject(ErrorCode::InvalidMessage, &why))?;
        let type_name = wire::text(d, "type").unwrap_or_default().to_owned();
        let whole = wire::boolean(d, "whole").unwrap_or(false);
        let origin = wire::key(d, "origin");
        let of = origin.and_then(|o| self.sender_of(&o));
        if let Some(origin) = origin {
            // Step 10 comes before the steps 7 and 8 for a message with a key in origin:
            // the sender is resolved first (section 21.4).
            if origin == self.key
                || self.siblings.contains(&origin)
                || self.removed.contains(&origin)
            {
                return Err(reject(
                    ErrorCode::InvalidMessage,
                    "origin is a key of the device's own set",
                ));
            }
            if of.is_none() {
                return Err(reject(
                    ErrorCode::RecordUnknown,
                    "the sender of the record is not known",
                ));
            }
        }
        let r = match (origin, of) {
            (Some(_), Some(serial)) => Ref::Layer(serial, key),
            _ => Ref::Record(key),
        };
        // Step 7: every schema the field states name, in the order of the message.
        let mut texts: BTreeMap<SchemaPrint, String> = BTreeMap::new();
        let named: Vec<SchemaPrint> = wire::list(d, "fields")
            .iter()
            .filter_map(|e| wire::fixed::<8>(e, "schema"))
            .collect();
        for print in named {
            let text = match of {
                None => self.schema(&print),
                Some(serial) => self
                    .senders
                    .get(&serial)
                    .and_then(|s| s.schemas.get(&print).cloned())
                    .or_else(|| {
                        self.sib
                            .get(sender)
                            .and_then(|s| s.offered.get(&print).cloned())
                    }),
            };
            let Some(text) = text else {
                return Err(Fault::Reject(
                    Reject::new(
                        ErrorCode::SchemaUnknown,
                        "a schema the device does not hold",
                    )
                    .with_fingerprint(Some(print)),
                ));
            };
            texts.insert(print, text);
        }
        let schemas: BTreeMap<SchemaPrint, Schema> = texts
            .iter()
            .filter_map(|(p, t)| Some((*p, Schema::parse(t).ok()?)))
            .collect();
        // Step 8: each name is a field state of a schema of the type.
        let extension_lists: BTreeSet<String> = self
            .schemas
            .values()
            .chain(texts.values())
            .filter_map(|t| Schema::parse(t).ok())
            .filter(|s| s.record_name().as_deref() == Some(type_name.as_str()))
            .flat_map(|s| {
                element_lists_of(&s)
                    .into_iter()
                    .filter(|(_, k)| *k == crate::records::ElementKey::Name)
                    .map(|(n, _)| n)
                    .collect::<Vec<_>>()
            })
            .collect();
        let mut kinds = Vec::new();
        for (name, f) in &other.full.state.fields {
            let schema = schemas
                .get(&f.schema)
                .ok_or_else(|| reject(ErrorCode::InvalidMessage, "a schema that does not parse"))?;
            let within = parts::is_within(name);
            if within && !extension_lists.contains(parts::part_of(name).0) {
                return Err(reject(
                    ErrorCode::InvalidMessage,
                    &format!("{name}: not a part within an extension of {type_name}"),
                ));
            }
            let kind = parts::part_kind(schema, name);
            let typed = within || schema.record_name().as_deref() == Some(type_name.as_str());
            let Some(kind) = kind.filter(|_| typed) else {
                return Err(reject(
                    ErrorCode::InvalidMessage,
                    &format!("{name}: not a field of a schema of {type_name}"),
                ));
            };
            kinds.push((name.clone(), f.value.clone(), kind));
        }
        // Step 9: the type a record keeps for its whole life.
        let held = self.held(r);
        let mut names: BTreeSet<String> = held.map(|h| h.type_name.clone()).into_iter().collect();
        if let Some(serial) = of
            && let Some(t) = self
                .senders
                .get(&serial)
                .and_then(|s| s.records.get(&key))
                .and_then(|rec| rec.type_name.clone())
        {
            names.insert(t);
        }
        names.remove(&type_name);
        if let Some(before) = names.first() {
            return Err(reject(
                ErrorCode::TypeChanged,
                &format!("{before} before, {type_name} now"),
            ));
        }
        if origin.is_none() {
            let holds = held
                .is_some_and(|h| !h.full.state.fields.is_empty() || h.full.state.removal.is_none());
            if !(whole || holds) {
                return Err(reject(
                    ErrorCode::RecordUnknown,
                    "not whole, for a record the device does not hold",
                ));
            }
        }
        // Steps 11 and 12: the values.
        let mut decoded = Vec::new();
        for (name, value, kind) in &kinds {
            let Some(bytes) = value else {
                continue; // the owner discarded a change of the field (section 21.1)
            };
            if let Some(v) = parts::decode_part(kind, name, bytes)? {
                decoded.push((name, v, kind));
            }
        }
        for (name, value, kind) in decoded {
            parts::check_part(kind, name, &value)?;
        }
        // Step 13: the merge and its outcome (section 8.4).
        let held = self.held(r).cloned();
        let own = held.as_ref().map(|h| &h.full);
        let before = parts_of(held.as_ref());
        let took = own.is_none_or(|o| takes(o, &other.full));
        let r0 = if took { self.draw() } else { 0 };
        let done = device_merge(
            own,
            &other.full,
            (self.now_ms, self.highest, r0),
            (
                held.as_ref().and_then(|h| h.sibling_stamp),
                held.as_ref().and_then(|h| h.to_pass),
            ),
        );
        let incomplete = held.as_ref().is_some_and(|h| h.incomplete);
        match r {
            Ref::Record(id) => {
                let h = self.records.entry(id).or_insert_with(|| Held {
                    type_name: type_name.clone(),
                    ..Held::default()
                });
                h.full = done.full.clone();
                h.sibling_stamp = done.sibling_stamp;
                h.to_pass = done.to_pass;
                self.ids.entry(id).or_insert_with(|| rec.id.clone());
                self.keep_schemas(&done.full.state);
            }
            Ref::Layer(serial, id) => {
                let h = self.layers.entry((serial, id)).or_insert_with(|| Held {
                    type_name: type_name.clone(),
                    ..Held::default()
                });
                h.full = done.full.clone();
                if let Some(s) = self.senders.get_mut(&serial) {
                    s.ids.entry(id).or_insert_with(|| rec.id.clone());
                    // The texts of a layer's schemas stay among those of the sender.
                    for f in done.full.state.fields.values() {
                        if let Some(text) = texts.get(&f.schema) {
                            s.schemas.entry(f.schema).or_insert_with(|| text.clone());
                        }
                    }
                }
            }
        }
        self.highest = done.highest;
        let mine = done.full.parts();
        let theirs = other.full.parts();
        let outcome = if took {
            "APPLIED"
        } else if theirs.is_subset(&mine) {
            "DUPLICATE"
        } else {
            "STALE"
        };
        // The record is known to the sibling, and every part of the message that the
        // device holds is delivered to it (section 10.1, event 2).
        let kept = self.kept.entry((*sender, r)).or_default();
        kept.known = true;
        kept.delivered = kept
            .delivered
            .union(&theirs)
            .filter(|p| mine.contains(*p))
            .cloned()
            .collect();
        // Every part of its state for which the message carried another, earlier one is
        // due for that sibling again (sections 8.4 and 10.3).
        let changed_names: BTreeSet<&String> = theirs
            .difference(&mine)
            .filter_map(|p| match p {
                Part::Field(n, _) => Some(n),
                _ => None,
            })
            .collect();
        let again: BTreeSet<Part> = mine
            .iter()
            .filter(|p| match p {
                Part::Removal(r) => other.full.state.removal.is_some_and(|o| o != *r),
                Part::Keep(k) => other.full.keep.is_some_and(|o| o != *k),
                Part::Field(n, _) => changed_names.contains(n),
            })
            .cloned()
            .collect();
        if !again.is_empty() {
            kept.delivered = kept.delivered.difference(&again).cloned().collect();
            kept.want = true;
        }
        if whole && incomplete {
            // A whole CHANGE completes the record (section 8.4).
            if let Some(h) = self.held_mut(r) {
                h.incomplete = false;
            }
            let siblings: Vec<Key> = self.siblings.iter().copied().collect();
            for sibling in siblings {
                let waiting = self.kept.entry((sibling, r)).or_default();
                if waiting.barred {
                    waiting.barred = false;
                    waiting.want = true;
                }
            }
        }
        if took && let Ref::Layer(serial, id) = r {
            self.layer_moved((serial, id));
            self.later_ack((serial, id));
        }
        let receiver_version = done.full.state.state_stamp.unwrap_or(rec.version);
        if let Some(s) = self.sibling(sender) {
            s.acks.push(AckEntry {
                id: rec.id.clone(),
                version: rec.version,
                outcome: outcome.to_owned(),
                receiver_version,
                kept_fields: Vec::new(),
            });
        }
        let due: BTreeSet<Part> = mine.difference(&before).cloned().collect();
        self.due_for(r, &due, Some(sender));
        Ok(Receipt {
            outcome: Some(outcome),
            sent: self.send_due()?,
        })
    }

    /// The acknowledgement of its own request, and the outcomes of a sibling for the
    /// messages the device sent it and still keeps (sections 9.2, 11.3 and 18.4).
    fn on_ack(&mut self, sender: &Key, d: &Value) -> Result<Sent, Fault> {
        let entries = ack_entries(d).map_err(|why| reject(ErrorCode::InvalidMessage, &why))?;
        for (key, version, outcome, receiver_version) in entries {
            let request = self.requests.get(sender).and_then(|(id, _)| uuid_key(id));
            if request == Some(key) && version == 1 && outcome != "STALE" {
                // Its request is closed: it sends that sibling what is due for it.
                self.requests.remove(sender);
                self.answered = true;
                for ((s, _), kept) in &mut self.kept {
                    if s == sender {
                        kept.want = true;
                    }
                }
                continue;
            }
            if version == 1
                && self
                    .sib
                    .get(sender)
                    .is_some_and(|s| s.forwards.contains_key(&key))
            {
                self.forward_outcome(sender, key);
                continue;
            }
            let Some((marks, _, r)) = self
                .sibling(sender)
                .and_then(|s| s.sent.remove(&(key, version)))
            else {
                continue; // no CHANGE to that sibling that it still keeps
            };
            let parts = parts_of(self.held(r));
            let kept = self.kept.entry((*sender, r)).or_default();
            kept.known = true;
            kept.unknowns = 0;
            // Only what the state still holds exactly.
            kept.delivered.extend(parts.intersection(&marks).cloned());
            self.highest = self.highest.max(receiver_version);
            if let Ref::Record(id) = r
                && let Some(h) = self.records.get_mut(&id)
            {
                h.sibling_stamp = Some(h.sibling_stamp.unwrap_or(0).max(receiver_version));
            }
        }
        Ok(self.send_due()?)
    }

    /// An `ERROR` of a sibling about a message the device sent it (sections 9.3, 11.3
    /// and 18.4).
    fn on_error(&mut self, sender: &Key, d: &Value) -> Result<Sent, Fault> {
        let code = wire::text(d, "code").unwrap_or_default().to_owned();
        let fingerprint: Option<SchemaPrint> = wire::fixed::<8>(d, "fingerprint");
        let rec = wire::field(d, "record");
        let key = rec.and_then(|r| wire::text(r, "id")).and_then(uuid_key);
        let version = rec.and_then(|r| wire::long(r, "version"));
        let request = self.requests.get(sender).and_then(|(id, _)| uuid_key(id));
        if key.is_some() && key == request && version == Some(1) {
            // About its request, which stays open; after FORMAT_UNSUPPORTED it goes
            // again at once.
            if code == "FORMAT_UNSUPPORTED" {
                return Ok(vec![self.resync(sender)?]);
            }
            return Ok(Vec::new());
        }
        let (Some(key), Some(version)) = (key, version) else {
            return Ok(Vec::new());
        };
        if version == 1
            && self
                .sib
                .get(sender)
                .is_some_and(|s| s.forwards.contains_key(&key))
        {
            self.forward_error(sender, key, &code, fingerprint);
            return Ok(self.send_due()?);
        }
        let Some(r) = self
            .sib
            .get(sender)
            .and_then(|s| s.sent.get(&(key, version)).map(|x| x.2))
        else {
            return Ok(Vec::new()); // logged, and changes nothing
        };
        let incomplete = self.held(r).is_some_and(|h| h.incomplete);
        let stamp = self.held(r).and_then(|h| h.full.state.state_stamp);
        match code.as_str() {
            "SCHEMA_UNKNOWN" => {
                // The schema is offered again; the message goes again once it is
                // accepted, or at once if the error names no fingerprint.
                if let (Some(print), Some(s)) = (fingerprint, self.sib.get_mut(sender)) {
                    s.accepted.remove(&print);
                    s.pending.retain(|_, (p, _)| *p != print);
                }
                self.kept.entry((*sender, r)).or_default().want = true;
            }
            "RECORD_UNKNOWN" => {
                if let Ref::Layer(serial, _) = r {
                    // For an owner's layer (section 21.5): every kept message of the
                    // record's sender is forwarded again, and the layer waits.
                    let kept = self.kept.entry((*sender, r)).or_default();
                    kept.known = false;
                    kept.delivered.clear();
                    kept.want = true;
                    kept.waiting = true;
                    kept.unknowns = kept.unknowns.saturating_add(1);
                    let hashes: Vec<Hash> = self
                        .senders
                        .get(&serial)
                        .map(|s| s.kept().iter().map(|(m, _)| sha(m)).collect())
                        .unwrap_or_default();
                    for h in hashes {
                        self.undeliver(sender, &h);
                    }
                } else {
                    let kept = self.kept.entry((*sender, r)).or_default();
                    kept.known = false;
                    kept.delivered.clear();
                    kept.want = true;
                    kept.barred = incomplete;
                }
            }
            "FORMAT_UNSUPPORTED" => {
                self.kept.entry((*sender, r)).or_default().want = true;
            }
            _ => {
                // Settled: not again as it is, and not before the state stamp changed.
                if let Some(s) = self.sibling(sender) {
                    s.sent.remove(&(key, version));
                }
                let kept = self.kept.entry((*sender, r)).or_default();
                kept.settled = stamp;
                kept.flight = None;
            }
        }
        Ok(self.send_due()?)
    }

    /// Steps 4 to 7 of section 11.1: a `RESYNC` of a sibling.
    fn on_request(&mut self, sender: &Key, rec: &envelope::RecordRef) -> Result<Sent, Fault> {
        let request = uuid_key(&rec.id)
            .ok_or_else(|| reject(ErrorCode::RecordIdInvalid, "the id is no UUID"))?;
        if rec.version < 1 {
            return Err(reject(ErrorCode::VersionInvalid, "a version below 1"));
        }
        if rec.version != 1 {
            return Err(reject(
                ErrorCode::InvalidMessage,
                "the version of a request is 1",
            ));
        }
        let refs = self.refs();
        let Some(s) = self.sibling(sender) else {
            return Ok(Vec::new());
        };
        if let Some(state) = s.acted.get(&request) {
            // A request it has acted on is not acted on again; once its acknowledgement
            // is sent, a repeat is acknowledged with DUPLICATE (section 11.2).
            if *state == Acted::Acknowledged {
                s.acks.push(AckEntry::of_one(&rec.id, "DUPLICATE"));
            }
            return Ok(Vec::new());
        }
        // It forgets what it kept for that sibling and sends every record whole, each
        // under a new state stamp; then the acknowledgement.
        s.acted.insert(request, Acted::Answering);
        s.answering.insert(request, rec.id.clone());
        s.sent.clear();
        s.left = refs.iter().copied().collect();
        // What it kept about the messages of other apps is forgotten as well, and its
        // answer begins with a new forward of every kept message (section 20.4).
        s.forget_forwards();
        s.fanswer = true;
        for r in refs {
            let kept = self.kept.entry((*sender, r)).or_default();
            kept.known = false;
            kept.delivered.clear();
            kept.want = true;
            kept.fresh = true;
            kept.flight = None;
            kept.settled = None;
            kept.waiting = false;
            kept.unknowns = 0;
        }
        Ok(self.send_due()?)
    }

    /// An offer of a sibling: valid by `spec/protocol.md`, section 4.2, or rejected;
    /// every type of a valid one is accepted (section 7.2).
    fn on_offer(&mut self, sender: &Key, d: &Value) -> Result<Sent, Fault> {
        let offer_id = wire::text(d, "offer_id").unwrap_or_default().to_owned();
        let types = wire::list(d, "types");
        if uuid_key(&offer_id).is_none() || types.is_empty() || types.len() > PROTOCOL_OFFER_TYPES {
            return Err(reject(
                ErrorCode::OfferInvalid,
                "the id of the offer, or the number of its types",
            ));
        }
        let mut names = Vec::new();
        let mut declined = Vec::new();
        let mut texts: BTreeMap<SchemaPrint, (String, Value)> = BTreeMap::new();
        for t in types {
            if wire::long(t, "count").is_none_or(|c| c < 0) {
                return Err(reject(ErrorCode::OfferInvalid, "a count below 0"));
            }
            let description = t.field("description").cloned().unwrap_or(Value::Null);
            let Some(name) = object_name(&description) else {
                return Err(reject(
                    ErrorCode::OfferInvalid,
                    "a description whose root is not an object",
                ));
            };
            match TypeDescription::from_datum(description.clone()) {
                Err(_) => declined.push(name),
                Ok(described) => {
                    names.push(name);
                    texts.insert(
                        described.fingerprint().0,
                        (described.schema_text().to_owned(), description),
                    );
                }
            }
        }
        let all: BTreeSet<&String> = names.iter().chain(&declined).collect();
        if all.len() != names.len().saturating_add(declined.len()) || texts.len() != names.len() {
            return Err(reject(
                ErrorCode::OfferInvalid,
                "a full name or a fingerprint twice",
            ));
        }
        for (print, (text, description)) in texts {
            self.descriptions.entry(text.clone()).or_insert(description);
            let kept = self.schema(&print).unwrap_or(text);
            if let Some(s) = self.sibling(sender) {
                s.offered.insert(print, kept);
            }
        }
        let mut out = Vec::new();
        if !names.is_empty() {
            let datum = json!({"to": hex(sender), "offer_id": offer_id, "types": names});
            out.push(message(
                &self.seed,
                Kind::Accept,
                None,
                body_json("axt.Accept", &datum)?,
            )?);
        }
        if !declined.is_empty() {
            declined.sort();
            let reasons: Vec<_> = declined
                .iter()
                .map(|n| json!({"type": n, "reason": "DESCRIPTION_INVALID"}))
                .collect();
            let datum = json!({"to": hex(sender), "offer_id": offer_id, "types": reasons});
            out.push(message(
                &self.seed,
                Kind::Decline,
                None,
                body_json("axt.Decline", &datum)?,
            )?);
        }
        Ok(out)
    }

    /// An `ACCEPT` or a `DECLINE` of a sibling for the device's latest offer of a schema
    /// (section 7.2).
    fn on_answer(&mut self, sender: &Key, kind: Kind, d: &Value) -> Result<Sent, Fault> {
        let Some(offer_key) = wire::text(d, "offer_id").and_then(uuid_key) else {
            return Ok(Vec::new());
        };
        let Some((print, name)) = self
            .sib
            .get(sender)
            .and_then(|s| s.pending.get(&offer_key).cloned())
        else {
            return Ok(Vec::new());
        };
        let named: Vec<&str> = wire::list(d, "types")
            .iter()
            .filter_map(|t| match t {
                Value::String(n) => Some(n.as_str()),
                other => wire::text(other, "type"),
            })
            .collect();
        if named != [name.as_str()] {
            return Err(reject(
                ErrorCode::InvalidMessage,
                "the types are not those of the offer",
            ));
        }
        if let Some(s) = self.sibling(sender) {
            s.pending.remove(&offer_key);
            if kind == Kind::Accept {
                s.accepted.insert(print);
            } else {
                s.declined.insert(print);
            }
        }
        Ok(self.send_due()?)
    }

    // --- what the device holds ---

    /// Whether the device must not send a `DATA` of the record to another app because it
    /// holds a field state of unknown age of it while a request of its own is open
    /// (sections 5.1 and 12.1).
    fn held_back(&self, held: &Held) -> bool {
        let unknown = held.full.state.fields.values().any(|f| f.stamp == -1);
        let waiting = !self.requests.is_empty() && !self.answered;
        unknown
            && waiting
            && self
                .asked
                .is_some_and(|asked| self.day.saturating_sub(asked) < HOLDING_DAYS)
    }

    /// What the device keeps for each sibling of the record or layer `r`: whether it is
    /// known, the names of the delivered field states, whether the removal and the keep
    /// are.
    #[cfg(feature = "conformance")]
    fn siblings_of(&self, r: Ref, held: &Held) -> Vec<(Key, bool, Vec<String>, bool, bool)> {
        let parts = held.full.parts();
        self.siblings
            .iter()
            .map(|sibling| {
                let empty = Kept::default();
                let kept = self.kept.get(&(*sibling, r)).unwrap_or(&empty);
                let delivered: Vec<&Part> = kept.delivered.intersection(&parts).collect();
                let names = delivered
                    .iter()
                    .filter_map(|p| match p {
                        Part::Field(n, _) => Some(n.clone()),
                        _ => None,
                    })
                    .collect();
                (
                    *sibling,
                    kept.known,
                    names,
                    delivered.iter().any(|p| matches!(p, Part::Removal(_))),
                    delivered.iter().any(|p| matches!(p, Part::Keep(_))),
                )
            })
            .collect()
    }

    /// What the device holds of the record `id`.
    #[cfg(feature = "conformance")]
    pub(crate) fn query(&self, id: &str) -> Option<RecordView> {
        let key = uuid_key(id)?;
        let held = self.records.get(&key)?;
        Some(RecordView {
            held: held.clone(),
            held_back: self.held_back(held),
            siblings: self.siblings_of(Ref::Record(key), held),
        })
    }

    /// Its highest stamp.
    #[cfg(feature = "conformance")]
    pub(crate) fn highest(&self) -> i64 {
        self.highest
    }

    /// Its open requests: the id of each, by the sibling it is toward.
    #[cfg(feature = "conformance")]
    pub(crate) fn requests(&self) -> Vec<(Key, String)> {
        self.requests
            .iter()
            .map(|(k, (id, _))| (*k, id.clone()))
            .collect()
    }
}

/// What a query shows of a record or a layer.
#[cfg(feature = "conformance")]
pub(crate) struct RecordView {
    pub(crate) held: Held,
    pub(crate) held_back: bool,
    /// For each sibling: whether the record is known to it, the delivered field
    /// states, whether the removal and the keep are delivered.
    pub(crate) siblings: Vec<(Key, bool, Vec<String>, bool, bool)>,
}

/// The revision of the manifest that the message `m` carries.
#[cfg(feature = "conformance")]
fn manifest_revision(m: &[u8]) -> Option<i64> {
    let envelope = envelope::decode_message(m).ok()?;
    let manifest = read_body(Kind::Manifest, &envelope.body)?;
    wire::long(&manifest, "revision")
}

/// The full name of the object at the root of a description; `None` for another root.
fn object_name(description: &Value) -> Option<String> {
    match description.field("kind")? {
        Value::Union { branch, value, .. } if branch == "axt.ObjectField" => {
            wire::text(value, "name").map(str::to_owned)
        }
        _ => None,
    }
}

/// The acknowledgement entries, in `ACK` messages of up to 4,096 entries of which none
/// holds an id and version twice.
fn batches(mut entries: Vec<AckEntry>) -> Vec<Vec<AckEntry>> {
    let mut out = Vec::new();
    while !entries.is_empty() {
        let mut batch = Vec::new();
        let mut rest = Vec::new();
        let mut met = BTreeSet::new();
        for e in entries {
            let name = (uuid_key(&e.id), e.version);
            if met.contains(&name) || batch.len() == PROTOCOL_ACK_RECORDS {
                rest.push(e);
            } else {
                met.insert(name);
                batch.push(e);
            }
        }
        out.push(batch);
        entries = rest;
    }
    out
}

/// The body of a `CHANGE` as the state it carries; the rule of section 8.2 it breaks
/// otherwise. A key in `origin` is valid, and only with one a value may be null
/// (section 21.4).
fn change_problem(d: &Value, version: i64) -> Result<Held, String> {
    let type_name = wire::text(d, "type").unwrap_or_default();
    let full_name = type_name.split('.').all(|p| {
        let mut chars = p.chars();
        chars
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
            && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
    });
    if !full_name || type_name.len() > SYNC_CHANGE_TYPE {
        return Err("type is not a full name of at most 512 bytes".into());
    }
    let state = wire::long(d, "state").unwrap_or(0);
    if state < 1 {
        return Err("state is below 1".into());
    }
    let origin = wire::key(d, "origin");
    let removal = wire::field(d, "removal").map(|r| Removal {
        stamp: wire::long(r, "stamp").unwrap_or(0),
        device: wire::key(r, "device").unwrap_or_default(),
        stands: wire::boolean(r, "stands").unwrap_or(false),
    });
    if removal.is_some_and(|r| r.stamp < 1) {
        return Err("the stamp of the removal is below 1".into());
    }
    let keep = wire::field(d, "keep").map(|k| Keep {
        stamp: wire::long(k, "stamp").unwrap_or(0),
        device: wire::key(k, "device").unwrap_or_default(),
        version: wire::long(k, "version").unwrap_or(0),
        given_up: wire::boolean(k, "given_up").unwrap_or(false),
    });
    if keep.is_some() && origin.is_none() {
        return Err("a keep in a message whose origin is null".into());
    }
    if keep.is_some_and(|k| k.stamp < 1 || k.version < 1) {
        return Err("the stamp or the version of the keep is below 1".into());
    }
    let entries = wire::list(d, "fields");
    if entries.len() > SYNC_CHANGE_FIELDS {
        return Err("more than 4,096 entries in fields".into());
    }
    let mut fields = BTreeMap::new();
    for e in entries {
        let name = wire::text(e, "name").unwrap_or_default();
        if name.is_empty() || name.len() > SYNC_CHANGE_FIELD_NAME {
            return Err("a name of 0 or of more than 512 bytes".into());
        }
        let value = wire::bytes(e, "value").map(<[u8]>::to_vec);
        let f = FieldState {
            value,
            schema: wire::fixed::<8>(e, "schema").unwrap_or_default(),
            stamp: wire::long(e, "stamp").unwrap_or(0),
            device: wire::key(e, "device").unwrap_or_default(),
        };
        if fields.insert(name.to_owned(), f).is_some() {
            return Err("a name twice".into());
        }
    }
    if origin.is_none() && fields.values().any(|f: &FieldState| f.value.is_none()) {
        return Err("a null value in a message whose origin is null".into());
    }
    if fields.values().any(|f| f.stamp < -1) {
        return Err("a stamp of a field state below -1".into());
    }
    let whole = wire::boolean(d, "whole").unwrap_or(false);
    if !whole && fields.is_empty() && removal.is_none() && keep.is_none() {
        return Err("not whole, and the message carries nothing".into());
    }
    let highest = fields
        .values()
        .map(|f| f.stamp)
        .chain(removal.map(|r| r.stamp))
        .chain(keep.map(|k| k.stamp))
        .fold(state, i64::max);
    if version != highest {
        return Err("record.version is not the highest stamp in the message".into());
    }
    Ok(Held {
        type_name: type_name.to_owned(),
        full: Full {
            state: State {
                fields,
                removal,
                state_stamp: Some(state),
            },
            keep,
        },
        ..Held::default()
    })
}

/// The entries of the `ACK` of a sibling (section 9.1): id, version, outcome and
/// receiver's version; why it is not valid otherwise.
fn ack_entries(d: &Value) -> Result<Vec<(Id, i64, String, i64)>, String> {
    let records = wire::list(d, "records");
    if records.is_empty() || records.len() > PROTOCOL_ACK_RECORDS {
        return Err("not 1 to 4,096 entries".into());
    }
    let mut met = BTreeSet::new();
    let mut out = Vec::new();
    for e in records {
        let key = wire::text(e, "id").and_then(uuid_key);
        let version = wire::long(e, "version").unwrap_or(0);
        let Some(key) = key.filter(|_| version >= 1) else {
            return Err("an id that is no UUID, or a version below 1".into());
        };
        if !met.insert((key, version)) {
            return Err("an id and version twice".into());
        }
        let outcome = wire::text(e, "outcome").unwrap_or_default();
        if !matches!(outcome, "APPLIED" | "DUPLICATE" | "STALE") {
            return Err(format!("the outcome {outcome} is never that of a CHANGE"));
        }
        let receiver_version = wire::long(e, "receiver_version").unwrap_or(0);
        if receiver_version < 1 {
            return Err("a receiver_version below 1".into());
        }
        if !wire::list(e, "kept_fields").is_empty() {
            return Err("kept fields".into());
        }
        out.push((key, version, outcome.to_owned(), receiver_version));
    }
    Ok(out)
}
