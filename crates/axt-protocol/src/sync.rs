//! The state of a record of the own device set: stamps, field states, the removal, the
//! merge of two states and the version toward other apps (AXT `spec/sync.md`, sections 2
//! to 5).

use std::collections::BTreeMap;

use serde_json::{Map, Value as Json, json};

use crate::device_sets::Key;
use crate::node::next_stamp;
use crate::value::hex;

/// The fingerprint of a writer schema, as a field state holds it.
pub(crate) type SchemaPrint = [u8; 8];

/// What a device keeps of one field, or of one part of a list merged per element
/// (section 3.1).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize)]
pub(crate) struct FieldState {
    /// The bytes the changing device wrote; `None` only in an owner's layer of a received
    /// record, for a change the owner discarded (section 21.1).
    pub(crate) value: Option<Vec<u8>>,
    /// The fingerprint of the writer schema of `value`.
    pub(crate) schema: SchemaPrint,
    /// The stamp of the change; 0 for a field never stamped, −1 for one of unknown age.
    pub(crate) stamp: i64,
    /// The key of the device that made the change.
    pub(crate) device: Key,
}

impl FieldState {
    /// Whether this field state is later than `other` (section 4.1, rules 1 to 3): the
    /// stamp, then the device key, then the bytes of the value, `None` the lowest, then
    /// the schema, each compared as unsigned bytes.
    #[cfg(any(test, feature = "conformance"))]
    pub(crate) fn later_than(&self, other: &Self) -> bool {
        (self.stamp, &self.device, &self.value, &self.schema)
            > (other.stamp, &other.device, &other.value, &other.schema)
    }
}

/// The mark of a deletion, or of its taking back (section 3.2).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize,
)]
pub(crate) struct Removal {
    pub(crate) stamp: i64,
    pub(crate) device: Key,
    /// `true` for a deletion, `false` for one that was taken back.
    pub(crate) stands: bool,
}

impl Removal {
    /// Whether this removal is later than `other` (section 4.2).
    #[cfg(any(test, feature = "conformance"))]
    pub(crate) fn later_than(&self, other: &Self) -> bool {
        (self.stamp, &self.device, self.stands) > (other.stamp, &other.device, other.stands)
    }

    /// Whether this removal is later than the field state `field` by stamp and device key
    /// alone (section 4.3).
    fn later_than_field(&self, field: &FieldState) -> bool {
        (self.stamp, &self.device) > (field.stamp, &field.device)
    }
}

/// The state of a record on a device (section 3).
#[derive(Debug, Clone, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
pub(crate) struct State {
    /// The field states, by the name of the field or part.
    pub(crate) fields: BTreeMap<String, FieldState>,
    /// The removal, if the record was ever deleted.
    pub(crate) removal: Option<Removal>,
    /// The state stamp; `None` where the device could take none (section 2.3).
    pub(crate) state_stamp: Option<i64>,
}

impl State {
    /// Whether the record is deleted in this state (section 4.3): a removal that stands
    /// and is later than every field state.
    pub(crate) fn deleted(&self) -> bool {
        self.removal.is_some_and(|removal| {
            removal.stands && self.fields.values().all(|f| removal.later_than_field(f))
        })
    }

    /// The highest stamp of this state: of its field states, its removal and its state
    /// stamp; 0 without one (section 4.4, step 1).
    #[cfg(any(test, feature = "conformance"))]
    pub(crate) fn seen(&self) -> i64 {
        self.fields
            .values()
            .map(|f| f.stamp)
            .chain(self.removal.map(|r| r.stamp))
            .chain(self.state_stamp)
            .fold(0, i64::max)
    }

    /// The state as JSON: stamps as decimal text with `text_stamps` (the vectors of
    /// `spec/conformance.md`, section 5.14), as numbers otherwise (the store).
    pub(crate) fn to_json(&self, text_stamps: bool) -> Json {
        let stamp = |s: i64| {
            if text_stamps {
                json!(s.to_string())
            } else {
                json!(s)
            }
        };
        let fields: Map<String, Json> = self
            .fields
            .iter()
            .map(|(name, f)| {
                (
                    name.clone(),
                    json!({
                        "value": f.value.as_deref().map(hex),
                        "schema": hex(&f.schema),
                        "stamp": stamp(f.stamp),
                        "device": hex(&f.device),
                    }),
                )
            })
            .collect();
        json!({
            "fields": fields,
            "removal": self.removal.map(|r| json!({
                "stamp": stamp(r.stamp),
                "device": hex(&r.device),
                "stands": r.stands,
            })),
            "state_stamp": self.state_stamp.map(stamp),
        })
    }

    /// The state of [`State::to_json`], with stamps as numbers or as decimal text;
    /// `None` for JSON that is no state.
    pub(crate) fn from_json(json: &Json) -> Option<Self> {
        let fields = json
            .get("fields")?
            .as_object()?
            .iter()
            .map(|(name, f)| {
                let value = match f.get("value")? {
                    Json::Null => None,
                    v => Some(unhex(v.as_str()?)?),
                };
                Some((
                    name.clone(),
                    FieldState {
                        value,
                        schema: unhex(f.get("schema")?.as_str()?)?.try_into().ok()?,
                        stamp: stamp_of(f.get("stamp")?)?,
                        device: unhex(f.get("device")?.as_str()?)?.try_into().ok()?,
                    },
                ))
            })
            .collect::<Option<BTreeMap<_, _>>>()?;
        let removal = match json.get("removal")? {
            Json::Null => None,
            r => Some(Removal {
                stamp: stamp_of(r.get("stamp")?)?,
                device: unhex(r.get("device")?.as_str()?)?.try_into().ok()?,
                stands: r.get("stands")?.as_bool()?,
            }),
        };
        let state_stamp = match json.get("state_stamp")? {
            Json::Null => None,
            s => Some(stamp_of(s)?),
        };
        Some(Self {
            fields,
            removal,
            state_stamp,
        })
    }
}

/// A stamp of JSON, a number or decimal text.
pub(crate) fn stamp_of(json: &Json) -> Option<i64> {
    match json {
        Json::String(text) => text.parse().ok(),
        other => other.as_i64(),
    }
}

/// The bytes of lower-case or upper-case hexadecimal text.
pub(crate) fn unhex(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    text.as_bytes()
        .chunks(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok())
        .collect()
}

/// Whether a device at the clock `now_ms` whose highest stamp is `highest` may begin a
/// change, which takes two stamps (section 2.3).
pub(crate) fn can_begin_change(now_ms: i64, highest: i64) -> bool {
    let clock = i128::from(now_ms).saturating_mul(65536);
    let base = clock.max(i128::from(highest).saturating_add(1));
    base.saturating_add(65535) <= i128::from(i64::MAX)
}

/// What a change of the device's user does (section 3.5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Action {
    /// Creates the record, with the bytes of every field and part.
    Create(BTreeMap<String, Vec<u8>>),
    /// Sets these fields and parts.
    Set(BTreeMap<String, Vec<u8>>),
    /// Deletes the record.
    Delete,
    /// Takes its deletion back.
    TakeBack,
}

/// Why a change is not one a device makes (section 3.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Refused {
    /// A record that is created is already held.
    Held,
    /// The device holds no state of the record.
    Unknown,
    /// A field change or a deletion of a deleted record.
    Deleted,
    /// Taking back the deletion of a record that is there.
    There,
}

/// The state after a change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Changed {
    /// Whether the device began the change (section 2.3).
    pub(crate) made: bool,
    /// The state after it, or the one before for a change not made.
    pub(crate) state: Option<State>,
    /// The device's highest stamp afterwards.
    pub(crate) highest: i64,
    /// The version to pass afterwards.
    pub(crate) to_pass: Option<i64>,
}

/// The clock, the highest stamp and the random parts of the stamps of one step.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Stamping {
    /// The clock at which the step begins and its first stamp is taken.
    pub(crate) now_ms: i64,
    /// The clock at which the state stamp is taken.
    pub(crate) now_ms_state: i64,
    /// The device's highest stamp before the step.
    pub(crate) highest: i64,
    /// The random parts of the two stamps.
    pub(crate) r: [u16; 2],
}

/// One change of section 3.5 on the device `device`, which writes with the schema
/// `schema`, of the record whose state it holds is `state`; `to_pass` is the version to
/// pass it keeps for the record. The first stamp goes to the fields the action sets or
/// to the removal, the second is the state stamp; a change that cannot take both is not
/// begun, and one whose state stamp cannot be taken after the first has none.
///
/// # Errors
///
/// [`Refused`] for a change that a device does not make.
pub(crate) fn change(
    state: Option<&State>,
    device: &Key,
    action: Action,
    schema: SchemaPrint,
    stamping: Stamping,
    to_pass: Option<i64>,
) -> Result<Changed, Refused> {
    match (&action, state) {
        (Action::Create(_), Some(_)) => return Err(Refused::Held),
        (Action::Create(_), None) => {}
        (_, None) => return Err(Refused::Unknown),
        (Action::TakeBack, Some(s)) if !s.deleted() => return Err(Refused::There),
        (Action::Set(_) | Action::Delete, Some(s)) if s.deleted() => {
            return Err(Refused::Deleted);
        }
        _ => {}
    }
    let Stamping {
        now_ms,
        now_ms_state,
        highest,
        r: [r0, r1],
    } = stamping;
    let first = next_stamp(highest, now_ms, r0).filter(|_| can_begin_change(now_ms, highest));
    let Some(first) = first else {
        return Ok(Changed {
            made: false,
            state: state.cloned(),
            highest,
            to_pass,
        });
    };
    let mut next = state.cloned().unwrap_or_default();
    let field = |value: Vec<u8>| FieldState {
        value: Some(value),
        schema,
        stamp: first,
        device: *device,
    };
    match action {
        Action::Create(values) | Action::Set(values) => {
            for (name, value) in values {
                next.fields.insert(name, field(value));
            }
        }
        Action::Delete | Action::TakeBack => {
            next.removal = Some(Removal {
                stamp: first,
                device: *device,
                stands: action == Action::Delete,
            });
        }
    }
    next.state_stamp = next_stamp(first, now_ms_state, r1);
    Ok(Changed {
        made: true,
        highest: next.state_stamp.unwrap_or(first),
        to_pass: kept_to_pass(to_pass, next.state_stamp),
        state: Some(next),
    })
}

/// The version to pass a device keeps: it drops it as soon as its state stamp of the
/// record is above it (section 5.3).
pub(crate) fn kept_to_pass(to_pass: Option<i64>, state_stamp: Option<i64>) -> Option<i64> {
    match (to_pass, state_stamp) {
        (Some(p), Some(s)) if s > p => None,
        _ => to_pass,
    }
}

/// Which state stands for a field name or for the removal in a merge (section 4.1).
#[cfg(any(test, feature = "conformance"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Side {
    Own,
    Other,
}

#[cfg(feature = "conformance")]
impl Side {
    pub(crate) const fn code(self) -> &'static str {
        match self {
            Self::Own => "own",
            Self::Other => "other",
        }
    }
}

/// The merge of two states by sections 4.1 and 4.2.
#[cfg(any(test, feature = "conformance"))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Merged {
    pub(crate) fields: BTreeMap<String, FieldState>,
    pub(crate) removal: Option<Removal>,
    /// The side that stands for each field name.
    pub(crate) stands: BTreeMap<String, Side>,
    /// Whether the removal comes from the other state.
    pub(crate) removal_taken: bool,
}

#[cfg(any(test, feature = "conformance"))]
impl Merged {
    /// Whether the device took a field state or the removal from the other state.
    pub(crate) fn took(&self) -> bool {
        self.removal_taken || self.stands.values().any(|s| *s == Side::Other)
    }
}

/// The merge of sections 4.1 and 4.2 on a device whose state is `own`, `None` for a
/// device that holds no state of the record, with `other`.
#[cfg(any(test, feature = "conformance"))]
pub(crate) fn merge(own: Option<&State>, other: &State) -> Merged {
    let mut fields = own.map(|s| s.fields.clone()).unwrap_or_default();
    let mut stands: BTreeMap<String, Side> = fields
        .keys()
        .map(|name| (name.clone(), Side::Own))
        .collect();
    for (name, theirs) in &other.fields {
        if fields.get(name).is_none_or(|mine| theirs.later_than(mine)) {
            fields.insert(name.clone(), theirs.clone());
            stands.insert(name.clone(), Side::Other);
        }
    }
    let mut removal = own.and_then(|s| s.removal);
    let removal_taken = other
        .removal
        .is_some_and(|theirs| removal.is_none_or(|mine| theirs.later_than(&mine)));
    if removal_taken {
        removal = other.removal;
    }
    Merged {
        fields,
        removal,
        stands,
        removal_taken,
    }
}

/// What a device keeps of a record beside its state, after a merge (section 4.4).
#[cfg(any(test, feature = "conformance"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct AfterMerge {
    /// Its state stamp of the record.
    pub(crate) state_stamp: Option<i64>,
    /// Its highest stamp.
    pub(crate) highest: i64,
    /// The highest state stamp of the record it saw from a sibling.
    pub(crate) sibling_stamp: Option<i64>,
    /// The version to pass.
    pub(crate) to_pass: Option<i64>,
}

/// Section 4.4 after a merge: the device counts `other_seen`, the highest stamp of the
/// other state, and the other state's state stamp as seen, and takes a new state stamp
/// if it `took` something or held no state (`own_state_stamp` is `None` then).
#[cfg(any(test, feature = "conformance"))]
#[expect(
    clippy::too_many_arguments,
    reason = "the inputs of section 4.4, as the vectors give them"
)]
pub(crate) fn after_merge(
    own_state_stamp: Option<Option<i64>>,
    took: bool,
    other_seen: i64,
    other_state_stamp: Option<i64>,
    now_ms: i64,
    highest: i64,
    r: u16,
    (sibling_stamp, to_pass): (Option<i64>, Option<i64>),
) -> AfterMerge {
    let mut highest = highest.max(other_seen);
    let sibling_stamp = match (sibling_stamp, other_state_stamp) {
        (Some(a), Some(b)) => Some(a.max(b)),
        (a, b) => a.or(b),
    };
    let state_stamp = match own_state_stamp {
        Some(own) if !took => own,
        _ => {
            let stamp = next_stamp(highest, now_ms, r);
            if let Some(stamp) = stamp {
                highest = stamp;
            }
            stamp
        }
    };
    AfterMerge {
        state_stamp,
        highest,
        sibling_stamp,
        to_pass: kept_to_pass(to_pass, state_stamp),
    }
}

/// What an installation that counted does with the records it deleted while it counted,
/// when it begins to stamp (section 2.4): one stamp each, in their order, for a removal
/// that stands with its own key. Whether it begins, the states and its highest stamp;
/// it does not begin when it can take no stamp for them, and the states stay.
#[cfg(feature = "conformance")]
pub(crate) fn begin_stamping(
    device: &Key,
    states: &[State],
    now_ms: i64,
    highest: i64,
    r: &[u16],
) -> (bool, Vec<State>, i64) {
    let mut top = highest;
    let mut out = Vec::with_capacity(states.len());
    for (state, part) in states.iter().zip(r) {
        let Some(stamp) = next_stamp(top, now_ms, *part) else {
            return (false, states.to_vec(), highest);
        };
        top = stamp;
        let mut state = state.clone();
        state.removal = Some(Removal {
            stamp,
            device: *device,
            stands: true,
        });
        out.push(state);
    }
    (true, out, top)
}

/// The kind of a record message toward other apps.
#[cfg(feature = "conformance")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MessageKind {
    Data,
    Delete,
}

/// The kind and the version of the record message that a device holding the record
/// whole writes for `state` (section 5.1), with a writer schema of the version
/// `writer_version` that has the fields `writer_fields`; `versions` gives the version of
/// the schema a fingerprint names. `None` for a state without a state stamp, and for a
/// record that is there with a stamped field state of a later version whose field the
/// writer schema lacks.
#[cfg(feature = "conformance")]
pub(crate) fn record_message(
    state: &State,
    writer_fields: &[String],
    writer_version: i64,
    versions: &BTreeMap<SchemaPrint, i64>,
) -> Option<(MessageKind, i64)> {
    let version = state.state_stamp?;
    if state.deleted() {
        return Some((MessageKind::Delete, version));
    }
    let held_back = state.fields.iter().any(|(name, f)| {
        let field = name.split('/').next().unwrap_or(name);
        !writer_fields.iter().any(|w| w == field)
            && f.stamp >= 1
            && versions.get(&f.schema).copied().unwrap_or(0) > writer_version
    });
    (!held_back).then_some((MessageKind::Data, version))
}

/// What a device keeps and does after `STALE` with a receiver's version (section 5.3).
#[cfg(feature = "conformance")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct AfterStale {
    pub(crate) highest: i64,
    /// Whether the device stamps from then on.
    pub(crate) stamps: bool,
    pub(crate) to_pass: Option<i64>,
    /// The new state stamp under which it sends the record's current state at once.
    pub(crate) resend: Option<i64>,
}

/// The record of a `STALE` with a receiver's version, as section 5.3 needs it.
#[cfg(feature = "conformance")]
#[derive(Debug, Clone, Copy)]
pub(crate) struct Stale {
    pub(crate) receiver_version: i64,
    /// The device's state stamp of the record, or the version it counted.
    pub(crate) state_stamp: Option<i64>,
    pub(crate) sibling_stamp: Option<i64>,
    pub(crate) to_pass: Option<i64>,
    /// Whether the device counted until now.
    pub(crate) counted: bool,
    /// Whether its set has other current devices.
    pub(crate) sibling: bool,
    /// Whether section 5.1 lets it send the record.
    pub(crate) may_send: bool,
}

/// What a device does after `STALE` with a receiver's version (section 5.3).
#[cfg(feature = "conformance")]
pub(crate) fn stale(s: Stale, now_ms: i64, highest: i64, r: u16) -> AfterStale {
    let highest = highest.max(s.receiver_version);
    let known = s.state_stamp.unwrap_or(0).max(s.sibling_stamp.unwrap_or(0));
    if s.receiver_version <= known {
        return AfterStale {
            highest,
            stamps: !s.counted,
            to_pass: s.to_pass,
            resend: None,
        };
    }
    let to_pass = Some(s.to_pass.unwrap_or(0).max(s.receiver_version));
    let waits = AfterStale {
        highest,
        stamps: true,
        to_pass,
        resend: None,
    };
    if s.sibling || !s.may_send {
        return waits;
    }
    match next_stamp(highest, now_ms, r) {
        None => waits,
        Some(stamp) => AfterStale {
            highest: stamp,
            stamps: true,
            to_pass: None,
            resend: Some(stamp),
        },
    }
}

/// What a device with siblings does once it has merged with them, or waited, after a
/// `STALE` (section 5.3): the new state stamp under which it sends the record again, or
/// `None`; the version to pass it keeps; and its highest stamp.
#[cfg(feature = "conformance")]
pub(crate) fn pass_version(
    state_stamp: i64,
    to_pass: i64,
    may_send: bool,
    now_ms: i64,
    highest: i64,
    r: u16,
) -> (Option<i64>, Option<i64>, i64) {
    if state_stamp > to_pass {
        return (None, None, highest);
    }
    match next_stamp(highest, now_ms, r).filter(|_| may_send) {
        None => (None, Some(to_pass), highest),
        Some(stamp) => (Some(stamp), None, stamp),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PHONE: Key = [1; 32];
    const TABLET: Key = [2; 32];
    const S1: SchemaPrint = [9; 8];

    fn f(value: &[u8], stamp: i64, device: Key) -> FieldState {
        FieldState {
            value: Some(value.to_vec()),
            schema: S1,
            stamp,
            device,
        }
    }

    fn at(highest: i64, r: [u16; 2]) -> Stamping {
        Stamping {
            now_ms: 0,
            now_ms_state: 0,
            highest,
            r,
        }
    }

    fn start() -> State {
        State {
            fields: BTreeMap::from([
                ("title".to_owned(), f(b"Vet", 100, PHONE)),
                ("location".to_owned(), f(b"", 100, PHONE)),
            ]),
            removal: None,
            state_stamp: Some(101),
        }
    }

    #[test]
    fn two_devices_change_different_fields_and_merge() {
        // sync.md, section 6.3, steps 1 to 4.
        let set = |name: &str, value: &[u8]| {
            Action::Set(BTreeMap::from([(name.to_owned(), value.to_vec())]))
        };
        let phone = change(
            Some(&start()),
            &PHONE,
            set("title", b"Mimi"),
            S1,
            at(101, [8, 0]),
            None,
        )
        .unwrap();
        assert_eq!(phone.highest, 111);
        let phone = phone.state.unwrap();
        let mut tablet_start = start();
        tablet_start.state_stamp = Some(105);
        let tablet = change(
            Some(&tablet_start),
            &TABLET,
            set("location", b"Weber"),
            S1,
            at(105, [14, 0]),
            None,
        )
        .unwrap()
        .state
        .unwrap();
        assert_eq!(tablet.state_stamp, Some(121));
        let merged = merge(Some(&phone), &tablet);
        assert_eq!(merged.stands.get("location"), Some(&Side::Other));
        assert_eq!(merged.stands.get("title"), Some(&Side::Own));
        let after = after_merge(
            Some(phone.state_stamp),
            merged.took(),
            tablet.seen(),
            tablet.state_stamp,
            0,
            111,
            8,
            (None, None),
        );
        assert_eq!(after.state_stamp, Some(130));
        assert_eq!(after.sibling_stamp, Some(121));
    }

    #[test]
    fn a_deletion_wins_only_when_it_is_later_than_every_field() {
        let mut state = start();
        state.removal = Some(Removal {
            stamp: 100,
            device: TABLET,
            stands: true,
        });
        assert!(state.deleted());
        state.removal = Some(Removal {
            stamp: 100,
            device: [0; 32],
            stands: true,
        });
        assert!(!state.deleted());
    }

    #[test]
    fn a_change_is_refused_where_the_record_does_not_allow_it() {
        let deleted = change(
            Some(&start()),
            &PHONE,
            Action::Delete,
            S1,
            at(101, [0, 0]),
            None,
        )
        .unwrap()
        .state
        .unwrap();
        assert_eq!(
            change(
                Some(&deleted),
                &PHONE,
                Action::Delete,
                S1,
                at(200, [0, 0]),
                None
            ),
            Err(Refused::Deleted)
        );
        assert_eq!(
            change(
                Some(&start()),
                &PHONE,
                Action::TakeBack,
                S1,
                at(200, [0, 0]),
                None
            ),
            Err(Refused::There)
        );
        assert_eq!(
            change(None, &PHONE, Action::Delete, S1, at(200, [0, 0]), None),
            Err(Refused::Unknown)
        );
        let create = Action::Create(BTreeMap::new());
        assert_eq!(
            change(Some(&start()), &PHONE, create, S1, at(200, [0, 0]), None),
            Err(Refused::Held)
        );
    }

    #[test]
    fn a_change_is_not_begun_without_two_stamps() {
        let last = i64::MAX - 65535;
        let made = change(
            Some(&start()),
            &PHONE,
            Action::Delete,
            S1,
            at(last - 1, [0, 0]),
            None,
        );
        assert!(made.unwrap().made);
        let not = change(
            Some(&start()),
            &PHONE,
            Action::Delete,
            S1,
            at(last, [0, 0]),
            None,
        );
        assert!(!not.unwrap().made);
    }

    #[test]
    fn the_state_survives_its_json_forms() {
        let mut state = start();
        state.removal = Some(Removal {
            stamp: 7,
            device: TABLET,
            stands: false,
        });
        for text in [true, false] {
            assert_eq!(State::from_json(&state.to_json(text)), Some(state.clone()));
        }
    }
}
