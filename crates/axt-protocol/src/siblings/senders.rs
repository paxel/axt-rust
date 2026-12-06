//! The other apps a set knows: what a device keeps of each in order to forward it to its
//! siblings, and the forwards themselves (AXT `spec/sync.md`, sections 17 to 20).

use std::collections::{BTreeMap, BTreeSet};

use serde_json::json;

use crate::device_sets::{Key, KnownSender};
use crate::envelope::{self, Kind, MAX_MESSAGE_BYTES};
use crate::error::Error;
use crate::schema::Schema;
use crate::schemas::axt_schema;
use crate::sync::SchemaPrint;
use crate::value::{Value, hex};

use super::wire::{self, body_json, message, read_body, sha, uuid_key};
use super::{Day, Device, Full, Hash, Held, Id, Kept, Part, Ref, parts};

/// The sender's layer of a received record and its kept message (sections 17.1 and 20.1).
#[derive(Debug, Clone)]
pub(crate) struct Received {
    /// The full name of its type; a tombstone for an id the device did not have holds
    /// none.
    pub(crate) type_name: Option<String>,
    /// The receiver's version.
    pub(crate) version: i64,
    /// Whether the record is there; a tombstone otherwise.
    pub(crate) there: bool,
    /// The record message that brought the receiver's version, as received.
    pub(crate) message: Vec<u8>,
    /// For a `DATA`, the text of the writer schema of its body.
    pub(crate) schema: Option<String>,
    /// Of a `DATA`, the bytes of each field.
    pub(crate) values: Vec<(String, Vec<u8>)>,
    /// For a tombstone: the `DATA` with the highest version below the `DELETE` that the
    /// device took, which is kept beside it.
    pub(crate) beside: Option<Box<Received>>,
}

/// A known sender other than the device's own set, with what the device keeps of it in
/// order to pass it on (section 20.1).
#[derive(Debug, Clone, Default)]
pub(crate) struct Sender {
    /// The key by which the device first knew it: the `origin` of its layers.
    pub(crate) first: Key,
    /// The additions and removals applied, in their order.
    pub(crate) chain: Vec<Vec<u8>>,
    /// The kept manifests: revision and message, by key.
    pub(crate) manifests: BTreeMap<Key, (i64, Vec<u8>)>,
    /// Its records, by id.
    pub(crate) records: BTreeMap<Id, Received>,
    /// The ids of its records as text.
    pub(crate) ids: BTreeMap<Id, String>,
    /// The texts of the schemas of its layers, kept apart (section 21.4).
    pub(crate) schemas: BTreeMap<SchemaPrint, String>,
    /// The keys whose kept manifest the device took from the key itself in a live
    /// connection (section 19.4).
    pub(crate) live: BTreeSet<Key>,
    /// How the device came to know it: `None` by its own user, otherwise by forwards of
    /// these siblings (section 19.2).
    pub(crate) known_by: Option<BTreeSet<Key>>,
    /// The `PROPOSAL` messages of the sender that the device keeps, by proposal id: the
    /// message, the record of the set, the day it took it, whether it showed it.
    pub(crate) proposals: BTreeMap<Id, (Vec<u8>, Id, Day, bool)>,
}

impl Sender {
    fn new(first: Key) -> Self {
        Self {
            first,
            ..Self::default()
        }
    }

    /// Its kept messages in the order in which they are forwarded (section 20.3), each
    /// with the schema text that goes with a `DATA`.
    pub(crate) fn kept(&self) -> Vec<(&[u8], Option<&str>)> {
        let mut out: Vec<(&[u8], Option<&str>)> =
            self.chain.iter().map(|m| (m.as_slice(), None)).collect();
        out.extend(self.manifests.values().map(|(_, m)| (m.as_slice(), None)));
        for record in self.records.values() {
            if let Some(beside) = &record.beside {
                out.push((&beside.message, beside.schema.as_deref()));
            }
            out.push((&record.message, record.schema.as_deref()));
        }
        out.extend(self.proposals.values().map(|(m, ..)| (m.as_slice(), None)));
        out
    }
}

/// A kept message of a known sender as the input of a device gives it: the message, the
/// siblings it is delivered to, and for a record message the writer schema of a `DATA`
/// or the type of a tombstone.
pub(crate) struct KeptInput {
    pub(crate) message: Vec<u8>,
    pub(crate) delivered: Vec<Key>,
    pub(crate) schema: Option<String>,
    pub(crate) type_name: Option<String>,
}

/// An owner's layer of a known sender's record as the input of a device gives it.
pub(crate) struct LayerInput {
    pub(crate) id: String,
    pub(crate) type_name: String,
    pub(crate) full: Full,
    /// For each sibling: whether it is known, the delivered field states, whether the
    /// removal and the keep are delivered.
    pub(crate) siblings: Vec<(Key, bool, Vec<String>, bool, bool)>,
}

/// A known sender in the form of `spec/conformance.md`, section 5.14.
pub(crate) struct KnownInput {
    pub(crate) origin: Key,
    pub(crate) known_by: Option<Vec<Key>>,
    pub(crate) current: Vec<Key>,
    pub(crate) removed: Vec<Key>,
    pub(crate) chain: Vec<KeptInput>,
    pub(crate) manifests: Vec<KeptInput>,
    pub(crate) records: Vec<KeptInput>,
    pub(crate) proposals: Vec<KeptInput>,
    pub(crate) layers: Vec<LayerInput>,
}

/// The kind of a message, `None` for bytes that are no message.
pub(super) fn kind_of(m: &[u8]) -> Option<Kind> {
    envelope::decode_message(m).ok().map(|e| e.kind)
}

/// The fingerprint of the specification's envelope schema.
fn envelope_print() -> Option<SchemaPrint> {
    axt_schema("axt.Envelope").map(|s| s.fingerprint().0)
}

impl Device {
    /// A key becomes the first key of a new known sender (section 19.2).
    pub(super) fn new_sender(&mut self, key: Key) -> u64 {
        self.serial = self.serial.saturating_add(1);
        self.book.senders.push(KnownSender {
            name: self.serial.to_string(),
            current: [key].into_iter().collect(),
            ..KnownSender::default()
        });
        self.senders.insert(self.serial, Sender::new(key));
        self.serial
    }

    /// The serial of the known sender that has the key among its current or its removed
    /// keys.
    pub(super) fn sender_of(&self, key: &Key) -> Option<u64> {
        self.book
            .sender_of_key(key)
            .and_then(|k| k.name.parse().ok())
    }

    /// The current and the removed keys of a known sender.
    pub(super) fn keys_of(&self, serial: u64) -> Option<&KnownSender> {
        let name = serial.to_string();
        self.book.senders.iter().find(|k| k.name == name)
    }

    /// The known senders in the order of the keys by which the device first knew them.
    pub(super) fn ordered(&self) -> Vec<u64> {
        let mut out: Vec<(Key, u64)> = self.senders.iter().map(|(n, s)| (s.first, *n)).collect();
        out.sort_unstable();
        out.into_iter().map(|(_, n)| n).collect()
    }

    /// The hashes of every kept message.
    pub(super) fn kept_hashes(&self) -> BTreeSet<Hash> {
        self.senders
            .values()
            .flat_map(|s| s.kept().into_iter().map(|(m, _)| sha(m)))
            .collect()
    }

    /// The kept message with that hash.
    pub(super) fn kept_by_hash(&self, h: &Hash) -> Option<Vec<u8>> {
        self.senders.values().find_map(|s| {
            s.kept()
                .into_iter()
                .find(|(m, _)| sha(m) == *h)
                .map(|(m, _)| m.to_vec())
        })
    }

    /// The key that a kept `DEVICE_REMOVE` with that hash removes.
    pub(super) fn removal_of(&self, h: &Hash) -> Option<Key> {
        let m = self.kept_by_hash(h)?;
        let envelope = envelope::decode_message(&m).ok()?;
        if envelope.kind != Kind::DeviceRemove {
            return None;
        }
        wire::key(&read_body(Kind::DeviceRemove, &envelope.body)?, "device")
    }

    /// The signer of the kept message with that hash.
    pub(super) fn signer_of(&self, h: &Hash) -> Option<Key> {
        let m = self.kept_by_hash(h)?;
        envelope::decode_message(&m).ok().map(|e| e.sender)
    }

    /// A known sender in the form of `spec/conformance.md`, section 5.14: its keys, its
    /// kept messages with the siblings each is delivered to, and the owner's layers of
    /// its records.
    pub(crate) fn know(&mut self, v: KnownInput) -> Result<(), Error> {
        let serial = self.new_sender(v.origin);
        let name = serial.to_string();
        if let Some(known) = self.book.senders.iter_mut().find(|k| k.name == name) {
            known.current = v.current.iter().copied().collect();
            known.removed = v.removed.iter().copied().collect();
        }
        let Some(sender) = self.senders.get_mut(&serial) else {
            return Ok(());
        };
        sender.known_by = v.known_by.map(|k| k.into_iter().collect());
        let mut delivered: Vec<(Key, Hash)> = Vec::new();
        for item in &v.chain {
            delivered.extend(item.delivered.iter().map(|s| (*s, sha(&item.message))));
            sender.chain.push(item.message.clone());
        }
        for item in &v.manifests {
            delivered.extend(item.delivered.iter().map(|s| (*s, sha(&item.message))));
            let envelope = envelope::decode_message(&item.message)?;
            let revision = read_body(Kind::Manifest, &envelope.body)
                .and_then(|b| wire::long(&b, "revision"))
                .unwrap_or(0);
            sender
                .manifests
                .insert(envelope.sender, (revision, item.message.clone()));
        }
        for item in v.records {
            delivered.extend(item.delivered.iter().map(|s| (*s, sha(&item.message))));
            let envelope = envelope::decode_message(&item.message)?;
            let Some(rec) = envelope.record else {
                continue;
            };
            let Some(key) = uuid_key(&rec.id) else {
                continue;
            };
            let schema = item.schema.as_deref().and_then(|t| Schema::parse(t).ok());
            let values = schema
                .as_ref()
                .and_then(|s| parts::record_values(s, &envelope.body).ok())
                .unwrap_or_default();
            let type_name = match &schema {
                None => item.type_name,
                Some(s) => s.record_name(),
            };
            keep_record(
                sender,
                key,
                &rec,
                envelope.kind,
                type_name,
                (item.message, item.schema),
                values,
            );
        }
        for item in &v.proposals {
            delivered.extend(item.delivered.iter().map(|s| (*s, sha(&item.message))));
            let envelope = envelope::decode_message(&item.message)?;
            let proposal = read_body(Kind::Proposal, &envelope.body);
            let record = envelope.record.and_then(|r| uuid_key(&r.id)).unwrap_or(0);
            let id = proposal
                .as_ref()
                .and_then(|p| wire::text(p, "proposal_id"))
                .and_then(uuid_key)
                .unwrap_or(0);
            sender
                .proposals
                .insert(id, (item.message.clone(), record, 0, true));
        }
        for item in v.layers {
            let Some(key) = uuid_key(&item.id) else {
                continue;
            };
            let r = Ref::Layer(serial, key);
            if let Some(sender) = self.senders.get_mut(&serial) {
                sender.ids.entry(key).or_insert(item.id.clone());
            }
            let all = item.full.parts();
            for (sibling, known, names, removal, keep) in item.siblings {
                let mut parts: BTreeSet<Part> = names
                    .iter()
                    .filter_map(|n| {
                        let f = item.full.state.fields.get(n)?;
                        Some(Part::Field(n.clone(), f.clone()))
                    })
                    .collect();
                if removal {
                    parts.extend(item.full.state.removal.map(Part::Removal));
                }
                if keep {
                    parts.extend(item.full.keep.map(Part::Keep));
                }
                let want = !known || parts != all;
                self.kept.insert(
                    (sibling, r),
                    Kept {
                        known,
                        delivered: parts,
                        want,
                        ..Kept::default()
                    },
                );
            }
            self.layers.insert(
                (serial, key),
                Held {
                    type_name: item.type_name,
                    full: item.full,
                    ..Held::default()
                },
            );
        }
        for (sibling, h) in delivered {
            if let Some(s) = self.sib.get_mut(&sibling) {
                s.fdelivered.insert(h);
            }
        }
        Ok(())
    }

    /// The `FORWARD` messages the device sends a sibling now: one for every kept message
    /// that is due for it, sender by sender and in the order of section 20.3. A forward
    /// that it still keeps goes again as the same message; every other is a new forward,
    /// with the next id.
    pub(super) fn forward_due(&mut self, sibling: &Key) -> Result<Vec<Vec<u8>>, Error> {
        let open = self.requests.contains_key(sibling);
        let Some(s) = self.sib.get_mut(sibling) else {
            return Ok(Vec::new());
        };
        if open && !s.fanswer {
            // No FORWARD while its own request is open, apart from an answer (20.3).
            return Ok(Vec::new());
        }
        s.fanswer = false;
        let mut out = Vec::new();
        for serial in self.ordered() {
            let kept: Vec<(Vec<u8>, Option<String>)> = match self.senders.get(&serial) {
                Some(sender) => sender
                    .kept()
                    .into_iter()
                    .map(|(m, t)| (m.to_vec(), t.map(str::to_owned)))
                    .collect(),
                None => continue,
            };
            for (raw, text) in kept {
                let h = sha(&raw);
                let skip = self.sib.get(sibling).is_none_or(|s| {
                    s.fdelivered.contains(&h) || s.fsettled.contains(&h) || s.fgone.contains(&h)
                });
                if skip {
                    continue;
                }
                if kind_of(&raw) == Some(Kind::Proposal)
                    && self.offer_first(sibling, &raw, &mut out)?
                {
                    continue; // the schemas of its entries are offered first
                }
                let again = self.sib.get(sibling).and_then(|s| {
                    s.forwards
                        .values()
                        .find(|f| f.hash == h)
                        .map(|f| f.id.clone())
                });
                let id = match &again {
                    Some(id) => id.clone(),
                    None => self
                        .forward_ids
                        .front()
                        .cloned()
                        .ok_or_else(|| wire::unwritable("no id for a forward is left"))?,
                };
                let datum = json!({"to": hex(sibling), "message": hex(&raw), "schema": text});
                let m = message(
                    &self.seed,
                    Kind::Forward,
                    Some((&id, 1)),
                    body_json("axt.Forward", &datum)?,
                )?;
                if m.len() > MAX_MESSAGE_BYTES {
                    continue; // a message that does not fit is not forwarded (20.3)
                }
                if again.is_none() {
                    self.forward_ids.pop_front();
                }
                let day = self.day;
                if let Some(s) = self.sib.get_mut(sibling) {
                    s.forwards.insert(
                        uuid_key(&id).unwrap_or(0),
                        super::Forward {
                            hash: h,
                            day,
                            id,
                            serial,
                        },
                    );
                    s.fgone.insert(h);
                }
                out.push(m);
            }
        }
        Ok(out)
    }

    /// Whether a kept `PROPOSAL` waits for the sibling's acceptance of the schema of an
    /// entry: the device offers each such schema whose text it keeps, in an offer of its
    /// own, unless one is open.
    fn offer_first(
        &mut self,
        sibling: &Key,
        raw: &[u8],
        out: &mut Vec<Vec<u8>>,
    ) -> Result<bool, Error> {
        let Some(d) = envelope::decode_message(raw)
            .ok()
            .and_then(|e| read_body(Kind::Proposal, &e.body))
        else {
            return Ok(false);
        };
        let mut prints: Vec<SchemaPrint> = Vec::new();
        for f in wire::list(&d, "fields") {
            if let Some(p) = wire::fixed::<8>(f, "schema")
                && !prints.contains(&p)
            {
                prints.push(p);
            }
        }
        let mut waits = false;
        for print in prints {
            let Some(text) = self.schemas.get(&print).cloned() else {
                continue;
            };
            let (answered, pending) = match self.sib.get(sibling) {
                Some(s) => (
                    s.accepted.contains(&print) || s.declined.contains(&print),
                    s.pending.values().any(|(p, _)| *p == print),
                ),
                None => (true, false),
            };
            if answered {
                continue;
            }
            waits = true;
            if !pending {
                out.push(self.offer(sibling, print, &text, 0)?);
            }
        }
        Ok(waits)
    }

    /// A kept message is no longer delivered to a sibling, and so due for it again
    /// (section 20.2).
    pub(super) fn undeliver(&mut self, sibling: &Key, h: &Hash) {
        if let Some(s) = self.sib.get_mut(sibling) {
            s.fdelivered.remove(h);
            s.fsettled.remove(h);
            s.fgone.remove(h);
        }
    }

    /// The kept record messages signed with that key for which `NOT_ACCEPTED` of the
    /// sibling had settled a forward are due for it again (section 20.2).
    pub(super) fn refused_again(&mut self, sibling: &Key, key: &Key) {
        let refused: Vec<Hash> = self
            .sib
            .get(sibling)
            .map(|s| s.frefused.iter().copied().collect())
            .unwrap_or_default();
        for h in refused {
            if self.signer_of(&h).as_ref() == Some(key)
                && let Some(s) = self.sib.get_mut(sibling)
            {
                s.frefused.remove(&h);
                s.fsettled.remove(&h);
                s.fgone.remove(&h);
            }
        }
    }

    /// The outcome of a forward: it settles the forward and delivers its kept message, if
    /// the device still keeps it (sections 18.4 and 20.2).
    pub(super) fn forward_outcome(&mut self, sibling: &Key, key: Id) {
        let Some(f) = self
            .sib
            .get_mut(sibling)
            .and_then(|s| s.forwards.remove(&key))
        else {
            return;
        };
        if self.kept_hashes().contains(&f.hash)
            && let Some(s) = self.sib.get_mut(sibling)
        {
            s.fdelivered.insert(f.hash);
        }
        if let Some(removed) = self.removal_of(&f.hash) {
            self.refused_again(sibling, &removed); // the sibling now has the removal
        }
        // An outcome for a forward of the sender: a layer that waited goes, unless it got
        // RECORD_UNKNOWN twice in a row (section 21.5).
        for ((s, r), kept) in &mut self.kept {
            if s == sibling
                && kept.waiting
                && matches!(r, Ref::Layer(serial, _) if *serial == f.serial)
                && kept.unknowns < 2
            {
                kept.waiting = false;
                kept.want = true;
            }
        }
    }

    /// An error of a sibling about a forward that the device still keeps (section 18.4).
    pub(super) fn forward_error(
        &mut self,
        sibling: &Key,
        key: Id,
        code: &str,
        fingerprint: Option<SchemaPrint>,
    ) {
        let Some(h) = self
            .sib
            .get(sibling)
            .and_then(|s| s.forwards.get(&key))
            .map(|f| f.hash)
        else {
            return;
        };
        let signer = self.signer_of(&h);
        let Some(s) = self.sib.get_mut(sibling) else {
            return;
        };
        if code == "FORMAT_UNSUPPORTED" && fingerprint.is_some() && fingerprint == envelope_print()
        {
            s.fgone.remove(&h); // again in the chosen format: the same message
        } else if code == "NOT_ACCEPTED"
            && signer.is_some_and(|k| s.facked.contains(&k))
            && !s.fretried.contains(&h)
        {
            // After the device acknowledged the sibling's removal of that key: due again,
            // once.
            s.forwards.remove(&key);
            s.fretried.insert(h);
            s.fgone.remove(&h);
        } else {
            if code == "NOT_ACCEPTED" {
                s.frefused.insert(h);
            }
            s.forwards.remove(&key); // settled: that forward is not sent again
            s.fsettled.insert(h);
        }
    }
}

/// The message becomes the sender's layer of the record and its kept message (sections
/// 19.5 and 20.1): a `DATA` makes the record there, with the full name of its schema as
/// its type, and a `DELETE` leaves a tombstone, which keeps the type the record had.
pub(super) fn keep_record(
    sender: &mut Sender,
    key: Id,
    rec: &envelope::RecordRef,
    kind: Kind,
    type_name: Option<String>,
    (message, text): (Vec<u8>, Option<String>),
    values: Vec<(String, Vec<u8>)>,
) {
    let old = sender.records.get(&key);
    let type_name = match kind {
        Kind::Delete | Kind::Withdraw if type_name.is_none() => {
            old.and_then(|o| o.type_name.clone())
        }
        _ => type_name,
    };
    // A DELETE keeps beside the tombstone the DATA with the highest version below it
    // that the device took; a DATA has nothing beside it.
    let beside = match (kind, old) {
        (Kind::Data, _) | (_, None) => None,
        (_, Some(old)) if old.there => Some(Box::new(old.clone())),
        (_, Some(old)) => old.beside.clone(),
    };
    if let Some(text) = &text
        && let Ok(schema) = Schema::parse(text)
    {
        sender
            .schemas
            .entry(schema.fingerprint().0)
            .or_insert_with(|| text.clone());
    }
    sender.records.insert(
        key,
        Received {
            type_name,
            version: rec.version,
            there: kind == Kind::Data,
            message,
            schema: text,
            values,
            beside,
        },
    );
    sender.ids.entry(key).or_insert_with(|| rec.id.clone());
}

impl Device {
    /// Steps 4 to 16 of section 18.3: a `FORWARD` of a sibling.
    pub(super) fn on_forward(
        &mut self,
        _sender: &Key,
        _rec: &envelope::RecordRef,
        _d: &Value,
    ) -> Result<super::Receipt, super::Fault> {
        Err(super::reject(
            crate::error::ErrorCode::NotAccepted,
            "TODO forwards",
        ))
    }

    /// A `PROPOSAL` or `PROPOSAL_REPLY` of a sibling.
    pub(super) fn proposal_of_sibling(
        &mut self,
        _kind: Kind,
        _rec: &envelope::RecordRef,
        _body: &[u8],
    ) -> Result<super::Receipt, super::Fault> {
        Err(super::reject(
            crate::error::ErrorCode::NotAccepted,
            "TODO proposals",
        ))
    }

    pub(super) fn layer_moved(&mut self, _r: (u64, Id)) {}

    pub(super) fn later_ack(&mut self, _r: (u64, Id)) {}
}
