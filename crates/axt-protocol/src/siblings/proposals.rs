//! The proposals of other apps that a device keeps for its set (AXT `spec/shares.md`,
//! section 17.1): taken from the proposer or forwarded by a sibling, shown, answered,
//! stopped and dropped.

use std::collections::BTreeMap;

#[cfg(feature = "conformance")]
use serde_json::Value as Json;
use serde_json::json;

use crate::device_sets::Key;
use crate::envelope;
use crate::envelope::{Envelope, Kind, RecordRef};
use crate::error::ErrorCode;
use crate::limits::{SHARES_PROPOSAL_FIELD_NAME, SHARES_PROPOSAL_FIELDS};
use crate::records::element_lists_of;
use crate::schema::Schema;
use crate::sync::{self, Action, SchemaPrint, Stamping};
use crate::value::Value;
use crate::value::hex;

#[cfg(feature = "conformance")]
use super::others::Taken;
#[cfg(feature = "conformance")]
use super::senders::KeptProposal;
use super::wire::{self, read_body, sha, uuid_key};
use super::wire::{body_json, message};
#[cfg(feature = "conformance")]
use super::{Day, HOLDING_DAYS};
use super::{Device, Fault, Id, Part, Receipt, Ref, Sent, parts, reject};

/// How long a device keeps a proposal it does not show, in days.
#[cfg(feature = "conformance")]
const PROPOSAL_DAYS: Day = HOLDING_DAYS;

/// The answer of a user to a proposal.
#[cfg(feature = "conformance")]
pub(crate) type Answer = String;

/// Why the body of a `PROPOSAL`, decoded, is not valid (`spec/shares.md`, section 13.2).
fn proposal_problem(d: &Value) -> Option<&'static str> {
    if wire::text(d, "proposal_id").and_then(uuid_key).is_none() {
        return Some("proposal_id is no UUID in text form, or the nil or the max UUID");
    }
    let fields = wire::list(d, "fields");
    if fields.is_empty() || fields.len() > SHARES_PROPOSAL_FIELDS {
        return Some("not 1 to 4,096 entries in fields");
    }
    let names: Vec<&str> = fields
        .iter()
        .map(|f| wire::text(f, "name").unwrap_or_default())
        .collect();
    if names
        .iter()
        .any(|n| n.is_empty() || n.len() > SHARES_PROPOSAL_FIELD_NAME)
    {
        return Some("a field name that is not 1 to 512 bytes of UTF-8");
    }
    let mut seen: Vec<&str> = names.clone();
    seen.sort_unstable();
    seen.dedup();
    if seen.len() != names.len() {
        return Some("a field name twice");
    }
    None
}

/// The envelope and the decoded body of a kept `PROPOSAL`.
fn proposal_of(raw: &[u8]) -> Option<(Envelope, Value)> {
    let envelope = envelope::decode_message(raw).ok()?;
    let d = read_body(Kind::Proposal, &envelope.body)?;
    Some((envelope, d))
}

impl Device {
    /// A `PROPOSAL` of a sibling, which is no receiver; a `PROPOSAL_REPLY` of a sibling is
    /// ignored.
    pub(super) fn proposal_of_sibling(
        &mut self,
        kind: Kind,
        rec: &RecordRef,
        body: &[u8],
    ) -> Result<Receipt, Fault> {
        let nothing = Receipt {
            outcome: None,
            sent: Vec::new(),
        };
        let d = read_body(kind, body)
            .ok_or_else(|| reject(ErrorCode::InvalidMessage, "the body is not its kind's"))?;
        if wire::key(&d, "to") != Some(self.key) || kind == Kind::ProposalReply {
            return Ok(nothing);
        }
        if uuid_key(&rec.id).is_none() {
            return Err(reject(ErrorCode::RecordIdInvalid, "the id is no UUID"));
        }
        if rec.version < 1 {
            return Err(reject(ErrorCode::VersionInvalid, "a version below 1"));
        }
        if let Some(problem) = proposal_problem(&d) {
            return Err(reject(ErrorCode::InvalidMessage, problem));
        }
        Err(reject(
            ErrorCode::ProposalsNotTaken,
            "a sibling is no receiver",
        ))
    }

    /// A forwarded `PROPOSAL`: the checks of the body, of `to` and of the steps 2 to 4 of
    /// `spec/shares.md`, section 13.3, and then whether the device takes it as new.
    pub(super) fn forwarded_proposal(
        &mut self,
        signer: Key,
        inner: &Envelope,
        raw: &[u8],
    ) -> Result<bool, Fault> {
        let d = read_body(Kind::Proposal, &inner.body)
            .ok_or_else(|| reject(ErrorCode::InvalidMessage, "message: no axt.Proposal"))?;
        let to = wire::key(&d, "to").unwrap_or_default();
        if to != self.key && !self.siblings.contains(&to) && !self.removed.contains(&to) {
            return Err(reject(
                ErrorCode::InvalidMessage,
                "a PROPOSAL for a key of no device of the set",
            ));
        }
        let rec = inner
            .record
            .as_ref()
            .ok_or_else(|| reject(ErrorCode::InvalidMessage, "record missing"))?;
        let key = uuid_key(&rec.id)
            .ok_or_else(|| reject(ErrorCode::RecordIdInvalid, "the id of the message inside"))?;
        if rec.version < 1 {
            return Err(reject(
                ErrorCode::VersionInvalid,
                "the version of the message inside",
            ));
        }
        if let Some(problem) = proposal_problem(&d) {
            return Err(reject(ErrorCode::InvalidMessage, problem));
        }
        let serial = self.sender_of(&signer);
        if let Some(serial) = serial
            && self
                .keys_of(serial)
                .is_some_and(|k| k.removed.contains(&signer))
        {
            return Ok(false);
        }
        let serial = match serial {
            Some(serial) => serial,
            None => self.new_sender(signer),
        };
        let id = wire::text(&d, "proposal_id")
            .and_then(uuid_key)
            .unwrap_or(0);
        Ok(self.keep_proposal(serial, id, raw, key))
    }

    /// Section 13.4 of `spec/shares.md`, without a reply: whether the device takes the
    /// proposal as new.
    fn keep_proposal(&mut self, serial: u64, id: Id, raw: &[u8], key: Id) -> bool {
        if self.answers.contains_key(&(serial, id)) || self.stopped_for(serial, key) {
            return false;
        }
        let shows = self.shows(serial, key);
        let day = self.day;
        let Some(sender) = self.senders.get_mut(&serial) else {
            return false;
        };
        if let Some((held, _, held_day, held_shown)) = sender.proposals.get(&id).cloned() {
            // A repeat in other bytes: the one with the higher SHA-256 stands.
            if raw == held.as_slice() || sha(raw) < sha(&held) {
                return false;
            }
            sender
                .proposals
                .insert(id, (raw.to_vec(), key, held_day, held_shown));
            return true;
        }
        sender.proposals.insert(id, (raw.to_vec(), key, day, shows));
        true
    }

    /// Whether the app's records hold the proposals of the sender as stopped for the
    /// record.
    fn stopped_for(&self, serial: u64, key: Id) -> bool {
        self.stopped.contains(&(serial, Some(key))) || self.stopped.contains(&(serial, None))
    }

    /// Whether the device shows a proposal of the sender about the record of the set
    /// with that id: the record is there on it and shared with the proposer.
    fn shows(&self, serial: u64, key: Id) -> bool {
        let there = self
            .records
            .get(&key)
            .is_some_and(|h| !h.full.state.deleted());
        there && self.shares.get(&key).is_some_and(|s| s.contains(&serial))
    }

    /// The kept proposals that end, and those shown from now on (section 17.1).
    #[cfg(feature = "conformance")]
    pub(crate) fn tidy_proposals(&mut self) {
        let serials: Vec<u64> = self.senders.keys().copied().collect();
        for serial in serials {
            let current = self
                .keys_of(serial)
                .map(|k| k.current.clone())
                .unwrap_or_default();
            let held: Vec<(Id, KeptProposal)> = self
                .senders
                .get(&serial)
                .map(|s| s.proposals.iter().map(|(k, v)| (*k, v.clone())).collect())
                .unwrap_or_default();
            for (id, (raw, key, day, shown_then)) in held {
                let now = self.shows(serial, key);
                let signer = envelope::decode_message(&raw).map(|e| e.sender).ok();
                let stopped = self.stopped_for(serial, key);
                let elapsed = self.day.saturating_sub(day) >= PROPOSAL_DAYS;
                let Some(sender) = self.senders.get_mut(&serial) else {
                    continue;
                };
                if signer.is_none_or(|s| !current.contains(&s))
                    || stopped
                    || (shown_then && !now)
                    || (!shown_then && !now && elapsed)
                {
                    sender.proposals.remove(&id);
                } else if !shown_then && now {
                    sender.proposals.insert(id, (raw, key, day, true));
                }
            }
        }
    }

    /// A `PROPOSAL` that the proposer sent the device itself and that passed the steps 1
    /// to 9 of `spec/shares.md`, section 13.3: step 10.
    #[cfg(feature = "conformance")]
    pub(super) fn take_proposal(&mut self, m: &[u8], serial: u64) -> Result<(Taken, Sent), Fault> {
        let (envelope, d) =
            proposal_of(m).ok_or_else(|| reject(ErrorCode::InvalidMessage, "no PROPOSAL"))?;
        let rec = envelope
            .record
            .clone()
            .ok_or_else(|| reject(ErrorCode::InvalidMessage, "record missing"))?;
        let proposal_id = wire::text(&d, "proposal_id").unwrap_or_default().to_owned();
        let id = uuid_key(&proposal_id).unwrap_or(0);
        let key = uuid_key(&rec.id).unwrap_or(0);
        if let Some(answer) = self.answers.get(&(serial, id)).cloned() {
            // A repeat of an answered proposal: the reply again, to the key that signed
            // the repeat, with the record the app stored with the answer.
            let (stored_id, stored_version) = self
                .answered_records
                .get(&(serial, id))
                .cloned()
                .unwrap_or((rec.id.clone(), rec.version));
            let reply = self.reply(
                &envelope.sender,
                &proposal_id,
                &answer,
                (&stored_id, stored_version),
            )?;
            let mut sent = vec![reply];
            sent.extend(self.send_due()?);
            return Ok((Taken::Kept(false), sent));
        }
        let took = self.keep_proposal(serial, id, m, key);
        Ok((Taken::Kept(took), self.send_due()?))
    }

    /// A `PROPOSAL_REPLY` to `to`.
    fn reply(
        &self,
        to: &Key,
        proposal_id: &str,
        answer: &str,
        record: (&str, i64),
    ) -> Result<Vec<u8>, Fault> {
        let datum = json!({"to": hex(to), "proposal_id": proposal_id, "answer": answer});
        Ok(message(
            &self.seed,
            Kind::ProposalReply,
            Some(record),
            body_json("axt.ProposalReply", &datum)?,
        )?)
    }

    /// The schema with which the value of an entry decodes (`spec/shares.md`, sections
    /// 13.3 and 20.1), if the device can show it.
    fn can_show(&self, type_name: &str, name: &str, print: &SchemaPrint, value: &[u8]) -> bool {
        let schemas: Vec<Schema> = self
            .schemas
            .values()
            .filter_map(|t| Schema::parse(t).ok())
            .collect();
        let Some(writer) = self.schemas.get(print).and_then(|t| Schema::parse(t).ok()) else {
            return false;
        };
        let typed = |s: &Schema| s.record_name().as_deref() == Some(type_name);
        let depth = name.matches('/').count();
        let (field, _) = parts::part_of(name);
        let allowed = match depth {
            0 => typed(&writer),
            1 => typed(&writer) && element_lists_of(&writer).contains_key(field),
            2 => schemas.iter().any(|s| {
                typed(s)
                    && element_lists_of(s).get(field) == Some(&crate::records::ElementKey::Name)
            }),
            _ => false,
        };
        let decodes = allowed
            && parts::part_kind(&writer, name)
                .is_some_and(|kind| parts::decode_part(&kind, name, value).is_ok());
        decodes
            && schemas
                .iter()
                .any(|s| typed(s) && s.field_schema(field).is_some())
    }

    /// The keys that the order part of the list names, in its order.
    fn order(&self, key: Id, field: &str) -> Vec<String> {
        self.records
            .get(&key)
            .and_then(|h| h.full.state.fields.get(field))
            .and_then(|f| f.value.as_deref())
            .map(crate::shown::order_of)
            .unwrap_or_default()
    }

    /// The user answers on this device a proposal that it shows: the device records the
    /// answer, drops the kept `PROPOSAL`, sends the reply to the key that signed it if
    /// that key is not removed, and for `ACCEPTED` makes the proposed values one change.
    pub(crate) fn answer_proposal(
        &mut self,
        key: &Key,
        proposal_id: &str,
        answer: &str,
    ) -> Result<(bool, Sent), Fault> {
        let serial = self
            .sender_of(key)
            .ok_or_else(|| reject(ErrorCode::InvalidMessage, "no known sender"))?;
        let id = uuid_key(proposal_id).unwrap_or(0);
        let Some((raw, record_key, _, _)) = self
            .senders
            .get(&serial)
            .and_then(|s| s.proposals.get(&id))
            .cloned()
        else {
            return Err(reject(ErrorCode::InvalidMessage, "no kept proposal"));
        };
        let (envelope, d) =
            proposal_of(&raw).ok_or_else(|| reject(ErrorCode::InvalidMessage, "no PROPOSAL"))?;
        let rec = envelope.record.clone().unwrap_or(RecordRef {
            id: String::new(),
            version: 1,
        });
        let r = [self.draw(), self.draw()];
        if answer == "ACCEPTED" {
            let Some(held) = self.records.get(&record_key).cloned() else {
                return Ok((false, Vec::new()));
            };
            let entries: Vec<(String, Vec<u8>, SchemaPrint)> = wire::list(&d, "fields")
                .iter()
                .map(|f| {
                    (
                        wire::text(f, "name").unwrap_or_default().to_owned(),
                        wire::bytes(f, "value").unwrap_or_default().to_vec(),
                        wire::fixed::<8>(f, "schema").unwrap_or_default(),
                    )
                })
                .collect();
            if !entries
                .iter()
                .all(|(n, v, p)| self.can_show(&held.type_name, n, p, v))
            {
                return Ok((false, Vec::new()));
            }
            // Every proposed field is stamped, also one whose value the record holds.
            let mut values: BTreeMap<String, (Vec<u8>, SchemaPrint)> = entries
                .iter()
                .map(|(n, v, p)| (n.clone(), (v.clone(), *p)))
                .collect();
            for (name, value, print) in &entries {
                if name.matches('/').count() == 1 {
                    let (listed, element) = parts::part_of(name);
                    let element = element.unwrap_or_default().to_owned();
                    let order = self.order(record_key, listed);
                    let there = order.contains(&element);
                    let adds = value.first() == Some(&2);
                    if adds && !there {
                        let mut keys = order.clone();
                        keys.push(element);
                        values.insert(listed.to_owned(), (parts::order_value(&keys), *print));
                    } else if !adds && there {
                        let keys: Vec<String> =
                            order.into_iter().filter(|k| *k != element).collect();
                        values.insert(listed.to_owned(), (parts::order_value(&keys), *print));
                    }
                    continue;
                }
                let writer = self.schemas.get(print).and_then(|t| Schema::parse(t).ok());
                if !name.contains('/')
                    && let Some(writer) = writer
                    && element_lists_of(&writer).contains_key(name.as_str())
                {
                    // A whole list merged per element becomes the change of its parts.
                    values.remove(name);
                    let parts = parts::record_parts(&writer, &[(name.clone(), value.clone())]);
                    let mut now: Vec<String> = Vec::new();
                    for (part, bytes) in parts {
                        if part.contains('/') {
                            now.push(part.clone());
                        }
                        values.insert(part, (bytes, *print));
                    }
                    for (part, f) in &held.full.state.fields {
                        let gone = part.matches('/').count() == 1
                            && parts::part_of(part).0 == name
                            && f.value.as_deref().and_then(<[u8]>::first) == Some(&2)
                            && !now.contains(part);
                        if gone {
                            values.insert(part.clone(), (vec![0], *print));
                        }
                    }
                }
            }
            if let Some((_, first_print)) = values.values().next().cloned() {
                let done = sync::change(
                    Some(&held.full.state),
                    &self.key,
                    Action::Set(
                        values
                            .iter()
                            .map(|(n, (v, _))| (n.clone(), v.clone()))
                            .collect(),
                    ),
                    first_print,
                    Stamping {
                        now_ms: self.now_ms,
                        now_ms_state: self.now_ms,
                        highest: self.highest,
                        r,
                    },
                    held.to_pass,
                );
                let Some(mut state) = done.ok().filter(|d| d.made).and_then(|d| {
                    self.highest = d.highest;
                    d.state.map(|s| (s, d.to_pass))
                }) else {
                    return Ok((false, Vec::new()));
                };
                for (n, (_, print)) in &values {
                    if let Some(f) = state.0.fields.get_mut(n) {
                        f.schema = *print;
                    }
                }
                let before = held.full.parts();
                if let Some(h) = self.records.get_mut(&record_key) {
                    h.full.state = std::mem::take(&mut state.0);
                    h.to_pass = state.1;
                }
                let after = super::parts_of(self.records.get(&record_key));
                let due: std::collections::BTreeSet<Part> =
                    after.difference(&before).cloned().collect();
                self.due_for(Ref::Record(record_key), &due, None);
            }
        }
        self.answers.insert((serial, id), answer.to_owned());
        self.answered_records
            .insert((serial, id), (rec.id.clone(), rec.version));
        if let Some(s) = self.senders.get_mut(&serial) {
            s.proposals.remove(&id);
        }
        let signer = envelope.sender;
        let mut sent = Vec::new();
        if self
            .keys_of(serial)
            .is_some_and(|k| k.current.contains(&signer))
        {
            let pid = wire::text(&d, "proposal_id").unwrap_or_default().to_owned();
            sent.push(self.reply(&signer, &pid, answer, (&rec.id, rec.version))?);
        }
        sent.extend(self.send_due()?);
        Ok((true, sent))
    }

    /// The app's records come to hold the proposals of the sender as stopped, for the
    /// record with the id or for all records.
    #[cfg(feature = "conformance")]
    pub(crate) fn stop(&mut self, key: &Key, id: Option<&str>) -> Result<Sent, Fault> {
        let serial = self
            .sender_of(key)
            .ok_or_else(|| reject(ErrorCode::InvalidMessage, "no known sender"))?;
        self.stopped.insert((serial, id.and_then(uuid_key)));
        Ok(self.send_due()?)
    }

    /// The answer to a proposal reaches the device in the app's own records, from a
    /// sibling: it drops the kept `PROPOSAL` and sends no reply.
    pub(crate) fn answered_proposal(
        &mut self,
        key: &Key,
        proposal_id: &str,
        answer: &str,
    ) -> Result<Sent, Fault> {
        let serial = self
            .sender_of(key)
            .ok_or_else(|| reject(ErrorCode::InvalidMessage, "no known sender"))?;
        let id = uuid_key(proposal_id).unwrap_or(0);
        if self.answers.get(&(serial, id)).map(String::as_str) != Some("ACCEPTED") {
            // Of two answers, ACCEPTED stands.
            self.answers.insert((serial, id), answer.to_owned());
        }
        if let Some(s) = self.senders.get_mut(&serial) {
            s.proposals.remove(&id);
        }
        Ok(self.send_due()?)
    }

    /// The app's share records change on the device: the record is shared with the
    /// sender that has the key, or no longer.
    pub(crate) fn share(&mut self, id: &str, key: &Key, shared: bool) -> Result<Sent, Fault> {
        let (Some(serial), Some(record_key)) = (self.sender_of(key), uuid_key(id)) else {
            return Err(reject(
                ErrorCode::InvalidMessage,
                "no known sender or record",
            ));
        };
        let serials = self.shares.entry(record_key).or_default();
        if shared {
            serials.insert(serial);
        } else {
            serials.remove(&serial);
        }
        Ok(self.send_due()?)
    }

    /// What the app's records hold when the device begins: a record shared with the
    /// sender that has the key, the proposals of a sender stopped, an answer.
    #[cfg(feature = "conformance")]
    pub(crate) fn begin_shares(
        &mut self,
        shares: &[(String, Key)],
        stopped: &[(Key, Option<String>)],
        answers: &[(Key, String, Answer)],
    ) {
        for (id, key) in shares {
            if let (Some(serial), Some(record_key)) = (self.sender_of(key), uuid_key(id)) {
                self.shares.entry(record_key).or_default().insert(serial);
            }
        }
        for (key, id) in stopped {
            if let Some(serial) = self.sender_of(key) {
                self.stopped
                    .insert((serial, id.as_deref().and_then(uuid_key)));
            }
        }
        for (key, proposal_id, answer) in answers {
            if let Some(serial) = self.sender_of(key) {
                self.answers
                    .insert((serial, uuid_key(proposal_id).unwrap_or(0)), answer.clone());
            }
        }
        let serials: Vec<u64> = self.senders.keys().copied().collect();
        for serial in serials {
            let held: Vec<(Id, Id)> = self
                .senders
                .get(&serial)
                .map(|s| s.proposals.iter().map(|(p, v)| (*p, v.1)).collect())
                .unwrap_or_default();
            for (id, key) in held {
                let shows = self.shows(serial, key);
                if let Some(p) = self
                    .senders
                    .get_mut(&serial)
                    .and_then(|s| s.proposals.get_mut(&id))
                {
                    p.3 = shows;
                }
            }
        }
    }

    /// The proposals of the sender that has the key that the device keeps, and the
    /// answers the app's records hold to its proposals.
    #[cfg(feature = "conformance")]
    pub(crate) fn query_proposals(&self, key: &Key) -> Json {
        let Some(serial) = self.sender_of(key) else {
            return json!({"proposals": [], "answers": []});
        };
        let kept: Vec<Json> =
            self.senders
                .get(&serial)
                .map(|s| {
                    s.proposals
                    .values()
                    .map(|(raw, record_key, _, _)| {
                        let (envelope, d) = proposal_of(raw).unzip();
                        let id = self.ids.get(record_key).cloned().or_else(|| {
                            envelope.and_then(|e| e.record).map(|r| r.id)
                        });
                        json!({
                            "proposal_id": d.as_ref().and_then(|d| wire::text(d, "proposal_id")),
                            "id": id,
                            "message_hash": hex(&sha(raw)),
                            "shown": self.shows(serial, *record_key),
                        })
                    })
                    .collect()
                })
                .unwrap_or_default();
        let answers: Vec<Json> = self
            .answers
            .iter()
            .filter(|((s, _), _)| *s == serial)
            .map(|((_, id), a)| json!({"proposal_id": wire::uuid_text(*id), "answer": a}))
            .collect();
        json!({"proposals": kept, "answers": answers})
    }

    /// The `PROPOSAL` `m`, which the proposer sent the device itself in a live
    /// connection and which the node took at step 10 of `spec/shares.md`, section 13.3:
    /// kept and open, or kept in place of the copy it holds when its SHA-256 is the
    /// higher (section 13.4). Whether it kept it, and what it sends its siblings.
    pub(crate) fn keep_taken(&mut self, m: &[u8]) -> Result<(bool, Sent), Fault> {
        let (envelope, d) =
            proposal_of(m).ok_or_else(|| reject(ErrorCode::InvalidMessage, "no PROPOSAL"))?;
        let serial = self
            .sender_of(&envelope.sender)
            .ok_or_else(|| reject(ErrorCode::NotAccepted, "no known sender"))?;
        let id = wire::text(&d, "proposal_id")
            .and_then(uuid_key)
            .unwrap_or(0);
        let key = envelope
            .record
            .as_ref()
            .and_then(|r| uuid_key(&r.id))
            .unwrap_or(0);
        let took = self.keep_proposal(serial, id, m, key);
        Ok((took, self.send_due()?))
    }

    /// The `PROPOSAL` messages the device keeps, of every known sender, each with the id
    /// of its record of the set as the device holds it.
    pub(crate) fn kept_proposals(&self) -> Vec<(Vec<u8>, Option<String>)> {
        self.senders
            .values()
            .flat_map(|s| s.proposals.values())
            .map(|(raw, key, ..)| (raw.clone(), self.ids.get(key).cloned()))
            .collect()
    }

    /// The kept `PROPOSAL` messages of the known sender that has the key `signer`.
    pub(crate) fn kept_proposals_of(&self, signer: &Key) -> Vec<Vec<u8>> {
        self.sender_of(signer)
            .and_then(|serial| self.senders.get(&serial))
            .map(|s| s.proposals.values().map(|(raw, ..)| raw.clone()).collect())
            .unwrap_or_default()
    }

    /// Drops the kept proposal `proposal_id` of the known sender that has the key
    /// `signer`, without a reply (`spec/shares.md`, section 15.4).
    pub(crate) fn drop_proposal(&mut self, signer: &Key, proposal_id: &str) {
        let (Some(serial), Some(id)) = (self.sender_of(signer), uuid_key(proposal_id)) else {
            return;
        };
        if let Some(s) = self.senders.get_mut(&serial) {
            s.proposals.remove(&id);
        }
    }

    /// The answer that the app's records hold to the proposal `proposal_id` of the known
    /// sender that has the key `signer`, as the app tells it: `ACCEPTED`, `DECLINED`, or
    /// none, which the device forgets (`spec/shares.md`, section 15.1). An answer drops
    /// the kept proposal. What it sends its siblings.
    pub(crate) fn hold_answer(
        &mut self,
        signer: &Key,
        proposal_id: &str,
        answer: Option<&str>,
    ) -> Result<Sent, Fault> {
        if let Some(answer) = answer {
            return self.answered_proposal(signer, proposal_id, answer);
        }
        if let (Some(serial), Some(id)) = (self.sender_of(signer), uuid_key(proposal_id)) {
            self.answers.remove(&(serial, id));
            self.answered_records.remove(&(serial, id));
        }
        Ok(Vec::new())
    }

    /// The texts of the schemas the device holds.
    pub(crate) fn schema_texts(&self) -> Vec<String> {
        self.schemas.values().cloned().collect()
    }
}
