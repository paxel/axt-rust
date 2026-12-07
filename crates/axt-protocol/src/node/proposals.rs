//! The proposals of other apps that the app takes as the owner of its records, in live
//! connections (AXT `spec/shares.md`, sections 12 to 18; axtrs-35): the node takes a
//! `PROPOSAL` by section 13.3, keeps it in the device of the app's own set, shows it, and
//! replies to it once the app's user answers it.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::Arc;

use super::set::{in_device, record_value};
use super::{AxtNode, Store, load_own_set, load_receiver};
use crate::device_sets::{Key, KeyState};
use crate::envelope::{self, Envelope, Kind};
use crate::error::{Error, ErrorCode};
use crate::keys::SigningSeed;
use crate::proposals::{
    Entry, OpenProposal, OwnRecord, OwnerState, ProposalAnswer, ProposalOwner, ProposalReceiver,
    entries_of,
};
use crate::schema::Schema;
use crate::siblings::{Device, Fault, Held};
use crate::type_description::TypeDescription;
use crate::value::{Value, hex};

/// The handler that tells whether the known sender `sender` may propose changes of the
/// app's record `id`: the record is shared with it, or it is an app of the user's own
/// (`spec/shares.md`, section 12.2). It gets the store, the sender's name and the id.
pub type MayPropose<S> = Arc<dyn Fn(&S, &str, &str) -> bool + Send + Sync>;

/// The handler that gives the answer the app's records hold to the proposal
/// `proposal_id` of the known sender `sender` (`spec/shares.md`, section 15.1): `true` for
/// `ACCEPTED`, `false` for `DECLINED`, `None` for none. It gets the store, the sender's
/// name and the proposal's id.
pub type AnswerOf<S> = Arc<dyn Fn(&S, &str, &str) -> Option<bool> + Send + Sync>;

/// The handler that shows the app a proposal the node took.
pub type OnProposal = Arc<dyn Fn(&Proposal) + Send + Sync>;

/// What the app does with the proposals of other apps, the owner's side of
/// `spec/shares.md`, sections 12 to 18. The node keeps no shares and no answers: it asks
/// the app's records through these handlers each time it needs them.
pub struct ProposalHandlers<S> {
    /// Whether a sender may propose changes of a record.
    pub may_propose: MayPropose<S>,
    /// The answer the app's records hold to a proposal.
    pub answer_of: AnswerOf<S>,
    /// Gets each proposal the node takes from the proposer in a live connection, and
    /// each that a device of the app's set took and forwarded, once the merge with that
    /// device makes it one to show: its record is there and the sender may propose for
    /// it (`spec/shares.md`, section 17.1); again for a copy that takes the place of the
    /// one held. It gets it after the store's transaction, and must not call a method of
    /// the node or of the connection, whose locks its thread holds.
    pub on_proposal: OnProposal,
}

impl<S> Clone for ProposalHandlers<S> {
    fn clone(&self) -> Self {
        Self {
            may_propose: Arc::clone(&self.may_propose),
            answer_of: Arc::clone(&self.answer_of),
            on_proposal: Arc::clone(&self.on_proposal),
        }
    }
}

impl<S> fmt::Debug for ProposalHandlers<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProposalHandlers").finish_non_exhaustive()
    }
}

/// An open proposal of another app for a record of the app (`spec/shares.md`, section
/// 15.1).
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub struct Proposal {
    /// The name of the known sender that proposes.
    pub sender: String,
    /// The proposal's id.
    pub proposal_id: String,
    /// The id of the app's record.
    pub id: String,
    /// The version of the record that the proposer held when it proposed. The app may
    /// compare it with the record's version to tell its user that the record has changed
    /// since (section 15.3).
    pub version: i64,
    /// The proposed fields, in the order of the proposal.
    pub fields: Vec<ProposedField>,
}

impl Proposal {
    /// Whether every proposed value can be shown on this device, which
    /// [`AxtNode::answer_proposal`] needs for an acceptance (`spec/shares.md`, section
    /// 15.1).
    #[must_use]
    pub fn showable(&self) -> bool {
        self.fields.iter().all(|f| f.value.is_some())
    }
}

/// One proposed field of a [`Proposal`].
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub struct ProposedField {
    /// The name of the field, or of a part of a list merged per element.
    pub name: String,
    /// The proposed value, read with the schema of its entry and resolved against the
    /// app's type; `None` for a value this device cannot show so: a part of a list
    /// merged per element, a field the app's type lacks, or a value that does not resolve.
    pub value: Option<Value>,
}

/// The store key of a `PROPOSAL_REPLY` owed to the device `to` for `proposal_id`.
fn reply_key(to: &Key, proposal_id: &str) -> String {
    format!("{}{proposal_id}", reply_prefix(to))
}

fn reply_prefix(to: &Key) -> String {
    format!("reply/{}/", hex(to))
}

/// The envelope, the proposal id and the entries of a `PROPOSAL`.
fn proposal_parts(raw: &[u8]) -> Option<(Envelope, String, Vec<Entry>)> {
    let envelope = envelope::decode_message(raw).ok()?;
    if envelope.kind != Kind::Proposal {
        return None;
    }
    let body = envelope::decode_body(Kind::Proposal, &envelope.body).ok()?;
    let proposal_id = match body.field("proposal_id") {
        Some(Value::String(id)) => id.clone(),
        _ => return None,
    };
    let entries = entries_of(&body);
    Some((envelope, proposal_id, entries))
}

/// The types for which `manifest` takes proposals: the entries of `sends` whose
/// `proposals` is `true` (`spec/manifest.md`, section 3.7).
fn proposal_types(manifest: &Value) -> BTreeSet<String> {
    let Some(Value::Array(sends)) = manifest.field("sends") else {
        return BTreeSet::new();
    };
    sends
        .iter()
        .filter(|s| s.field("proposals") == Some(&Value::Boolean(true)))
        .filter_map(|s| match s.field("type") {
            Some(Value::String(name)) => Some(name.clone()),
            _ => None,
        })
        .collect()
}

/// The app's type of the record `held`: its reader among `readers`, or else the type it
/// was last written with.
fn app_type(
    held: &Held,
    device: &Device,
    readers: &BTreeMap<String, TypeDescription>,
) -> Option<Schema> {
    match readers.get(&held.type_name) {
        Some(reader) => Some(reader.schema().clone()),
        None => Schema::parse(&device.schema(&super::written_with(held))?).ok(),
    }
}

/// The proposed fields of `entries` as the app's type of `held` shows them (section
/// 15.1): each top-level field read with the schema of its entry, resolved against the
/// app's type.
fn shown(
    entries: &[Entry],
    held: Option<&Held>,
    device: &Device,
    readers: &BTreeMap<String, TypeDescription>,
) -> Vec<ProposedField> {
    let app = held.and_then(|h| app_type(h, device, readers));
    entries
        .iter()
        .map(|entry| {
            let value = (!entry.name.contains('/')).then_some(()).and_then(|()| {
                let writer = Schema::parse(&device.schema(&entry.schema)?).ok()?;
                let from = writer.field_schema(&entry.name)?;
                let to = app.as_ref()?.field_schema(&entry.name)?;
                let resolution = from.resolution(&to).ok()?;
                from.decode_datum_as(&resolution, &entry.value).ok()
            });
            ProposedField {
                name: entry.name.clone(),
                value,
            }
        })
        .collect()
}

/// The kept `PROPOSAL` messages that the device shows now, each with its proposal
/// (`spec/shares.md`, section 17.1): of a current key of a sender the node knows, whose
/// record is there and not deleted, whose answer the app's records do not hold, and whose
/// sender may propose for the record. Asks `handlers` and changes nothing.
pub(super) fn showable<S: Store>(
    store: &S,
    device: &Device,
    readers: &BTreeMap<String, TypeDescription>,
    handlers: &ProposalHandlers<S>,
) -> Result<Vec<(Vec<u8>, Proposal)>, Error> {
    let receiver = load_receiver(store)?;
    let mut out = Vec::new();
    for (raw, _) in device.kept_proposals() {
        let Some((envelope, proposal_id, entries)) = proposal_parts(&raw) else {
            continue;
        };
        let (Some(known), Some(rec)) = (
            receiver.current_sender_of(&envelope.sender),
            envelope.record,
        ) else {
            continue;
        };
        let Some(held) = device.record(&rec.id).filter(|h| !h.full.state.deleted()) else {
            continue;
        };
        if (handlers.answer_of)(store, &known.name, &proposal_id).is_some()
            || !(handlers.may_propose)(store, &known.name, &rec.id)
        {
            continue;
        }
        let proposal = Proposal {
            sender: known.name.clone(),
            proposal_id,
            fields: shown(&entries, Some(held), device, readers),
            id: rec.id,
            version: rec.version,
        };
        out.push((raw, proposal));
    }
    Ok(out)
}

/// The answer as its symbol.
fn word(accepted: bool) -> &'static str {
    if accepted { "ACCEPTED" } else { "DECLINED" }
}

impl<S: Store> AxtNode<S> {
    /// Processes a `PROPOSAL` of the other app of a live connection, the key `signer`,
    /// after its valid `MANIFEST` (`spec/shares.md`, sections 13.3 and 13.4), in one
    /// transaction of the store: the replies to it, an `ERROR` or the `PROPOSAL_REPLY` to
    /// a repeat of an answered proposal. Without `handlers` the app takes no proposals,
    /// and every valid one gets `PROPOSALS_NOT_TAKEN`. A proposal taken goes to the
    /// handlers' `on_proposal` after the transaction.
    pub(crate) fn live_proposal(
        &mut self,
        message: &[u8],
        handlers: Option<&ProposalHandlers<S>>,
    ) -> Result<Vec<Vec<u8>>, Error> {
        let Ok(envelope) = envelope::decode_message(message) else {
            return Ok(Vec::new());
        };
        let signer = envelope.sender;
        let context = self.device_context();
        let seed = SigningSeed::new(*self.signing_seed.as_bytes());
        let public_key = self.public_key;
        let types = proposal_types(&self.manifest);
        let ((replies, taken), stepped) = self.store.transaction(|store| {
            let receiver = load_receiver(store)?;
            let Some(known) = receiver.current_sender_of(&signer).cloned() else {
                return Ok(((Vec::new(), None), None));
            };
            let own = load_own_set(store, &public_key)?;
            let (value, stepped) = in_device(store, &context, |store, device, readers| {
                device.meet(&signer);
                let mut sent = Vec::new();
                let proposal_id = envelope::decode_body(Kind::Proposal, &envelope.body)
                    .ok()
                    .and_then(|b| match b.field("proposal_id") {
                        Some(Value::String(id)) => Some(id.clone()),
                        _ => None,
                    });
                let rec = envelope.record.clone();
                let held = rec.as_ref().and_then(|r| device.record(&r.id).cloned());
                let mut answers = Vec::new();
                let mut records = Vec::new();
                if let Some(handlers) = handlers {
                    if let Some(proposal_id) = &proposal_id {
                        let answer = (handlers.answer_of)(store, &known.name, proposal_id);
                        sent.extend(
                            device
                                .hold_answer(&signer, proposal_id, answer.map(word))
                                .map_err(Fault::into_error)?,
                        );
                        if let (Some(answer), Some(rec)) = (answer, &rec) {
                            answers.push(ProposalAnswer {
                                receiver: known.name.clone(),
                                proposal_id: proposal_id.clone(),
                                answer: word(answer).to_owned(),
                                id: rec.id.clone(),
                                version: rec.version,
                            });
                        }
                    }
                    if let (Some(held), Some(rec)) = (&held, &rec) {
                        let shared = (handlers.may_propose)(store, &known.name, &rec.id);
                        sent.extend(
                            device
                                .share(&rec.id, &signer, shared)
                                .map_err(Fault::into_error)?,
                        );
                        records.push(OwnRecord {
                            id: rec.id.clone(),
                            type_name: held.type_name.clone(),
                            #[cfg(feature = "conformance")]
                            version: held.full.state.state_stamp.unwrap_or(0),
                            deleted: held.full.state.deleted(),
                            value: Value::Null,
                            shared: if shared {
                                BTreeSet::from([known.name.clone()])
                            } else {
                                BTreeSet::new()
                            },
                        });
                    }
                }
                let open = device
                    .kept_proposals_of(&signer)
                    .into_iter()
                    .filter_map(|raw| {
                        let (envelope, proposal_id, fields) = proposal_parts(&raw)?;
                        let record = envelope.record?;
                        Some(OpenProposal {
                            receiver: known.name.clone(),
                            proposal_id,
                            id: record.id,
                            #[cfg(feature = "conformance")]
                            version: record.version,
                            value_bytes: fields
                                .iter()
                                .fold(0usize, |n, f| n.saturating_add(f.value.len())),
                            message: Some(raw),
                            signer: Some(envelope.sender),
                            fields,
                        })
                    })
                    .collect();
                // The steps 1 to 9 as the owner of the named record alone; the proposer
                // gets every record with its links (section 20.2 is not checked).
                let mut owner = ProposalOwner::start(
                    seed,
                    OwnerState {
                        siblings: own
                            .current
                            .iter()
                            .filter(|k| **k != public_key)
                            .copied()
                            .collect(),
                        proposals: types,
                        schemas: device.schema_texts(),
                        receivers: vec![ProposalReceiver {
                            name: known.name.clone(),
                            current: known.current.clone(),
                            removed: known.removed.clone(),
                            own_user: false,
                            links: true,
                        }],
                        records,
                        #[cfg(feature = "conformance")]
                        readers: Some(
                            readers
                                .iter()
                                .map(|(n, r)| (n.clone(), r.schema_text().to_owned()))
                                .collect(),
                        ),
                        open,
                        answers,
                        stops: Vec::new(),
                    },
                )?;
                let received = owner.receive(message)?;
                let mut taken = None;
                if matches!(received.result, "taken" | "replaced") {
                    let (took, more) = device.keep_taken(message).map_err(Fault::into_error)?;
                    sent.extend(more);
                    if took
                        && let (Some(proposal_id), Some(rec), Some((_, _, entries))) =
                            (proposal_id, rec, proposal_parts(message))
                    {
                        taken = Some(Proposal {
                            sender: known.name.clone(),
                            proposal_id,
                            fields: shown(&entries, held.as_ref(), device, readers),
                            id: rec.id,
                            version: rec.version,
                        });
                    }
                }
                Ok(((received.replies, taken), sent))
            })?;
            Ok((value, Some(stepped)))
        })?;
        if let Some(stepped) = stepped {
            self.stepped(stepped);
        }
        if let (Some(handlers), Some(taken)) = (handlers, &taken) {
            (handlers.on_proposal)(taken);
        }
        Ok(replies)
    }

    /// The open proposals of other apps for the app's records, which its user answers
    /// with [`AxtNode::answer_proposal`] (`spec/shares.md`, section 15.1): those taken in
    /// live connections, and those a device of the app's set took and forwarded, of a
    /// sender the app knows. The node
    /// asks `handlers` about each: one whose answer the app's records hold, one whose
    /// record is no longer there, and one whose sender may no longer propose for it are
    /// dropped without a reply (section 15.4), and one whose key the proposer removed;
    /// one whose record has not reached this device yet waits for it.
    ///
    /// # Errors
    ///
    /// `DEVICE_REJECTED` once the app's key is removed from its set, and [`Error::Store`]
    /// when the store fails; nothing is dropped then.
    pub fn proposals(&mut self, handlers: &ProposalHandlers<S>) -> Result<Vec<Proposal>, Error> {
        self.device_step(|store, device, readers| {
            let receiver = load_receiver(store)?;
            let mut out = Vec::new();
            let mut sent = Vec::new();
            for (raw, _) in device.kept_proposals() {
                let Some((envelope, proposal_id, entries)) = proposal_parts(&raw) else {
                    continue;
                };
                let signer = envelope.sender;
                // A key the proposer removed drops the proposal (section 17.1); one of
                // a sender the node does not know yet waits.
                if receiver.state_of(&signer) == KeyState::Removed {
                    device.drop_proposal(&signer, &proposal_id);
                    continue;
                }
                let known = receiver.current_sender_of(&signer).cloned();
                let (Some(known), Some(rec)) = (known, envelope.record) else {
                    continue;
                };
                if let Some(answer) = (handlers.answer_of)(store, &known.name, &proposal_id) {
                    sent.extend(
                        device
                            .hold_answer(&signer, &proposal_id, Some(word(answer)))
                            .map_err(Fault::into_error)?,
                    );
                    continue;
                }
                // A proposal whose record has not reached the device yet waits for it,
                // as one forwarded before the record's CHANGE (section 17.1).
                let Some(there) = device.record(&rec.id).cloned() else {
                    continue;
                };
                let held = (!there.full.state.deleted()).then_some(there);
                let allowed = held.is_some() && (handlers.may_propose)(store, &known.name, &rec.id);
                if held.is_some() {
                    sent.extend(
                        device
                            .share(&rec.id, &signer, allowed)
                            .map_err(Fault::into_error)?,
                    );
                }
                if !allowed {
                    device.drop_proposal(&signer, &proposal_id);
                    continue;
                }
                out.push(Proposal {
                    sender: known.name.clone(),
                    proposal_id,
                    id: rec.id,
                    version: rec.version,
                    fields: shown(&entries, held.as_ref(), device, readers),
                });
            }
            Ok((out, sent))
        })
    }

    /// The app's user answers the open proposal `proposal_id` of the known sender
    /// `sender` (`spec/shares.md`, sections 15.1 and 15.2): the node replies to the
    /// device that signed the proposal, at once when the app has a live connection with
    /// it and otherwise after its `MANIFEST` in the next one, and to none whose key the
    /// proposer removed. To accept, it makes every proposed value a change of its user of
    /// the record, each proposed field stamped, and gives the record's new value; to
    /// decline it gives `None`. The app keeps the answer in its own records, which
    /// `handlers` give back, before it releases the node: a repeat of the proposal that
    /// the node processes after the answer gets the reply again only if `answer_of` gives
    /// it (section 13.4).
    ///
    /// # Errors
    ///
    /// `NOT_ACCEPTED` for a proposal that is not open, as [`AxtNode::proposals`] would
    /// list it, which drops one no longer allowed; `VALUE_INVALID` for an acceptance of a
    /// proposal whose values this device cannot all show ([`Proposal::showable`]) or
    /// make into a change, which leaves it open; `DEVICE_REJECTED` once the app's key is
    /// removed from its set, and [`Error::Store`] when the store fails.
    pub fn answer_proposal(
        &mut self,
        handlers: &ProposalHandlers<S>,
        sender: &str,
        proposal_id: &str,
        accepted: bool,
    ) -> Result<Option<Value>, Error> {
        let open = self.proposals(handlers)?;
        let Some(proposal) = open
            .iter()
            .find(|p| p.sender == sender && p.proposal_id == proposal_id)
        else {
            return Err(Error::axt(
                ErrorCode::NotAccepted,
                format!("no open proposal {proposal_id} of {sender}"),
            ));
        };
        let cannot = || {
            Error::axt(
                ErrorCode::ValueInvalid,
                format!("proposal {proposal_id}: a value this device cannot show or take"),
            )
        };
        if accepted && !proposal.showable() {
            return Err(cannot());
        }
        let id = proposal.id.clone();
        let (value, to) = self.device_step(|store, device, readers| {
            let receiver = load_receiver(store)?;
            let signer = device
                .kept_proposals()
                .into_iter()
                .filter_map(|(raw, _)| proposal_parts(&raw))
                .map(|(envelope, pid, _)| (envelope.sender, pid))
                .find(|(signer, pid)| {
                    pid == proposal_id
                        && receiver
                            .current_sender_of(signer)
                            .is_some_and(|k| k.name == sender)
                })
                .map(|(signer, _)| signer)
                .ok_or_else(cannot)?;
            let (made, sent) = device
                .answer_proposal(&signer, proposal_id, word(accepted))
                .map_err(Fault::into_error)?;
            if !made {
                return Err(cannot());
            }
            let mut to = None;
            let mut others = Vec::new();
            for m in sent {
                match envelope::decode_message(&m) {
                    Ok(e) if e.kind == Kind::ProposalReply => {
                        store
                            .write(&reply_key(&signer, proposal_id), &m)
                            .map_err(Error::store)?;
                        to = Some(signer);
                    }
                    _ => others.push(m),
                }
            }
            let value = if accepted {
                device
                    .record(&id)
                    .and_then(|held| record_value(held, device, readers.get(&held.type_name)))
            } else {
                None
            };
            Ok(((value, to), others))
        })?;
        if let Some(to) = to {
            self.replies_waiting.insert(to);
        }
        Ok(value)
    }

    /// Whether `PROPOSAL_REPLY` messages may wait for the device `peer`.
    pub(crate) fn replies_wait_for(&self, peer: &Key) -> bool {
        self.replies_waiting.contains(peer)
    }

    /// The `PROPOSAL_REPLY` messages owed to the device `peer`, taken out of the store, to
    /// go in a live connection after its `MANIFEST`; those of a removed key are dropped
    /// (`spec/shares.md`, sections 14.1 and 17.1).
    pub(crate) fn take_replies(&mut self, peer: &Key) -> Result<Vec<Vec<u8>>, Error> {
        self.replies_waiting.remove(peer);
        self.store.transaction(|store| {
            let current = load_receiver(store)?.state_of(peer) == KeyState::Current;
            let mut out = Vec::new();
            for key in store.list(&reply_prefix(peer)).map_err(Error::store)? {
                let message = store.read(&key).map_err(Error::store)?;
                store.delete(&key).map_err(Error::store)?;
                if current {
                    out.extend(message);
                }
            }
            Ok(out)
        })
    }
}
