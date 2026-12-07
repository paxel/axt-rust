//! What a live connection does with the app's store: the app of the connection, the
//! known senders, and the records received and sent (`spec/protocol.md`, sections 3 to
//! 7), each in one transaction of the store.

use std::collections::BTreeSet;

use super::others::{TAKEN, take_in_device, take_later};
use super::{
    AxtNode, OutgoingRecord, ProposalHandlers, RecordChange, RecordChangeKind, Signer, Store,
    axt_body, index, keep_received, load_held, load_own_set, load_receiver, now_ms,
    receive_chain_with_own_set, record_messages, revised_manifest, save_held, save_senders,
};
use crate::connection::Callbacks;
use crate::device_sets::{Key, KeyState, KnownSender};
use crate::envelope::{self, Kind};
use crate::error::{Error, ErrorCode};
use crate::keys::SigningSeed;
use crate::live_session::{LiveApp, Received};
use crate::local::{Role, hello_frame};
use crate::records::{HeldState, Outcome, record_key};
use crate::value::hex;

impl<S: Store> AxtNode<S> {
    /// The `HELLO` frame of the app in `role`, for the server certificate of SHA-256
    /// `certificate_sha256`.
    ///
    /// # Errors
    ///
    /// `DEVICE_REJECTED` once the app's key is removed from its set, which signs no `HELLO`;
    /// [`Error::Store`] when the store fails.
    pub(crate) fn hello(
        &self,
        role: Role,
        certificate_sha256: &[u8; 32],
    ) -> Result<Vec<u8>, Error> {
        self.not_removed()?;
        Ok(hello_frame(&self.signing_seed, role, certificate_sha256))
    }

    /// The app in a live connection with `peer`: its own `MANIFEST` with the revision of
    /// its content, its readers and its policy, and the senders the store knows.
    pub(crate) fn live_app(&mut self, peer: Key) -> Result<LiveApp, Error> {
        let Self {
            store, manifest, ..
        } = self;
        let manifest = store.transaction(|store| revised_manifest(store, manifest))?;
        let body = axt_body("axt.Manifest", &manifest, ErrorCode::ManifestInvalid)?;
        let readers = self
            .readers
            .iter()
            .map(|(name, reader)| (name.clone(), reader.schema_text().to_owned()))
            .collect();
        let seed = SigningSeed::new(*self.signing_seed.as_bytes());
        let receiver = load_receiver(&self.store)?;
        Ok(LiveApp::open(seed, &body, readers, BTreeSet::new(), peer)?
            .asking(self.policy, receiver))
    }

    /// What `key` is to the app: a current or a removed key of a known sender, a refused
    /// key, or unknown.
    pub(crate) fn key_state(&self, key: &Key) -> Result<KeyState, Error> {
        Ok(load_receiver(&self.store)?.state_of(key))
    }

    /// The app's user accepts `key`, a key it did not know, as the key of a new sender
    /// (`spec/keys.md`, section 3.2). `first` are the messages of the key that its live
    /// connection held for the device of the set until then, its chain and then its
    /// `MANIFEST`: they go to the device in the same transaction, and what it forwards
    /// goes to the siblings after it (`spec/sync.md`, section 17.2).
    pub(crate) fn accept_sender(&mut self, key: Key, first: &[Vec<u8>]) -> Result<(), Error> {
        let context = self.device_context();
        let mut stepped = None;
        self.store.transaction(|store| {
            let mut receiver = load_receiver(store)?;
            if receiver.state_of(&key) == KeyState::Unknown {
                receiver.senders.push(KnownSender {
                    name: hex(&key),
                    current: BTreeSet::from([key]),
                    ..KnownSender::default()
                });
                save_senders(store, &receiver)?;
            }
            if !first.is_empty() && receiver.current_sender_of(&key).is_some() {
                let messages: Vec<(Vec<u8>, Option<String>)> =
                    first.iter().map(|m| (m.clone(), None)).collect();
                stepped = take_in_device(store, &context, &messages, (false, false))?;
            }
            Ok(())
        })?;
        if let Some(stepped) = stepped {
            self.stepped(stepped);
        }
        Ok(())
    }

    /// Takes a `DEVICE_ADD` or a `DEVICE_REMOVE` of a live connection into the known
    /// senders of the store (`spec/keys.md`, section 5.5).
    pub(crate) fn live_chain(&mut self, message: &[u8]) -> Result<(), Error> {
        let public_key = self.public_key;
        let own = self.store.transaction(|store| {
            let mut receiver = load_receiver(store)?;
            let own =
                receive_chain_with_own_set(store, &mut receiver, &public_key, &[message.to_vec()])?;
            save_senders(store, &receiver)?;
            Ok(own)
        })?;
        // A removal of the app's own key (`spec/keys.md`, section 5.3).
        self.removed |= own.removed.contains(&public_key);
        Ok(())
    }

    /// Whether `key` is a key of the app's own set, current or removed: its own key or
    /// a device of its set.
    pub(crate) fn of_own_set(&self, key: &Key) -> Result<bool, Error> {
        let own = load_own_set(&self.store, &self.public_key)?;
        Ok(own.current.contains(key) || own.removed.contains(key))
    }

    /// Processes one message of the other app of a live connection with `live`. A
    /// record message of a known sender is processed in one transaction of the store:
    /// what the store holds of the record goes into `live`, and what `live` makes of it
    /// goes back into the store and, when it changes the record, to `on_record`. When the
    /// transaction fails, the acknowledgement `live` owes for it is dropped: an AXT error
    /// of the app's callbacks is reported to the other app with an `ERROR` of its code,
    /// and a failure of the store is the caller's.
    pub(crate) fn live_message(
        &mut self,
        live: &mut LiveApp,
        message: &[u8],
        callbacks: &mut Callbacks<S>,
        proposals: Option<&ProposalHandlers<S>>,
    ) -> Result<Received, Error> {
        let record = envelope::decode_message(message).ok().and_then(|envelope| {
            let record = envelope.record?;
            let kind = envelope.kind;
            let key = record_key(&record.id)?;
            matches!(kind, Kind::Data | Kind::Delete | Kind::Withdraw).then_some((
                envelope.sender,
                record.id,
                key,
            ))
        });
        let context = self.device_context();
        let mut stepped = None;
        let Some((sender_key, id, key)) = record else {
            if envelope::decode_message(message).is_ok_and(|e| e.kind == Kind::Offer) {
                // The descriptions of the types it accepts are kept with the answer.
                return self.store.transaction(|store| {
                    let received = live.receive(message)?;
                    keep_accepted(store, live)?;
                    Ok(received)
                });
            }
            if envelope::decode_message(message).is_ok_and(|e| e.kind == Kind::Proposal) {
                // A PROPOSAL to the app as the owner (`spec/shares.md`, section 13.3).
                let received = live.receive(message)?;
                if !received.proposal {
                    return Ok(received);
                }
                return Ok(Received {
                    replies: self.live_proposal(message, proposals)?,
                    ..Received::default()
                });
            }
            let Some(envelope) = envelope::decode_message(message)
                .ok()
                .filter(|e| TAKEN.contains(&e.kind))
            else {
                return live.receive(message);
            };
            // A MANIFEST of a current key of a known sender, or a message of the chain
            // of any key of one, goes to the device of the set as well (`spec/sync.md`,
            // section 17.2).
            let mut later = Vec::new();
            let received = self.store.transaction(|store| {
                let received = live.receive(message)?;
                let receiver = load_receiver(store)?;
                let known = if envelope.kind == Kind::Manifest {
                    receiver.current_sender_of(&envelope.sender)
                } else {
                    receiver.sender_of_key(&envelope.sender)
                };
                if let Some(known) = known {
                    stepped = take_in_device(
                        store,
                        &context,
                        &[(message.to_vec(), None)],
                        (false, false),
                    )?;
                    // The further ACKs owed to that sender follow its MANIFEST
                    // (`spec/sync.md`, section 22.3; axtrs-34).
                    if envelope.kind == Kind::Manifest {
                        later = take_later(store, &known.name)?;
                    }
                }
                Ok(received)
            })?;
            live.owe(later);
            if let Some(stepped) = stepped {
                self.stepped(stepped);
            }
            return Ok(received);
        };
        let Self { store, readers, .. } = self;
        let mut owes = false;
        let result = store.transaction(|store| {
            let receiver = load_receiver(store)?;
            let Some(sender) = receiver
                .current_sender_of(&sender_key)
                .map(|s| s.name.clone())
            else {
                return live.receive(message);
            };
            let held = load_held(store, &sender, &key)?;
            let value = if held.as_ref().is_some_and(|h| h.state == HeldState::There) {
                (callbacks.current_value)(store, &sender, &key)?
            } else {
                None
            };
            live.prime(&key, held, value);
            let received = live.receive(message)?;
            let Some(outcome) = received.outcome else {
                return Ok(received);
            };
            owes = true;
            // The device of the set keeps it and forwards it to the siblings, in the
            // same transaction; the outcome toward the other app stays the node's.
            let text = envelope::decode_message(message)
                .ok()
                .and_then(|e| live.writer_text(&e.body));
            if receiver.current_sender_of(&sender_key).is_some() {
                stepped = take_in_device(
                    store,
                    &context,
                    &[(message.to_vec(), text)],
                    (false, outcome == Outcome::Kept),
                )?;
            }
            let Some((held, value)) = live.held_of(&key) else {
                return Ok(received);
            };
            let (held, value) = (held.clone(), value.cloned());
            save_held(store, &sender, &key, &held)?;
            let schema = held.type_name.as_deref().and_then(|name| {
                readers
                    .get(name)
                    .map(|reader| reader.schema())
                    .or_else(|| live.offered_schema(name))
            });
            index(store, &sender, &key, value.as_ref(), schema)?;
            if matches!(
                outcome,
                Outcome::Applied | Outcome::Merged | Outcome::Withdrawn
            ) {
                let kind = if outcome == Outcome::Withdrawn {
                    RecordChangeKind::Withdrawn
                } else if value.is_some() {
                    RecordChangeKind::Changed
                } else {
                    RecordChangeKind::Deleted
                };
                (callbacks.on_record)(
                    store,
                    RecordChange {
                        sender,
                        id,
                        type_name: held.type_name,
                        value,
                        outcome,
                        kind,
                    },
                )?;
            }
            Ok(received)
        });
        if result.is_err() && owes {
            live.forget_last_ack();
        }
        if let (Ok(_), Some(stepped)) = (&result, stepped) {
            self.stepped(stepped);
        }
        match result {
            // The app rejected the record: it is reported, not acknowledged.
            Err(Error::Axt { code, field, .. }) => Ok(Received {
                replies: vec![live.report(message, code, field)?],
                ..Received::default()
            }),
            result => result,
        }
    }

    /// The user's answer to the offer `offer_id` of the other app in `live`, as
    /// [`LiveApp::answer_waiting`] gives it, with the descriptions of the types it
    /// accepts kept in the same transaction of the store.
    pub(crate) fn answer_offer(
        &mut self,
        live: &mut LiveApp,
        offer_id: &str,
        accepted: &[&str],
    ) -> Result<Vec<Vec<u8>>, Error> {
        self.store.transaction(|store| {
            let replies = live.answer_waiting(offer_id, accepted)?;
            keep_accepted(store, live)?;
            Ok(replies)
        })
    }

    /// The live messages of `shared`, the app's records shared with `to`, the other app
    /// of a live connection, each a `DATA` or a `DELETE` under its state stamp or the
    /// version of its content, as [`AxtNode::write_file`] gives them; `accepted` tells
    /// whether the other app accepted an offer of a type in the connection.
    ///
    /// # Errors
    ///
    /// `NOT_ACCEPTED` for a record of a type without an accepted offer, or a deletion
    /// without one of its type, or of any type for a record whose type the library does
    /// not hold, and once the app's key is removed from its set; and the errors of
    /// [`AxtNode::write_file`].
    pub(crate) fn live_records(
        &mut self,
        shared: &[OutgoingRecord<'_>],
        to: &Key,
        accepted: &dyn Fn(Option<&str>) -> bool,
    ) -> Result<Vec<Vec<u8>>, Error> {
        self.not_removed()?;
        let Self {
            store,
            signing_seed,
            public_key,
            clock,
            ..
        } = self;
        let signer = Signer {
            seed: signing_seed,
            public_key: *public_key,
        };
        let now = || now_ms(clock());
        store.transaction(|store| {
            for record in shared {
                let type_name = match &record.record {
                    Some((description, _)) => Some(description.name().to_owned()),
                    None => {
                        let id = crate::records::checked_record_key(&record.id)?;
                        crate::siblings::read_record(store, &id)?.map(|held| held.type_name)
                    }
                };
                if !accepted(type_name.as_deref()) {
                    return Err(Error::axt(
                        ErrorCode::NotAccepted,
                        format!("{}: no accepted offer of its type", record.id),
                    ));
                }
            }
            let mut types = Vec::new();
            record_messages(
                store,
                &signer,
                &now,
                shared,
                Some(to),
                false,
                true,
                &mut types,
            )
        })
    }
}

/// Keeps the descriptions of the types that `live` accepted since it was last asked.
fn keep_accepted<S: Store>(store: &mut S, live: &mut LiveApp) -> Result<(), Error> {
    for type_description in live.take_accepted_descriptions() {
        keep_received(store, &type_description)?;
    }
    Ok(())
}
