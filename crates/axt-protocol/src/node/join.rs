//! Joining a device set and adding a device to it (`spec/keys.md`, section 5.2), as the
//! store of the app sees it.

use std::collections::BTreeSet;

use serde_json::{Value as Json, json};

use super::{
    AxtNode, Signer, Store, axt_body, key_of_hex, load_own_set, load_receiver, read_json,
    receive_chain_with_own_set, save_senders, unreadable, write_json,
};
use crate::device_sets::{
    JoinAction, Key, Member, answer_device_join, join_proof, takes_join_chain,
};
use crate::ed25519::sign;
use crate::envelope::Kind;
use crate::error::{Error, ErrorCode};
use crate::signing::device_add_proof_bytes;
use crate::value::{Value, hex};

/// The store key of a `DEVICE_JOIN` that the app sent and no chain has answered yet: the
/// key that sent it and the member it went to.
const JOIN: &str = "join";

/// A body of fixed fields.
fn fixed_body(fields: [(&str, &[u8]); 2]) -> Value {
    Value::Record(
        fields
            .into_iter()
            .map(|(name, bytes)| (name.to_owned(), Value::Fixed(bytes.to_vec())))
            .collect(),
    )
}

impl<S: Store> AxtNode<S> {
    /// What the app, as the member, does with the `DEVICE_JOIN` `message` in a connection
    /// its join code opened, when `first` is the key of the first `DEVICE_JOIN` of that
    /// code (`spec/keys.md`, section 5.2).
    ///
    /// # Errors
    ///
    /// The errors of [`answer_device_join`]; [`Error::Store`] when the store fails.
    pub(crate) fn answer_join(
        &self,
        message: &[u8],
        first: Option<&Key>,
    ) -> Result<JoinAction, Error> {
        let own = load_own_set(&self.store, &self.public_key)?;
        let current: BTreeSet<Key> = own
            .current
            .iter()
            .filter(|key| **key != self.public_key)
            .copied()
            .collect();
        let member = Member {
            key: &self.public_key,
            current: &current,
            removed: &own.removed,
        };
        answer_device_join(message, &member, first)
    }

    /// The app's user confirms the `DEVICE_JOIN` `message`: the app checks it again,
    /// signs the `DEVICE_ADD` with its proof and keeps it in the chain of its set (step 4).
    /// Nothing is signed for a key that is a current key of the set already.
    ///
    /// # Errors
    ///
    /// `DEVICE_REJECTED` for a `DEVICE_JOIN` the app does not act on or its set does not
    /// take; the errors of [`AxtNode::answer_join`].
    pub(crate) fn add_joined_device(&mut self, message: &[u8]) -> Result<(), Error> {
        let (device, proof) = join_proof(message)?;
        match self.answer_join(message, Some(&device))? {
            JoinAction::Ask => {}
            JoinAction::SendChain => return Ok(()),
            JoinAction::Ignore => {
                return Err(Error::axt(
                    ErrorCode::DeviceRejected,
                    "the DEVICE_JOIN is not for this device",
                ));
            }
        }
        let body = axt_body(
            "axt.DeviceAdd",
            &fixed_body([("device", &device), ("proof", &proof)]),
            ErrorCode::InvalidMessage,
        )?;
        let add = Signer {
            seed: &self.signing_seed,
            public_key: self.public_key,
        }
        .message(Kind::DeviceAdd, None, body)?;
        self.live_chain(&add)?;
        if self.is_sibling(&device)? {
            Ok(())
        } else {
            Err(Error::axt(
                ErrorCode::DeviceRejected,
                "the set does not take the device",
            ))
        }
    }

    /// The app's `DEVICE_JOIN` to `member`, the key of a scanned join code. The store
    /// notes that the app's key sent it: from now on the key may be added by `member`
    /// at any time (`spec/keys.md`, section 5.2).
    ///
    /// # Errors
    ///
    /// [`Error::Store`] when the store fails.
    pub(crate) fn device_join(&mut self, member: &Key) -> Result<Vec<u8>, Error> {
        let proof = sign(
            &self.signing_seed,
            &device_add_proof_bytes(member, &self.public_key),
        );
        let body = axt_body(
            "axt.DeviceJoin",
            &fixed_body([("to", member), ("proof", &proof)]),
            ErrorCode::InvalidMessage,
        )?;
        let message = Signer {
            seed: &self.signing_seed,
            public_key: self.public_key,
        }
        .message(Kind::DeviceJoin, None, body)?;
        let sent = json!({"key": hex(&self.public_key), "member": hex(member)});
        self.store
            .transaction(|store| write_json(store, JOIN, &sent))?;
        Ok(message)
    }

    /// `NOT_ACCEPTED` when the app's key sent a `DEVICE_JOIN` to another member than
    /// `member` and is no device of that member's set: an installation whose join was not
    /// completed takes a new signing key before it sends anything else (`spec/keys.md`,
    /// section 5.2).
    ///
    /// # Errors
    ///
    /// `NOT_ACCEPTED` as above; [`Error::Store`] when the store fails.
    pub(crate) fn unfinished_join(&self, member: Option<&Key>) -> Result<(), Error> {
        let Some(json) = read_json(&self.store, JOIN)? else {
            return Ok(());
        };
        let key_at = |name: &str| {
            json.get(name)
                .and_then(Json::as_str)
                .and_then(key_of_hex)
                .ok_or_else(|| unreadable(JOIN))
        };
        let (key, to) = (key_at("key")?, key_at("member")?);
        if key != self.public_key || member == Some(&to) {
            return Ok(());
        }
        if load_own_set(&self.store, &self.public_key)?
            .current
            .contains(&to)
        {
            return Ok(());
        }
        Err(Error::axt(
            ErrorCode::NotAccepted,
            "a DEVICE_JOIN of this key was not completed: the app takes a new signing key",
        ))
    }

    /// `NOT_ACCEPTED` when the app may not join the set of `member`: its own set has, or
    /// has had, another device, unless `member` is one of its devices already, or its key
    /// sent a `DEVICE_JOIN` to another member (`spec/keys.md`, sections 5.1 and 5.2).
    ///
    /// # Errors
    ///
    /// `NOT_ACCEPTED` as above; [`Error::Store`] when the store fails.
    pub(crate) fn may_join(&self, member: &Key) -> Result<(), Error> {
        self.unfinished_join(Some(member))?;
        let own = load_own_set(&self.store, &self.public_key)?;
        let alone = own.current.len() == 1 && own.removed.is_empty();
        if alone || own.current.contains(member) {
            Ok(())
        } else {
            Err(Error::axt(
                ErrorCode::NotAccepted,
                "the app's set has or had another device",
            ))
        }
    }

    /// The app, as the new device, takes `chain`, the answer of `member` to its
    /// `DEVICE_JOIN`, by step 5 of `spec/keys.md`, section 5.2: it keeps the chain as the
    /// chain of its set and is a device of it. `false`, taking nothing, when a check fails.
    ///
    /// # Errors
    ///
    /// [`Error::Store`] when the store fails.
    pub(crate) fn take_join_chain(
        &mut self,
        member: &Key,
        chain: &[Vec<u8>],
    ) -> Result<bool, Error> {
        if !takes_join_chain(chain, member, &self.public_key) {
            return Ok(false);
        }
        let public_key = self.public_key;
        let taken = self.store.transaction(|store| {
            let mut receiver = load_receiver(store)?;
            let own = receive_chain_with_own_set(store, &mut receiver, &public_key, chain)?;
            if !own.current.contains(&public_key) || !own.current.contains(member) {
                return Err(Error::axt(
                    ErrorCode::JoinInvalid,
                    "the chain does not add the device to the member's set",
                ));
            }
            // The whole chain is the history of the set, on the word of the member.
            let hexes = |keys: &BTreeSet<Key>| keys.iter().map(|k| hex(k)).collect::<Vec<_>>();
            write_json(
                store,
                "own_set",
                &json!({
                    "current": hexes(&own.current),
                    "removed": hexes(&own.removed),
                    "chain": chain.iter().map(|m| hex(m)).collect::<Vec<_>>(),
                }),
            )?;
            save_senders(store, &receiver)?;
            store.delete(JOIN).map_err(Error::store)
        });
        match taken {
            Ok(()) => Ok(true),
            Err(Error::Axt {
                code: ErrorCode::JoinInvalid,
                ..
            }) => Ok(false),
            Err(e) => Err(e),
        }
    }
}
