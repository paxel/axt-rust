# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [0.2.0]

### Added

- `TypeDescription::encode`, `decode` and `decode_from` store a single value of a type and read it back, also with a newer version of the type, in the Avro binary encoding ([axtrs-20](https://github.com/paxel/axt-rust/issues/24)).
- `QrPayload` makes the text of the QR code an app shows (`to_text`) and reads a scanned one by every rule of AXT (`parse`): the signing key, the local addresses and port, the relay and its mailbox, and whether it is a join code; the new error codes `QR_INVALID` and `QR_VERSION_UNSUPPORTED` reject a text that breaks them ([axtrs-21](https://github.com/paxel/axt-rust/issues/25)).
- `AxtNode::create`, `change`, `delete` and `undelete` report each step of the app's user: the library keeps the record's stamped state, stamps only the fields a change sets to another value, and sends the record in a file under its state stamp ([axtrs-24](https://github.com/paxel/axt-rust/issues/28)).
- `AxtNode::listen` and `AxtNode::connect` run live connections with other apps on the local network, over TLS 1.3 with a new certificate for each listen: one `Connection` per peer, with its own thread for the network and the `PING` frames; the app takes its events (opened, a key to accept, an offer waiting, answers, acknowledgements, closed) from `next_event`, offers and sends its records, and gets the records it accepts through `on_record` in its store's transaction, acknowledged after the commit ([axtrs-23](https://github.com/paxel/axt-rust/issues/27)).
- The devices of one set keep the same records over the local network: a live connection to another device of the app's own set exchanges the changes of `AxtNode::create`, `change`, `delete` and `undelete`, which reach the app through `on_record` as changed, deleted or undeleted, and a change made while the devices are apart goes with their next connection; the library keeps what each device has had in the app's store ([axtrs-25](https://github.com/paxel/axt-rust/issues/29)).
- A new device joins the set of a device of its owner: `AxtNode::listen` with `join` on shows a join code, whose `JoinRequest` the member's user answers with `accept_join` or `reject_join` after comparing the short fingerprint; `AxtNode::connect` takes the scanned code, and with a join code sends the join, takes the member's chain, and reports `Joined` or `Rejected`; after the join the connection goes on as one between two devices of the set. A join code leads a device whose set has or had another device to no connection ([axtrs-26](https://github.com/paxel/axt-rust/issues/30)).
- A device that another device of its set removes signs nothing more: its live connections end with `Removed`, `AxtNode::is_removed` tells it, and `listen`, `connect`, accepting a connection, `create`, `change`, `delete`, `undelete` and `write_file` fail with `DEVICE_REJECTED`; its data stays, and it comes back only with a new signing key and a new join ([axtrs-28](https://github.com/paxel/axt-rust/issues/32)).
- A record that goes with its extensions brings the descriptions of their types that the app knows, among `NodeConfig::readers` and the descriptions its store keeps: in every file of `write_file`, to another app in a live connection in an offer with a count of 0 when the type fits that app's manifest, and always to the other devices of the app's own set; an extension of a type the app does not know goes without one ([axtrs-27](https://github.com/paxel/axt-rust/issues/31)).
- The records of other apps reach every device of the set: a record, a deletion or a withdrawal that another app sends one device, live or in a file, goes on to the other devices, which get it through `on_record` with that app as the sender and know that app without a question; `AxtNode::change_received` and `delete_received` change or delete a received record for all devices of the set; a `STALE` of another app gives the record a new version for the next send; a file of the app's own set brings the records of the set the device does not hold yet; and the bookkeeping of the set follows the days of the node's clock ([axtrs-29](https://github.com/paxel/axt-rust/issues/34)).

### Changed

- A received change says what happened to the record, `RecordChange::kind`: changed, deleted, undeleted or withdrawn; 0.1.1 reported a deletion only as `value: None` ([axtrs-19](https://github.com/paxel/axt-rust/issues/23)).
- A file of the app's own key is no first contact, and `AxtNode::apply` no longer keeps its records as records of a sender; each is `IGNORED` ([axtrs-25](https://github.com/paxel/axt-rust/issues/29)).
- A file of another device of the app's own set, known by a chain of the set, is no first contact either, and its records are `IGNORED` as well ([axtrs-23](https://github.com/paxel/axt-rust/issues/27)).

### Security

- `axt-protocol` requires curve25519-dalek 5.1.0, which fixes RUSTSEC-2026-0620 in the AVX-512 backend ([axtrs-16](https://github.com/paxel/axt-rust/issues/17)).

### Internal
- curve25519-dalek 5.0.0 → 5.1.0, sha2 0.11.1 → 0.11.2, jiff 1.0.2 → 1.0.3, and the fuzz crate's lockfile likewise ([axtrs-16](https://github.com/paxel/axt-rust/issues/17)).
- Workflow actions: setup-uv v10.3.3 → v10.4.0, codeql-action v4.39.3 → v4.39.5, scorecard-action v2.5.0 → v2.6.0 ([axtrs-16](https://github.com/paxel/axt-rust/issues/17)).

---

Historical changes have been moved to [OLDER_CHANGES.md](OLDER_CHANGES.md).
