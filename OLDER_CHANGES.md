# Older changes

The changes of earlier versions of `axt-protocol`.

## [0.4.0] - 2026-12-08

### Added
- The example type Place of AXT 0.4.0 ships generated in `axt_protocol::examples` ([axtrs-37](https://github.com/paxel/axt-rust/issues/45)).

### Changed
- Conforms to AXT 0.4.0, which adds the relation kinds `axt.parent` and `axt.located_at`; `AXT_VERSION` is `"0.4.0"` ([axtrs-36](https://github.com/paxel/axt-rust/issues/44)).

## [0.3.0] - 2026-12-07

### Added
- `AxtNode::discard_received`, `undelete_received`, `keep_received` and `give_up_received` report the user's discard, take back, keep and give up of a received record to the other devices of the set ([axtrs-32](https://github.com/paxel/axt-rust/issues/38)).
- When the device answered `KEPT` for another app's record and the user then takes that app's message after all, on this device or on another device of the set, the other app gets an `ACK` with `APPLIED` (or `WITHDRAWN`) right after its `MANIFEST` in its next live connection with this device; none when a later message of that app came in between ([axtrs-34](https://github.com/paxel/axt-rust/issues/40)).
- An app can let other apps propose changes to the records it shares: `AxtNode::listen` and `AxtNode::connect` take `ProposalHandlers` that say who may propose and which answers the app holds, and show each proposal taken in a live connection; `AxtNode::proposals` lists the open ones and `AxtNode::answer_proposal` accepts (making the proposed change) or declines one, with the reply going to the proposing device at once or after its `MANIFEST` in the next live connection. Without the handlers a proposal is now answered with `PROPOSALS_NOT_TAKEN` instead of being dropped ([axtrs-35](https://github.com/paxel/axt-rust/issues/42)).
- A proposal taken on one device reaches the other devices of the set, which show it through `on_proposal` once they hold its record and list it in `AxtNode::proposals`; the user can answer it on any device, and the device where the user answers sends the reply, at once in a live connection with the proposing device or after its `MANIFEST` in the next one ([axtrs-31](https://github.com/paxel/axt-rust/issues/37)).

### Changed
- `AxtNode::listen` and `AxtNode::connect` take a new last parameter, an optional set of `ProposalHandlers`; pass `None` to take no proposals ([axtrs-35](https://github.com/paxel/axt-rust/issues/42)).
- `AxtNode::change_received` also changes a list merged per element (relations, extensions) of a received record, which it used to leave as the sender sent it: the other devices of the set get only the order and the elements that differ from the sender's, so the sender's later changes of other elements still show ([axtrs-33](https://github.com/paxel/axt-rust/issues/39)).

### Security

- serde_json 1.0.157, which fixes RUSTSEC-2026-0649 (a `RawValue` read from a map skipped JSON validation) and RUSTSEC-2026-0650 (untrusted JSON could overflow the stack).

## [0.2.0] - 2026-12-06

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
- A file of the app's own key is no first contact, and `AxtNode::apply` no longer keeps its records as records of a sender ([axtrs-25](https://github.com/paxel/axt-rust/issues/29)).
- A file of another device of the app's own set, known by a chain of the set, is no first contact either ([axtrs-23](https://github.com/paxel/axt-rust/issues/27)).

### Security

- `axt-protocol` requires curve25519-dalek 5.1.0, which fixes RUSTSEC-2026-0620 in the AVX-512 backend ([axtrs-16](https://github.com/paxel/axt-rust/issues/17)).

### Internal
- curve25519-dalek 5.0.0 → 5.1.0, sha2 0.11.1 → 0.11.2, jiff 1.0.2 → 1.0.3, and the fuzz crate's lockfile likewise ([axtrs-16](https://github.com/paxel/axt-rust/issues/17)).
- Workflow actions: setup-uv v10.3.3 → v10.4.0, codeql-action v4.39.3 → v4.39.5, scorecard-action v2.5.0 → v2.6.0 ([axtrs-16](https://github.com/paxel/axt-rust/issues/17)).

## [0.1.1] - 2026-11-25

### Changed

- `axt-protocol` no longer depends on `chacha20poly1305` and `hkdf`.

## [0.1.0] - 2026-11-25

### Added

- Conforms to AXT 0.2.0: passes every vector of the conformance categories `encoding` ([axtrs-4](https://github.com/paxel/axt-rust/issues/4)), `types` ([axtrs-6](https://github.com/paxel/axt-rust/issues/6)), `time` ([axtrs-7](https://github.com/paxel/axt-rust/issues/7)), `records` ([axtrs-10](https://github.com/paxel/axt-rust/issues/10)), `manifest` ([axtrs-9](https://github.com/paxel/axt-rust/issues/9)), `keys` ([axtrs-8](https://github.com/paxel/axt-rust/issues/8)), `protocol` ([axtrs-12](https://github.com/paxel/axt-rust/issues/12)), `shares` ([axtrs-13](https://github.com/paxel/axt-rust/issues/13)), `bricks` ([axtrs-5](https://github.com/paxel/axt-rust/issues/5)) and `file` ([axtrs-11](https://github.com/paxel/axt-rust/issues/11)).
- Live messages are read and written with their envelope, and schemas named by their CRC-64-AVRO fingerprint; records are generic values of the library's own `Value` type ([axtrs-4](https://github.com/paxel/axt-rust/issues/4)).
- Types are given as descriptions of typed fields, `TypeDescription`: the library validates them, derives their Avro schema and fingerprint, and checks record values against them; patterns run in time linear in the value ([axtrs-5](https://github.com/paxel/axt-rust/issues/5)).
- Records written with another version of a type are read by Avro 1.12 schema resolution: fields matched by name, a field the reader adds takes its default ([axtrs-6](https://github.com/paxel/axt-rust/issues/6)).
- The app hands the library the seeds of its Ed25519 signing key and its X25519 encryption key, `SigningSeed` and `EncryptionSeed`, which are zeroed when dropped; messages are signed and verified strictly, and sealed and opened for a receiver ([axtrs-8](https://github.com/paxel/axt-rust/issues/8)).
- `AxtNode` keeps the AXT state in a key-value `Store` that the app implements on its own storage; the app gives records their ids (`new_record_id`, UUID version 7) ([axtrs-10](https://github.com/paxel/axt-rust/issues/10)).
- Reading AXT files in two steps, `inspect` for a preview of the sender and what fits, then `apply`, which hands each record to the app inside the store's transaction ([axtrs-11](https://github.com/paxel/axt-rust/issues/11)).
- Writing AXT files of the records shared with one receiver, with the withdrawals it is owed, or whole for an app of the own user; a record goes to an app of another user without its links unless `OutgoingRecord::with_links` says a share lets them go along; versions are state stamps that keep rising after a restore from a backup ([axtrs-11](https://github.com/paxel/axt-rust/issues/11), [axtrs-13](https://github.com/paxel/axt-rust/issues/13)).
- The user's own changes of received records are kept per field or for the whole record, as the app's `RecordPolicy` chooses; relations and extensions merge per element, and extensions of types the app does not know are carried unchanged ([axtrs-10](https://github.com/paxel/axt-rust/issues/10)).
- Relations resolve across senders: `AxtNode::resolve` finds the record a relation points at, following the senders' device sets and joins, and `AxtNode::linked_from` lists the relations that point at a record ([axtrs-10](https://github.com/paxel/axt-rust/issues/10)).
- `axt-protocol-generate` writes typed Rust structs for the types of descriptions, which convert to and from `Value`, and the eight example types of AXT 0.2.0 ship generated in `axt_protocol::examples` ([axtrs-14](https://github.com/paxel/axt-rust/issues/14)).
