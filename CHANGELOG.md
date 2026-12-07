# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [0.3.0]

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

---

Historical changes have been moved to [OLDER_CHANGES.md](OLDER_CHANGES.md).
