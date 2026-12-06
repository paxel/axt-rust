# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [0.3.0]

### Added
- `AxtNode::discard_received`, `undelete_received`, `keep_received` and `give_up_received` report the user's discard, take back, keep and give up of a received record to the other devices of the set ([axtrs-32](https://github.com/paxel/axt-rust/issues/38)).

### Changed
- `AxtNode::change_received` also changes a list merged per element (relations, extensions) of a received record, which it used to leave as the sender sent it: the other devices of the set get only the order and the elements that differ from the sender's, so the sender's later changes of other elements still show ([axtrs-33](https://github.com/paxel/axt-rust/issues/39)).

---

Historical changes have been moved to [OLDER_CHANGES.md](OLDER_CHANGES.md).
