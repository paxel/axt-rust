# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [0.5.0]

### Added
- `QrPayload::is_same_phone` tells whether a text is a same-phone text of AXT 0.5.1: any address of `local` is a loopback address, in `127.0.0.0/8`, `::1` or `127.0.0.0/8` mapped into IPv6 ([axtrs-38](https://github.com/paxel/axt-rust/issues/47)).
- `AxtNode::listen_same_phone` listens for another app on the same phone, on `127.0.0.1` alone and a free port, and `Listener::same_phone_code` gives the same-phone text the app hands to the app its user picks as an `axt:` link ([axtrs-40](https://github.com/paxel/axt-rust/issues/49)).
- The README says what an app keeps to when two apps on one phone exchange: the app the user picks gets the text, a new text for every exchange, a foreground service on Android, and the file through the share sheet on iOS ([axtrs-42](https://github.com/paxel/axt-rust/issues/51)).

### Changed
- Conforms to AXT 0.5.1, in which two apps on the same phone connect over loopback; `AXT_VERSION` is `"0.5.1"` ([axtrs-38](https://github.com/paxel/axt-rust/issues/47)).
- `AxtNode::listen` refuses a loopback address with `InvalidInput`, since a code with one is a same-phone text; `AxtNode::listen_same_phone` listens for an app on the same phone ([axtrs-39](https://github.com/paxel/axt-rust/issues/48)).
- `AxtNode::connect` with a same-phone text connects to its loopback addresses only, and meets a key it does not know by trust on first use through `ConnectionEvent::KeyUnknown` instead of taking it as scanned in person; a same-phone text with `join` is refused with `InvalidInput` ([axtrs-41](https://github.com/paxel/axt-rust/issues/50)).

---

Historical changes have been moved to [OLDER_CHANGES.md](OLDER_CHANGES.md).
