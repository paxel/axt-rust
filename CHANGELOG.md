# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [0.5.0]

### Added
- `QrPayload::is_same_phone` tells whether a text is a same-phone text of AXT 0.5.1: any address of `local` is a loopback address, in `127.0.0.0/8`, `::1` or `127.0.0.0/8` mapped into IPv6 ([axtrs-38](https://github.com/paxel/axt-rust/issues/47)).

### Changed
- Conforms to AXT 0.5.1, in which two apps on the same phone connect over loopback; `AXT_VERSION` is `"0.5.1"` ([axtrs-38](https://github.com/paxel/axt-rust/issues/47)).

---

Historical changes have been moved to [OLDER_CHANGES.md](OLDER_CHANGES.md).
