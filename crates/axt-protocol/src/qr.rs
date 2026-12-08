//! The QR code of AXT: its payload and its text (AXT `spec/transports.md`, section 3).
//!
//! The library makes the text an app shows and reads the text an app scans; the app draws
//! the code and runs the camera. It draws the text in the alphanumeric mode of QR codes
//! (ISO/IEC 18004) with the error correction level M: every character of the text, the
//! letters A to Z, the digits 2 to 7 and the colon, is one of that mode.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::ed25519;
use crate::error::{Error, ErrorCode};
use crate::limits::{
    TRANSPORTS_QR_ADDRESSES, TRANSPORTS_QR_PAYLOAD, TRANSPORTS_QR_TEXT, TRANSPORTS_RELAY_URL,
};
use crate::manifest;
use crate::schemas;
use crate::sealing;
use crate::value::Value;

/// The payload version this library reads and writes, the first byte of a payload.
const PAYLOAD_VERSION: u8 = 1;

/// The scheme of the text, as written; a scanner takes it in either case.
const SCHEME: &str = "AXT:";

/// The alphabet of base32 (RFC 4648, section 6), in upper case.
const BASE32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// What a QR code of AXT carries (`axt.QrPayload`): the signing key of the installation
/// that shows it, and how to reach that installation on the local network, through a
/// relay, or both.
///
/// [`QrPayload::to_text`] gives the text to draw, [`QrPayload::parse`] reads a scanned
/// one. The app draws the text in the alphanumeric mode of QR codes with the error
/// correction level M (ISO/IEC 18004).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QrPayload {
    /// The Ed25519 public key of the installation that shows the code.
    pub signing_key: [u8; 32],
    /// Its X25519 public key for messages through a relay; present exactly when `relay`
    /// is.
    pub encryption_key: Option<[u8; 32]>,
    /// Where it listens on the local network while it shows the code.
    pub local: Option<QrLocal>,
    /// The relay and the mailbox for messages to it; present exactly when
    /// `encryption_key` is.
    pub relay: Option<QrRelay>,
    /// Whether the code is a join code, shown to a new device of the same owner; `local`
    /// is then present.
    pub join: bool,
}

/// Where the installation that shows a QR code listens on the local network.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QrLocal {
    /// One to four IP addresses, in the order in which a scanner tries them.
    pub addresses: Vec<IpAddr>,
    /// The TCP port, 1 to 65535.
    pub port: u16,
}

/// The relay and the mailbox at it into which other apps put messages for the
/// installation that shows a QR code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QrRelay {
    /// The base URL of the relay: an absolute `https` URL with a host, ending with a
    /// slash, without user information, query or fragment, at most 256 bytes.
    pub url: String,
    /// The id of the mailbox.
    pub mailbox: [u8; 32],
}

/// A rejection with `QR_INVALID`.
fn invalid(why: impl Into<String>) -> Error {
    Error::axt(ErrorCode::QrInvalid, why)
}

impl QrPayload {
    /// The text of the code: `AXT:` and the payload in base32, in upper case and without
    /// padding (`spec/transports.md`, sections 3.1 and 3.2).
    ///
    /// # Errors
    ///
    /// [`ErrorCode::QrInvalid`] for a payload that breaks a rule of section 3.1, such as a
    /// relay without an encryption key, a join code without `local`, or a port 0.
    pub fn to_text(&self) -> Result<String, Error> {
        self.check()?;
        let schema = schemas::axt_schema("axt.QrPayload")
            .ok_or_else(|| invalid("the schema axt.QrPayload is missing"))?;
        let datum = schema.encode_datum(&self.to_value()).map_err(invalid)?;
        let mut payload = Vec::with_capacity(datum.len().saturating_add(1));
        payload.push(PAYLOAD_VERSION);
        payload.extend_from_slice(&datum);
        Ok(text_of_payload(&payload))
    }

    /// Whether this is a same-phone text (`spec/transports.md`, section 3.4): any address
    /// of `local` is a loopback address, in `127.0.0.0/8`, `::1`, or an address of
    /// `127.0.0.0/8` mapped into IPv6. Its content decides, not the way the text arrived:
    /// its key is not confirmed in person, and a client connects to its loopback addresses
    /// only.
    #[must_use]
    pub fn is_same_phone(&self) -> bool {
        self.local
            .as_ref()
            .is_some_and(|local| local.addresses.iter().any(is_loopback))
    }

    /// Reads the text of a scanned code by every rule of `spec/transports.md`, sections
    /// 3.1 and 3.2: the scheme and the letters in either case, base32 without padding in
    /// the one text each payload has, the length limit before decoding, the payload
    /// version, and every rule of the payload.
    ///
    /// # Errors
    ///
    /// [`ErrorCode::QrVersionUnsupported`] for a payload of another version than `01`,
    /// which the app can tell its user is from a later version of AXT;
    /// [`ErrorCode::QrInvalid`] for anything else that is not the text of a valid payload.
    pub fn parse(text: &str) -> Result<Self, Error> {
        if text.len() > TRANSPORTS_QR_TEXT {
            return Err(invalid("longer than any valid text"));
        }
        let scheme_ok = text
            .get(..SCHEME.len())
            .is_some_and(|s| s.eq_ignore_ascii_case(SCHEME));
        let Some(encoded) = text.get(SCHEME.len()..).filter(|_| scheme_ok) else {
            return Err(invalid("not the scheme AXT:"));
        };
        let payload = base32_decode(encoded)?;
        let Some((&PAYLOAD_VERSION, datum)) = payload.split_first() else {
            return Err(Error::axt(
                ErrorCode::QrVersionUnsupported,
                "a payload version this library does not know",
            ));
        };
        if payload.len() > TRANSPORTS_QR_PAYLOAD {
            return Err(invalid(format!(
                "a payload above {TRANSPORTS_QR_PAYLOAD} bytes"
            )));
        }
        let schema = schemas::axt_schema("axt.QrPayload")
            .ok_or_else(|| invalid("the schema axt.QrPayload is missing"))?;
        let value = schema
            .decode_datum(datum)
            .map_err(|e| invalid(format!("not an axt.QrPayload: {e}")))?;
        let payload = Self::of_value(&value)?;
        payload.check()?;
        Ok(payload)
    }

    /// Checks the rules of section 3.1 that the types leave open.
    fn check(&self) -> Result<(), Error> {
        if !ed25519::is_point_of_order_l(&self.signing_key) {
            return Err(invalid("signing_key: key not of order L"));
        }
        if self
            .encryption_key
            .is_some_and(|key| sealing::is_small_order_encryption_key(&key))
        {
            return Err(invalid("encryption_key is an X25519 key of small order"));
        }
        if self.encryption_key.is_some() != self.relay.is_some() {
            return Err(invalid(
                "relay and encryption_key are not both present or both null",
            ));
        }
        if let Some(local) = &self.local {
            if local.addresses.is_empty() || local.addresses.len() > TRANSPORTS_QR_ADDRESSES {
                return Err(invalid(format!(
                    "local.addresses is not 1 to {TRANSPORTS_QR_ADDRESSES} addresses of 4 or 16 bytes"
                )));
            }
            if local.port == 0 {
                return Err(invalid("local.port is not 1 to 65535"));
            }
        }
        if let Some(relay) = &self.relay
            && !manifest::is_https_url(
                Some(&Value::String(relay.url.clone())),
                TRANSPORTS_RELAY_URL,
                true,
            )
        {
            return Err(invalid(format!(
                "relay.url is not an absolute https base URL of up to {TRANSPORTS_RELAY_URL} bytes"
            )));
        }
        if self.join && self.local.is_none() {
            return Err(invalid("a join code without local"));
        }
        Ok(())
    }

    /// The datum of `axt.QrPayload`.
    fn to_value(&self) -> Value {
        let local = self.local.as_ref().map_or(Value::Null, |local| {
            Value::Record(vec![
                (
                    "addresses".into(),
                    Value::Array(
                        local
                            .addresses
                            .iter()
                            .map(|address| {
                                Value::Bytes(match address {
                                    IpAddr::V4(v4) => v4.octets().to_vec(),
                                    IpAddr::V6(v6) => v6.octets().to_vec(),
                                })
                            })
                            .collect(),
                    ),
                ),
                ("port".into(), Value::Int(i32::from(local.port))),
            ])
        });
        let relay = self.relay.as_ref().map_or(Value::Null, |relay| {
            Value::Record(vec![
                ("url".into(), Value::String(relay.url.clone())),
                ("mailbox".into(), Value::Fixed(relay.mailbox.to_vec())),
            ])
        });
        Value::Record(vec![
            (
                "signing_key".into(),
                Value::Fixed(self.signing_key.to_vec()),
            ),
            (
                "encryption_key".into(),
                self.encryption_key
                    .map_or(Value::Null, |key| Value::Fixed(key.to_vec())),
            ),
            ("local".into(), local),
            ("relay".into(), relay),
            ("join".into(), Value::Boolean(self.join)),
        ])
    }

    /// The payload of a decoded datum of `axt.QrPayload`.
    fn of_value(value: &Value) -> Result<Self, Error> {
        let signing_key = fixed32(value.field("signing_key"))
            .ok_or_else(|| invalid("signing_key is not 32 bytes"))?;
        let encryption_key = match value.field("encryption_key") {
            Some(Value::Null) | None => None,
            key => Some(fixed32(key).ok_or_else(|| invalid("encryption_key is not 32 bytes"))?),
        };
        let local = match value.field("local") {
            Some(Value::Null) | None => None,
            Some(local) => Some(local_of(local)?),
        };
        let relay = match value.field("relay") {
            Some(Value::Null) | None => None,
            Some(relay) => {
                let Some(Value::String(url)) = relay.field("url") else {
                    return Err(invalid("relay.url is not a string"));
                };
                let mailbox = fixed32(relay.field("mailbox"))
                    .ok_or_else(|| invalid("relay.mailbox is not 32 bytes"))?;
                Some(QrRelay {
                    url: url.clone(),
                    mailbox,
                })
            }
        };
        let Some(Value::Boolean(join)) = value.field("join") else {
            return Err(invalid("join is not a boolean"));
        };
        Ok(Self {
            signing_key,
            encryption_key,
            local,
            relay,
            join: *join,
        })
    }
}

/// The `local` of a decoded payload: its addresses and port, checked.
fn local_of(local: &Value) -> Result<QrLocal, Error> {
    let bad_addresses = || {
        invalid(format!(
            "local.addresses is not 1 to {TRANSPORTS_QR_ADDRESSES} addresses of 4 or 16 bytes"
        ))
    };
    let Some(Value::Array(items)) = local.field("addresses") else {
        return Err(bad_addresses());
    };
    let addresses = items
        .iter()
        .map(|item| match item {
            Value::Bytes(bytes) => {
                if let Ok(v4) = <[u8; 4]>::try_from(bytes.as_slice()) {
                    Some(IpAddr::V4(Ipv4Addr::from(v4)))
                } else {
                    <[u8; 16]>::try_from(bytes.as_slice())
                        .ok()
                        .map(|v6| IpAddr::V6(Ipv6Addr::from(v6)))
                }
            }
            _ => None,
        })
        .collect::<Option<Vec<IpAddr>>>()
        .ok_or_else(bad_addresses)?;
    let port = match local.field("port") {
        Some(Value::Int(port)) => u16::try_from(*port).ok(),
        _ => None,
    }
    .ok_or_else(|| invalid("local.port is not 1 to 65535"))?;
    Ok(QrLocal { addresses, port })
}

/// The 32 bytes of a `fixed` of 32 bytes.
fn fixed32(value: Option<&Value>) -> Option<[u8; 32]> {
    match value {
        Some(Value::Fixed(bytes)) => bytes.as_slice().try_into().ok(),
        _ => None,
    }
}

/// The text of the payload `payload` as it is: `AXT:` and its base32 in upper case
/// without padding.
pub(crate) fn text_of_payload(payload: &[u8]) -> String {
    let mut text = String::from(SCHEME);
    text.push_str(&base32_encode(payload));
    text
}

/// The number of base32 characters of a group of 1 to 5 bytes, by its length.
const CHARACTERS_OF_BYTES: [usize; 6] = [0, 2, 4, 5, 7, 8];

/// Base32 of RFC 4648, section 6, in upper case and without padding.
fn base32_encode(data: &[u8]) -> String {
    let mut text = String::with_capacity((data.len().saturating_mul(8) / 5).saturating_add(1));
    for group in data.chunks(5) {
        // The group in the low 40 bits of a big-endian u64, its missing bytes zero.
        let mut bytes = [0u8; 8];
        for (slot, byte) in bytes.iter_mut().skip(3).zip(group) {
            *slot = *byte;
        }
        let bits = u64::from_be_bytes(bytes);
        let characters = CHARACTERS_OF_BYTES.get(group.len()).copied().unwrap_or(0);
        for position in 0..characters {
            let shift = u32::try_from(position)
                .ok()
                .and_then(|p| 35u32.checked_sub(p.saturating_mul(5)))
                .unwrap_or(0);
            let index = usize::try_from(bits.checked_shr(shift).unwrap_or(0) & 31).unwrap_or(0);
            if let Some(&letter) = BASE32.get(index) {
                text.push(char::from(letter));
            }
        }
    }
    text
}

/// The bytes of a base32 text in either case, without padding, in the one text each
/// sequence of bytes has: a length base32 can produce, and zero bits after the last byte.
fn base32_decode(text: &str) -> Result<Vec<u8>, Error> {
    let not_base32 = || invalid("not base32 without padding");
    let values = text
        .bytes()
        .map(|c| {
            let upper = c.to_ascii_uppercase();
            BASE32
                .iter()
                .position(|&letter| letter == upper)
                .and_then(|v| u64::try_from(v).ok())
        })
        .collect::<Option<Vec<u64>>>()
        .ok_or_else(not_base32)?;
    let mut data = Vec::with_capacity(values.len().saturating_mul(5) / 8);
    for group in values.chunks(8) {
        let length = CHARACTERS_OF_BYTES
            .iter()
            .position(|&characters| characters == group.len())
            .filter(|&length| length > 0)
            .ok_or_else(not_base32)?;
        let mut bits = 0u64;
        for (position, value) in group.iter().enumerate() {
            let shift = u32::try_from(position)
                .ok()
                .and_then(|p| 35u32.checked_sub(p.saturating_mul(5)))
                .ok_or_else(not_base32)?;
            bits |= value.checked_shl(shift).ok_or_else(not_base32)?;
        }
        // The bits after the last byte, which a canonical text leaves zero.
        let unused = u32::try_from(length)
            .ok()
            .and_then(|l| 40u32.checked_sub(l.saturating_mul(8)))
            .ok_or_else(not_base32)?;
        let mask = 1u64
            .checked_shl(unused)
            .and_then(|m| m.checked_sub(1))
            .ok_or_else(not_base32)?;
        if bits & mask != 0 {
            return Err(invalid("the last character carries bits that are not zero"));
        }
        data.extend(bits.to_be_bytes().iter().skip(3).take(length));
    }
    Ok(data)
}

/// Whether `address` is a loopback address of `spec/transports.md`, section 3.4: in
/// `127.0.0.0/8`, `::1`, or an address of `127.0.0.0/8` mapped into IPv6.
pub(crate) fn is_loopback(address: &IpAddr) -> bool {
    match address {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => {
            v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
            .collect()
    }

    fn key(text: &str) -> [u8; 32] {
        unhex(text).try_into().unwrap()
    }

    /// The text of `spec/transports.md`, section 7.2.
    const TEXT: &str = "AXT:AHNJ4VGJVIW3IMSE36MYRHMRHDA4U4LV2TFASCAWR5RVGDSKPXW3OARU7J7HC5YNRWKMOYABVSGVOVQJ6ACZQH4AYEK3W6UP4MJGQ7VEBMBAECGAVAARIAFA4MCQEPDIOR2HA4Z2F4XXEZLMMF4S4ZLYMFWXA3DFFZXXEZZPMF4HIL5TO5H77LUQLVLSDKNTTDGQJ5WUACX3BHFYZ7Z6EFWDUO5HPRQAMMAA";
    const SIGNING_KEY: &str = "da9e54c9aa2db43244df99889d9138c1ca7175d4ca0908168f63530e4a7dedb7";

    /// The payload of `spec/transports.md`, section 7.2.
    fn old_brain_fix() -> QrPayload {
        QrPayload {
            signing_key: key(SIGNING_KEY),
            encryption_key: Some(key(
                "34fa7e71770d8d94c76001ac8d575609f005981f80c115bb7a8fe312687ea40b",
            )),
            local: Some(QrLocal {
                addresses: vec![IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20))],
                port: 47312,
            }),
            relay: Some(QrRelay {
                url: "https://relay.example.org/axt/".into(),
                mailbox: key("b3774fffae905d5721a9b398cd04f6d400afb09cb8cff3e216c3a3ba77c60063"),
            }),
            join: false,
        }
    }

    fn code(result: Result<QrPayload, Error>) -> ErrorCode {
        result.unwrap_err().code().unwrap()
    }

    #[test]
    fn makes_and_reads_the_code_of_transports_md() {
        assert_eq!(old_brain_fix().to_text().unwrap(), TEXT);
        assert_eq!(QrPayload::parse(TEXT).unwrap(), old_brain_fix());
        assert_eq!(
            QrPayload::parse(&TEXT.to_lowercase()).unwrap(),
            old_brain_fix()
        );
    }

    #[test]
    fn a_code_with_the_signing_key_alone() {
        let alone = QrPayload {
            signing_key: key(SIGNING_KEY),
            encryption_key: None,
            local: None,
            relay: None,
            join: false,
        };
        let text = alone.to_text().unwrap();
        assert_eq!(
            text,
            "AXT:AHNJ4VGJVIW3IMSE36MYRHMRHDA4U4LV2TFASCAWR5RVGDSKPXW3OAAAAAAA"
        );
        assert_eq!(QrPayload::parse(&text).unwrap(), alone);
    }

    #[test]
    fn the_largest_payload_gives_the_longest_text() {
        let mut largest = old_brain_fix();
        largest.join = true;
        largest.local = Some(QrLocal {
            addresses: vec![IpAddr::V6(Ipv6Addr::UNSPECIFIED); 4],
            port: 65535,
        });
        let url = format!("https://relay.example.org/{}/", "a".repeat(229));
        assert_eq!(url.len(), TRANSPORTS_RELAY_URL);
        largest.relay.as_mut().unwrap().url = url;
        let text = largest.to_text().unwrap();
        assert_eq!(text.len(), TRANSPORTS_QR_TEXT);
        assert_eq!(QrPayload::parse(&text).unwrap(), largest);
        assert_eq!(
            code(QrPayload::parse(&format!("{text}A"))),
            ErrorCode::QrInvalid
        );
    }

    #[test]
    fn refuses_to_write_an_invalid_payload() {
        let reject = |change: &dyn Fn(&mut QrPayload)| {
            let mut payload = old_brain_fix();
            change(&mut payload);
            payload.to_text().unwrap_err().code().unwrap()
        };
        assert_eq!(reject(&|p| p.relay = None), ErrorCode::QrInvalid);
        assert_eq!(reject(&|p| p.encryption_key = None), ErrorCode::QrInvalid);
        assert_eq!(
            reject(&|p| p.encryption_key = Some([0; 32])),
            ErrorCode::QrInvalid
        );
        assert_eq!(reject(&|p| p.signing_key = [0; 32]), ErrorCode::QrInvalid);
        assert_eq!(
            reject(&|p| p.local.as_mut().unwrap().port = 0),
            ErrorCode::QrInvalid
        );
        assert_eq!(
            reject(&|p| p.local.as_mut().unwrap().addresses.clear()),
            ErrorCode::QrInvalid
        );
        assert_eq!(
            reject(
                &|p| p.local.as_mut().unwrap().addresses = vec![IpAddr::V4(Ipv4Addr::LOCALHOST); 5]
            ),
            ErrorCode::QrInvalid
        );
        assert_eq!(
            reject(&|p| p.relay.as_mut().unwrap().url = "http://relay.example.org/".into()),
            ErrorCode::QrInvalid
        );
        assert_eq!(
            reject(&|p| {
                p.local = None;
                p.join = true;
            }),
            ErrorCode::QrInvalid
        );
    }

    #[test]
    fn rejects_texts_that_are_not_canonical_base32() {
        assert_eq!(code(QrPayload::parse("HTTP:AE")), ErrorCode::QrInvalid);
        assert_eq!(code(QrPayload::parse("AX")), ErrorCode::QrInvalid);
        assert_eq!(
            code(QrPayload::parse(&format!("{TEXT}======"))),
            ErrorCode::QrInvalid
        );
        assert_eq!(
            code(QrPayload::parse(&format!("{TEXT}1"))),
            ErrorCode::QrInvalid
        );
        // A length base32 cannot produce: one character more.
        assert_eq!(
            code(QrPayload::parse(&format!("{TEXT}A"))),
            ErrorCode::QrInvalid
        );
        // The last character carries a bit after the last byte.
        let changed = format!("{}B", TEXT.strip_suffix('A').unwrap());
        assert_eq!(code(QrPayload::parse(&changed)), ErrorCode::QrInvalid);
        assert_eq!(code(QrPayload::parse("AXT:é")), ErrorCode::QrInvalid);
    }

    #[test]
    fn rejects_another_payload_version() {
        let mut payload = unhex("01");
        payload.extend_from_slice(&key(SIGNING_KEY));
        payload.extend_from_slice(&[0; 4]);
        payload[0] = 2;
        assert_eq!(
            code(QrPayload::parse(&text_of_payload(&payload))),
            ErrorCode::QrVersionUnsupported
        );
        assert_eq!(
            code(QrPayload::parse("AXT:")),
            ErrorCode::QrVersionUnsupported
        );
    }

    #[test]
    fn rejects_bytes_left_over_and_a_payload_cut_short() {
        let mut payload = unhex("01");
        payload.extend_from_slice(&key(SIGNING_KEY));
        payload.extend_from_slice(&[0; 4]);
        assert!(QrPayload::parse(&text_of_payload(&payload)).is_ok());
        let mut longer = payload.clone();
        longer.push(0);
        assert_eq!(
            code(QrPayload::parse(&text_of_payload(&longer))),
            ErrorCode::QrInvalid
        );
        payload.pop();
        assert_eq!(
            code(QrPayload::parse(&text_of_payload(&payload))),
            ErrorCode::QrInvalid
        );
    }

    #[test]
    fn base32_round_trips_every_length() {
        let data: Vec<u8> = (0..=255).collect();
        for length in 0..40 {
            let text = base32_encode(&data[..length]);
            assert_eq!(base32_decode(&text).unwrap(), &data[..length]);
        }
        assert_eq!(base32_encode(b"foobar"), "MZXW6YTBOI");
        assert_eq!(base32_decode("mzxw6ytboi").unwrap(), b"foobar");
    }

    /// The text of `spec/transports.md`, section 7.6.
    const SAME_PHONE_TEXT: &str = "AXT:AHNJ4VGJVIW3IMSE36MYRHMRHDA4U4LV2TFASCAWR5RVGDSKPXW3OAACAQEH6AAAAEQAAAAAAAAAAAAAAAAAAAAAAAAACAFMVADAAAA";

    #[test]
    fn reads_the_same_phone_text_of_the_specification() {
        let payload = QrPayload::parse(SAME_PHONE_TEXT).unwrap();
        assert_eq!(
            payload,
            QrPayload {
                signing_key: key(SIGNING_KEY),
                encryption_key: None,
                local: Some(QrLocal {
                    addresses: vec![
                        IpAddr::V4(Ipv4Addr::LOCALHOST),
                        IpAddr::V6(Ipv6Addr::LOCALHOST)
                    ],
                    port: 51734,
                }),
                relay: None,
                join: false,
            }
        );
        assert!(payload.is_same_phone());
        assert_eq!(payload.to_text().unwrap(), SAME_PHONE_TEXT);
    }

    #[test]
    fn a_text_is_a_same_phone_text_when_any_address_is_loopback() {
        let with = |addresses: Vec<IpAddr>| QrPayload {
            signing_key: key(SIGNING_KEY),
            encryption_key: None,
            local: Some(QrLocal { addresses, port: 1 }),
            relay: None,
            join: false,
        };
        let lan = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20));
        for address in [
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V4(Ipv4Addr::new(127, 255, 0, 9)),
            IpAddr::V6(Ipv6Addr::LOCALHOST),
            IpAddr::V6(Ipv4Addr::LOCALHOST.to_ipv6_mapped()),
        ] {
            assert!(with(vec![address]).is_same_phone(), "{address}");
            assert!(with(vec![lan, address]).is_same_phone(), "{address}");
        }
        for address in [
            lan,
            IpAddr::V4(Ipv4Addr::new(128, 0, 0, 1)),
            IpAddr::V6(Ipv4Addr::new(10, 0, 0, 1).to_ipv6_mapped()),
            IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1)),
            IpAddr::V6(Ipv4Addr::LOCALHOST.to_ipv6_compatible()),
        ] {
            assert!(!with(vec![address]).is_same_phone(), "{address}");
        }
        let mut relay_only = with(vec![]);
        relay_only.local = None;
        assert!(!relay_only.is_same_phone());
    }
}
