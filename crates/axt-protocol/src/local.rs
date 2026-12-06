//! A connection on the local network after its TLS handshake: the frames, the `HELLO` and
//! the rules of the session (AXT `spec/transports.md`, sections 4.4 to 4.6).
//!
//! This is a state machine without sockets. [`Session`] takes the bytes the other end sends,
//! in pieces of any size, and says what each frame means; the code that runs the TLS
//! connection sends this end's [`hello_frame`] and acts on the [`Event`]s.

use sha2::{Digest, Sha256};

use crate::ed25519;
use crate::envelope::{self, Kind, MAX_MESSAGE_BYTES};
use crate::keys::SigningSeed;

/// The frame type `HELLO`.
const HELLO: u8 = 1;
/// The frame type `MESSAGE`.
const MESSAGE: u8 = 2;
/// The frame type `PING`.
const PING: u8 = 3;

/// The length of a frame's header: its type and its length.
const HEADER_LENGTH: usize = 5;
/// The length of the payload of a `HELLO`: a signing key and a signature.
const HELLO_LENGTH: usize = 96;

/// The prefix of the bytes a `HELLO` signs: `AXT-v1 connection` and a zero byte.
const HELLO_PREFIX: &[u8] = b"AXT-v1 connection\0";

/// The role of an end of a connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Role {
    /// The app that connects.
    Client,
    /// The app that listens.
    Server,
}

impl Role {
    /// The byte of the role in the signed bytes of a `HELLO`.
    const fn byte(self) -> u8 {
        match self {
            Self::Client => 1,
            Self::Server => 2,
        }
    }

    /// The role of the other end.
    const fn other(self) -> Self {
        match self {
            Self::Client => Self::Server,
            Self::Server => Self::Client,
        }
    }
}

/// The header of a frame (section 4.4): its type, and the length of its payload as an
/// unsigned integer of 4 bytes in big-endian order. The payload follows it.
pub(crate) const fn header(kind: u8, length: u32) -> [u8; HEADER_LENGTH] {
    let [a, b, c, d] = length.to_be_bytes();
    [kind, a, b, c, d]
}

/// The bytes the `HELLO` of an end in `role` signs: the prefix, the role and the SHA-256
/// of the server's certificate.
fn hello_signed_bytes(role: Role, certificate_sha256: &[u8; 32]) -> Vec<u8> {
    [HELLO_PREFIX, &[role.byte()], certificate_sha256.as_slice()].concat()
}

/// The `HELLO` frame of the end in `role` whose signing key is `seed`, for the server
/// certificate of SHA-256 `certificate_sha256` (section 4.5).
pub(crate) fn hello_frame(
    seed: &SigningSeed,
    role: Role,
    certificate_sha256: &[u8; 32],
) -> Vec<u8> {
    let signature = ed25519::sign(seed, &hello_signed_bytes(role, certificate_sha256));
    let mut frame = Vec::with_capacity(HEADER_LENGTH.saturating_add(HELLO_LENGTH));
    frame.extend_from_slice(&header(HELLO, 96));
    frame.extend_from_slice(&ed25519::public_key_of(seed));
    frame.extend_from_slice(&signature);
    frame
}

/// What a frame of the other end means.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Event {
    /// Its `HELLO` is verified: the connection is open, and the key is the connection key.
    /// Only now may this end send frames other than its `HELLO`.
    Open([u8; 32]),
    /// A `MESSAGE` taken: one live message, whose `sender` is the connection key unless it
    /// is a `DEVICE_ADD`, a `DEVICE_REMOVE` or a `MANIFEST`, or which does not decode as an
    /// envelope. A `MANIFEST` of another sender is taken only from another current device
    /// of the app's own set and ignored otherwise (`spec/sync.md`, section 13.2); that is
    /// the receiver's to decide. An envelope that does not decode is the receiver's to
    /// report.
    Message(Vec<u8>),
    /// A `PING`.
    Ping,
    /// A `MESSAGE` above `envelope.message`, discarded as it arrived; to be reported with
    /// `TOO_LARGE` and this SHA-256 of its payload.
    TooLarge([u8; 32]),
    /// This end closes the connection, sending no further frame; nothing that follows is
    /// processed.
    Close,
}

/// Where the session is within the bytes of the other end.
enum State {
    /// Reading a frame's header; the bytes of it read so far.
    Header(Vec<u8>),
    /// Reading the payload of a `HELLO` or a `MESSAGE`; its type, its length and the bytes
    /// read so far.
    Payload {
        kind: u8,
        length: usize,
        read: Vec<u8>,
    },
    /// Discarding the payload of a `MESSAGE` above the limit; the bytes still to come and
    /// the hash of those that came.
    Discard { remaining: usize, hash: Sha256 },
    /// The connection is closed.
    Closed,
}

/// One end of a connection, from the end of the TLS handshake on: it takes the frames of
/// the other end by the rules of sections 4.4 to 4.6.
pub(crate) struct Session {
    /// The role of this end.
    role: Role,
    /// The SHA-256 of the server's certificate as this end sees it.
    certificate_sha256: [u8; 32],
    /// The `signing_key` of a scanned code, which the server's `HELLO` must carry.
    expected_key: Option<[u8; 32]>,
    /// The key of the other end's verified `HELLO`; `None` until then.
    connection_key: Option<[u8; 32]>,
    /// Where it is within the bytes of the other end.
    state: State,
}

impl Session {
    /// The session of an end in `role`, which sees the server's certificate with the
    /// SHA-256 `certificate_sha256`; `expected_key` is the `signing_key` of the code a
    /// client scanned, or `None`.
    pub(crate) const fn new(
        role: Role,
        certificate_sha256: [u8; 32],
        expected_key: Option<[u8; 32]>,
    ) -> Self {
        Self {
            role,
            certificate_sha256,
            expected_key,
            connection_key: None,
            state: State::Header(Vec::new()),
        }
    }

    /// Takes the next bytes of the other end, as many as have arrived, and returns what
    /// the frames they complete mean, in order. After [`Event::Close`] it takes nothing
    /// more.
    pub(crate) fn receive(&mut self, mut bytes: &[u8]) -> Vec<Event> {
        let mut events = Vec::new();
        while !bytes.is_empty() {
            let (event, rest) = self.step(bytes);
            bytes = rest;
            if let Some(event) = event {
                let closed = event == Event::Close;
                events.push(event);
                if closed {
                    self.state = State::Closed;
                    break;
                }
            }
        }
        events
    }

    /// The end of the connection's bytes: [`Event::Close`] for a frame cut short, which is
    /// discarded; `None` when the end falls between frames.
    pub(crate) fn end(&mut self) -> Option<Event> {
        let between = matches!(&self.state, State::Header(read) if read.is_empty())
            || matches!(self.state, State::Closed);
        self.state = State::Closed;
        (!between).then_some(Event::Close)
    }

    /// Takes bytes until a frame is complete or they run out; returns the event of a
    /// complete frame and the bytes left.
    fn step<'a>(&mut self, bytes: &'a [u8]) -> (Option<Event>, &'a [u8]) {
        match &mut self.state {
            State::Closed => (None, &[]),
            State::Header(read) => {
                let (taken, rest) = take(bytes, HEADER_LENGTH.saturating_sub(read.len()));
                read.extend_from_slice(taken);
                let Ok(header) = <[u8; HEADER_LENGTH]>::try_from(read.as_slice()) else {
                    return (None, rest);
                };
                (self.header(header), rest)
            }
            State::Payload { length, read, .. } => {
                let (taken, rest) = take(bytes, length.saturating_sub(read.len()));
                read.extend_from_slice(taken);
                if read.len() < *length {
                    return (None, rest);
                }
                let State::Payload { kind, read, .. } =
                    std::mem::replace(&mut self.state, State::Header(Vec::new()))
                else {
                    return (Some(Event::Close), rest);
                };
                (Some(self.payload(kind, &read)), rest)
            }
            State::Discard { remaining, hash } => {
                let (taken, rest) = take(bytes, *remaining);
                hash.update(taken);
                *remaining = remaining.saturating_sub(taken.len());
                if *remaining > 0 {
                    return (None, rest);
                }
                let State::Discard { hash, .. } =
                    std::mem::replace(&mut self.state, State::Header(Vec::new()))
                else {
                    return (Some(Event::Close), rest);
                };
                (Some(Event::TooLarge(hash.finalize().into())), rest)
            }
        }
    }

    /// What a frame's header decides, before any of its payload is read: a close, a `PING`,
    /// or the reading or discarding of the payload, which then follows.
    fn header(&mut self, header: [u8; HEADER_LENGTH]) -> Option<Event> {
        let [kind, length @ ..] = header;
        let Ok(length) = usize::try_from(u32::from_be_bytes(length)) else {
            return Some(Event::Close);
        };
        let open = self.connection_key.is_some();
        let payload = State::Payload {
            kind,
            length,
            read: Vec::new(),
        };
        self.state = match kind {
            // Before the HELLO is verified, nothing but a HELLO; after it, no other.
            HELLO if !open && length == HELLO_LENGTH => payload,
            PING if open && length == 0 => {
                self.state = State::Header(Vec::new());
                return Some(Event::Ping);
            }
            MESSAGE if open && length > MAX_MESSAGE_BYTES => State::Discard {
                remaining: length,
                hash: Sha256::new(),
            },
            MESSAGE if open && length > 0 => payload,
            _ => return Some(Event::Close),
        };
        None
    }

    /// What a complete payload of a `HELLO` or a `MESSAGE` means.
    fn payload(&mut self, kind: u8, payload: &[u8]) -> Event {
        match (kind, self.connection_key) {
            (HELLO, None) => match self.verify_hello(payload) {
                Some(key) => {
                    self.connection_key = Some(key);
                    Event::Open(key)
                }
                None => Event::Close,
            },
            (MESSAGE, Some(connection_key)) => {
                // A DEVICE_ADD, a DEVICE_REMOVE and a passed-on MANIFEST are signed with a
                // key of a device set, which need not be the connection key (section 4.5).
                let foreign = envelope::decode_message(payload).is_ok_and(|envelope| {
                    envelope.sender != connection_key
                        && !matches!(
                            envelope.kind,
                            Kind::DeviceAdd | Kind::DeviceRemove | Kind::Manifest
                        )
                });
                if foreign {
                    Event::Close
                } else {
                    Event::Message(payload.to_vec())
                }
            }
            _ => Event::Close,
        }
    }

    /// The key of the other end's `HELLO` payload if it passes the checks of section 4.5:
    /// the key by steps 2 and 3 of `spec/keys.md`, section 2.3, the signature over the
    /// bytes of the other end's role and this end's view of the certificate, and the key
    /// of a scanned code.
    fn verify_hello(&self, payload: &[u8]) -> Option<[u8; 32]> {
        let (key, signature) = payload.split_first_chunk::<32>()?;
        if !ed25519::is_point_of_order_l(key)
            || !ed25519::verify_strict(
                key,
                &hello_signed_bytes(self.role.other(), &self.certificate_sha256),
                signature,
            )
            || self.expected_key.is_some_and(|expected| expected != *key)
        {
            return None;
        }
        Some(*key)
    }
}

/// The first `count` bytes of `bytes`, or all of them, and the rest.
fn take(bytes: &[u8], count: usize) -> (&[u8], &[u8]) {
    bytes.split_at(count.min(bytes.len()))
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

    fn bytes32(text: &str) -> [u8; 32] {
        unhex(text).try_into().unwrap()
    }

    // The test values of spec/transports.md, section 7.
    const CERTIFICATE: &str = "9f72c64e8b1e4aac1b1259229b070f18b687c2ffa71448ec3f3dd9ac01e4d7b9";
    const CAT_SEED: &str = "2b4515a86ea2f9e9948bbb1b38ceb8726df536c021da2c54b91b1288fa2ac24e";
    const OBF_SEED: &str = "071b538b5d99ab63cc1d39aa21fcc96c3698e2cd0c093baf5fd244af0f813ae7";
    const CAT_HELLO: &str = concat!(
        "01000000601b84a600f3503e22bbcc99e63202a7194bf6bd69aff1471cce6410d53c26ec4a",
        "2030935a51569cb5d143edd6e11ae1242a4c3bd2c2dda4051d952ebfe8a4fa41",
        "93ecf5d1e1d1fbc001a92324de6e5e4f92bc579adc91f561fa2205dd72e0fc0f",
    );
    const OBF_KEY: &str = "da9e54c9aa2db43244df99889d9138c1ca7175d4ca0908168f63530e4a7dedb7";

    fn cat_hello() -> Vec<u8> {
        hello_frame(
            &SigningSeed::new(bytes32(CAT_SEED)),
            Role::Client,
            &bytes32(CERTIFICATE),
        )
    }

    fn obf_hello() -> Vec<u8> {
        hello_frame(
            &SigningSeed::new(bytes32(OBF_SEED)),
            Role::Server,
            &bytes32(CERTIFICATE),
        )
    }

    fn server() -> Session {
        Session::new(Role::Server, bytes32(CERTIFICATE), None)
    }

    fn frame(kind: u8, payload: &[u8]) -> Vec<u8> {
        let mut frame = header(kind, u32::try_from(payload.len()).unwrap()).to_vec();
        frame.extend_from_slice(payload);
        frame
    }

    /// A live message of `kind` and `sender`, whose signature is not checked here.
    fn message(kind: Kind, sender: [u8; 32]) -> Vec<u8> {
        envelope::encode_message(&envelope::Envelope {
            kind,
            sender,
            record: None,
            body: Vec::new(),
            signature: [0; 64],
        })
        .unwrap()
    }

    #[test]
    fn the_hello_of_transports_md() {
        assert_eq!(cat_hello(), unhex(CAT_HELLO));
        assert_eq!(&obf_hello()[5..37], unhex(OBF_KEY).as_slice());
    }

    #[test]
    fn opens_on_the_hello_in_pieces_of_any_size() {
        let cat_key = bytes32(&CAT_HELLO[10..74]);
        let hello = cat_hello();
        let mut session = server();
        let mut events = Vec::new();
        for byte in &hello {
            events.extend(session.receive(std::slice::from_ref(byte)));
        }
        assert_eq!(events, vec![Event::Open(cat_key)]);
        assert_eq!(session.end(), None);
    }

    #[test]
    fn a_client_checks_the_key_of_the_scanned_code() {
        let mut client = Session::new(Role::Client, bytes32(CERTIFICATE), Some(bytes32(OBF_KEY)));
        assert_eq!(
            client.receive(&obf_hello()),
            vec![Event::Open(bytes32(OBF_KEY))]
        );
        let mut client = Session::new(Role::Client, bytes32(CERTIFICATE), Some([7; 32]));
        assert_eq!(client.receive(&obf_hello()), vec![Event::Close]);
    }

    #[test]
    fn closes_on_a_hello_of_the_wrong_role_or_certificate() {
        // The server's own HELLO sent back to it.
        assert_eq!(server().receive(&obf_hello()), vec![Event::Close]);
        let mut other = Session::new(Role::Server, [3; 32], None);
        assert_eq!(other.receive(&cat_hello()), vec![Event::Close]);
        let mut changed = cat_hello();
        changed[60] ^= 1;
        assert_eq!(server().receive(&changed), vec![Event::Close]);
    }

    #[test]
    fn takes_messages_and_pings_after_the_hello_and_stops_at_a_close() {
        let cat_key = bytes32(&CAT_HELLO[10..74]);
        let data = message(Kind::Data, cat_key);
        let mut bytes = cat_hello();
        bytes.extend(frame(MESSAGE, &data));
        bytes.extend(frame(PING, &[]));
        bytes.extend(frame(PING, &[0]));
        bytes.extend(frame(PING, &[]));
        assert_eq!(
            server().receive(&bytes),
            vec![
                Event::Open(cat_key),
                Event::Message(data),
                Event::Ping,
                Event::Close
            ]
        );
    }

    #[test]
    fn closes_on_frames_that_break_the_rules() {
        let open = |more: Vec<u8>| {
            let mut session = server();
            assert_eq!(session.receive(&cat_hello()).len(), 1);
            session.receive(&more)
        };
        assert_eq!(server().receive(&frame(PING, &[])), vec![Event::Close]);
        assert_eq!(
            server().receive(&frame(HELLO, &[0; 95])),
            vec![Event::Close]
        );
        assert_eq!(open(cat_hello()), vec![Event::Close]);
        assert_eq!(open(frame(MESSAGE, &[])), vec![Event::Close]);
        assert_eq!(open(frame(4, &[])), vec![Event::Close]);
        // The header alone decides: the payload need not arrive.
        assert_eq!(
            open(vec![HELLO, 0xff, 0xff, 0xff, 0xff]),
            vec![Event::Close]
        );
    }

    #[test]
    fn only_device_changes_and_manifests_may_have_another_sender() {
        let cat_key = bytes32(&CAT_HELLO[10..74]);
        let other = bytes32(OBF_KEY);
        for (kind, taken) in [
            (Kind::DeviceAdd, true),
            (Kind::DeviceRemove, true),
            (Kind::Manifest, true),
            (Kind::DeviceJoin, false),
            (Kind::Data, false),
        ] {
            let mut session = server();
            session.receive(&cat_hello());
            let sent = message(kind, other);
            let expected = if taken {
                Event::Message(sent.clone())
            } else {
                Event::Close
            };
            assert_eq!(
                session.receive(&frame(MESSAGE, &sent)),
                vec![expected],
                "{kind:?}"
            );
            assert_eq!(
                session
                    .receive(&frame(MESSAGE, &message(Kind::Data, cat_key)))
                    .len(),
                usize::from(taken)
            );
        }
    }

    #[test]
    fn discards_a_message_above_the_limit_and_reports_its_hash() {
        let mut session = server();
        session.receive(&cat_hello());
        let length = MAX_MESSAGE_BYTES + 1;
        let start = header(MESSAGE, u32::try_from(length).unwrap());
        assert_eq!(start, [2, 1, 0, 0, 1]);
        assert!(session.receive(&start).is_empty());
        let chunk = vec![7u8; 1 << 20];
        let mut hash = Sha256::new();
        let mut left = length;
        let mut events = Vec::new();
        while left > 0 {
            let piece = &chunk[..left.min(chunk.len())];
            hash.update(piece);
            events.extend(session.receive(piece));
            left -= piece.len();
        }
        assert_eq!(events, vec![Event::TooLarge(hash.finalize().into())]);
        assert_eq!(session.receive(&frame(PING, &[])), vec![Event::Ping]);
    }

    #[test]
    fn a_frame_cut_short_by_the_end_closes() {
        let mut session = server();
        session.receive(&cat_hello());
        assert!(session.receive(&frame(PING, &[])[..3]).is_empty());
        assert_eq!(session.end(), Some(Event::Close));
        assert!(session.receive(&frame(PING, &[])).is_empty());
    }
}
