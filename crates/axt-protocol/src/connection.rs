//! Live connections on the local network (AXT `spec/transports.md`, section 4, and
//! `spec/protocol.md`, sections 3 to 14), run by the library.
//!
//! The app shares its [`AxtNode`] as an `Arc<Mutex<AxtNode<S>>>` and listens with
//! [`AxtNode::listen`] or connects with [`AxtNode::connect`]. Each [`Connection`] runs its
//! TCP and TLS on a thread of its own: the TLS handshake, the `HELLO` frames, the `PING`
//! frames and the times of the connection. The app takes what happens from the blocking
//! [`Connection::next_event`] and answers with the methods of the connection, from any
//! thread.
//!
//! A connection to another current device of the app's own set runs the exchange of the
//! set instead (`spec/sync.md`, sections 7 to 13): the devices offer and accept each
//! other's schemas themselves, and send each other the changes of the set's records,
//! which reach the app through [`Callbacks::on_record`] as the changes of its own
//! records. A change of the app's user that [`AxtNode::create`], [`AxtNode::change`],
//! [`AxtNode::delete`] or [`AxtNode::undelete`] reports goes to every device of the set
//! with an open connection, and to the others when they next connect.
//!
//! A new device joins the set of a device of its owner in a connection that a join code
//! opened (`spec/transports.md`, section 4.7): the member listens with
//! [`AxtNode::listen`] with `join` on and shows [`Listener::join_code`], the new device
//! connects with [`AxtNode::connect`] and the scanned code. The member's user answers
//! [`ConnectionEvent::JoinRequest`] with [`Connection::accept_join`] or
//! [`Connection::reject_join`]; the new device reports [`ConnectionEvent::Joined`] or
//! [`ConnectionEvent::Rejected`]. After the join the connection goes on as one between
//! two devices of the set.
//!
//! The thread locks the node while it processes a message of the other app, and runs
//! the app's [`Callbacks`] then, inside the transaction of the store; the node is never
//! locked while the thread waits for the network. A method of a connection that needs
//! the node locks it first and the connection second, as the thread does.

use std::collections::VecDeque;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use rustls::{ClientConfig, ClientConnection, ServerConfig, ServerConnection};
use sha2::{Digest, Sha256};

use crate::device_sets::{JoinAction, Key, KeyState};
use crate::envelope::{self, Kind};
use crate::error::{Error, ErrorCode};
use crate::limits::{
    PROTOCOL_MANIFEST_WAIT, TRANSPORTS_IDLE_WAIT, TRANSPORTS_OPEN_WAIT, TRANSPORTS_PING_INTERVAL,
};
use crate::live_session::LiveApp;
use crate::local::{self, Role, Session};
use crate::node::{
    AxtNode, OutgoingRecord, ProposalHandlers, RecordChange, Store, new_record_id, own_chain,
};
use crate::qr::{QrLocal, QrPayload, is_loopback};
use crate::records::Outcome;
use crate::signing::{short_fingerprint, verify_live_message};
use crate::tls;
use crate::type_description::TypeDescription;
use crate::value::Value;

/// The callback that gets each received record that changes what the app holds.
pub type OnRecord<S> = Box<dyn FnMut(&mut S, RecordChange) -> Result<(), Error> + Send>;

/// The callback that gives the app's current value of a received record.
pub type CurrentValue<S> = Box<dyn FnMut(&S, &str, &str) -> Result<Option<Value>, Error> + Send>;

/// What the app does with the records a connection receives, as for
/// [`AxtNode::apply`]: both run on the connection's thread, inside the transaction of the
/// store.
pub struct Callbacks<S> {
    /// Gets each record that changes what the app holds, with the store for the app's
    /// own writes. An error rolls the transaction back, and the record is not
    /// acknowledged: an AXT error ([`Error::axt`]) is reported to the other app with an
    /// `ERROR` of its code, and the connection goes on; a failure of the store
    /// ([`Error::Store`]) closes the connection with [`ConnectionEvent::Failed`].
    ///
    /// A callback must not call a method of its own connection, whose thread it runs
    /// on: it would wait for itself.
    pub on_record: OnRecord<S>,
    /// Gives the app's current value of a received record by its sender's name and its
    /// id in lower case, or `None` for one its user deleted. Its errors count as those
    /// of `on_record`. A connection to another device of the app's own set does not ask
    /// it: the library holds the state of the set's records itself.
    pub current_value: CurrentValue<S>,
}

/// What happens in a [`Connection`], in order.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum ConnectionEvent {
    /// Both `HELLO` frames are verified: `key` is the other app's signing key.
    Opened {
        /// The other app's key.
        key: [u8; 32],
    },
    /// The other app's key is a key the app does not know and the connection did not
    /// come from a scanned code: its user decides with [`Connection::accept_key`] or
    /// [`Connection::close`] (`spec/keys.md`, section 3.2). Until then nothing of the
    /// other app is applied.
    KeyUnknown {
        /// The key.
        key: [u8; 32],
        /// Its short fingerprint, for the user to compare.
        short_fingerprint: String,
        /// The app name of the other app's valid `MANIFEST`, if it named itself.
        app_name: Option<String>,
    },
    /// The other app's valid `MANIFEST` is in and its key is accepted: the app may offer.
    Ready,
    /// The other app offers types that fit the app's manifest; the user answers with
    /// [`Connection::answer_offer`]. Records of a type come only after it is accepted.
    OfferWaiting {
        /// The offer's id.
        offer_id: String,
        /// The offered types.
        types: Vec<TypeDescription>,
    },
    /// The other app answered a type of an offer of the app.
    Answered {
        /// The type's full name.
        type_name: String,
        /// Whether it accepted it.
        accepted: bool,
    },
    /// The other app acknowledged a record message of the app.
    Acknowledged {
        /// The record's id.
        id: String,
        /// The version of the record message.
        version: i64,
        /// What the other app did with it.
        outcome: Outcome,
    },
    /// The other app reported an error about a message of the app.
    ErrorReceived {
        /// The error's code.
        code: String,
    },
    /// The app's store failed on a received message: its transaction was rolled back,
    /// the message is not acknowledged, and the connection closes.
    Failed {
        /// The failure.
        message: String,
    },
    /// A new device asks to join the app's set, in a connection that the app's join code
    /// opened: its user compares the short fingerprint with the one the new device shows
    /// and answers with [`Connection::accept_join`] or [`Connection::reject_join`]
    /// (`spec/keys.md`, section 5.2).
    JoinRequest {
        /// The new device's key.
        key: [u8; 32],
        /// Its short fingerprint.
        short_fingerprint: String,
    },
    /// The app took the chain of the member it joined: it is a device of that set now,
    /// and the connection goes on as one between two devices of the set.
    Joined,
    /// The app did not join: `DEVICE_REJECTED` when the member rejected the join or its
    /// user declined it, `JOIN_INVALID` when the member's chain did not add the app, which
    /// took nothing of it. The connection closes.
    Rejected {
        /// Why.
        code: ErrorCode,
    },
    /// Another device of the app's set removed the app's key (`spec/keys.md`, section
    /// 5.3): the app signs nothing more, and the connection closes without a further
    /// message; [`AxtNode::is_removed`] tells it from now on. Every live connection of the
    /// node reports it.
    Removed,
    /// The connection has ended; no event follows.
    Closed,
}

/// The join code a [`Listener`] shows, as its connections see it.
#[derive(Debug, Default)]
struct JoinCode {
    /// Whether the code is still shown.
    shown: bool,
    /// The key of the first `DEVICE_JOIN` the code was asked about; the code adds no
    /// other device.
    first: Option<Key>,
    /// Whether the user declined that device.
    declined: bool,
}

/// The times of a connection: those of the specification, shorter in tests.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Timing {
    /// Whether a loopback address counts as one of the local network: only in the
    /// crate's tests, which have no other address; never in the times of the
    /// specification.
    pub(crate) lan_loopback: bool,
    pub(crate) open: Duration,
    pub(crate) manifest: Duration,
    pub(crate) ping: Duration,
    pub(crate) idle: Duration,
    /// How long the thread waits for the network before it looks at the app's requests.
    pub(crate) tick: Duration,
}

impl Timing {
    /// The times of `types/axt/limits.json`.
    const SPEC: Self = Self {
        lan_loopback: false,
        open: Duration::from_secs(TRANSPORTS_OPEN_WAIT),
        manifest: Duration::from_secs(PROTOCOL_MANIFEST_WAIT),
        ping: Duration::from_secs(TRANSPORTS_PING_INTERVAL),
        idle: Duration::from_secs(TRANSPORTS_IDLE_WAIT),
        tick: Duration::from_millis(20),
    };
}

/// A TCP port on which the app listens for connections (`spec/transports.md`, section
/// 4.1), with the TLS certificate of a new P-256 key that is never stored.
pub struct Listener<S: Store> {
    node: Arc<Mutex<AxtNode<S>>>,
    tcp: TcpListener,
    tls: Arc<ServerConfig>,
    certificate: [u8; 32],
    timing: Timing,
    /// The text of the join code it shows, and the code's state.
    join: Option<(String, Arc<Mutex<JoinCode>>)>,
    /// The same-phone text of [`AxtNode::listen_same_phone`].
    same_phone: Option<String>,
    /// The handlers of the proposals of other apps that its connections take.
    proposals: Option<ProposalHandlers<S>>,
}

impl<S: Store> Drop for Listener<S> {
    /// The join code is no longer shown: a `DEVICE_JOIN` that comes now is ignored.
    fn drop(&mut self) {
        if let Some((_, code)) = &self.join {
            lock(code).shown = false;
        }
    }
}

impl<S: Store> std::fmt::Debug for Listener<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Listener").field("tcp", &self.tcp).finish()
    }
}

impl<S: Store + Send + 'static> Listener<S> {
    /// The address and port it listens on, for the app's code.
    ///
    /// # Errors
    ///
    /// When the system cannot tell.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.tcp.local_addr()
    }

    /// The text of the join code of [`AxtNode::listen`] with `join` on, for the app to
    /// show while its user adds a device; `None` without `join`.
    pub fn join_code(&self) -> Option<&str> {
        self.join.as_ref().map(|(text, _)| text.as_str())
    }

    /// The same-phone text of [`AxtNode::listen_same_phone`], for the app to hand to the
    /// other app on the same phone as an `axt:` link (`spec/transports.md`, section 3.4);
    /// `None` for a listener of [`AxtNode::listen`].
    pub fn same_phone_code(&self) -> Option<&str> {
        self.same_phone.as_deref()
    }

    /// Waits for the next client and gives its connection, whose records go to
    /// `callbacks`. The TLS handshake and the `HELLO` follow on the connection's thread.
    ///
    /// # Errors
    ///
    /// When no TCP connection can be taken; an error of the kind `Other` holding
    /// `DEVICE_REJECTED` once the app's key is removed from its set (see
    /// [`AxtNode::is_removed`]), whose client is closed.
    pub fn accept(&self, callbacks: Callbacks<S>) -> io::Result<Connection<S>> {
        let (tcp, _) = self.tcp.accept()?;
        // A removed device accepts no connection; dropping `tcp` closes it.
        lock(&self.node).not_removed().map_err(io::Error::other)?;
        let start = Start::Server {
            tcp,
            config: Arc::clone(&self.tls),
            certificate: self.certificate,
            join: self.join.as_ref().map(|(_, code)| Arc::clone(code)),
        };
        Ok(Connection::start(
            Arc::clone(&self.node),
            start,
            (callbacks, self.proposals.clone()),
            self.timing,
        ))
    }
}

impl<S: Store + Send + 'static> AxtNode<S> {
    /// Listens on `address` for live connections on the local network, with the TLS
    /// certificate of a new P-256 key (`spec/transports.md`, sections 4.1 and 4.3).
    ///
    /// With `join`, it shows a join code: [`Listener::join_code`] gives its text, with the
    /// app's key and the address and port it listens on (`spec/transports.md`, sections
    /// 3.1 and 4.7). A client of it is a new device that asks to join the app's set:
    /// [`ConnectionEvent::JoinRequest`] asks the app's user, and nothing else of the
    /// client is processed before the answer. The code adds one device, and is shown
    /// until the listener is dropped.
    ///
    /// With `proposals`, its connections take the proposals of other apps for the app's
    /// records (`spec/shares.md`, sections 12 to 18): a `PROPOSAL` of the other app is
    /// taken, shown through the handlers' `on_proposal` and listed by
    /// [`AxtNode::proposals`]. With `None`, every valid `PROPOSAL` is answered with
    /// `PROPOSALS_NOT_TAKEN`.
    ///
    /// # Errors
    ///
    /// When the address cannot be bound or the certificate cannot be made; `InvalidInput`
    /// for a loopback address, which would make the app's code a same-phone text (use
    /// [`AxtNode::listen_same_phone`] for an app on the same phone), and with `join` for an
    /// address that is no single address of the device, such as `0.0.0.0`, which the code
    /// cannot show; an error of the kind `Other` holding
    /// `NOT_ACCEPTED` while a `DEVICE_JOIN` of the app's key is not completed (see
    /// [`AxtNode::connect`]), and `DEVICE_REJECTED` once the app's key is removed from its
    /// set (see [`AxtNode::is_removed`]).
    pub fn listen(
        node: &Arc<Mutex<Self>>,
        address: impl ToSocketAddrs,
        join: bool,
        proposals: Option<ProposalHandlers<S>>,
    ) -> io::Result<Listener<S>> {
        let mut listener = Self::listen_with(node, address, join, Timing::SPEC)?;
        listener.proposals = proposals;
        Ok(listener)
    }

    /// [`AxtNode::listen`] with the times `timing`.
    pub(crate) fn listen_with(
        node: &Arc<Mutex<Self>>,
        address: impl ToSocketAddrs,
        join: bool,
        timing: Timing,
    ) -> io::Result<Listener<S>> {
        let mut listener = Self::bound(node, address, timing)?;
        if !timing.lan_loopback && is_loopback(&listener.local_addr()?.ip()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "a loopback address makes a same-phone text: AxtNode::listen_same_phone listens for an app on the same phone",
            ));
        }
        if !join {
            return Ok(listener);
        }
        let at = listener.local_addr()?;
        if at.ip().is_unspecified() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "a join code shows the address it listens on, not an unspecified one",
            ));
        }
        let code = QrPayload {
            signing_key: lock(node).public_key(),
            encryption_key: None,
            local: Some(QrLocal {
                addresses: vec![at.ip()],
                port: at.port(),
            }),
            relay: None,
            join: true,
        };
        let text = code.to_text().map_err(io::Error::other)?;
        let shown = JoinCode {
            shown: true,
            ..JoinCode::default()
        };
        listener.join = Some((text, Arc::new(Mutex::new(shown))));
        Ok(listener)
    }

    /// Listens for another app on the same phone (`spec/transports.md`, sections 3.4 and
    /// 4.8): on `127.0.0.1` alone, on a free port, with the TLS certificate of a new P-256
    /// key. [`Listener::same_phone_code`] gives the same-phone text the app hands to the
    /// app its user picks, as an `axt:` link: the app's key, `127.0.0.1` and the port, no
    /// relay, no join. Every exchange starts with a new listener and a new text; nothing is
    /// announced on the network.
    ///
    /// The app hands the text to the app its user picks, through the system's chooser or
    /// its own list of the apps registered for `axt`, and to that app alone, never to
    /// itself: every app that gets the text can connect while the app listens. The other
    /// app's key comes with its `HELLO`: an unknown one is asked of the user through
    /// [`ConnectionEvent::KeyUnknown`], as for every client.
    ///
    /// With `proposals`, its connections take the proposals of other apps for the app's
    /// records, as [`AxtNode::listen`] says.
    ///
    /// # Errors
    ///
    /// When the address cannot be bound or the certificate cannot be made; an error of
    /// the kind `Other` holding `NOT_ACCEPTED` while a `DEVICE_JOIN` of the app's key is
    /// not completed (see [`AxtNode::connect`]), and `DEVICE_REJECTED` once the app's key
    /// is removed from its set (see [`AxtNode::is_removed`]).
    pub fn listen_same_phone(
        node: &Arc<Mutex<Self>>,
        proposals: Option<ProposalHandlers<S>>,
    ) -> io::Result<Listener<S>> {
        let mut listener = Self::listen_same_phone_with(node, Timing::SPEC)?;
        listener.proposals = proposals;
        Ok(listener)
    }

    /// [`AxtNode::listen_same_phone`] with the times `timing`, without proposals.
    pub(crate) fn listen_same_phone_with(
        node: &Arc<Mutex<Self>>,
        timing: Timing,
    ) -> io::Result<Listener<S>> {
        let mut listener = Self::bound(node, SocketAddr::from((Ipv4Addr::LOCALHOST, 0)), timing)?;
        let code = QrPayload {
            signing_key: lock(node).public_key(),
            encryption_key: None,
            local: Some(QrLocal {
                addresses: vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
                port: listener.local_addr()?.port(),
            }),
            relay: None,
            join: false,
        };
        listener.same_phone = Some(code.to_text().map_err(io::Error::other)?);
        Ok(listener)
    }

    /// A listener on `address`, once the node may listen, without a code.
    fn bound(
        node: &Arc<Mutex<Self>>,
        address: impl ToSocketAddrs,
        timing: Timing,
    ) -> io::Result<Listener<S>> {
        {
            let node = lock(node);
            node.not_removed()
                .and_then(|()| node.unfinished_join(None))
                .map_err(io::Error::other)?;
        }
        let (tls, certificate) = tls::server_config()?;
        Ok(Listener {
            node: Arc::clone(node),
            tcp: TcpListener::bind(address)?,
            tls,
            certificate,
            timing,
            join: None,
            same_phone: None,
            proposals: None,
        })
    }

    /// Connects to the app that shows `code` on the local network: it tries the code's
    /// addresses in their order and keeps the first connection that opens, and closes
    /// unless the other app's `HELLO` carries the code's `signing_key`
    /// (`spec/transports.md`, sections 3.3 and 4.1). The scan of the code confirms that
    /// key: it is accepted without asking the user. The connection's records go to
    /// `callbacks`.
    ///
    /// A same-phone text ([`QrPayload::is_same_phone`]), handed over by another app on the
    /// same phone, is not confirmed in person (`spec/transports.md`, section 3.4): the
    /// connection tries the loopback addresses of `local` only, in their order, and no
    /// other address of it; it still closes unless the other app's `HELLO` carries the
    /// text's `signing_key`, but a key the app does not know yet is met by trust on first
    /// use, through [`ConnectionEvent::KeyUnknown`], as a first contact (`spec/keys.md`,
    /// section 3.2). A key the app knows connects without asking.
    ///
    /// A join code makes the app join the set of the device that shows it
    /// (`spec/transports.md`, section 4.7): it sends its `DEVICE_JOIN`, and
    /// [`ConnectionEvent::Joined`] or [`ConnectionEvent::Rejected`] tells the answer;
    /// after the first the connection goes on as one between two devices of the set. An
    /// app whose set has, or has had, another device is not joining: a join code leads it
    /// to no connection, and its key is not taken as another app's (section 3.3).
    ///
    /// A sent `DEVICE_JOIN` binds the app's key: that member may add it at any time. An
    /// app whose user no longer wants a join that was not completed opens its node with
    /// a new signing key; until then the library refuses to send anything else with
    /// this key (`spec/keys.md`, section 5.2).
    ///
    /// With `proposals`, the connection takes the proposals of other apps for the app's
    /// records, as [`AxtNode::listen`] says; with `None`, every valid `PROPOSAL` is
    /// answered with `PROPOSALS_NOT_TAKEN`.
    ///
    /// The connection runs on its own thread; [`ConnectionEvent::Opened`] or
    /// [`ConnectionEvent::Closed`] tells how it went.
    ///
    /// # Errors
    ///
    /// `InvalidInput` for a code without `local`, and for a same-phone text with `join`,
    /// without opening a connection: a device joins a set by a code scanned in person
    /// only, which the app tells its user (`spec/transports.md`, section 3.4); an error of the kind `Other` holding
    /// `NOT_ACCEPTED` for a join code while the app is not joining, and while a
    /// `DEVICE_JOIN` of the app's key to another member than the code's is not completed;
    /// `DEVICE_REJECTED` once the app's key is removed from its set (see
    /// [`AxtNode::is_removed`]);
    /// when the TLS configuration cannot be made.
    pub fn connect(
        node: &Arc<Mutex<Self>>,
        code: &QrPayload,
        callbacks: Callbacks<S>,
        proposals: Option<ProposalHandlers<S>>,
    ) -> io::Result<Connection<S>> {
        Self::connect_handling(node, code, (callbacks, proposals), Timing::SPEC)
    }

    /// [`AxtNode::connect`] with the times `timing`, without proposals.
    #[cfg(test)]
    pub(crate) fn connect_with(
        node: &Arc<Mutex<Self>>,
        code: &QrPayload,
        callbacks: Callbacks<S>,
        timing: Timing,
    ) -> io::Result<Connection<S>> {
        Self::connect_handling(node, code, (callbacks, None), timing)
    }

    /// [`AxtNode::connect`] with the handlers of proposals and the times `timing`.
    pub(crate) fn connect_handling(
        node: &Arc<Mutex<Self>>,
        code: &QrPayload,
        callbacks: (Callbacks<S>, Option<ProposalHandlers<S>>),
        timing: Timing,
    ) -> io::Result<Connection<S>> {
        let same_phone = code.is_same_phone() && !timing.lan_loopback;
        if same_phone && code.join {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "a device joins a set by a code scanned in person, not by a same-phone text",
            ));
        }
        let local = code.local.as_ref().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "the code shows no address on the local network",
            )
        })?;
        {
            let node = lock(node);
            node.not_removed()
                .and_then(|()| {
                    if code.join {
                        node.may_join(&code.signing_key)
                    } else {
                        node.unfinished_join(None)
                    }
                })
                .map_err(io::Error::other)?;
        }
        let start = Start::Client {
            addresses: local
                .addresses
                .iter()
                .filter(|ip| !same_phone || is_loopback(ip))
                .map(|ip| SocketAddr::new(*ip, local.port))
                .collect(),
            config: tls::client_config()?,
            expected: Some(code.signing_key),
            scanned: !same_phone,
            join: code.join,
        };
        Ok(Connection::start(
            Arc::clone(node),
            start,
            callbacks,
            timing,
        ))
    }
}

/// How a connection's thread begins.
enum Start {
    /// As the server, on a TCP connection it took.
    Server {
        tcp: TcpStream,
        config: Arc<ServerConfig>,
        certificate: [u8; 32],
        /// The join code of the listener that took it.
        join: Option<Arc<Mutex<JoinCode>>>,
    },
    /// As the client, trying the addresses in order.
    Client {
        addresses: Vec<SocketAddr>,
        config: Arc<ClientConfig>,
        expected: Option<Key>,
        /// Whether the code was scanned in person, which confirms `expected`; not for a
        /// same-phone text.
        scanned: bool,
        /// Whether it joins the set of the code's device.
        join: bool,
    },
}

/// A connection that a join code opened (`spec/transports.md`, section 4.7).
enum Join {
    /// The app showed the code.
    Member {
        code: Arc<Mutex<JoinCode>>,
        /// The `DEVICE_JOIN` its user is asked about.
        asked: Option<Vec<u8>>,
        /// Whether the `DEVICE_JOIN` is answered.
        answered: bool,
    },
    /// The app scanned the code to join the set of `member`.
    Device {
        member: Key,
        /// The chain the member sent, kept until its `MANIFEST` ends it.
        chain: Vec<Vec<u8>>,
        /// Whether the member answered.
        answered: bool,
    },
}

/// What the app and the connection's thread share of the connection.
#[derive(Default)]
struct Inner {
    /// The app of the connection, once it is open.
    live: Option<LiveApp>,
    /// The other app's key, once its `HELLO` is verified.
    peer: Option<Key>,
    /// Whether its key is accepted.
    accepted: bool,
    /// The messages of the other app kept until its key is accepted.
    held: Vec<Vec<u8>>,
    /// The `DEVICE_ADD` and `DEVICE_REMOVE` messages of the other app's key that came
    /// before its key was accepted, for the device of the set.
    first_chain: Vec<Vec<u8>>,
    /// The `MANIFEST` of the other app's key that came before its key was accepted, for
    /// the device of the set.
    first_manifest: Option<Vec<u8>>,
    /// The live messages to send.
    outgoing: VecDeque<Vec<u8>>,
    /// Whether the app asked to close.
    close: bool,
    /// Whether the user is asked about a `DEVICE_JOIN`.
    question: bool,
    /// The user's answer to that question.
    join_answer: Option<bool>,
    /// Whether the connection has ended.
    ended: bool,
    /// Every message of the other app, for the tests.
    #[cfg(test)]
    received: Vec<Vec<u8>>,
}

/// One live connection with another app (`spec/transports.md`, section 4).
///
/// Its methods may be called from any thread. Dropping it does not close it; call
/// [`Connection::close`].
pub struct Connection<S: Store> {
    node: Arc<Mutex<AxtNode<S>>>,
    inner: Arc<Mutex<Inner>>,
    events: Mutex<Receiver<ConnectionEvent>>,
}

impl<S: Store> std::fmt::Debug for Connection<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Connection").finish_non_exhaustive()
    }
}

/// The value behind a lock, also after another thread panicked while holding it.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The error of a request the connection cannot take now.
fn not_now(why: &str) -> Error {
    Error::axt(crate::error::ErrorCode::NotAccepted, why)
}

impl<S: Store + Send + 'static> Connection<S> {
    /// The connection of `start`, whose thread is started.
    fn start(
        node: Arc<Mutex<AxtNode<S>>>,
        start: Start,
        (callbacks, proposals): (Callbacks<S>, Option<ProposalHandlers<S>>),
        timing: Timing,
    ) -> Self {
        let inner = Arc::new(Mutex::new(Inner::default()));
        let (events, receiver) = channel();
        let mut runner = Runner {
            node: Arc::clone(&node),
            inner: Arc::clone(&inner),
            events,
            callbacks,
            proposals,
            replies_checked: false,
            timing,
            expected: None,
            asked: false,
            ready: false,
            errors_seen: 0,
            sibling: None,
            sibling_manifest: false,
            join: None,
            opened: Instant::now(),
        };
        thread::spawn(move || {
            runner.run(start);
            lock(&runner.inner).ended = true;
            // The receiver may be gone; the event is then for no one.
            let _ = runner.events.send(ConnectionEvent::Closed);
        });
        Self {
            node,
            inner,
            events: Mutex::new(receiver),
        }
    }
}

impl<S: Store> Connection<S> {
    /// The next event, waiting for it; `None` after [`ConnectionEvent::Closed`].
    pub fn next_event(&self) -> Option<ConnectionEvent> {
        lock(&self.events).recv().ok()
    }

    /// The next event if one is there within `timeout`.
    pub fn next_event_within(&self, timeout: Duration) -> Option<ConnectionEvent> {
        lock(&self.events).recv_timeout(timeout).ok()
    }

    /// The other app's key, once its `HELLO` is verified.
    pub fn peer_key(&self) -> Option<[u8; 32]> {
        lock(&self.inner).peer
    }

    /// The user accepts the other app's key after [`ConnectionEvent::KeyUnknown`]: the
    /// app remembers it as a new sender, its chain and its `MANIFEST` that came until now
    /// go on to the other devices of the app's set, and the messages kept until now are
    /// processed.
    ///
    /// # Errors
    ///
    /// `NOT_ACCEPTED` before the connection is open; [`Error::Store`] when the store
    /// fails.
    pub fn accept_key(&self) -> Result<(), Error> {
        let mut node = lock(&self.node);
        let mut inner = lock(&self.inner);
        let peer = inner
            .peer
            .ok_or_else(|| not_now("the connection is not open"))?;
        let mut first = std::mem::take(&mut inner.first_chain);
        first.extend(inner.first_manifest.take());
        node.accept_sender(peer, &first)?;
        inner.accepted = true;
        Ok(())
    }

    /// The user's answer to the offer `offer_id` of [`ConnectionEvent::OfferWaiting`]:
    /// the types named in `accepted` are accepted, the others declined with
    /// `NOT_WANTED`.
    ///
    /// # Errors
    ///
    /// `NOT_ACCEPTED` before the connection is open, `DEVICE_REJECTED` once the app's key
    /// is removed from its set; otherwise only when the answer cannot be written, or
    /// [`Error::Store`] when the store fails to keep the descriptions of the accepted
    /// types, which [`Connection::send`] and [`AxtNode::write_file`] send along with the
    /// extensions of those types.
    pub fn answer_offer(&self, offer_id: &str, accepted: &[&str]) -> Result<(), Error> {
        // Held while it signs: a removal is applied under this lock.
        let mut node = lock(&self.node);
        node.not_removed()?;
        let mut inner = lock(&self.inner);
        let live = inner
            .live
            .as_mut()
            .ok_or_else(|| not_now("the connection is not open"))?;
        let replies = node.answer_offer(live, offer_id, accepted)?;
        inner.outgoing.extend(replies);
        Ok(())
    }

    /// Offers `types`, each with the number of records the app is about to send of it,
    /// or `0`, and gives the offer's id. The app sends records of a type after
    /// [`ConnectionEvent::Answered`] accepts it.
    ///
    /// # Errors
    ///
    /// `NOT_ACCEPTED` before [`ConnectionEvent::Ready`], after the connection has ended,
    /// or once the app's key is removed from its set; `DESCRIPTION_INVALID` for a type
    /// that is no object type; [`Error::Store`] when the system gives no random bytes.
    pub fn offer(&self, types: &[(&TypeDescription, i64)]) -> Result<String, Error> {
        // Held while it signs: a removal is applied under this lock.
        let node = lock(&self.node);
        node.not_removed()?;
        let mut inner = lock(&self.inner);
        if inner.ended || inner.close {
            return Err(not_now("the connection has ended"));
        }
        if !inner.accepted {
            return Err(not_now("the other app's key is not accepted"));
        }
        let live = inner
            .live
            .as_mut()
            .filter(|live| live.has_peer_manifest())
            .ok_or_else(|| not_now("the other app's manifest is not in"))?;
        let offer_id = new_record_id().map_err(Error::store)?;
        let types: Vec<(Value, i64)> = types
            .iter()
            .map(|(description, count)| (description.datum().clone(), *count))
            .collect();
        let message = live.offer(&offer_id, &types)?;
        inner.outgoing.push_back(message);
        Ok(offer_id)
    }

    /// Sends `records`, each a record of a type the other app accepted in the
    /// connection or the deletion of one, under the version [`AxtNode::write_file`]
    /// gives it. A record goes without its links unless it is
    /// [`OutgoingRecord::with_links`]. Ahead of the records, the app offers with a count
    /// of 0 each extension type of the records whose description it knows, among
    /// [`crate::NodeConfig::readers`] and the descriptions its store keeps, that fits the
    /// other app's manifest and that it has not offered in the connection; the other
    /// app's answer comes as [`ConnectionEvent::Answered`].
    ///
    /// # Errors
    ///
    /// `NOT_ACCEPTED` before [`ConnectionEvent::Ready`], after the connection has ended,
    /// or for a record of a type without an accepted offer; the errors of [`AxtNode::write_file`]. Nothing is sent
    /// then.
    pub fn send(&self, records: &[OutgoingRecord<'_>]) -> Result<(), Error> {
        let mut node = lock(&self.node);
        let mut inner = lock(&self.inner);
        if inner.ended || inner.close {
            return Err(not_now("the connection has ended"));
        }
        let peer = inner
            .peer
            .ok_or_else(|| not_now("the connection is not open"))?;
        let live = inner
            .live
            .as_mut()
            .filter(|live| live.has_peer_manifest())
            .ok_or_else(|| not_now("the other app's manifest is not in"))?;
        // The descriptions of the extension types go first, each with a count of 0 in an
        // offer of its own, so that no offer outgrows a message (`spec/fields.md`,
        // section 12.2). What can fail comes before the records are made.
        let extensions = live
            .extensions_to_offer(node.extension_descriptions(records, false)?)
            .into_iter()
            .map(|description| Ok((new_record_id().map_err(Error::store)?, description)))
            .collect::<Result<Vec<_>, Error>>()?;
        let accepted = |type_name: Option<&str>| match type_name {
            Some(name) => live.accepted(name),
            None => live.accepted_any(),
        };
        let messages = node.live_records(records, &peer, &accepted)?;
        let mut offers = Vec::with_capacity(extensions.len());
        for (offer_id, description) in extensions {
            offers.push(live.offer(&offer_id, &[(description.datum().clone(), 0)])?);
        }
        inner.outgoing.extend(offers);
        inner.outgoing.extend(messages);
        Ok(())
    }

    /// The user adds the device of [`ConnectionEvent::JoinRequest`] to the app's set: the
    /// app signs its `DEVICE_ADD` and answers with the chain of the set, and the
    /// connection goes on as one between two devices of the set.
    ///
    /// # Errors
    ///
    /// `NOT_ACCEPTED` when no join request waits for an answer.
    pub fn accept_join(&self) -> Result<(), Error> {
        self.answer_join(true)
    }

    /// The user declines the device of [`ConnectionEvent::JoinRequest`]: the app answers
    /// with `DEVICE_REJECTED` and closes the connection, and adds no device by this code.
    ///
    /// # Errors
    ///
    /// `NOT_ACCEPTED` when no join request waits for an answer.
    pub fn reject_join(&self) -> Result<(), Error> {
        self.answer_join(false)
    }

    fn answer_join(&self, accepted: bool) -> Result<(), Error> {
        let mut inner = lock(&self.inner);
        if !inner.question || inner.ended {
            return Err(not_now("no join request waits for an answer"));
        }
        inner.question = false;
        inner.join_answer = Some(accepted);
        Ok(())
    }

    /// Closes the connection: the thread sends the acknowledgements it owes, then the
    /// TLS alert `close_notify`, and ends with [`ConnectionEvent::Closed`].
    pub fn close(&self) {
        lock(&self.inner).close = true;
    }

    /// Whether the connection has ended.
    pub fn is_closed(&self) -> bool {
        lock(&self.inner).ended
    }
}

/// Why the connection ends.
enum End {
    /// This end closes it: it sends `close_notify`.
    Close,
    /// The other end closed it, or the network failed: nothing more is sent.
    Gone,
    /// The app's key was removed from its set: nothing more is signed or sent, the
    /// messages waiting to go included.
    Removed,
}

/// The TCP connection and its TLS.
struct Link {
    tcp: TcpStream,
    tls: rustls::Connection,
}

impl Link {
    /// Writes every TLS record that waits.
    fn flush(&mut self) -> io::Result<()> {
        while self.tls.wants_write() {
            self.tls.write_tls(&mut self.tcp)?;
        }
        Ok(())
    }

    /// Reads what has arrived within the read timeout and processes it: the plaintext
    /// that came, `None` for a timeout, and an error when the connection has ended.
    fn read(&mut self) -> io::Result<Option<Vec<u8>>> {
        match self.tls.read_tls(&mut self.tcp) {
            Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(_) => {}
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                return Ok(None);
            }
            Err(e) => return Err(e),
        }
        let state = self.tls.process_new_packets().map_err(io::Error::other)?;
        let mut plain = vec![0; state.plaintext_bytes_to_read()];
        self.tls.reader().read_exact(&mut plain)?;
        if state.peer_has_closed() && plain.is_empty() {
            return Err(io::ErrorKind::ConnectionAborted.into());
        }
        Ok(Some(plain))
    }

    /// Sends a frame.
    fn frame(&mut self, frame: &[u8]) -> io::Result<()> {
        // TLS takes a limited amount of plaintext at a time: what it took goes out before
        // the rest is given to it.
        let mut rest = frame;
        while !rest.is_empty() {
            let taken = self.tls.writer().write(rest)?;
            self.flush()?;
            if taken == 0 {
                return Err(io::ErrorKind::WriteZero.into());
            }
            rest = rest.get(taken..).unwrap_or_default();
        }
        self.flush()
    }

    /// Sends `close_notify` and closes the TCP connection.
    fn close(mut self) {
        self.tls.send_close_notify();
        // The connection ends either way.
        let _ = self.flush();
        let _ = self.tcp.shutdown(std::net::Shutdown::Both);
    }
}

/// An open connection: the link, the other end's key, the session, and the events of
/// the frames that came after the other end's `HELLO`.
type Opened = (Link, Key, Session, Vec<local::Event>);

/// The frame of the live `message`.
fn message_frame(message: &[u8]) -> Vec<u8> {
    let length = u32::try_from(message.len()).unwrap_or(u32::MAX);
    let mut frame = local::header(2, length).to_vec();
    frame.extend_from_slice(message);
    frame
}

/// The connection's thread.
struct Runner<S: Store> {
    node: Arc<Mutex<AxtNode<S>>>,
    inner: Arc<Mutex<Inner>>,
    events: Sender<ConnectionEvent>,
    callbacks: Callbacks<S>,
    /// The handlers of the proposals of other apps, if the app takes them.
    proposals: Option<ProposalHandlers<S>>,
    /// Whether the replies owed to the other app's device were looked for since its
    /// `MANIFEST` came.
    replies_checked: bool,
    timing: Timing,
    /// The `signing_key` of the code a client scanned in person, which confirms it.
    expected: Option<Key>,
    /// Whether the user was asked about the other app's key.
    asked: bool,
    /// Whether [`ConnectionEvent::Ready`] was given.
    ready: bool,
    /// How many errors of the other app were given as events.
    errors_seen: usize,
    /// For a device of the app's own set, where the node puts the messages for it
    /// (`spec/sync.md`, section 7.2).
    sibling: Option<(u64, Receiver<Vec<u8>>)>,
    /// Whether that device's `MANIFEST` came.
    sibling_manifest: bool,
    /// For a connection that a join code opened, the join.
    join: Option<Join>,
    /// When the time for the other app's `MANIFEST` began.
    opened: Instant,
}

impl<S: Store> Runner<S> {
    fn event(&self, event: ConnectionEvent) {
        // The app may have dropped the connection; the event is then for no one.
        let _ = self.events.send(event);
    }

    /// Whether the node has seen the removal of the app's key.
    fn removed(&self) -> bool {
        lock(&self.node).removed_seen()
    }

    /// Runs the connection from its start to its end.
    fn run(&mut self, start: Start) {
        let opened = match start {
            Start::Server {
                tcp,
                config,
                certificate,
                join,
            } => {
                self.join = join.map(|code| Join::Member {
                    code,
                    asked: None,
                    answered: false,
                });
                let deadline = Instant::now().checked_add(self.timing.open);
                ServerConnection::new(config)
                    .map_err(io::Error::other)
                    .and_then(|tls| {
                        self.open(
                            Link {
                                tcp,
                                tls: tls.into(),
                            },
                            Role::Server,
                            Some(certificate),
                            None,
                            deadline,
                        )
                    })
            }
            Start::Client {
                addresses,
                config,
                expected,
                scanned,
                join,
            } => {
                self.expected = expected.filter(|_| scanned);
                if let (true, Some(member)) = (join, expected) {
                    self.join = Some(Join::Device {
                        member,
                        chain: Vec::new(),
                        answered: false,
                    });
                }
                self.open_client(&addresses, &config, expected)
            }
        };
        let Ok((link, peer, session, early)) = opened else {
            return;
        };
        self.serve(link, peer, session, early);
    }

    /// Tries `addresses` in order, as the client, until a connection opens.
    fn open_client(
        &self,
        addresses: &[SocketAddr],
        config: &Arc<ClientConfig>,
        expected: Option<Key>,
    ) -> io::Result<Opened> {
        let mut last = io::Error::from(io::ErrorKind::AddrNotAvailable);
        for address in addresses {
            let deadline = Instant::now().checked_add(self.timing.open);
            let tried = TcpStream::connect_timeout(address, self.timing.open).and_then(|tcp| {
                let tls = ClientConnection::new(Arc::clone(config), tls::server_name(address.ip()))
                    .map_err(io::Error::other)?;
                self.open(
                    Link {
                        tcp,
                        tls: tls.into(),
                    },
                    Role::Client,
                    None,
                    expected,
                    deadline,
                )
            });
            match tried {
                Ok(opened) => return Ok(opened),
                Err(e) => last = e,
            }
        }
        Err(last)
    }

    /// The opening of a connection (`spec/transports.md`, sections 4.3 to 4.6): the TLS
    /// handshake, the check of `axt/1`, and the `HELLO` of both ends, before `deadline`.
    /// Gives the link, the session and the events after the other end's `HELLO`.
    fn open(
        &self,
        mut link: Link,
        role: Role,
        own_certificate: Option<[u8; 32]>,
        expected: Option<Key>,
        deadline: Option<Instant>,
    ) -> io::Result<Opened> {
        let late = || deadline.is_none_or(|d| Instant::now() >= d);
        link.tcp.set_read_timeout(Some(self.timing.tick))?;
        link.tcp.set_write_timeout(Some(self.timing.idle))?;
        link.tcp.set_nodelay(true)?;
        let failed = |link: Link, why: &str| {
            link.close();
            io::Error::other(why.to_owned())
        };
        // The other end's HELLO may come with the end of the handshake.
        let mut early = Vec::new();
        while link.tls.is_handshaking() {
            if late() {
                return Err(failed(link, "the TLS handshake took too long"));
            }
            match link.flush().and_then(|()| link.read()) {
                Ok(plain) => early.extend(plain.unwrap_or_default()),
                Err(e) => return Err(failed(link, &e.to_string())),
            }
        }
        link.flush()?;
        if link.tls.alpn_protocol() != Some(tls::ALPN) {
            return Err(failed(link, "axt/1 was not selected"));
        }
        let certificate = match own_certificate {
            Some(own) => own,
            None => match link.tls.peer_certificates().and_then(<[_]>::first) {
                Some(first) => Sha256::digest(first.as_ref()).into(),
                None => return Err(failed(link, "the server sent no certificate")),
            },
        };
        let hello = lock(&self.node).hello(role, &certificate);
        let hello = match hello {
            Ok(hello) => hello,
            Err(e) => return Err(failed(link, &e.to_string())),
        };
        link.frame(&hello)?;
        let mut session = Session::new(role, certificate, expected);
        let mut plain = early;
        loop {
            if plain.is_empty() {
                if late() {
                    return Err(failed(link, "the HELLO took too long"));
                }
                plain = match link.read() {
                    Ok(plain) => plain.unwrap_or_default(),
                    Err(e) => return Err(failed(link, &e.to_string())),
                };
            }
            let mut events = session.receive(&std::mem::take(&mut plain)).into_iter();
            match events.next() {
                None => {}
                Some(local::Event::Open(peer)) => {
                    return Ok((link, peer, session, events.collect()));
                }
                // A HELLO that fails closes without any further frame.
                Some(_) => return Err(failed(link, "the HELLO failed")),
            }
        }
    }

    /// Serves an open connection until it ends.
    fn serve(&mut self, mut link: Link, peer: Key, mut session: Session, early: Vec<local::Event>) {
        if self.removed() {
            self.event(ConnectionEvent::Removed);
            link.close();
            return;
        }
        let begun = if self.join.is_some() {
            self.open_join(peer)
        } else {
            self.begin(peer, true)
        };
        match begun {
            Ok(true) => {}
            Ok(false) => {
                link.close();
                return;
            }
            Err(e) => {
                self.event(ConnectionEvent::Failed {
                    message: e.to_string(),
                });
                link.close();
                return;
            }
        }
        let mut last_sent = Instant::now();
        let mut last_received = Instant::now();
        self.opened = Instant::now();
        let mut pending: VecDeque<local::Event> = early.into();
        let end = loop {
            // What the other end sent.
            let mut ending = None;
            while let Some(event) = pending.pop_front() {
                if self.removed() {
                    break;
                }
                last_received = Instant::now();
                ending = self.on_frame(event);
                if ending.is_some() || self.removed() {
                    break;
                }
            }
            // A removal of the app's key, in this connection or elsewhere, ends it before
            // anything more is signed (spec/keys.md, section 5.3).
            if self.removed() {
                break End::Removed;
            }
            if let Some(end) = ending {
                break end;
            }
            if let Some(end) = self.join_answer() {
                break end;
            }
            self.replay_held();
            self.owed_replies();
            self.after_messages();
            if self.removed() {
                break End::Removed;
            }
            // What this end sends.
            let (mut outgoing, close) = {
                let mut inner = lock(&self.inner);
                (std::mem::take(&mut inner.outgoing), inner.close)
            };
            if let Some((_, sibling)) = &self.sibling {
                outgoing.extend(sibling.try_iter());
            }
            let mut failed = false;
            for message in outgoing {
                failed |= link.frame(&message_frame(&message)).is_err();
                last_sent = Instant::now();
            }
            if failed {
                break End::Gone;
            }
            if close {
                break End::Close;
            }
            let now = Instant::now();
            if now.duration_since(last_sent) >= self.timing.ping {
                if link.frame(&local::header(3, 0)).is_err() {
                    break End::Gone;
                }
                last_sent = now;
            }
            if now.duration_since(last_received) >= self.timing.idle {
                break End::Close;
            }
            let manifest_in = self.sibling_manifest
                || lock(&self.inner)
                    .live
                    .as_ref()
                    .is_some_and(LiveApp::has_peer_manifest);
            if !manifest_in
                && !self.join_waits()
                && now.duration_since(self.opened) >= self.timing.manifest
            {
                break End::Close;
            }
            match link.read() {
                Ok(Some(plain)) => pending.extend(session.receive(&plain)),
                Ok(None) => {}
                Err(_) => {
                    // The other end closed or the network failed; a frame cut short is
                    // discarded.
                    session.end();
                    break End::Gone;
                }
            }
        };
        match end {
            End::Close => {
                // The acknowledgements it owes go out before it closes.
                let owed = lock(&self.inner)
                    .live
                    .as_mut()
                    .and_then(|live| live.flush_acks().ok())
                    .map(|(_, sent)| sent)
                    .unwrap_or_default();
                for message in owed {
                    if link.frame(&message_frame(&message)).is_err() {
                        break;
                    }
                }
                link.close();
            }
            End::Gone => link.close(),
            End::Removed => {
                {
                    let mut inner = lock(&self.inner);
                    inner.live = None;
                    inner.outgoing.clear();
                }
                self.event(ConnectionEvent::Removed);
                link.close();
            }
        }
        if let Some((number, _)) = &self.sibling {
            lock(&self.node).close_sibling(&peer, *number);
        }
    }

    /// The beginning of an open connection with `peer`: the app of the connection,
    /// whether its key is accepted, and the app's own `MANIFEST`. `false` for the key of
    /// a removed or refused key, whose messages are rejected without a report
    /// (`spec/keys.md`, sections 3.3 and 3.4): the connection closes. `announce` gives
    /// [`ConnectionEvent::Opened`].
    fn begin(&mut self, peer: Key, announce: bool) -> Result<bool, Error> {
        let mut node = lock(&self.node);
        if node.of_own_set(&peer)? {
            // A removed device of the set, or the app's own key, gets nothing
            // (spec/sync.md, section 12.2).
            if !node.is_sibling(&peer)? {
                return Ok(false);
            }
            // A device of the own set is no first contact (spec/sync.md, section 7.1):
            // the exchange of the set runs instead of the app protocol.
            let (outbox, messages) = channel();
            let number = node.open_sibling(peer, outbox)?;
            self.sibling = Some((number, messages));
            let mut inner = lock(&self.inner);
            inner.peer = Some(peer);
            inner.accepted = true;
            drop(inner);
            drop(node);
            if announce {
                self.event(ConnectionEvent::Opened { key: peer });
            }
            return Ok(true);
        }
        let mut state = node.key_state(&peer)?;
        match state {
            KeyState::Removed | KeyState::Refused => return Ok(false),
            // The scan of the code is the user's confirmation of the key.
            KeyState::Unknown if self.expected == Some(peer) => {
                node.accept_sender(peer, &[])?;
                state = KeyState::Current;
            }
            KeyState::Unknown | KeyState::Current => {}
        }
        let live = node.live_app(peer)?;
        let manifest = live.manifest_message()?;
        let mut inner = lock(&self.inner);
        inner.peer = Some(peer);
        inner.accepted = state == KeyState::Current;
        inner.outgoing.push_back(manifest);
        inner.live = Some(live);
        drop(inner);
        drop(node);
        if announce {
            self.event(ConnectionEvent::Opened { key: peer });
        }
        Ok(true)
    }

    /// Acts on one frame of the other end; `Some` when the connection ends.
    fn on_frame(&mut self, event: local::Event) -> Option<End> {
        match event {
            local::Event::Open(_) | local::Event::Ping => None,
            local::Event::Close => Some(End::Close),
            local::Event::TooLarge(hash) => {
                let mut inner = lock(&self.inner);
                let reply = inner.live.as_ref().and_then(|l| l.too_large(hash).ok());
                inner.outgoing.extend(reply.flatten());
                None
            }
            local::Event::Message(message) => self.on_message(&message),
        }
    }

    /// Processes one message of a device of the app's own set.
    fn on_sibling_message(&mut self, message: &[u8]) -> Option<End> {
        let kind = envelope::decode_message(message).ok().map(|e| e.kind);
        if kind == Some(Kind::DeviceJoin) {
            return self.repeated_join(message);
        }
        let mut node = lock(&self.node);
        let peer = lock(&self.inner).peer?;
        let result = match kind {
            Some(Kind::DeviceAdd | Kind::DeviceRemove) => node.live_chain(message),
            _ => node.sibling_message(peer, message, &mut self.callbacks, self.proposals.as_ref()),
        };
        if let Err(e) = result {
            drop(node);
            self.event(ConnectionEvent::Failed {
                message: e.to_string(),
            });
            return Some(End::Close);
        }
        if kind == Some(Kind::Manifest) {
            self.sibling_manifest = true;
        }
        None
    }

    /// Processes one message of the other app.
    fn on_message(&mut self, message: &[u8]) -> Option<End> {
        #[cfg(test)]
        lock(&self.inner).received.push(message.to_vec());
        match &self.join {
            Some(Join::Member {
                answered: false, ..
            }) => return self.on_member_join(message),
            Some(Join::Device {
                answered: false, ..
            }) => return self.on_device_join(message),
            _ => {}
        }
        if self.sibling.is_some() {
            return self.on_sibling_message(message);
        }
        let decoded = envelope::decode_message(message).ok();
        let kind = decoded.as_ref().map(|e| e.kind);
        let signer = decoded.map(|e| e.sender);
        let mut node = lock(&self.node);
        let mut inner = lock(&self.inner);
        let peer = inner.peer;
        let Inner {
            live,
            accepted,
            held,
            first_chain,
            first_manifest,
            outgoing,
            ..
        } = &mut *inner;
        let live = live.as_mut()?;
        let before_key = matches!(
            kind,
            Some(
                Kind::Manifest
                    | Kind::DeviceAdd
                    | Kind::DeviceRemove
                    | Kind::DeviceJoin
                    | Kind::Error
            )
        );
        if !*accepted && !before_key {
            // Kept until the user accepts the key (spec/keys.md, section 3.2).
            held.push(message.to_vec());
            return None;
        }
        if !*accepted && signer.is_some() && signer == peer {
            // For the device of the set once the user accepts the key (spec/sync.md,
            // section 17.2).
            match kind {
                Some(Kind::DeviceAdd | Kind::DeviceRemove) => first_chain.push(message.to_vec()),
                Some(Kind::Manifest) => *first_manifest = Some(message.to_vec()),
                _ => {}
            }
        }
        if *accepted
            && matches!(kind, Some(Kind::DeviceAdd | Kind::DeviceRemove))
            && let Err(e) = node.live_chain(message)
        {
            drop(inner);
            drop(node);
            self.event(ConnectionEvent::Failed {
                message: e.to_string(),
            });
            return Some(End::Close);
        }
        match node.live_message(live, message, &mut self.callbacks, self.proposals.as_ref()) {
            Ok(received) => {
                outgoing.extend(received.replies);
                if received.close {
                    return Some(End::Close);
                }
            }
            Err(e) => {
                drop(inner);
                drop(node);
                self.event(ConnectionEvent::Failed {
                    message: e.to_string(),
                });
                return Some(End::Close);
            }
        }
        if kind == Some(Kind::Manifest) && !*accepted && !self.asked {
            self.asked = true;
            let app_name = live.peer_app_name();
            drop(inner);
            drop(node);
            if let Some(key) = peer {
                self.event(ConnectionEvent::KeyUnknown {
                    key,
                    short_fingerprint: short_fingerprint(&key),
                    app_name,
                });
            }
        }
        None
    }

    /// The beginning of a connection that a join code opened, with `peer`: nothing of
    /// the app protocol yet, and for the new device its `DEVICE_JOIN` as its first
    /// message (`spec/transports.md`, section 4.7).
    fn open_join(&mut self, peer: Key) -> Result<bool, Error> {
        if let Some(Join::Device { member, .. }) = &self.join {
            let join = lock(&self.node).device_join(member)?;
            lock(&self.inner).outgoing.push_back(join);
        }
        lock(&self.inner).peer = Some(peer);
        self.event(ConnectionEvent::Opened { key: peer });
        Ok(true)
    }

    /// Whether the time for the other app's `MANIFEST` waits: while the member's user
    /// decides, and for the new device until the answer (`spec/protocol.md`, section 12).
    fn join_waits(&self) -> bool {
        match &self.join {
            Some(Join::Member {
                asked, answered, ..
            }) => asked.is_some() && !answered,
            Some(Join::Device { answered, .. }) => !answered,
            None => false,
        }
    }

    /// The `DEVICE_JOIN` is answered: the time for the `MANIFEST` begins, and the
    /// connection goes on as one between two devices of the set, with its first messages.
    fn answered(&mut self, peer: Key) -> Option<End> {
        if let Some(Join::Member { answered, .. } | Join::Device { answered, .. }) = &mut self.join
        {
            *answered = true;
        }
        self.opened = Instant::now();
        match self.begin(peer, false) {
            Ok(true) => None,
            Ok(false) => Some(End::Close),
            Err(e) => {
                self.event(ConnectionEvent::Failed {
                    message: e.to_string(),
                });
                Some(End::Close)
            }
        }
    }

    /// The member answers the `DEVICE_JOIN` `message` with `DEVICE_REJECTED`, without a
    /// `MANIFEST`, and closes the connection once it is sent (`spec/protocol.md`, section
    /// 8.3).
    fn reject_join_message(&mut self, message: &[u8], peer: Key) -> Option<End> {
        if let Some(Join::Member { answered, .. }) = &mut self.join {
            *answered = true;
        }
        let mut node = lock(&self.node);
        let error = node
            .live_app(peer)
            .and_then(|live| live.report(message, ErrorCode::DeviceRejected, None));
        drop(node);
        let mut inner = lock(&self.inner);
        if let Ok(error) = error {
            inner.outgoing.push_back(error);
        }
        inner.close = true;
        None
    }

    /// A message of the new device before the member answered its `DEVICE_JOIN`
    /// (`spec/keys.md`, section 5.2): a `DEVICE_JOIN` is checked and asks the user, is
    /// answered with the chain or is rejected; nothing else is processed.
    fn on_member_join(&mut self, message: &[u8]) -> Option<End> {
        let peer = lock(&self.inner).peer?;
        let envelope = envelope::decode_message(message).ok()?;
        if envelope.kind != Kind::DeviceJoin {
            let others_may = matches!(
                envelope.kind,
                Kind::DeviceAdd | Kind::DeviceRemove | Kind::Manifest
            );
            return (envelope.sender != peer && !others_may).then_some(End::Close);
        }
        if envelope.sender != peer {
            return Some(End::Close);
        }
        let Some(Join::Member { code, asked, .. }) = &self.join else {
            return None;
        };
        // A repeat while the user decides: the question stays.
        if asked.is_some() {
            return None;
        }
        let code = Arc::clone(code);
        let (shown, first, declined) = {
            let code = lock(&code);
            (code.shown, code.first, code.declined)
        };
        if !shown {
            return None;
        }
        let action = lock(&self.node).answer_join(message, first.as_ref());
        match action {
            Err(e) if e.code() == Some(ErrorCode::DeviceRejected) => {
                self.reject_join_message(message, peer)
            }
            Err(_) | Ok(JoinAction::Ignore) => None,
            Ok(JoinAction::SendChain) => {
                lock(&code).first.get_or_insert(peer);
                self.answered(peer)
            }
            Ok(JoinAction::Ask) if declined => self.reject_join_message(message, peer),
            Ok(JoinAction::Ask) => {
                lock(&code).first = Some(peer);
                if let Some(Join::Member { asked, .. }) = &mut self.join {
                    *asked = Some(message.to_vec());
                }
                lock(&self.inner).question = true;
                self.event(ConnectionEvent::JoinRequest {
                    key: peer,
                    short_fingerprint: short_fingerprint(&peer),
                });
                None
            }
        }
    }

    /// The member's user answered the `DEVICE_JOIN`: the device is added and the chain
    /// goes out, or `DEVICE_REJECTED` does.
    fn join_answer(&mut self) -> Option<End> {
        let (answer, peer) = {
            let mut inner = lock(&self.inner);
            (inner.join_answer.take()?, inner.peer?)
        };
        let Some(Join::Member { code, asked, .. }) = &mut self.join else {
            return None;
        };
        let message = asked.take()?;
        if !answer {
            lock(code).declined = true;
            return self.reject_join_message(&message, peer);
        }
        let added = lock(&self.node).add_joined_device(&message);
        match added {
            Ok(()) => self.answered(peer),
            Err(e) if e.code() == Some(ErrorCode::DeviceRejected) => {
                self.reject_join_message(&message, peer)
            }
            Err(e) => {
                self.event(ConnectionEvent::Failed {
                    message: e.to_string(),
                });
                Some(End::Close)
            }
        }
    }

    /// A message of the member before its answer, at the new device: the chain is kept
    /// until the member's `MANIFEST` ends it, and then checked by step 5 of
    /// `spec/keys.md`, section 5.2; a `DEVICE_REJECTED` is the other answer.
    fn on_device_join(&mut self, message: &[u8]) -> Option<End> {
        let peer = lock(&self.inner).peer?;
        let envelope = envelope::decode_message(message).ok()?;
        let Some(Join::Device { member, chain, .. }) = &mut self.join else {
            return None;
        };
        match envelope.kind {
            Kind::DeviceAdd | Kind::DeviceRemove => {
                chain.push(message.to_vec());
                None
            }
            Kind::Error if envelope.sender == peer => {
                let rejected = verify_live_message(message, &peer)
                    && envelope::decode_body(Kind::Error, &envelope.body).is_ok_and(|body| {
                        matches!(
                            body.field("code"),
                            Some(Value::Enum { symbol, .. }) if symbol == ErrorCode::DeviceRejected.as_str()
                        )
                    });
                if rejected {
                    self.event(ConnectionEvent::Rejected {
                        code: ErrorCode::DeviceRejected,
                    });
                }
                None
            }
            Kind::Manifest if envelope.sender == peer => {
                let (member, chain) = (*member, std::mem::take(chain));
                let taken = lock(&self.node).take_join_chain(&member, &chain);
                match taken {
                    Ok(true) => {
                        self.event(ConnectionEvent::Joined);
                        self.answered(peer)
                            .or_else(|| self.on_sibling_message(message))
                    }
                    Ok(false) => {
                        // Nothing of the chain is taken, and no ERROR goes out.
                        self.event(ConnectionEvent::Rejected {
                            code: ErrorCode::JoinInvalid,
                        });
                        Some(End::Close)
                    }
                    Err(e) => {
                        self.event(ConnectionEvent::Failed {
                            message: e.to_string(),
                        });
                        Some(End::Close)
                    }
                }
            }
            Kind::Manifest => None,
            _ => (envelope.sender != peer).then_some(End::Close),
        }
    }

    /// A `DEVICE_JOIN` in a connection to a device of the app's own set: in the
    /// connection that the app's join code opened, a repeat of its key, current by now,
    /// gets the chain again; elsewhere it is ignored. One of another key than the
    /// connection key closes the connection (`spec/protocol.md`, section 3.1).
    fn repeated_join(&mut self, message: &[u8]) -> Option<End> {
        let peer = lock(&self.inner).peer?;
        let sender = envelope::decode_message(message).ok()?.sender;
        if sender != peer {
            return Some(End::Close);
        }
        if !matches!(self.join, Some(Join::Member { .. })) {
            return None;
        }
        let node = lock(&self.node);
        if let Ok(JoinAction::SendChain) = node.answer_join(message, Some(&peer))
            && let Ok(chain) = own_chain(node.store())
        {
            drop(node);
            lock(&self.inner).outgoing.extend(chain);
        }
        None
    }

    /// Processes the messages kept while the key was not accepted, once it is.
    fn replay_held(&mut self) {
        let held = {
            let mut inner = lock(&self.inner);
            if !inner.accepted {
                return;
            }
            std::mem::take(&mut inner.held)
        };
        for message in held {
            if self.on_message(&message).is_some() {
                lock(&self.inner).close = true;
                return;
            }
        }
    }

    /// After the messages of a read: the acknowledgements owed, which go out at once,
    /// well within `protocol.ack_wait`, and the events of the app of the connection.
    /// The `PROPOSAL_REPLY` messages owed to the other app's device go out once its
    /// `MANIFEST` is in, and later as soon as the app's user answers
    /// (`spec/shares.md`, section 17.1).
    fn owed_replies(&mut self) {
        let mut node = lock(&self.node);
        let mut inner = lock(&self.inner);
        let Some(peer) = inner.peer else {
            return;
        };
        let ready = inner.accepted && inner.live.as_ref().is_some_and(LiveApp::has_peer_manifest);
        if !ready || (self.replies_checked && !node.replies_wait_for(&peer)) {
            return;
        }
        self.replies_checked = true;
        // A failure of the store leaves them for the next look.
        if let Ok(replies) = node.take_replies(&peer) {
            inner.outgoing.extend(replies);
        }
    }

    fn after_messages(&mut self) {
        let mut events = Vec::new();
        let stale;
        {
            let mut inner = lock(&self.inner);
            let accepted = inner.accepted;
            let Inner { live, outgoing, .. } = &mut *inner;
            let Some(live) = live.as_mut() else {
                return;
            };
            if live.owes_acks()
                && let Ok((_, sent)) = live.flush_acks()
            {
                outgoing.extend(sent);
            }
            if accepted && live.has_peer_manifest() && !self.ready {
                self.ready = true;
                events.push(ConnectionEvent::Ready);
            }
            for (offer_id, types) in live.take_waiting() {
                events.push(ConnectionEvent::OfferWaiting { offer_id, types });
            }
            for (type_name, accepted) in live.take_answered() {
                events.push(ConnectionEvent::Answered {
                    type_name,
                    accepted,
                });
            }
            stale = live.take_stale();
            for (id, version, outcome) in live.take_acked() {
                events.push(ConnectionEvent::Acknowledged {
                    id,
                    version,
                    outcome,
                });
            }
            let errors = live.errors();
            for code in errors.iter().skip(self.errors_seen) {
                events.push(ConnectionEvent::ErrorReceived { code: code.clone() });
            }
            self.errors_seen = errors.len();
        }
        if !stale.is_empty() {
            // A STALE reaches the state of the set's record (`spec/sync.md`, section
            // 5.3); the next send carries the new version.
            let mut node = lock(&self.node);
            for (id, receiver_version) in stale {
                if let Err(e) = node.stale(&id, receiver_version) {
                    events.push(ConnectionEvent::Failed {
                        message: e.to_string(),
                    });
                    lock(&self.inner).close = true;
                    break;
                }
            }
        }
        for event in events {
            self.event(event);
        }
    }
}

#[cfg(test)]
mod tests;
