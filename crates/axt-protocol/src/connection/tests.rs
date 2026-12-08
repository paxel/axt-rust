//! Two apps in one process, connected on 127.0.0.1.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use super::*;
use crate::Error;
use crate::device_sets::fixtures::TestKey;
use crate::node::tests::{
    MemoryStore, card, card_value, extension_data, extension_type, manifest, memo, memo_value, open,
};
use crate::node::{OutgoingRecord, RecordChangeKind};

mod proposals;

const ID: &str = "3f2c8a5e-9b1d-4c7e-8a6f-2d4b5c6e7f80";

/// Times short enough for a test. The idle wait is as long as the tests' own waits: on a
/// busy machine the PING frames of a live connection can come later than a short one, and
/// the connection would close while a test still waits for what it carries.
const FAST: Timing = Timing {
    lan_loopback: true,
    open: Duration::from_secs(5),
    manifest: Duration::from_secs(5),
    ping: Duration::from_millis(100),
    idle: Duration::from_secs(10),
    tick: Duration::from_millis(10),
};

/// Times with a short idle wait, for the test of the PING frames that keep a connection
/// open.
const SHORT_IDLE: Timing = Timing {
    idle: Duration::from_millis(400),
    ..FAST
};

type Node = Arc<Mutex<AxtNode<MemoryStore>>>;

/// The code, no join code, of the app with `key` that listens on `address`.
fn code(key: [u8; 32], address: std::net::SocketAddr) -> crate::QrPayload {
    crate::QrPayload {
        signing_key: key,
        encryption_key: None,
        local: Some(crate::QrLocal {
            addresses: vec![address.ip()],
            port: address.port(),
        }),
        relay: None,
        join: false,
    }
}

/// The records the app got through `on_record`.
type Got = Arc<Mutex<Vec<RecordChange>>>;

fn callbacks(got: &Got) -> Callbacks<MemoryStore> {
    let got = Arc::clone(got);
    Callbacks {
        on_record: Box::new(move |_, change| {
            got.lock().unwrap().push(change);
            Ok(())
        }),
        current_value: Box::new(|_, _, _| Ok(None)),
    }
}

/// The next event that `wanted` takes, skipping the others.
fn wait_for<T>(
    connection: &Connection<MemoryStore>,
    mut wanted: impl FnMut(&ConnectionEvent) -> Option<T>,
) -> T {
    loop {
        let event = connection
            .next_event_within(Duration::from_secs(10))
            .expect("an event in time");
        if let Some(found) = wanted(&event) {
            return found;
        }
        assert!(
            !matches!(event, ConnectionEvent::Closed),
            "closed while waiting"
        );
    }
}

fn closed(connection: &Connection<MemoryStore>) {
    wait_for(connection, |e| {
        matches!(e, ConnectionEvent::Closed).then_some(())
    });
    assert!(connection.next_event().is_none());
    assert!(connection.is_closed());
}

fn nodes() -> (Node, Node) {
    let sender = open("node a", manifest("Sender", &[]), Vec::new());
    let receiver = open(
        "node b",
        manifest("Receiver", &["org.example.Memo"]),
        vec![memo()],
    );
    (Arc::new(Mutex::new(sender)), Arc::new(Mutex::new(receiver)))
}

#[test]
fn two_apps_exchange_a_record_on_the_local_network() {
    let (a, b) = nodes();
    a.lock()
        .unwrap()
        .create(ID, &memo(), &memo_value("milk", "two"))
        .unwrap();
    let listener = AxtNode::listen_with(&b, "127.0.0.1:0", false, FAST).unwrap();
    let address = listener.local_addr().unwrap();
    let b_key = TestKey::named("node b").public;
    let a_key = TestKey::named("node a").public;
    let a_got = Got::default();
    let b_got = Got::default();

    // A scanned B's code: B's key is expected, and accepted by the scan.
    let to_b = AxtNode::connect_with(&a, &code(b_key, address), callbacks(&a_got), FAST).unwrap();
    let from_a = listener.accept(callbacks(&b_got)).unwrap();

    let opened = |e: &ConnectionEvent| match e {
        ConnectionEvent::Opened { key } => Some(*key),
        _ => None,
    };
    assert_eq!(wait_for(&to_b, opened), b_key);
    assert_eq!(wait_for(&from_a, opened), a_key);

    // B meets A as a first contact, and its user accepts A's key.
    let (key, name) = wait_for(&from_a, |e| match e {
        ConnectionEvent::KeyUnknown { key, app_name, .. } => Some((*key, app_name.clone())),
        _ => None,
    });
    assert_eq!((key, name.as_deref()), (a_key, Some("Sender")));
    from_a.accept_key().unwrap();
    wait_for(&from_a, |e| {
        matches!(e, ConnectionEvent::Ready).then_some(())
    });
    wait_for(&to_b, |e| matches!(e, ConnectionEvent::Ready).then_some(()));
    assert_eq!(to_b.peer_key(), Some(b_key));

    // A record of a type without an accepted offer is not sent.
    let memo = memo();
    let record = [OutgoingRecord::new(ID, &memo, memo_value("milk", "two"))];
    assert_eq!(
        to_b.send(&record).unwrap_err().code(),
        Some(crate::ErrorCode::NotAccepted)
    );

    // A offers its type, B's user accepts it, and A sends the record.
    let offer_id = to_b.offer(&[(&memo, 1)]).unwrap();
    let (offered, types) = wait_for(&from_a, |e| match e {
        ConnectionEvent::OfferWaiting { offer_id, types } => {
            Some((offer_id.clone(), types.clone()))
        }
        _ => None,
    });
    assert_eq!(offered, offer_id);
    assert_eq!(types.len(), 1);
    assert_eq!(types[0].name(), "org.example.Memo");
    from_a
        .answer_offer(&offer_id, &["org.example.Memo"])
        .unwrap();
    let answered = wait_for(&to_b, |e| match e {
        ConnectionEvent::Answered {
            type_name,
            accepted,
        } => Some((type_name.clone(), *accepted)),
        _ => None,
    });
    assert_eq!(answered, ("org.example.Memo".to_owned(), true));
    to_b.send(&record).unwrap();

    // The record reaches B through on_record, inside its store's transaction, and A
    // gets the acknowledgement.
    let (id, outcome) = wait_for(&to_b, |e| match e {
        ConnectionEvent::Acknowledged { id, outcome, .. } => Some((id.clone(), *outcome)),
        _ => None,
    });
    assert_eq!((id.as_str(), outcome), (ID, Outcome::Applied));
    let got = b_got.lock().unwrap().clone();
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].id, ID);
    assert_eq!(got[0].kind, RecordChangeKind::Changed);
    assert_eq!(got[0].type_name.as_deref(), Some("org.example.Memo"));
    assert_eq!(got[0].value, Some(memo_value("milk", "two")));
    assert!(a_got.lock().unwrap().is_empty());
    // B keeps A as a known sender and the record as A's.
    let b_node = b.lock().unwrap();
    let store = &b_node.store().data;
    assert!(store.contains_key(&format!("sender/{}", crate::value::hex(&a_key))));
    assert!(store.contains_key(&format!("record/{}/{ID}", crate::value::hex(&a_key))));
    drop(b_node);

    to_b.close();
    closed(&to_b);
    closed(&from_a);
}

/// Two apps whose connection is open, B having accepted A's key; B's records go to
/// `on_record`.
fn connected(
    on_record: OnRecord<MemoryStore>,
) -> (Node, Node, Connection<MemoryStore>, Connection<MemoryStore>) {
    let (a, b) = nodes();
    let listener = AxtNode::listen_with(&b, "127.0.0.1:0", false, FAST).unwrap();
    let address = listener.local_addr().unwrap();
    let b_key = TestKey::named("node b").public;
    let to_b =
        AxtNode::connect_with(&a, &code(b_key, address), callbacks(&Got::default()), FAST).unwrap();
    let from_a = listener
        .accept(Callbacks {
            on_record,
            current_value: Box::new(|_, _, _| Ok(None)),
        })
        .unwrap();
    wait_for(&from_a, |e| {
        matches!(e, ConnectionEvent::KeyUnknown { .. }).then_some(())
    });
    from_a.accept_key().unwrap();
    wait_for(&from_a, |e| {
        matches!(e, ConnectionEvent::Ready).then_some(())
    });
    wait_for(&to_b, |e| matches!(e, ConnectionEvent::Ready).then_some(()));
    (a, b, to_b, from_a)
}

/// A offers its memos and B's user accepts them.
fn memos_accepted(to_b: &Connection<MemoryStore>, from_a: &Connection<MemoryStore>) {
    let offer_id = to_b.offer(&[(&memo(), 0)]).unwrap();
    wait_for(from_a, |e| {
        matches!(e, ConnectionEvent::OfferWaiting { .. }).then_some(())
    });
    from_a
        .answer_offer(&offer_id, &["org.example.Memo"])
        .unwrap();
    wait_for(to_b, |e| {
        matches!(e, ConnectionEvent::Answered { .. }).then_some(())
    });
}

fn new_id() -> String {
    crate::node::new_record_id().unwrap()
}

#[test]
fn a_record_larger_than_a_tls_buffer_travels_whole() {
    let got = Got::default();
    let recorded = Arc::clone(&got);
    let (a, _b, to_b, from_a) = connected(Box::new(move |_, change| {
        recorded.lock().unwrap().push(change);
        Ok(())
    }));
    memos_accepted(&to_b, &from_a);
    let id = new_id();
    let large = "x".repeat(200 * 1024);
    let memo = memo();
    a.lock()
        .unwrap()
        .create(&id, &memo, &memo_value(&large, ""))
        .unwrap();
    to_b.send(&[OutgoingRecord::new(
        id.clone(),
        &memo,
        memo_value(&large, ""),
    )])
    .unwrap();
    let outcome = wait_for(&to_b, |e| match e {
        ConnectionEvent::Acknowledged { outcome, .. } => Some(*outcome),
        _ => None,
    });
    assert_eq!(outcome, Outcome::Applied);
    assert_eq!(got.lock().unwrap()[0].value, Some(memo_value(&large, "")));
    to_b.close();
    closed(&from_a);
}

#[test]
fn a_record_the_app_rejects_gets_an_error_and_not_an_ack() {
    let (a, b, to_b, from_a) = connected(Box::new(|_, change| {
        if change.value == Some(memo_value("bad", "")) {
            return Err(Error::axt(
                crate::ErrorCode::ValueInvalid,
                "not for this app",
            ));
        }
        Ok(())
    }));
    memos_accepted(&to_b, &from_a);
    let (good, bad) = (new_id(), new_id());
    let memo = memo();
    let records = [
        OutgoingRecord::new(good.clone(), &memo, memo_value("good", "")),
        OutgoingRecord::new(bad.clone(), &memo, memo_value("bad", "")),
    ];
    to_b.send(&records).unwrap();
    let mut acked = Vec::new();
    let mut errors = Vec::new();
    while acked.len() + errors.len() < 2 {
        match to_b.next_event_within(Duration::from_secs(10)).unwrap() {
            ConnectionEvent::Acknowledged { id, outcome, .. } => acked.push((id, outcome)),
            ConnectionEvent::ErrorReceived { code } => errors.push(code),
            _ => {}
        }
    }
    assert_eq!(acked, [(good.clone(), Outcome::Applied)]);
    assert_eq!(errors, ["VALUE_INVALID"]);
    let a_key = crate::value::hex(&a.lock().unwrap().public_key());
    let b_node = b.lock().unwrap();
    assert!(
        b_node
            .store()
            .data
            .contains_key(&format!("record/{a_key}/{good}"))
    );
    assert!(
        !b_node
            .store()
            .data
            .contains_key(&format!("record/{a_key}/{bad}"))
    );
    drop(b_node);
    assert!(!from_a.is_closed());
    to_b.close();
    closed(&from_a);
}

#[test]
fn a_failure_of_the_store_closes_the_connection() {
    let (_a, _b, to_b, from_a) = connected(Box::new(|_, _| Err(Error::Store("disk full".into()))));
    memos_accepted(&to_b, &from_a);
    let memo = memo();
    to_b.send(&[OutgoingRecord::new(new_id(), &memo, memo_value("x", ""))])
        .unwrap();
    let message = wait_for(&from_a, |e| match e {
        ConnectionEvent::Failed { message } => Some(message.clone()),
        _ => None,
    });
    assert_eq!(message, "the store failed: disk full");
    closed(&from_a);
    closed(&to_b);
    assert!(to_b.send(&[]).is_err());
}

#[test]
fn an_offer_before_the_key_is_accepted_waits_for_it() {
    let (a, b) = nodes();
    let listener = AxtNode::listen_with(&b, "127.0.0.1:0", false, FAST).unwrap();
    let address = listener.local_addr().unwrap();
    let b_key = TestKey::named("node b").public;
    let got = Got::default();
    let to_b = AxtNode::connect_with(&a, &code(b_key, address), callbacks(&got), FAST).unwrap();
    let from_a = listener.accept(callbacks(&got)).unwrap();
    wait_for(&to_b, |e| matches!(e, ConnectionEvent::Ready).then_some(()));
    let offer_id = to_b.offer(&[(&memo(), 0)]).unwrap();
    wait_for(&from_a, |e| {
        matches!(e, ConnectionEvent::KeyUnknown { .. }).then_some(())
    });
    // Nothing of the offer shows while the user decides.
    std::thread::sleep(Duration::from_millis(200));
    assert!(from_a.next_event_within(Duration::from_millis(1)).is_none());
    from_a.accept_key().unwrap();
    let offered = wait_for(&from_a, |e| match e {
        ConnectionEvent::OfferWaiting { offer_id, .. } => Some(offer_id.clone()),
        _ => None,
    });
    assert_eq!(offered, offer_id);
    to_b.close();
    closed(&from_a);
}

#[test]
fn a_connection_stays_open_by_its_pings_and_closes_when_the_other_end_goes() {
    let (a, b) = nodes();
    let listener = AxtNode::listen_with(&b, "127.0.0.1:0", false, SHORT_IDLE).unwrap();
    let address = listener.local_addr().unwrap();
    let b_key = TestKey::named("node b").public;
    let got = Got::default();
    let to_b =
        AxtNode::connect_with(&a, &code(b_key, address), callbacks(&got), SHORT_IDLE).unwrap();
    let from_a = listener.accept(callbacks(&got)).unwrap();
    wait_for(&to_b, |e| matches!(e, ConnectionEvent::Ready).then_some(()));
    // Three times the idle wait, kept open by PING frames alone.
    std::thread::sleep(SHORT_IDLE.idle * 3);
    assert!(!to_b.is_closed());
    assert!(!from_a.is_closed());
    from_a.close();
    closed(&from_a);
    closed(&to_b);
}

#[test]
fn a_client_closes_when_the_server_has_another_key_than_the_code() {
    let (a, b) = nodes();
    let listener = AxtNode::listen_with(&b, "127.0.0.1:0", false, FAST).unwrap();
    let address = listener.local_addr().unwrap();
    let got = Got::default();
    let to_b = AxtNode::connect_with(&a, &code([7; 32], address), callbacks(&got), FAST).unwrap();
    let from_a = listener.accept(callbacks(&got)).unwrap();
    // The client does not open: it closes without a further frame. The server, which
    // verified the client's HELLO, sees the end.
    let first = to_b.next_event_within(Duration::from_secs(10)).unwrap();
    assert!(matches!(first, ConnectionEvent::Closed), "{first:?}");
    closed(&from_a);
}

#[test]
fn a_client_tries_the_addresses_in_order() {
    let (a, b) = nodes();
    let listener = AxtNode::listen_with(&b, "127.0.0.1:0", false, FAST).unwrap();
    let address = listener.local_addr().unwrap();
    // An address with no listener on the port comes first.
    let mut tried = code(TestKey::named("node b").public, address);
    tried.local.as_mut().unwrap().addresses =
        vec![std::net::Ipv4Addr::new(127, 0, 0, 2).into(), address.ip()];
    let got = Got::default();
    let to_b = AxtNode::connect_with(&a, &tried, callbacks(&got), FAST).unwrap();
    let _from_a = listener.accept(callbacks(&got)).unwrap();
    let key = wait_for(&to_b, |e| match e {
        ConnectionEvent::Opened { key } => Some(*key),
        _ => None,
    });
    assert_eq!(key, TestKey::named("node b").public);
}

/// A TLS client of its own configuration against the listener: the plaintext it gets
/// before the end.
fn raw_client(alpn: Vec<Vec<u8>>) -> Vec<u8> {
    let (_, b) = nodes();
    let timing = Timing {
        open: Duration::from_secs(1),
        ..FAST
    };
    let listener = AxtNode::listen_with(&b, "127.0.0.1:0", false, timing).unwrap();
    let address = listener.local_addr().unwrap();
    let mut config = (*tls::client_config().unwrap()).clone();
    config.alpn_protocols = alpn;
    let mut tcp = TcpStream::connect(address).unwrap();
    let got = Got::default();
    let server = listener.accept(callbacks(&got)).unwrap();
    tcp.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let mut client =
        ClientConnection::new(Arc::new(config), tls::server_name(address.ip())).unwrap();
    let mut stream = rustls::Stream::new(&mut client, &mut tcp);
    let mut plain = Vec::new();
    // The handshake may fail, or complete and be closed at once.
    let _ = stream.write_all(&[]);
    let _ = stream.read_to_end(&mut plain);
    let first = server.next_event_within(Duration::from_secs(10)).unwrap();
    assert!(matches!(first, ConnectionEvent::Closed), "{first:?}");
    plain
}

#[test]
fn a_server_closes_a_connection_without_axt_1() {
    // No ALPN: the handshake completes, and the server closes before its HELLO.
    assert!(raw_client(Vec::new()).is_empty());
    // Another protocol: the handshake fails.
    assert!(raw_client(vec![b"h2".to_vec()]).is_empty());
    // With axt/1 the server sends its HELLO.
    let plain = raw_client(vec![tls::ALPN.to_vec()]);
    assert_eq!(plain.first(), Some(&1));
}

#[test]
fn a_silent_client_is_closed_after_the_open_wait() {
    let (_, b) = nodes();
    let timing = Timing {
        open: Duration::from_millis(200),
        ..FAST
    };
    let listener = AxtNode::listen_with(&b, "127.0.0.1:0", false, timing).unwrap();
    let _tcp = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let got = Got::default();
    let server = listener.accept(callbacks(&got)).unwrap();
    let first = server.next_event_within(Duration::from_secs(10)).unwrap();
    assert!(matches!(first, ConnectionEvent::Closed), "{first:?}");
}

/// Two devices of one set: "node a" added "node b" to its set.
fn set_of_two() -> (Node, Node) {
    use crate::device_sets::fixtures::device_add;
    let chain = device_add(&TestKey::named("node a"), &TestKey::named("node b"));
    let device = |name: &str| {
        let mut node = open(name, manifest("Notes", &["org.example.Memo"]), vec![memo()]);
        node.live_chain(&chain).unwrap();
        Arc::new(Mutex::new(node))
    };
    (device("node a"), device("node b"))
}

/// The first record change in `got` within ten seconds, taken out of it.
fn next_change(got: &Got) -> RecordChange {
    for _ in 0..1000 {
        if let Some(change) = {
            let mut got = got.lock().unwrap();
            (!got.is_empty()).then(|| got.remove(0))
        } {
            return change;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    panic!("no record change in time");
}

/// A live connection from `b` to `a`, both open.
fn connect_set(
    a: &Node,
    b: &Node,
    a_got: &Got,
    b_got: &Got,
) -> (Connection<MemoryStore>, Connection<MemoryStore>) {
    let listener = AxtNode::listen_with(a, "127.0.0.1:0", false, FAST).unwrap();
    let address = listener.local_addr().unwrap();
    let a_key = TestKey::named("node a").public;
    let to_a = AxtNode::connect_with(b, &code(a_key, address), callbacks(b_got), FAST).unwrap();
    let from_b = listener.accept(callbacks(a_got)).unwrap();
    for (connection, name) in [(&to_a, "node a"), (&from_b, "node b")] {
        let key = wait_for(connection, |e| match e {
            ConnectionEvent::Opened { key } => Some(*key),
            // A device of the own set is no first contact.
            ConnectionEvent::KeyUnknown { .. } | ConnectionEvent::Failed { .. } => {
                panic!("{e:?}")
            }
            _ => None,
        });
        assert_eq!(key, TestKey::named(name).public);
    }
    (to_a, from_b)
}

#[test]
fn the_devices_of_a_set_keep_the_same_records_over_a_live_connection() {
    let (a, b) = set_of_two();
    let (a_got, b_got) = (Got::default(), Got::default());
    let (to_a, from_b) = connect_set(&a, &b, &a_got, &b_got);
    let own = crate::value::hex(&TestKey::named("node a").public);

    // A create on A arrives on B.
    a.lock()
        .unwrap()
        .create(ID, &memo(), &memo_value("milk", "two"))
        .unwrap();
    let created = next_change(&b_got);
    assert_eq!(created.kind, RecordChangeKind::Changed);
    assert_eq!(created.outcome, Outcome::Applied);
    assert_eq!(created.id, ID);
    assert_eq!(created.type_name.as_deref(), Some("org.example.Memo"));
    assert_eq!(created.value, Some(memo_value("milk", "two")));
    // The records of the set are the app's own, named by its own key.
    assert_eq!(
        created.sender,
        crate::value::hex(&TestKey::named("node b").public)
    );

    // A change of one field on B arrives on A, merged into A's state.
    b.lock()
        .unwrap()
        .change(ID, &memo_value("milk", "three"))
        .unwrap();
    let changed = next_change(&a_got);
    assert_eq!(changed.kind, RecordChangeKind::Changed);
    assert_eq!(changed.outcome, Outcome::Merged);
    assert_eq!(changed.value, Some(memo_value("milk", "three")));
    assert_eq!(changed.sender, own);

    // A deletion and its taking back arrive with their kinds.
    a.lock().unwrap().delete(ID).unwrap();
    let deleted = next_change(&b_got);
    assert_eq!(
        (deleted.kind, deleted.value),
        (RecordChangeKind::Deleted, None)
    );
    a.lock().unwrap().undelete(ID).unwrap();
    let back = next_change(&b_got);
    assert_eq!(back.kind, RecordChangeKind::Undeleted);
    assert_eq!(back.value, Some(memo_value("milk", "three")));

    // A change made while the devices are apart goes with the next connection.
    to_a.close();
    closed(&to_a);
    closed(&from_b);
    b.lock()
        .unwrap()
        .change(ID, &memo_value("bread", "three"))
        .unwrap();
    std::thread::sleep(Duration::from_millis(100));
    assert!(a_got.lock().unwrap().is_empty());
    let (to_a, _from_b) = connect_set(&a, &b, &a_got, &b_got);
    let later = next_change(&a_got);
    assert_eq!(later.kind, RecordChangeKind::Changed);
    assert_eq!(later.value, Some(memo_value("bread", "three")));
    to_a.close();
    closed(&to_a);

    // Both keep one state of the record, the bookkeeping of the other device, and the
    // chain of the set, to send it on.
    for node in [&a, &b] {
        let node = node.lock().unwrap();
        assert_eq!(
            crate::node::own_chain(node.store()).unwrap(),
            [crate::device_sets::fixtures::device_add(
                &TestKey::named("node a"),
                &TestKey::named("node b")
            )]
        );
        let store = &node.store().data;
        assert!(store.contains_key(&format!("state/{ID}")));
        assert!(store.keys().any(|k| k.starts_with("set/kept/")));
        assert!(b_got.lock().unwrap().is_empty());
    }
}

/// Times with a wide wait for the `MANIFEST`, which runs from the join's answer: the
/// store steps of both devices after it must fit in it on a slow machine too.
const JOIN_TIMING: Timing = Timing {
    manifest: Duration::from_secs(10),
    ..FAST
};

/// Times with a short wait for the `MANIFEST`, which must not run while the member's
/// user decides.
const SHORT_MANIFEST: Timing = Timing {
    manifest: Duration::from_millis(300),
    ..FAST
};

/// A device of the set of "node a" with nothing of a set yet.
fn device(name: &str) -> Node {
    Arc::new(Mutex::new(open(
        name,
        manifest("Notes", &["org.example.Memo"]),
        vec![memo()],
    )))
}

/// "node b" connects to the join code of "node a"; gives both ends once A's user is asked.
fn join_request(
    a: &Node,
    b: &Node,
    a_got: &Got,
    b_got: &Got,
    timing: Timing,
) -> (Connection<MemoryStore>, Connection<MemoryStore>) {
    let listener = AxtNode::listen_with(a, "127.0.0.1:0", true, timing).unwrap();
    let code = crate::QrPayload::parse(listener.join_code().unwrap()).unwrap();
    assert!(code.join);
    let to_a = AxtNode::connect_with(b, &code, callbacks(b_got), timing).unwrap();
    let from_b = listener.accept(callbacks(a_got)).unwrap();
    let b_key = TestKey::named("node b").public;
    let (key, fingerprint) = wait_for(&from_b, |e| match e {
        ConnectionEvent::JoinRequest {
            key,
            short_fingerprint,
        } => Some((*key, short_fingerprint.clone())),
        ConnectionEvent::KeyUnknown { .. } | ConnectionEvent::Failed { .. } => {
            panic!("{e:?}")
        }
        _ => None,
    });
    assert_eq!(key, b_key);
    assert_eq!(fingerprint, crate::signing::short_fingerprint(&b_key));
    (to_a, from_b)
}

#[test]
fn a_device_adds_a_new_device_and_both_exchange_a_record() {
    use crate::device_sets::fixtures::{device_add, device_remove};
    let (a, b) = (device("node a"), device("node b"));
    let (key_a, key_b, key_c) = (
        TestKey::named("node a"),
        TestKey::named("node b"),
        TestKey::named("node c"),
    );
    // A added C once and removed it: the new device takes that history too.
    a.lock()
        .unwrap()
        .live_chain(&device_add(&key_a, &key_c))
        .unwrap();
    a.lock()
        .unwrap()
        .live_chain(&device_remove(&key_a, &key_c))
        .unwrap();
    let (a_got, b_got) = (Got::default(), Got::default());
    let (to_a, from_b) = join_request(&a, &b, &a_got, &b_got, JOIN_TIMING);
    from_b.accept_join().unwrap();
    assert!(from_b.accept_join().is_err());
    wait_for(&to_a, |e| match e {
        ConnectionEvent::Joined => Some(()),
        ConnectionEvent::Rejected { .. } | ConnectionEvent::Failed { .. } => panic!("{e:?}"),
        _ => None,
    });

    // Both are devices of one set now, with the same chain, and neither is the other's
    // sender.
    let chain = crate::node::own_chain(a.lock().unwrap().store()).unwrap();
    assert_eq!(chain.len(), 3);
    assert_eq!(
        chain[..2],
        [device_add(&key_a, &key_c), device_remove(&key_a, &key_c)]
    );
    assert_eq!(
        crate::node::own_chain(b.lock().unwrap().store()).unwrap(),
        chain
    );
    for (node, other) in [(&a, &key_b), (&b, &key_a)] {
        let node = node.lock().unwrap();
        assert!(node.is_sibling(&other.public).unwrap());
        assert!(!node.is_sibling(&key_c.public).unwrap());
        assert!(!node.store().data.keys().any(|k| k.starts_with("sender/")));
    }

    // A record created on A arrives on B, and B's change arrives on A.
    a.lock()
        .unwrap()
        .create(ID, &memo(), &memo_value("milk", "two"))
        .unwrap();
    let created = next_change(&b_got);
    assert_eq!(created.id, ID);
    assert_eq!(created.value, Some(memo_value("milk", "two")));
    b.lock()
        .unwrap()
        .change(ID, &memo_value("milk", "three"))
        .unwrap();
    let changed = next_change(&a_got);
    assert_eq!(changed.value, Some(memo_value("milk", "three")));
    assert!(!to_a.is_closed() && !from_b.is_closed());
    to_a.close();
    closed(&to_a);
    closed(&from_b);
}

#[test]
fn a_declined_join_is_rejected_and_binds_the_new_key() {
    let (a, b) = (device("node a"), device("node b"));
    let (a_got, b_got) = (Got::default(), Got::default());
    let (to_a, from_b) = join_request(&a, &b, &a_got, &b_got, SHORT_MANIFEST);
    // The user takes longer than the wait for the MANIFEST, which does not run meanwhile.
    std::thread::sleep(SHORT_MANIFEST.manifest * 2);
    assert!(!to_a.is_closed() && !from_b.is_closed());
    from_b.reject_join().unwrap();
    let code = wait_for(&to_a, |e| match e {
        ConnectionEvent::Rejected { code } => Some(*code),
        ConnectionEvent::Joined => panic!("{e:?}"),
        _ => None,
    });
    assert_eq!(code, crate::ErrorCode::DeviceRejected);
    closed(&to_a);
    closed(&from_b);
    let key_b = TestKey::named("node b").public;
    assert!(!a.lock().unwrap().is_sibling(&key_b).unwrap());
    assert!(
        crate::node::own_chain(a.lock().unwrap().store())
            .unwrap()
            .is_empty()
    );
    // The key that sent the DEVICE_JOIN sends nothing else until the app takes a new one.
    let written = b.lock().unwrap().write_file(&[], None, true);
    assert_eq!(
        written.unwrap_err().code(),
        Some(crate::ErrorCode::NotAccepted)
    );
    assert!(AxtNode::listen_with(&b, "127.0.0.1:0", false, FAST).is_err());
}

#[test]
fn a_join_code_leads_a_device_of_a_set_to_no_connection() {
    // B is a device of A's set: it is not joining, and C's join code is not for it.
    let (_, b) = set_of_two();
    let c = device("node c");
    let listener = AxtNode::listen_with(&c, "127.0.0.1:0", true, FAST).unwrap();
    let code = crate::QrPayload::parse(listener.join_code().unwrap()).unwrap();
    let refused = AxtNode::connect_with(&b, &code, callbacks(&Got::default()), FAST).unwrap_err();
    let inner = refused.into_inner().unwrap().downcast::<Error>().unwrap();
    assert_eq!(inner.code(), Some(crate::ErrorCode::NotAccepted));
    // Nothing connected, and C's key is not taken as another app's.
    let c_key = TestKey::named("node c").public;
    let b = b.lock().unwrap();
    assert_eq!(b.key_state(&c_key).unwrap(), KeyState::Unknown);
    assert!(!b.store().data.keys().any(|k| k.starts_with("sender/")));
    assert!(!b.store().data.contains_key("join"));
}

#[test]
fn a_removed_device_signs_nothing_and_opens_no_connection() {
    use crate::device_sets::fixtures::device_remove;
    let (a, b) = set_of_two();
    let (a_got, b_got) = (Got::default(), Got::default());
    // A listener of B from before the removal.
    let b_listener = AxtNode::listen_with(&b, "127.0.0.1:0", false, FAST).unwrap();
    let (to_a, from_b) = connect_set(&a, &b, &a_got, &b_got);
    assert!(!b.lock().unwrap().is_removed().unwrap());

    // A removes B: its DEVICE_REMOVE reaches B in their live connection.
    let removal = device_remove(&TestKey::named("node a"), &TestKey::named("node b"));
    lock(&from_b.inner).outgoing.push_back(removal);
    wait_for(&to_a, |e| {
        matches!(e, ConnectionEvent::Removed).then_some(())
    });
    closed(&to_a);
    closed(&from_b);
    assert!(b.lock().unwrap().is_removed().unwrap());
    assert!(!a.lock().unwrap().is_removed().unwrap());

    // B signs nothing more.
    let rejected = |result: Result<(), Error>| {
        assert_eq!(
            result.unwrap_err().code(),
            Some(crate::ErrorCode::DeviceRejected)
        );
    };
    rejected(
        b.lock()
            .unwrap()
            .create(ID, &memo(), &memo_value("milk", "two")),
    );
    rejected(b.lock().unwrap().write_file(&[], None, true).map(|_| ()));
    // B neither opens nor accepts a connection.
    let refused = |e: io::Error| {
        let inner = e.into_inner().unwrap().downcast::<Error>().unwrap();
        assert_eq!(inner.code(), Some(crate::ErrorCode::DeviceRejected));
    };
    refused(AxtNode::listen_with(&b, "127.0.0.1:0", false, FAST).unwrap_err());
    let a_listener = AxtNode::listen_with(&a, "127.0.0.1:0", true, FAST).unwrap();
    let a_code = |join: bool| crate::QrPayload {
        join,
        ..code(
            TestKey::named("node a").public,
            a_listener.local_addr().unwrap(),
        )
    };
    for join in [false, true] {
        let connected = AxtNode::connect_with(&b, &a_code(join), callbacks(&b_got), FAST);
        refused(connected.unwrap_err());
    }
    let address = b_listener.local_addr().unwrap();
    let client = AxtNode::connect_with(
        &a,
        &code(TestKey::named("node b").public, address),
        callbacks(&a_got),
        FAST,
    )
    .unwrap();
    refused(b_listener.accept(callbacks(&b_got)).unwrap_err());
    closed(&client);

    // The state stays: B opened again with its key is still removed, with a new key not.
    let data = b.lock().unwrap().store().data.clone();
    let reopen = |name: &str| {
        AxtNode::open(
            MemoryStore { data: data.clone() },
            TestKey::named(name).seed,
            crate::keys::EncryptionSeed::new([3; 32]),
            crate::NodeConfig::new(manifest("Notes", &["org.example.Memo"])),
        )
    };
    assert!(reopen("node b").is_removed().unwrap());
    let new_key = reopen("node b2");
    assert!(!new_key.is_removed().unwrap());
    new_key.may_join(&TestKey::named("node a").public).unwrap();
}

#[test]
fn a_removal_that_arrives_elsewhere_ends_the_live_connections() {
    use crate::device_sets::fixtures::device_remove;
    let (a, b) = set_of_two();
    let (a_got, b_got) = (Got::default(), Got::default());
    let (to_a, from_b) = connect_set(&a, &b, &a_got, &b_got);

    // The removal reaches B outside this connection, as in another one.
    let removal = device_remove(&TestKey::named("node a"), &TestKey::named("node b"));
    b.lock().unwrap().live_chain(&removal).unwrap();
    assert!(b.lock().unwrap().is_removed().unwrap());
    // This connection, which carried no removal, ends on it without another message.
    wait_for(&to_a, |e| {
        matches!(e, ConnectionEvent::Removed).then_some(())
    });
    closed(&to_a);
    closed(&from_b);
    assert_eq!(
        to_a.offer(&[(&memo(), 0)]).unwrap_err().code(),
        Some(crate::ErrorCode::DeviceRejected)
    );
}

#[test]
fn a_record_brings_the_descriptions_of_its_extension_types_that_fit() {
    let (card, cat, dog) = (
        card(),
        extension_type("org.example.CatExtension"),
        extension_type("org.example.DogExtension"),
    );
    let a = open(
        "node a",
        manifest("Sender", &[]),
        vec![card.clone(), cat.clone(), dog.clone()],
    );
    // B takes cards and the cat extension, not the dog extension.
    let b = open(
        "node b",
        manifest(
            "Receiver",
            &["org.example.Card", "org.example.CatExtension"],
        ),
        vec![card.clone()],
    );
    let (a, b): (Node, Node) = (Arc::new(Mutex::new(a)), Arc::new(Mutex::new(b)));
    let listener = AxtNode::listen_with(&b, "127.0.0.1:0", false, FAST).unwrap();
    let address = listener.local_addr().unwrap();
    let b_key = TestKey::named("node b").public;
    let to_b =
        AxtNode::connect_with(&a, &code(b_key, address), callbacks(&Got::default()), FAST).unwrap();
    let b_got = Got::default();
    let from_a = listener.accept(callbacks(&b_got)).unwrap();
    wait_for(&from_a, |e| {
        matches!(e, ConnectionEvent::KeyUnknown { .. }).then_some(())
    });
    from_a.accept_key().unwrap();
    wait_for(&to_b, |e| matches!(e, ConnectionEvent::Ready).then_some(()));
    let offer_id = to_b.offer(&[(&card, 2)]).unwrap();
    wait_for(&from_a, |e| {
        matches!(e, ConnectionEvent::OfferWaiting { .. }).then_some(())
    });
    from_a
        .answer_offer(&offer_id, &["org.example.Card"])
        .unwrap();
    wait_for(&to_b, |e| {
        matches!(e, ConnectionEvent::Answered { .. }).then_some(())
    });

    // The card goes with its extensions: of their types, A offers the one that fits B's
    // manifest ahead of it; the unknown one goes without.
    let unknown = [vec![0xc3, 0x01], vec![9; 8], vec![0]].concat();
    let value = card_value(
        "tom",
        vec![
            ("org.example.CatExtension", extension_data(&cat, "tasso")),
            ("org.example.DogExtension", extension_data(&dog, "chip")),
            ("org.example.Unknown", unknown),
        ],
    );
    let record = [OutgoingRecord::new(ID, &card, value.clone()).with_links()];
    to_b.send(&record).unwrap();
    let (offer_id, types) = wait_for(&from_a, |e| match e {
        ConnectionEvent::OfferWaiting { offer_id, types } => {
            Some((offer_id.clone(), types.clone()))
        }
        _ => None,
    });
    let prints: Vec<_> = types.iter().map(|t| t.fingerprint().0).collect();
    assert_eq!(prints, vec![cat.fingerprint().0]);
    // The record does not wait for the answer.
    wait_for(&to_b, |e| {
        matches!(e, ConnectionEvent::Acknowledged { .. }).then_some(())
    });
    assert_eq!(b_got.lock().unwrap()[0].value, Some(value.clone()));
    from_a
        .answer_offer(&offer_id, &["org.example.CatExtension"])
        .unwrap();
    let answered = wait_for(&to_b, |e| match e {
        ConnectionEvent::Answered {
            type_name,
            accepted,
        } => Some((type_name.clone(), *accepted)),
        _ => None,
    });
    assert_eq!(answered, ("org.example.CatExtension".to_owned(), true));
    // B keeps the description it accepted, and sends it on with the extension.
    let c = TestKey::named("node c").public;
    let file = b
        .lock()
        .unwrap()
        .write_file(
            &[OutgoingRecord::new(new_id(), &card, value.clone()).with_links()],
            Some(&c),
            false,
        )
        .unwrap();
    let schemas = crate::file_reader::check_file(&file).unwrap().schemas;
    assert!(schemas.contains_key(&cat.fingerprint().0));

    // A type offered in the connection is not offered again: the next record comes
    // alone.
    let id = new_id();
    to_b.send(&[OutgoingRecord::new(&id, &card, value).with_links()])
        .unwrap();
    let acknowledged = wait_for(&to_b, |e| match e {
        ConnectionEvent::Acknowledged { id, .. } => Some(id.clone()),
        _ => None,
    });
    assert_eq!(acknowledged, id);
    while let Some(event) = from_a.next_event_within(Duration::from_millis(200)) {
        assert!(!matches!(event, ConnectionEvent::OfferWaiting { .. }));
    }

    to_b.close();
    closed(&to_b);
    closed(&from_a);
}

#[test]
fn a_device_offers_its_sibling_the_descriptions_of_the_extension_types() {
    use crate::device_sets::fixtures::device_add;
    let chain = device_add(&TestKey::named("node a"), &TestKey::named("node b"));
    let (card, cat) = (card(), extension_type("org.example.CatExtension"));
    // Only A knows the extension type, as a reader; its manifest takes neither type.
    let device = |name: &str, readers: Vec<TypeDescription>| {
        let mut node = open(name, manifest("Notes", &[]), readers);
        node.live_chain(&chain).unwrap();
        Arc::new(Mutex::new(node))
    };
    let a = device("node a", vec![card.clone(), cat.clone()]);
    let b = device("node b", vec![card.clone()]);
    let (a_got, b_got) = (Got::default(), Got::default());
    let (to_a, _from_b) = connect_set(&a, &b, &a_got, &b_got);
    let kept = format!("description/{}", crate::value::hex(&cat.fingerprint().0));
    assert!(!b.lock().unwrap().store().data.contains_key(&kept));

    let unknown = [vec![0xc3, 0x01], vec![9; 8], vec![0]].concat();
    let value = card_value(
        "tom",
        vec![
            ("org.example.CatExtension", extension_data(&cat, "tasso")),
            ("org.example.Unknown", unknown),
        ],
    );
    a.lock().unwrap().create(ID, &card, &value).unwrap();
    assert_eq!(next_change(&b_got).value, Some(value));
    // B accepts every offer of a sibling and keeps the description it brings.
    for _ in 0..1000 {
        if b.lock().unwrap().store().data.contains_key(&kept) {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let b_node = b.lock().unwrap();
    let held = b_node
        .store()
        .data
        .get(&kept)
        .expect("the extension's description");
    let held = TypeDescription::from_json(&serde_json::from_slice(held).unwrap()).unwrap();
    assert_eq!(held.fingerprint().0, cat.fingerprint().0);
    drop(b_node);

    to_a.close();
    closed(&to_a);
}

/// Another app, "node c", that sends memos.
fn other_app() -> Node {
    Arc::new(Mutex::new(open(
        "node c",
        manifest("Sender", &["org.example.Memo"]),
        vec![memo()],
    )))
}

/// A live connection from the other app `c` to the device `a` of the set, whose user
/// accepts c's key and c's offer of memos; `to_a` of c and `from_c` of a.
fn connect_app(
    a: &Node,
    c: &Node,
    a_got: &Got,
) -> (Connection<MemoryStore>, Connection<MemoryStore>) {
    connect_app_offering(a, c, a_got, &memo())
}

/// As [`connect_app`], with c's offer of the type `offered`.
fn connect_app_offering(
    a: &Node,
    c: &Node,
    a_got: &Got,
    offered: &TypeDescription,
) -> (Connection<MemoryStore>, Connection<MemoryStore>) {
    connect_app_with(a, c, callbacks(a_got), offered)
}

/// As [`connect_app_offering`], with the callbacks `a_callbacks` of a's app.
fn connect_app_with(
    a: &Node,
    c: &Node,
    a_callbacks: Callbacks<MemoryStore>,
    offered: &TypeDescription,
) -> (Connection<MemoryStore>, Connection<MemoryStore>) {
    let listener = AxtNode::listen_with(a, "127.0.0.1:0", false, FAST).unwrap();
    let address = listener.local_addr().unwrap();
    let a_key = TestKey::named("node a").public;
    let to_a =
        AxtNode::connect_with(c, &code(a_key, address), callbacks(&Got::default()), FAST).unwrap();
    let from_c = listener.accept(a_callbacks).unwrap();
    wait_for(&from_c, |e| {
        matches!(e, ConnectionEvent::KeyUnknown { .. }).then_some(())
    });
    from_c.accept_key().unwrap();
    wait_for(&to_a, |e| matches!(e, ConnectionEvent::Ready).then_some(()));
    let offer_id = to_a.offer(&[(offered, 0)]).unwrap();
    wait_for(&from_c, |e| {
        matches!(e, ConnectionEvent::OfferWaiting { .. }).then_some(())
    });
    from_c.answer_offer(&offer_id, &[offered.name()]).unwrap();
    wait_for(&to_a, |e| {
        matches!(e, ConnectionEvent::Answered { .. }).then_some(())
    });
    (to_a, from_c)
}

/// The next acknowledgement that `connection` gets.
fn acknowledged(connection: &Connection<MemoryStore>) -> (String, i64, Outcome) {
    wait_for(connection, |e| match e {
        ConnectionEvent::Acknowledged {
            id,
            version,
            outcome,
        } => Some((id.clone(), *version, *outcome)),
        _ => None,
    })
}

#[test]
fn a_record_of_another_app_reaches_the_other_device_of_the_set_and_the_owners_changes_follow() {
    let (a, b) = set_of_two();
    let c = other_app();
    let (a_got, b_got) = (Got::default(), Got::default());
    let (to_a, _from_b) = connect_set(&a, &b, &a_got, &b_got);
    let (c_to_a, _a_from_c) = connect_app(&a, &c, &a_got);
    let c_name = crate::value::hex(&TestKey::named("node c").public);

    // C sends a memo to A; A answers for the set, and B gets it from A in a FORWARD.
    let memo = memo();
    c_to_a
        .send(&[OutgoingRecord::new(ID, &memo, memo_value("milk", "two"))])
        .unwrap();
    assert_eq!(acknowledged(&c_to_a).2, Outcome::Applied);
    assert_eq!(next_change(&a_got).sender, c_name);
    let forwarded = next_change(&b_got);
    assert_eq!(forwarded.sender, c_name);
    assert_eq!(forwarded.id, ID);
    assert_eq!(forwarded.outcome, Outcome::Applied);
    assert_eq!(forwarded.kind, RecordChangeKind::Changed);
    assert_eq!(forwarded.type_name.as_deref(), Some("org.example.Memo"));
    assert_eq!(forwarded.value, Some(memo_value("milk", "two")));
    // C is a known sender on B too, without a question, and the record is C's there.
    let b_store = b.lock().unwrap().store().data.clone();
    assert!(b_store.contains_key(&format!("sender/{c_name}")));
    assert!(b_store.contains_key(&format!("record/{c_name}/{ID}")));

    // The owner changes the received record on A, and B shows it.
    a.lock()
        .unwrap()
        .change_received(&c_name, ID, &memo_value("milk", "ten"))
        .unwrap();
    let changed = next_change(&b_got);
    assert_eq!(changed.sender, c_name);
    assert_eq!(
        (changed.kind, changed.outcome),
        (RecordChangeKind::Changed, Outcome::Applied)
    );
    assert_eq!(changed.value, Some(memo_value("milk", "ten")));

    // The owner deletes it on A, and B shows that too.
    a.lock().unwrap().delete_received(&c_name, ID).unwrap();
    let deleted = next_change(&b_got);
    assert_eq!(deleted.sender, c_name);
    assert_eq!(
        (deleted.kind, deleted.value),
        (RecordChangeKind::Deleted, None)
    );
    // A sender or a record the library does not know is refused.
    assert_eq!(
        a.lock()
            .unwrap()
            .delete_received("nobody", ID)
            .unwrap_err()
            .code(),
        Some(crate::ErrorCode::RecordIdInvalid)
    );
    assert!(a_got.lock().unwrap().is_empty());

    c_to_a.close();
    closed(&c_to_a);
    to_a.close();
    closed(&to_a);
}

#[test]
fn the_owners_discard_take_back_keep_and_give_up_reach_the_other_device_of_the_set() {
    let (a, b) = set_of_two();
    let c = other_app();
    let (a_got, b_got) = (Got::default(), Got::default());
    let (to_a, _from_b) = connect_set(&a, &b, &a_got, &b_got);
    let (c_to_a, _a_from_c) = connect_app(&a, &c, &a_got);
    let c_name = crate::value::hex(&TestKey::named("node c").public);
    let memo = memo();
    c.lock()
        .unwrap()
        .create(ID, &memo, &memo_value("milk", "two"))
        .unwrap();
    c_to_a
        .send(&[OutgoingRecord::new(ID, &memo, memo_value("milk", "two"))])
        .unwrap();
    assert_eq!(acknowledged(&c_to_a).2, Outcome::Applied);
    next_change(&b_got);
    // What B shows of the record after the next change it gets.
    let shown = || {
        let change = next_change(&b_got);
        assert_eq!(
            (change.sender.as_str(), change.id.as_str(), change.outcome),
            (c_name.as_str(), ID, Outcome::Applied)
        );
        change.value
    };
    let (sent, mine) = (memo_value("milk", "two"), memo_value("milk", "ten"));
    let node = || a.lock().unwrap();

    // The owner changes the record on A and discards the change: B shows C's values again.
    node().change_received(&c_name, ID, &mine).unwrap();
    assert_eq!(shown(), Some(mine.clone()));
    node()
        .discard_received(&c_name, ID, &["note", "text"])
        .unwrap();
    assert_eq!(shown(), Some(sent.clone()));

    // The owner deletes the record on A and takes it back: B shows it again.
    node().delete_received(&c_name, ID).unwrap();
    assert_eq!(shown(), None);
    node().undelete_received(&c_name, ID).unwrap();
    assert_eq!(shown(), Some(sent));

    // C deletes the record the owner changed: A keeps it, so B shows the owner's values
    // after the forwarded deletion.
    node().change_received(&c_name, ID, &mine).unwrap();
    assert_eq!(shown(), Some(mine.clone()));
    c.lock().unwrap().delete(ID).unwrap();
    c_to_a.send(&[OutgoingRecord::deleted(ID)]).unwrap();
    acknowledged(&c_to_a);
    assert_eq!(shown(), None);
    assert_eq!(shown(), Some(mine.clone()));

    // The owner gives up the keep on A, and B takes C's deletion; then keeps it again.
    node().give_up_received(&c_name, ID).unwrap();
    assert_eq!(shown(), None);
    node().keep_received(&c_name, ID).unwrap();
    assert_eq!(shown(), Some(mine));

    // A record the library does not hold is refused.
    let other = new_id();
    let mut a_node = node();
    for refused in [
        a_node.undelete_received(&c_name, &other),
        a_node.keep_received(&c_name, &other),
        a_node.give_up_received(&c_name, &other),
        a_node.discard_received(&c_name, &other, &["note"]),
    ] {
        assert_eq!(
            refused.unwrap_err().code(),
            Some(crate::ErrorCode::RecordIdInvalid)
        );
    }
    drop(a_node);
    std::thread::sleep(Duration::from_millis(300));
    assert!(b_got.lock().unwrap().is_empty());

    c_to_a.close();
    closed(&c_to_a);
    to_a.close();
    closed(&to_a);
}

#[test]
fn the_owners_change_of_one_element_and_the_senders_change_of_another_both_reach_the_sibling() {
    use crate::device_sets::fixtures::device_add;
    let chain = device_add(&TestKey::named("node a"), &TestKey::named("node b"));
    let card = card();
    let device = |name: &str| {
        let mut node = open(
            name,
            manifest("Notes", &["org.example.Card"]),
            vec![card.clone()],
        );
        node.live_chain(&chain).unwrap();
        Arc::new(Mutex::new(node))
    };
    let (a, b) = (device("node a"), device("node b"));
    let c: Node = Arc::new(Mutex::new(open(
        "node c",
        manifest("Sender", &["org.example.Card"]),
        vec![card.clone()],
    )));
    let (a_got, b_got) = (Got::default(), Got::default());
    // B's app holds what it gets, and gives it as its current value.
    let held = Arc::new(Mutex::new(None::<Value>));
    let b_callbacks = {
        let (got, on_record, current) = (Arc::clone(&b_got), Arc::clone(&held), Arc::clone(&held));
        Callbacks {
            on_record: Box::new(move |_, change: RecordChange| {
                on_record.lock().unwrap().clone_from(&change.value);
                got.lock().unwrap().push(change);
                Ok(())
            }),
            current_value: Box::new(move |_, _, _| Ok(current.lock().unwrap().clone())),
        }
    };
    let listener = AxtNode::listen_with(&a, "127.0.0.1:0", false, FAST).unwrap();
    let address = listener.local_addr().unwrap();
    let a_key = TestKey::named("node a").public;
    let to_a = AxtNode::connect_with(&b, &code(a_key, address), b_callbacks, FAST).unwrap();
    let _from_b = listener.accept(callbacks(&a_got)).unwrap();
    wait_for(&to_a, |e| {
        matches!(e, ConnectionEvent::Opened { .. }).then_some(())
    });
    let (c_to_a, _a_from_c) = connect_app_offering(&a, &c, &a_got, &card);
    let c_name = crate::value::hex(&TestKey::named("node c").public);
    // A card of two extensions of types no app knows, each kept as its bytes.
    let value = |ant: u8, bee: u8| {
        let data = |k: u8| [vec![0xc3, 0x01], vec![9; 8], vec![k]].concat();
        card_value(
            "tom",
            vec![
                ("org.example.Ant", data(ant)),
                ("org.example.Bee", data(bee)),
            ],
        )
    };
    let shown = || {
        let change = next_change(&b_got);
        assert_eq!(
            (change.sender.as_str(), change.id.as_str()),
            (c_name.as_str(), ID)
        );
        change.value
    };

    // C sends the card to A, and B gets it.
    c.lock().unwrap().create(ID, &card, &value(0, 0)).unwrap();
    c_to_a
        .send(&[OutgoingRecord::new(ID, &card, value(0, 0)).with_links()])
        .unwrap();
    assert_eq!(acknowledged(&c_to_a).2, Outcome::Applied);
    assert_eq!(shown(), Some(value(0, 0)));

    // The owner changes one extension on A, and B shows it.
    a.lock()
        .unwrap()
        .change_received(&c_name, ID, &value(4, 0))
        .unwrap();
    assert_eq!(shown(), Some(value(4, 0)));

    // C changes the other extension, and A forwards it to B: B's device shows both
    // changes, not the owner's whole list.
    c.lock().unwrap().change(ID, &value(0, 6)).unwrap();
    c_to_a
        .send(&[OutgoingRecord::new(ID, &card, value(0, 6)).with_links()])
        .unwrap();
    acknowledged(&c_to_a);
    assert_eq!(shown(), Some(value(4, 6)));
    let c_key = TestKey::named("node c").public;
    let on_device = || {
        b.lock()
            .unwrap()
            .device_step(|_, device, _| Ok((device.shown_received(&c_key, ID), Vec::new())))
            .unwrap()
            .and_then(|shown| shown.value)
            .map(|(_, value)| value)
    };
    for _ in 0..1000 {
        if on_device() == Some(value(4, 6)) {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(on_device(), Some(value(4, 6)));

    c_to_a.close();
    closed(&c_to_a);
    to_a.close();
    closed(&to_a);
}

/// Callbacks of an app that holds what it gets in `held`, and gives it as its current
/// value; the changes go to `got`.
fn holding(got: &Got, held: &Arc<Mutex<Option<Value>>>) -> Callbacks<MemoryStore> {
    let (got, on_record, current) = (Arc::clone(got), Arc::clone(held), Arc::clone(held));
    Callbacks {
        on_record: Box::new(move |_, change: RecordChange| {
            on_record.lock().unwrap().clone_from(&change.value);
            got.lock().unwrap().push(change);
            Ok(())
        }),
        current_value: Box::new(move |_, _, _| Ok(current.lock().unwrap().clone())),
    }
}

/// The further ACKs that `node` keeps for the next live connection with another app.
fn owed_later(node: &Node) -> Vec<String> {
    node.lock().unwrap().store().list("later/").unwrap()
}

/// C deletes a record whose owner changed it on A: A answers KEPT. The owner gives up the
/// keep, on A or, with `on_b`, on B, whose change reaches A; with `later_message`, C sends
/// a later message of the record before. C's next live connection with A gets the further
/// ACK with APPLIED after its MANIFEST, or with a later message none (axtrs-34).
fn the_further_ack_after_kept(on_b: bool, later_message: bool) {
    let (a, b) = set_of_two();
    let c = other_app();
    let (a_got, b_got) = (Got::default(), Got::default());
    let (to_a, _from_b) = connect_set(&a, &b, &a_got, &b_got);
    let held = Arc::new(Mutex::new(None::<Value>));
    let memo = memo();
    let (c_to_a, _a_from_c) = connect_app_with(&a, &c, holding(&a_got, &held), &memo);
    let c_name = crate::value::hex(&TestKey::named("node c").public);
    let (sent, mine) = (memo_value("milk", "two"), memo_value("milk", "ten"));
    let shown = || next_change(&b_got).value;

    c.lock().unwrap().create(ID, &memo, &sent).unwrap();
    c_to_a
        .send(&[OutgoingRecord::new(ID, &memo, sent.clone())])
        .unwrap();
    assert_eq!(acknowledged(&c_to_a).2, Outcome::Applied);
    assert_eq!(shown(), Some(sent.clone()));
    // The owner changes the record on A, and A's app shows the change.
    a.lock()
        .unwrap()
        .change_received(&c_name, ID, &mine)
        .unwrap();
    *held.lock().unwrap() = Some(mine.clone());
    assert_eq!(shown(), Some(mine.clone()));

    // C deletes it: A keeps it against the deletion and answers KEPT.
    c.lock().unwrap().delete(ID).unwrap();
    c_to_a.send(&[OutgoingRecord::deleted(ID)]).unwrap();
    let (id, version, outcome) = acknowledged(&c_to_a);
    assert_eq!((id.as_str(), outcome), (ID, Outcome::Kept));
    assert_eq!(shown(), None);
    assert_eq!(shown(), Some(mine.clone()));
    if later_message {
        // A later message of C arrives before the owner decides.
        c.lock().unwrap().undelete(ID).unwrap();
        c_to_a
            .send(&[OutgoingRecord::new(ID, &memo, sent.clone())])
            .unwrap();
        assert!(acknowledged(&c_to_a).1 > version);
    } else {
        // A repeat of the deletion is no later message. C keeps its KEPT over the
        // DUPLICATE without an event, so the ACK of a new record shows it was taken.
        c_to_a.send(&[OutgoingRecord::deleted(ID)]).unwrap();
        let other = new_id();
        c.lock().unwrap().create(&other, &memo, &sent).unwrap();
        c_to_a
            .send(&[OutgoingRecord::new(other.clone(), &memo, sent.clone())])
            .unwrap();
        assert_eq!(acknowledged(&c_to_a).0, other);
        assert_eq!(shown(), Some(sent.clone()));
    }

    // The owner gives up the keep; A keeps the further ACK for C's next connection.
    if on_b {
        b.lock().unwrap().give_up_received(&c_name, ID).unwrap();
        for _ in 0..1000 {
            if !owed_later(&a).is_empty() {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    } else {
        a.lock().unwrap().give_up_received(&c_name, ID).unwrap();
    }
    assert_eq!(owed_later(&a).len(), usize::from(!later_message));
    c_to_a.close();
    closed(&c_to_a);

    // C's next live connection with A.
    let listener = AxtNode::listen_with(&a, "127.0.0.1:0", false, FAST).unwrap();
    let address = listener.local_addr().unwrap();
    let a_key = TestKey::named("node a").public;
    let c_to_a =
        AxtNode::connect_with(&c, &code(a_key, address), callbacks(&Got::default()), FAST).unwrap();
    let _a_from_c = listener.accept(holding(&a_got, &held)).unwrap();
    wait_for(&c_to_a, |e| {
        matches!(e, ConnectionEvent::Ready).then_some(())
    });
    if later_message {
        while let Some(event) = c_to_a.next_event_within(Duration::from_millis(500)) {
            assert!(
                !matches!(event, ConnectionEvent::Acknowledged { .. }),
                "{event:?}"
            );
        }
    } else {
        assert_eq!(
            acknowledged(&c_to_a),
            (ID.to_owned(), version, Outcome::Applied)
        );
    }
    assert!(owed_later(&a).is_empty());

    c_to_a.close();
    closed(&c_to_a);
    to_a.close();
    closed(&to_a);
}

#[test]
fn the_further_ack_after_kept_goes_in_the_next_connection_when_the_owner_gives_up_the_keep() {
    the_further_ack_after_kept(false, false);
}

#[test]
fn the_further_ack_after_kept_goes_in_the_next_connection_when_a_sibling_gives_up_the_keep() {
    the_further_ack_after_kept(true, false);
}

#[test]
fn no_further_ack_after_kept_when_a_later_message_of_the_sender_came_in_between() {
    the_further_ack_after_kept(false, true);
}

#[test]
fn a_record_of_another_apps_file_reaches_the_other_device_of_the_set() {
    let (a, b) = set_of_two();
    let c = other_app();
    let (a_got, b_got) = (Got::default(), Got::default());
    let (to_a, _from_b) = connect_set(&a, &b, &a_got, &b_got);
    let c_name = crate::value::hex(&TestKey::named("node c").public);
    let a_key = TestKey::named("node a").public;

    let memo = memo();
    let file = c
        .lock()
        .unwrap()
        .write_file(
            &[OutgoingRecord::new(ID, &memo, memo_value("milk", "two"))],
            Some(&a_key),
            false,
        )
        .unwrap();
    let mut a_node = a.lock().unwrap();
    let preview = a_node.inspect(&file).unwrap();
    let result = a_node
        .apply(&preview, true, |_, _| Ok(()), |_, _, _| Ok(None))
        .unwrap();
    drop(a_node);
    assert_eq!(result.records[0].result.as_str(), "APPLIED");

    let forwarded = next_change(&b_got);
    assert_eq!(forwarded.sender, c_name);
    assert_eq!(forwarded.id, ID);
    assert_eq!(forwarded.kind, RecordChangeKind::Changed);
    assert_eq!(forwarded.value, Some(memo_value("milk", "two")));

    to_a.close();
    closed(&to_a);
}

#[test]
fn a_stale_of_another_app_gives_a_new_state_stamp_that_reaches_the_sibling() {
    let (a, b) = set_of_two();
    let c = other_app();
    let (a_got, b_got) = (Got::default(), Got::default());
    let state_of = |node: &Node| {
        crate::siblings::read_record(node.lock().unwrap().store(), ID)
            .unwrap()
            .unwrap()
    };

    // A creates a record of the set, and B has it.
    let (to_a, _from_b) = connect_set(&a, &b, &a_got, &b_got);
    a.lock()
        .unwrap()
        .create(ID, &memo(), &memo_value("milk", "two"))
        .unwrap();
    next_change(&b_got);
    to_a.close();
    closed(&to_a);

    // Apart from A, B changes it and sends C a file under its higher state stamp.
    b.lock()
        .unwrap()
        .change(ID, &memo_value("milk", "three"))
        .unwrap();
    let higher = state_of(&b).full.state.state_stamp.unwrap();
    let c_key = TestKey::named("node c").public;
    let file = b
        .lock()
        .unwrap()
        .write_file(
            &[OutgoingRecord::new(
                ID,
                &memo(),
                memo_value("milk", "three"),
            )],
            Some(&c_key),
            false,
        )
        .unwrap();
    let mut c_node = c.lock().unwrap();
    let preview = c_node.inspect(&file).unwrap();
    c_node
        .apply(&preview, true, |_, _| Ok(()), |_, _, _| Ok(None))
        .unwrap();
    drop(c_node);

    // C knows A and B as one sender, by the chain of the set.
    c.lock()
        .unwrap()
        .live_chain(&crate::device_sets::fixtures::device_add(
            &TestKey::named("node a"),
            &TestKey::named("node b"),
        ))
        .unwrap();
    let a_key = TestKey::named("node a").public;
    assert_eq!(
        c.lock().unwrap().key_state(&a_key).unwrap(),
        crate::device_sets::KeyState::Current
    );

    // A sends C its older state; C reports STALE with B's version.
    let listener = AxtNode::listen_with(&c, "127.0.0.1:0", false, FAST).unwrap();
    let address = listener.local_addr().unwrap();
    let to_c = AxtNode::connect_with(&a, &code(c_key, address), callbacks(&a_got), FAST).unwrap();
    let from_a = listener.accept(callbacks(&Got::default())).unwrap();
    wait_for(&to_c, |e| matches!(e, ConnectionEvent::Ready).then_some(()));
    memos_accepted(&to_c, &from_a);
    let lower = state_of(&a).full.state.state_stamp.unwrap();
    assert!(lower < higher);
    let memo = memo();
    let record = [OutgoingRecord::new(ID, &memo, memo_value("milk", "two"))];
    to_c.send(&record).unwrap();
    assert_eq!(acknowledged(&to_c), (ID.to_owned(), lower, Outcome::Stale));

    // A takes a new state stamp above it, and its next send carries it.
    let stamp = state_of(&a).full.state.state_stamp.unwrap();
    assert!(stamp > higher);
    to_c.send(&record).unwrap();
    assert_eq!(
        acknowledged(&to_c),
        (ID.to_owned(), stamp, Outcome::Applied)
    );
    to_c.close();
    closed(&to_c);

    // The new state stamp reaches B in a CHANGE in their next connection.
    let (to_a, _from_b) = connect_set(&a, &b, &a_got, &b_got);
    for _ in 0..1000 {
        if state_of(&b).sibling_stamp >= Some(stamp) {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(state_of(&b).sibling_stamp >= Some(stamp));
    to_a.close();
    closed(&to_a);
}

/// What the device of the set in `node` keeps of the senders of other apps: their chain
/// messages and the keys of their kept manifests.
fn kept_of_others(node: &Node) -> (Vec<Vec<u8>>, Vec<[u8; 32]>) {
    let data = node.lock().unwrap().store().data.clone();
    let (mut chain, mut manifests) = (Vec::new(), Vec::new());
    for (_, bytes) in data.iter().filter(|(k, _)| k.starts_with("set/sender/")) {
        let sender: serde_json::Value = serde_json::from_slice(bytes).unwrap();
        for message in sender["chain"].as_array().unwrap() {
            chain.push(serde_json::from_value(message.clone()).unwrap());
        }
        for pair in sender["manifests"].as_array().unwrap() {
            manifests.push(serde_json::from_value(pair[0].clone()).unwrap());
        }
    }
    (chain, manifests)
}

/// Waits up to ten seconds until `done` holds for what `node` keeps of other apps.
fn kept_until(node: &Node, done: impl Fn(&(Vec<Vec<u8>>, Vec<[u8; 32]>)) -> bool) {
    for _ in 0..1000 {
        if done(&kept_of_others(node)) {
            return;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    panic!("not kept in time: {:?}", kept_of_others(node));
}

#[test]
fn a_manifest_of_a_removed_key_does_not_reach_the_sibling() {
    use crate::device_sets::fixtures::{device_add, device_remove};
    let (a, b) = set_of_two();
    let (a_got, b_got) = (Got::default(), Got::default());
    let (to_a, _from_b) = connect_set(&a, &b, &a_got, &b_got);
    let (c, d) = (TestKey::named("node c"), TestKey::named("node d"));
    let a_key = TestKey::named("node a").public;

    // A knows the other app with its keys c and d.
    {
        let mut a = a.lock().unwrap();
        a.accept_sender(c.public, &[]).unwrap();
        a.live_chain(&device_add(&c, &d)).unwrap();
    }
    // A MANIFEST that c signed.
    let c_manifest = other_app()
        .lock()
        .unwrap()
        .live_app(a_key)
        .unwrap()
        .manifest_message()
        .unwrap();

    // d connects to A; its own MANIFEST reaches B.
    let d_node = Arc::new(Mutex::new(open(
        "node d",
        manifest("Sender", &["org.example.Memo"]),
        vec![memo()],
    )));
    let listener = AxtNode::listen_with(&a, "127.0.0.1:0", false, FAST).unwrap();
    let address = listener.local_addr().unwrap();
    let d_to_a = AxtNode::connect_with(
        &d_node,
        &code(a_key, address),
        callbacks(&Got::default()),
        FAST,
    )
    .unwrap();
    let from_d = listener.accept(callbacks(&a_got)).unwrap();
    wait_for(&d_to_a, |e| {
        matches!(e, ConnectionEvent::Ready).then_some(())
    });
    kept_until(&b, |(_, manifests)| manifests.contains(&d.public));

    // In d's connection, d removes c, then c's MANIFEST comes, then a memo of d: the
    // memo reaches B after the MANIFEST of the removed key, which does not.
    memos_accepted(&d_to_a, &from_d);
    {
        let mut inner = lock(&d_to_a.inner);
        inner.outgoing.push_back(device_remove(&d, &c));
        inner.outgoing.push_back(c_manifest);
    }
    let memo = memo();
    d_to_a
        .send(&[OutgoingRecord::new(ID, &memo, memo_value("milk", "two"))])
        .unwrap();
    assert_eq!(next_change(&b_got).id, ID);
    assert_eq!(
        a.lock().unwrap().key_state(&c.public).unwrap(),
        crate::device_sets::KeyState::Removed
    );
    assert!(!kept_of_others(&b).1.contains(&c.public));

    d_to_a.close();
    closed(&d_to_a);
    to_a.close();
    closed(&to_a);
}

#[test]
fn the_chain_of_a_first_contact_reaches_the_sibling_only_once_its_key_is_accepted() {
    use crate::device_sets::fixtures::device_add;
    let (a, b) = set_of_two();
    let (a_got, b_got) = (Got::default(), Got::default());
    let (to_a, _from_b) = connect_set(&a, &b, &a_got, &b_got);
    let c = other_app();
    let (c_key, e) = (TestKey::named("node c"), TestKey::named("node e"));
    let a_key = TestKey::named("node a").public;
    let add = device_add(&c_key, &e);

    // C connects to A, a first contact, and sends a chain message before A's user decides.
    let first_contact = |accept: bool| {
        let listener = AxtNode::listen_with(&a, "127.0.0.1:0", false, FAST).unwrap();
        let address = listener.local_addr().unwrap();
        let c_to_a =
            AxtNode::connect_with(&c, &code(a_key, address), callbacks(&Got::default()), FAST)
                .unwrap();
        let from_c = listener.accept(callbacks(&a_got)).unwrap();
        wait_for(&from_c, |e| {
            matches!(e, ConnectionEvent::KeyUnknown { .. }).then_some(())
        });
        lock(&c_to_a.inner).outgoing.push_back(add.clone());
        // Nothing of C reaches B while the user decides.
        std::thread::sleep(Duration::from_millis(300));
        assert_eq!(kept_of_others(&b), (Vec::new(), Vec::new()));
        if accept {
            from_c.accept_key().unwrap();
            kept_until(&b, |(chain, manifests)| {
                chain.contains(&add) && manifests.contains(&c_key.public)
            });
        }
        c_to_a.close();
        closed(&c_to_a);
    };

    // The user declines: the connection closes without an answer, and nothing reaches B.
    first_contact(false);
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(kept_of_others(&b), (Vec::new(), Vec::new()));

    // The user accepts: C's chain and then its MANIFEST reach B.
    first_contact(true);

    to_a.close();
    closed(&to_a);
}

#[test]
fn the_chain_messages_of_a_known_sender_reach_the_sibling_also_of_a_removed_key() {
    use crate::device_sets::fixtures::{device_add, device_remove};
    let (a, b) = set_of_two();
    let (a_got, b_got) = (Got::default(), Got::default());
    let (to_a, _from_b) = connect_set(&a, &b, &a_got, &b_got);
    let (c, d, e) = (
        TestKey::named("node c"),
        TestKey::named("node d"),
        TestKey::named("node e"),
    );
    let a_key = TestKey::named("node a").public;

    // A knows the other app with its key c current and d removed: d added c, and c
    // removed d.
    let (d_adds_c, c_removes_d) = (device_add(&d, &c), device_remove(&c, &d));
    {
        let mut a = a.lock().unwrap();
        a.accept_sender(d.public, &[]).unwrap();
        a.live_chain(&d_adds_c).unwrap();
        a.live_chain(&c_removes_d).unwrap();
        assert_eq!(
            a.key_state(&d.public).unwrap(),
            crate::device_sets::KeyState::Removed
        );
    }

    // c connects to A, a known sender, with no question.
    let c_node = other_app();
    let listener = AxtNode::listen_with(&a, "127.0.0.1:0", false, FAST).unwrap();
    let address = listener.local_addr().unwrap();
    let c_to_a = AxtNode::connect_with(
        &c_node,
        &code(a_key, address),
        callbacks(&Got::default()),
        FAST,
    )
    .unwrap();
    let _from_c = listener.accept(callbacks(&a_got)).unwrap();
    wait_for(&c_to_a, |e| {
        matches!(e, ConnectionEvent::Ready).then_some(())
    });

    // The chain message that the removed key d signed reaches B, and so does the
    // removal that the current key c signed after it.
    {
        let mut inner = lock(&c_to_a.inner);
        inner.outgoing.push_back(d_adds_c.clone());
        inner.outgoing.push_back(c_removes_d.clone());
    }
    kept_until(&b, |(chain, _)| {
        chain == &[d_adds_c.clone(), c_removes_d.clone()]
    });

    // A removal that the current key c signs of a key that A takes in this connection
    // reaches B as well.
    let (c_adds_e, c_removes_e) = (device_add(&c, &e), device_remove(&c, &e));
    {
        let mut inner = lock(&c_to_a.inner);
        inner.outgoing.push_back(c_adds_e.clone());
        inner.outgoing.push_back(c_removes_e.clone());
    }
    kept_until(&b, |(chain, _)| chain.contains(&c_removes_e));
    assert!(kept_of_others(&b).0.contains(&c_adds_e));
    assert_eq!(
        a.lock().unwrap().key_state(&e.public).unwrap(),
        crate::device_sets::KeyState::Removed
    );

    c_to_a.close();
    closed(&c_to_a);
    to_a.close();
    closed(&to_a);
}

#[test]
fn an_app_listens_for_another_app_on_the_same_phone() {
    let (a, b) = nodes();
    let listener = AxtNode::listen_same_phone_with(&b, FAST).unwrap();
    let at = listener.local_addr().unwrap();
    assert_eq!(at.ip(), std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST));
    assert!(listener.join_code().is_none());
    let b_key = TestKey::named("node b").public;
    let text = listener.same_phone_code().unwrap();
    let payload = crate::QrPayload::parse(text).unwrap();
    assert_eq!(payload, code(b_key, at));
    assert!(payload.is_same_phone());

    // The other app connects with the text, and the server meets its key from its HELLO.
    let to_b = AxtNode::connect_with(&a, &payload, callbacks(&Got::default()), FAST).unwrap();
    let from_a = listener.accept(callbacks(&Got::default())).unwrap();
    let a_key = TestKey::named("node a").public;
    let key = wait_for(&from_a, |e| match e {
        ConnectionEvent::KeyUnknown { key, .. } => Some(*key),
        _ => None,
    });
    assert_eq!(key, a_key);
    to_b.close();
    closed(&to_b);

    // A listener of listen has no same-phone text, and every listener a new port.
    let other = AxtNode::listen_with(&b, "127.0.0.1:0", false, FAST).unwrap();
    assert!(other.same_phone_code().is_none());
    let again = AxtNode::listen_same_phone_with(&b, FAST).unwrap();
    assert_ne!(again.local_addr().unwrap().port(), at.port());
}

#[test]
fn listen_takes_no_loopback_address() {
    let (_, b) = nodes();
    for address in ["127.0.0.1:0", "127.0.0.2:0", "[::1]:0"] {
        let Err(e) = AxtNode::listen(&b, address, false, None) else {
            panic!("{address} taken");
        };
        // An address the system cannot bind, such as ::1 without IPv6, fails as it did.
        if e.kind() != io::ErrorKind::AddrNotAvailable {
            assert_eq!(e.kind(), io::ErrorKind::InvalidInput, "{address}");
            assert!(e.to_string().contains("listen_same_phone"), "{e}");
        }
    }
    let Err(e) = AxtNode::listen(&b, "127.0.0.1:0", true, None) else {
        panic!("a join code on loopback");
    };
    assert_eq!(e.kind(), io::ErrorKind::InvalidInput);
}

/// The times of two apps on the same phone: loopback is loopback, as on a phone.
const SAME_PHONE: Timing = Timing {
    lan_loopback: false,
    ..FAST
};

#[test]
fn a_same_phone_text_meets_an_unknown_key_by_trust_on_first_use() {
    let (a, b) = nodes();
    let listener = AxtNode::listen_same_phone_with(&b, SAME_PHONE).unwrap();
    let text = crate::QrPayload::parse(listener.same_phone_code().unwrap()).unwrap();
    let b_key = TestKey::named("node b").public;
    let ready = |c: &Connection<MemoryStore>| {
        wait_for(c, |e| matches!(e, ConnectionEvent::Ready).then_some(()));
    };

    // A does not know B's key: its user is asked, with B's app name and fingerprint.
    let to_b = AxtNode::connect_with(&a, &text, callbacks(&Got::default()), SAME_PHONE).unwrap();
    let from_a = listener.accept(callbacks(&Got::default())).unwrap();
    let (key, fingerprint, name) = wait_for(&to_b, |e| match e {
        ConnectionEvent::KeyUnknown {
            key,
            short_fingerprint,
            app_name,
        } => Some((*key, short_fingerprint.clone(), app_name.clone())),
        ConnectionEvent::Ready => panic!("ready before the user accepted the key"),
        _ => None,
    });
    assert_eq!(key, b_key);
    assert_eq!(fingerprint, crate::signing::short_fingerprint(&b_key));
    assert_eq!(name.as_deref(), Some("Receiver"));
    to_b.accept_key().unwrap();
    wait_for(&from_a, |e| {
        matches!(e, ConnectionEvent::KeyUnknown { .. }).then_some(())
    });
    from_a.accept_key().unwrap();
    ready(&to_b);
    ready(&from_a);
    to_b.close();
    closed(&to_b);

    // Next time A knows B's key, and connects with a new text without asking.
    let listener = AxtNode::listen_same_phone_with(&b, SAME_PHONE).unwrap();
    let text = crate::QrPayload::parse(listener.same_phone_code().unwrap()).unwrap();
    let to_b = AxtNode::connect_with(&a, &text, callbacks(&Got::default()), SAME_PHONE).unwrap();
    let _from_a = listener.accept(callbacks(&Got::default())).unwrap();
    wait_for(&to_b, |e| match e {
        ConnectionEvent::KeyUnknown { .. } => panic!("asked about a known key"),
        ConnectionEvent::Ready => Some(()),
        _ => None,
    });
}

#[test]
fn a_same_phone_text_is_connected_on_loopback_only() {
    let (a, b) = nodes();
    let listener = AxtNode::listen_same_phone_with(&b, SAME_PHONE).unwrap();
    let mut text = crate::QrPayload::parse(listener.same_phone_code().unwrap()).unwrap();
    // An address of the documentation range first, which the client must not try: with
    // an open wait of a second, the connection would not open within it if it did.
    let local = text.local.as_mut().unwrap();
    local
        .addresses
        .insert(0, std::net::Ipv4Addr::new(192, 0, 2, 1).into());
    assert!(text.is_same_phone());
    let timing = Timing {
        open: Duration::from_secs(1),
        ..SAME_PHONE
    };
    let started = std::time::Instant::now();
    let to_b = AxtNode::connect_with(&a, &text, callbacks(&Got::default()), timing).unwrap();
    let _from_a = listener.accept(callbacks(&Got::default())).unwrap();
    wait_for(&to_b, |e| {
        matches!(e, ConnectionEvent::Opened { .. }).then_some(())
    });
    assert!(started.elapsed() < Duration::from_secs(1));

    // A text that names another key than the server's HELLO is closed.
    text.signing_key = TestKey::named("node c").public;
    let to_b = AxtNode::connect_with(&a, &text, callbacks(&Got::default()), SAME_PHONE).unwrap();
    let _from_a = listener.accept(callbacks(&Got::default())).unwrap();
    closed(&to_b);
}

#[test]
fn a_same_phone_join_text_connects_nowhere() {
    let (a, b) = nodes();
    let listener = AxtNode::listen_same_phone_with(&b, SAME_PHONE).unwrap();
    let mut text = crate::QrPayload::parse(listener.same_phone_code().unwrap()).unwrap();
    text.join = true;
    let Err(e) = AxtNode::connect(&a, &text, callbacks(&Got::default()), None) else {
        panic!("a same-phone join text connected");
    };
    assert_eq!(e.kind(), io::ErrorKind::InvalidInput);
    assert!(e.to_string().contains("scanned in person"), "{e}");
    // Nothing reached the listener.
    listener.tcp.set_nonblocking(true).unwrap();
    assert_eq!(
        listener.tcp.accept().unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
}
