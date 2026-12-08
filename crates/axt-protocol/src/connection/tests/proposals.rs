//! The proposals of another app that the owner of a record takes in a live connection
//! (`spec/shares.md`, sections 12 to 18; axtrs-35). The proposer is a node whose
//! connection carries a `PROPOSAL` written by the test.

use serde_json::json;

use super::*;
use crate::envelope::{Envelope, RecordRef};
use crate::node::{Proposal, ProposalHandlers};
use crate::value::hex;

/// The handlers' view of the owner's app: whether its records let the proposer propose,
/// the answer they hold, and the proposals shown.
#[derive(Clone, Default)]
struct App {
    shared: Arc<Mutex<bool>>,
    answer: Arc<Mutex<Option<bool>>>,
    shown: Arc<Mutex<Vec<Proposal>>>,
    /// What the app was shown, in order: "proposal" for each proposal, and "record" for
    /// each record of [`logging`] callbacks that share the log.
    log: Arc<Mutex<Vec<&'static str>>>,
}

impl App {
    fn handlers(&self) -> ProposalHandlers<MemoryStore> {
        let shared = Arc::clone(&self.shared);
        let answer = Arc::clone(&self.answer);
        let shown = Arc::clone(&self.shown);
        let log = Arc::clone(&self.log);
        ProposalHandlers {
            may_propose: Arc::new(move |_, _, id| id == ID && *shared.lock().unwrap()),
            answer_of: Arc::new(move |_, _, _| *answer.lock().unwrap()),
            on_proposal: Arc::new(move |p| {
                log.lock().unwrap().push("proposal");
                shown.lock().unwrap().push(p.clone());
            }),
        }
    }

    /// Callbacks that log each record the app gets in its log.
    fn logging(&self) -> Callbacks<MemoryStore> {
        let log = Arc::clone(&self.log);
        Callbacks {
            on_record: Box::new(move |_, _| {
                log.lock().unwrap().push("record");
                Ok(())
            }),
            current_value: Box::new(|_, _, _| Ok(None)),
        }
    }
}

const PROPOSAL_ID: &str = "0b9e3c1a-5d2f-4e8b-9a7c-6f1d2e3b4c5a";

/// A manifest of `name` that sends memos and takes proposals for them.
fn owner_manifest(name: &str) -> Value {
    let Value::Record(fields) = manifest(name, &[]) else {
        unreachable!()
    };
    let send = Value::Record(vec![
        ("type".into(), Value::String("org.example.Memo".into())),
        ("min_version".into(), Value::Int(1)),
        ("max_version".into(), Value::Null),
        ("proposals".into(), Value::Boolean(true)),
    ]);
    Value::Record(
        fields
            .into_iter()
            .map(|(n, v)| {
                if n == "sends" {
                    (n, Value::Array(vec![send.clone()]))
                } else {
                    (n, v)
                }
            })
            .collect(),
    )
}

/// The owner "node b" with the memo `ID`, and the proposer "node a".
fn owner_and_proposer() -> (Node, Node) {
    let mut owner = open("node b", owner_manifest("Owner"), vec![memo()]);
    owner
        .create(ID, &memo(), &memo_value("milk", "two"))
        .unwrap();
    let proposer = open(
        "node a",
        manifest("Proposer", &["org.example.Memo"]),
        vec![memo()],
    );
    (Arc::new(Mutex::new(owner)), Arc::new(Mutex::new(proposer)))
}

/// A connects to B, which takes proposals with `app`'s handlers and accepts A's key, or
/// knows it already.
fn connect(
    b: &Node,
    a: &Node,
    app: &App,
    first: bool,
) -> (Connection<MemoryStore>, Connection<MemoryStore>) {
    // A public entry point, with the times of the specification on B's side; the tests
    // have only loopback, on which AxtNode::listen does not listen.
    let listener = AxtNode::listen_same_phone(b, Some(app.handlers())).unwrap();
    let address = listener.local_addr().unwrap();
    let b_key = TestKey::named("node b").public;
    let to_b =
        AxtNode::connect_with(a, &code(b_key, address), callbacks(&Got::default()), FAST).unwrap();
    let from_a = listener.accept(callbacks(&Got::default())).unwrap();
    if first {
        wait_for(&from_a, |e| {
            matches!(e, ConnectionEvent::KeyUnknown { .. }).then_some(())
        });
        from_a.accept_key().unwrap();
    }
    wait_for(&to_b, |e| matches!(e, ConnectionEvent::Ready).then_some(()));
    (to_b, from_a)
}

/// A `PROPOSAL` of "node a" to "node b" for the memo `ID` at version 1, whose `text`
/// becomes `text`.
fn proposal(text: &str) -> Vec<u8> {
    proposal_for(ID, PROPOSAL_ID, text)
}

/// As [`proposal`], for the record `id` under the proposal id `proposal_id`.
fn proposal_for(id: &str, proposal_id: &str, text: &str) -> Vec<u8> {
    proposal_from("node a", "node b", id, proposal_id, text)
}

/// As [`proposal_for`], of the app `from` to the device `to`.
fn proposal_from(from: &str, to: &str, id: &str, proposal_id: &str, text: &str) -> Vec<u8> {
    let a = TestKey::named(from);
    let b = TestKey::named(to).public;
    let memo = memo();
    let value = memo
        .schema()
        .field_schema("text")
        .unwrap()
        .encode_datum(&Value::String(text.into()))
        .unwrap();
    let schema = crate::schemas::axt_schema("axt.Proposal").unwrap();
    let datum = schema
        .datum_of_json(&json!({
            "to": hex(&b),
            "proposal_id": proposal_id,
            "fields": [{"name": "text", "schema": hex(&memo.fingerprint().0), "value": hex(&value)}],
        }))
        .unwrap();
    let mut message = envelope::encode_message(&Envelope {
        kind: Kind::Proposal,
        sender: a.public,
        record: Some(RecordRef {
            id: id.into(),
            version: 1,
        }),
        body: schema.encode_single_object(&datum).unwrap(),
        signature: [0; 64],
    })
    .unwrap();
    let unsigned = crate::signing::signed_bytes_of_live_message(&message).unwrap();
    let signature = crate::ed25519::sign(&a.seed, &unsigned);
    let at = message.len() - 64;
    message[at..].copy_from_slice(&signature);
    message
}

/// A sends `message` to B in its connection `to_b`.
fn send_raw(to_b: &Connection<MemoryStore>, message: Vec<u8>) {
    lock(&to_b.inner).outgoing.push_back(message);
}

/// The messages of `kind` that `connection` got, each with its decoded body.
fn got_of(connection: &Connection<MemoryStore>, kind: Kind) -> Vec<Value> {
    lock(&connection.inner)
        .received
        .iter()
        .filter_map(|m| envelope::decode_message(m).ok())
        .filter(|e| e.kind == kind)
        .map(|e| envelope::decode_body(kind, &e.body).unwrap())
        .collect()
}

/// Waits until `connection` got a message of `kind`, and gives the bodies.
fn wait_got(connection: &Connection<MemoryStore>, kind: Kind) -> Vec<Value> {
    for _ in 0..1000 {
        let got = got_of(connection, kind);
        if !got.is_empty() {
            return got;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    panic!("no {kind:?} in time");
}

fn answer_of(reply: &Value) -> &str {
    match reply.field("answer") {
        Some(Value::Enum { symbol, .. }) => symbol,
        other => panic!("no answer: {other:?}"),
    }
}

/// Waits until `app` was shown a proposal.
fn wait_shown(app: &App) -> Proposal {
    for _ in 0..1000 {
        if let Some(p) = app.shown.lock().unwrap().first() {
            return p.clone();
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    panic!("no proposal shown in time");
}

fn a_name() -> String {
    hex(&TestKey::named("node a").public)
}

#[test]
fn without_handlers_a_proposal_gets_proposals_not_taken_and_no_ack() {
    let (b, a) = owner_and_proposer();
    let listener = AxtNode::listen_same_phone(&b, None).unwrap();
    let address = listener.local_addr().unwrap();
    let b_key = TestKey::named("node b").public;
    let to_b =
        AxtNode::connect_with(&a, &code(b_key, address), callbacks(&Got::default()), FAST).unwrap();
    let from_a = listener.accept(callbacks(&Got::default())).unwrap();
    wait_for(&from_a, |e| {
        matches!(e, ConnectionEvent::KeyUnknown { .. }).then_some(())
    });
    from_a.accept_key().unwrap();
    wait_for(&to_b, |e| matches!(e, ConnectionEvent::Ready).then_some(()));

    send_raw(&to_b, proposal("eggs"));
    let code = wait_for(&to_b, |e| match e {
        ConnectionEvent::ErrorReceived { code } => Some(code.clone()),
        _ => None,
    });
    assert_eq!(code, "PROPOSALS_NOT_TAKEN");
    let error = &got_of(&to_b, Kind::Error)[0];
    assert_eq!(error.field("detail"), Some(&Value::String(String::new())));
    assert!(got_of(&to_b, Kind::Ack).is_empty());
    assert!(got_of(&to_b, Kind::ProposalReply).is_empty());
    to_b.close();
    closed(&to_b);
    closed(&from_a);
}

#[test]
fn a_proposal_is_shown_accepted_and_replied_to_at_once() {
    let (b, a) = owner_and_proposer();
    let app = App::default();
    *app.shared.lock().unwrap() = true;
    let (to_b, from_a) = connect(&b, &a, &app, true);

    send_raw(&to_b, proposal("eggs"));
    let shown = wait_shown(&app);
    assert_eq!(shown.sender, a_name());
    assert_eq!(shown.proposal_id, PROPOSAL_ID);
    assert_eq!((shown.id.as_str(), shown.version), (ID, 1));
    assert_eq!(shown.fields.len(), 1);
    assert_eq!(shown.fields[0].name, "text");
    assert_eq!(shown.fields[0].value, Some(Value::String("eggs".into())));
    assert!(shown.showable());

    // A repeat of the open proposal changes nothing and gets nothing. A proposal for a
    // record the owner does not hold comes after it, and its PROPOSALS_NOT_TAKEN tells
    // that the repeat is processed: B takes the messages in order.
    send_raw(&to_b, proposal("eggs"));
    send_raw(
        &to_b,
        proposal_for(
            "7d1e2f3a-4b5c-4d6e-8f7a-9b0c1d2e3f4a",
            "1c2d3e4f-5a6b-4c7d-8e9f-0a1b2c3d4e5f",
            "eggs",
        ),
    );
    let code = wait_for(&to_b, |e| match e {
        ConnectionEvent::ErrorReceived { code } => Some(code.clone()),
        _ => None,
    });
    assert_eq!(code, "PROPOSALS_NOT_TAKEN");
    let listed = b.lock().unwrap().proposals(&app.handlers()).unwrap();
    assert_eq!(listed, vec![shown.clone()]);

    // The app keeps its answer in its own records before it releases the node.
    let mut owner = b.lock().unwrap();
    let value = owner
        .answer_proposal(&app.handlers(), &a_name(), PROPOSAL_ID, true)
        .unwrap();
    *app.answer.lock().unwrap() = Some(true);
    drop(owner);
    assert_eq!(value, Some(memo_value("eggs", "two")));
    let replies = wait_got(&to_b, Kind::ProposalReply);
    assert_eq!(replies.len(), 1);
    assert_eq!(answer_of(&replies[0]), "ACCEPTED");
    assert_eq!(got_of(&to_b, Kind::Error).len(), 1);
    assert!(got_of(&to_b, Kind::Ack).is_empty());
    // The answered proposal is no longer open.
    assert!(
        b.lock()
            .unwrap()
            .proposals(&app.handlers())
            .unwrap()
            .is_empty()
    );

    to_b.close();
    closed(&to_b);
    closed(&from_a);
}

#[test]
fn a_reply_without_a_channel_goes_after_the_manifest_in_the_next_connection() {
    let (b, a) = owner_and_proposer();
    let app = App::default();
    *app.shared.lock().unwrap() = true;
    let (to_b, from_a) = connect(&b, &a, &app, true);
    send_raw(&to_b, proposal("eggs"));
    wait_shown(&app);
    to_b.close();
    closed(&to_b);
    closed(&from_a);

    let value = b
        .lock()
        .unwrap()
        .answer_proposal(&app.handlers(), &a_name(), PROPOSAL_ID, false)
        .unwrap();
    assert_eq!(value, None);
    let stored = |b: &Node| {
        b.lock()
            .unwrap()
            .store()
            .data
            .keys()
            .filter(|k| k.starts_with("reply/"))
            .count()
    };
    assert_eq!(stored(&b), 1);

    let (to_b, from_a) = connect(&b, &a, &app, false);
    let replies = wait_got(&to_b, Kind::ProposalReply);
    assert_eq!(answer_of(&replies[0]), "DECLINED");
    // It comes after B's MANIFEST.
    let kinds: Vec<Kind> = lock(&to_b.inner)
        .received
        .iter()
        .filter_map(|m| envelope::decode_message(m).ok())
        .map(|e| e.kind)
        .collect();
    let manifest = kinds.iter().position(|k| *k == Kind::Manifest).unwrap();
    let reply = kinds
        .iter()
        .position(|k| *k == Kind::ProposalReply)
        .unwrap();
    assert!(manifest < reply);
    assert_eq!(stored(&b), 0);
    to_b.close();
    closed(&to_b);
    closed(&from_a);
}

#[test]
fn a_proposal_no_longer_allowed_is_dropped_without_a_reply() {
    let (b, a) = owner_and_proposer();
    let app = App::default();
    *app.shared.lock().unwrap() = true;
    let (to_b, from_a) = connect(&b, &a, &app, true);
    send_raw(&to_b, proposal("eggs"));
    wait_shown(&app);

    // The record is no longer shared with A.
    *app.shared.lock().unwrap() = false;
    let error = b
        .lock()
        .unwrap()
        .answer_proposal(&app.handlers(), &a_name(), PROPOSAL_ID, true)
        .unwrap_err();
    assert_eq!(error.code(), Some(crate::ErrorCode::NotAccepted));
    // Shared again, the dropped proposal does not come back.
    *app.shared.lock().unwrap() = true;
    assert!(
        b.lock()
            .unwrap()
            .proposals(&app.handlers())
            .unwrap()
            .is_empty()
    );
    std::thread::sleep(Duration::from_millis(200));
    assert!(got_of(&to_b, Kind::ProposalReply).is_empty());
    assert!(got_of(&to_b, Kind::Error).is_empty());
    let memo_now = b
        .lock()
        .unwrap()
        .store()
        .data
        .keys()
        .any(|k| k.starts_with("reply/"));
    assert!(!memo_now);
    to_b.close();
    closed(&to_b);
    closed(&from_a);
}

#[test]
fn a_repeat_of_an_answered_proposal_gets_the_reply_again() {
    let (b, a) = owner_and_proposer();
    let app = App::default();
    // The app's records hold the answer, also after the record is no longer shared.
    *app.answer.lock().unwrap() = Some(true);
    let (to_b, from_a) = connect(&b, &a, &app, true);
    send_raw(&to_b, proposal("eggs"));
    let replies = wait_got(&to_b, Kind::ProposalReply);
    assert_eq!(answer_of(&replies[0]), "ACCEPTED");
    assert!(app.shown.lock().unwrap().is_empty());
    assert!(got_of(&to_b, Kind::Error).is_empty());
    to_b.close();
    closed(&to_b);
    closed(&from_a);
}

#[test]
fn the_owner_that_connects_takes_a_proposal_and_replies_in_the_same_connection() {
    let (b, a) = owner_and_proposer();
    let app = App::default();
    *app.shared.lock().unwrap() = true;
    let listener = AxtNode::listen_with(&a, "127.0.0.1:0", false, FAST).unwrap();
    let address = listener.local_addr().unwrap();
    let a_key = TestKey::named("node a").public;
    // B scanned A's code, which accepts A's key; the times of the tests take loopback for
    // the local network.
    let to_a = AxtNode::connect_handling(
        &b,
        &code(a_key, address),
        (callbacks(&Got::default()), Some(app.handlers())),
        FAST,
    )
    .unwrap();
    let from_b = listener.accept(callbacks(&Got::default())).unwrap();
    wait_for(&from_b, |e| {
        matches!(e, ConnectionEvent::KeyUnknown { .. }).then_some(())
    });
    from_b.accept_key().unwrap();
    wait_for(&from_b, |e| {
        matches!(e, ConnectionEvent::Ready).then_some(())
    });
    wait_for(&to_a, |e| matches!(e, ConnectionEvent::Ready).then_some(()));

    send_raw(&from_b, proposal("eggs"));
    let shown = wait_shown(&app);
    assert_eq!(shown.fields[0].value, Some(Value::String("eggs".into())));
    let mut owner = b.lock().unwrap();
    let value = owner
        .answer_proposal(&app.handlers(), &a_name(), PROPOSAL_ID, false)
        .unwrap();
    *app.answer.lock().unwrap() = Some(false);
    drop(owner);
    assert_eq!(value, None);
    let replies = wait_got(&from_b, Kind::ProposalReply);
    assert_eq!(answer_of(&replies[0]), "DECLINED");
    assert!(got_of(&from_b, Kind::Error).is_empty());
    from_b.close();
    closed(&from_b);
    closed(&to_a);
}

/// The devices "node a" and "node b" of one set, which take proposals for memos, with the
/// memo `ID` on A; the proposer "node c".
fn owner_set_and_proposer() -> (Node, Node, Node) {
    use crate::device_sets::fixtures::device_add;
    let chain = device_add(&TestKey::named("node a"), &TestKey::named("node b"));
    let device = |name: &str| {
        let mut node = open(name, owner_manifest("Owner"), vec![memo()]);
        node.live_chain(&chain).unwrap();
        node
    };
    let mut a = device("node a");
    a.create(ID, &memo(), &memo_value("milk", "two")).unwrap();
    let b = device("node b");
    let c = open(
        "node c",
        manifest("Proposer", &["org.example.Memo"]),
        vec![memo()],
    );
    (
        Arc::new(Mutex::new(a)),
        Arc::new(Mutex::new(b)),
        Arc::new(Mutex::new(c)),
    )
}

/// A listens with `app`'s handlers.
fn listen_taking(a: &Node, app: &App) -> Listener<MemoryStore> {
    let mut listener = AxtNode::listen_with(a, "127.0.0.1:0", false, FAST).unwrap();
    listener.proposals = Some(app.handlers());
    listener
}

/// B, which takes proposals with `b_app`'s handlers and logs its records in its log,
/// connects to its sibling A, which listens on `listener`.
fn connect_sibling(
    listener: &Listener<MemoryStore>,
    b: &Node,
    b_app: &App,
) -> (Connection<MemoryStore>, Connection<MemoryStore>) {
    let a_key = TestKey::named("node a").public;
    let to_a = AxtNode::connect_handling(
        b,
        &code(a_key, listener.local_addr().unwrap()),
        (b_app.logging(), Some(b_app.handlers())),
        FAST,
    )
    .unwrap();
    let from_b = listener.accept(callbacks(&Got::default())).unwrap();
    for connection in [&to_a, &from_b] {
        wait_for(connection, |e| match e {
            ConnectionEvent::Opened { .. } => Some(()),
            ConnectionEvent::KeyUnknown { .. } | ConnectionEvent::Failed { .. } => {
                panic!("{e:?}")
            }
            _ => None,
        });
    }
    (to_a, from_b)
}

/// The proposer C connects to the device `to` that listens on `listener`; the user
/// accepts C's key there when `first`.
fn connect_proposer(
    listener: &Listener<MemoryStore>,
    c: &Node,
    to: &str,
    first: bool,
) -> (Connection<MemoryStore>, Connection<MemoryStore>) {
    let key = TestKey::named(to).public;
    let c_to = AxtNode::connect_with(
        c,
        &code(key, listener.local_addr().unwrap()),
        callbacks(&Got::default()),
        FAST,
    )
    .unwrap();
    let from_c = listener.accept(callbacks(&Got::default())).unwrap();
    if first {
        wait_for(&from_c, |e| {
            matches!(e, ConnectionEvent::KeyUnknown { .. }).then_some(())
        });
        from_c.accept_key().unwrap();
    }
    wait_for(&c_to, |e| matches!(e, ConnectionEvent::Ready).then_some(()));
    (c_to, from_c)
}

/// C's proposal to A for the memo `ID`.
fn proposal_to_a() -> Vec<u8> {
    proposal_from("node c", "node a", ID, PROPOSAL_ID, "eggs")
}

fn c_name() -> String {
    hex(&TestKey::named("node c").public)
}

/// The kinds of the messages that `connection` got, a `FORWARD` as the kind of the
/// message inside it.
fn kinds_got(connection: &Connection<MemoryStore>) -> Vec<(Kind, Option<Kind>)> {
    lock(&connection.inner)
        .received
        .iter()
        .filter_map(|m| envelope::decode_message(m).ok())
        .map(|e| {
            let inner = (e.kind == Kind::Forward)
                .then(|| envelope::decode_body(Kind::Forward, &e.body).ok())
                .flatten()
                .and_then(|body| match body.field("message") {
                    Some(Value::Bytes(m)) => envelope::decode_message(m).ok().map(|i| i.kind),
                    _ => None,
                });
            (e.kind, inner)
        })
        .collect()
}

#[test]
fn a_proposal_taken_on_one_device_is_shown_on_its_sibling() {
    let (a, b, c) = owner_set_and_proposer();
    let (a_app, b_app) = (App::default(), App::default());
    *a_app.shared.lock().unwrap() = true;
    *b_app.shared.lock().unwrap() = true;
    let listener = listen_taking(&a, &a_app);
    let (to_a, from_b) = connect_sibling(&listener, &b, &b_app);
    // B holds the memo before the proposal comes.
    for _ in 0..1000 {
        if !b_app.log.lock().unwrap().is_empty() {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(*b_app.log.lock().unwrap(), vec!["record"]);
    let (c_to_a, from_c) = connect_proposer(&listener, &c, "node a", true);

    send_raw(&c_to_a, proposal_to_a());
    let on_a = wait_shown(&a_app);
    let on_b = wait_shown(&b_app);
    assert_eq!(on_b, on_a);
    assert_eq!(on_b.sender, c_name());
    assert_eq!(on_b.proposal_id, PROPOSAL_ID);
    assert_eq!((on_b.id.as_str(), on_b.version), (ID, 1));
    assert_eq!(on_b.fields[0].value, Some(Value::String("eggs".into())));
    // It is open on B, and shown once.
    let listed = b.lock().unwrap().proposals(&b_app.handlers()).unwrap();
    assert_eq!(listed, vec![on_b]);
    std::thread::sleep(Duration::from_millis(200));
    assert_eq!(b_app.shown.lock().unwrap().len(), 1);
    // C gets nothing from B's side: no reply and no error.
    assert!(got_of(&c_to_a, Kind::ProposalReply).is_empty());
    assert!(got_of(&c_to_a, Kind::Error).is_empty());

    for connection in [&c_to_a, &to_a] {
        connection.close();
        closed(connection);
    }
    closed(&from_c);
    closed(&from_b);
}

#[test]
fn a_forwarded_proposal_is_shown_on_the_sibling_only_once_its_record_is_there() {
    let (a, b, c) = owner_set_and_proposer();
    let (a_app, b_app) = (App::default(), App::default());
    *a_app.shared.lock().unwrap() = true;
    *b_app.shared.lock().unwrap() = true;
    let listener = listen_taking(&a, &a_app);
    // A takes C's proposal before B connects, so B gets both in one go.
    let (c_to_a, from_c) = connect_proposer(&listener, &c, "node a", true);
    send_raw(&c_to_a, proposal_to_a());
    wait_shown(&a_app);

    let (to_a, from_b) = connect_sibling(&listener, &b, &b_app);
    let on_b = wait_shown(&b_app);
    assert_eq!(on_b.sender, c_name());
    assert_eq!(on_b.fields[0].value, Some(Value::String("eggs".into())));
    // The forwarded PROPOSAL came before the memo's CHANGE, and B showed the proposal
    // only after the memo.
    let kinds = kinds_got(&to_a);
    let forward = kinds
        .iter()
        .position(|k| *k == (Kind::Forward, Some(Kind::Proposal)))
        .unwrap();
    let change = kinds.iter().position(|k| k.0 == Kind::Change).unwrap();
    assert!(forward < change, "{kinds:?}");
    assert_eq!(*b_app.log.lock().unwrap(), vec!["record", "proposal"]);

    for connection in [&c_to_a, &to_a] {
        connection.close();
        closed(connection);
    }
    closed(&from_c);
    closed(&from_b);
}

#[test]
fn a_proposal_answered_on_the_sibling_is_replied_to_by_it_alone() {
    let (a, b, c) = owner_set_and_proposer();
    let (a_app, b_app) = (App::default(), App::default());
    *a_app.shared.lock().unwrap() = true;
    *b_app.shared.lock().unwrap() = true;
    let listener = listen_taking(&a, &a_app);
    let (to_a, from_b) = connect_sibling(&listener, &b, &b_app);
    let (c_to_a, from_c) = connect_proposer(&listener, &c, "node a", true);
    send_raw(&c_to_a, proposal_to_a());
    wait_shown(&a_app);
    wait_shown(&b_app);

    // The user declines on B; the app keeps the answer in its records, which reach A.
    let value = b
        .lock()
        .unwrap()
        .answer_proposal(&b_app.handlers(), &c_name(), PROPOSAL_ID, false)
        .unwrap();
    *b_app.answer.lock().unwrap() = Some(false);
    *a_app.answer.lock().unwrap() = Some(false);
    assert_eq!(value, None);
    // A drops its open proposal without a reply.
    assert!(
        a.lock()
            .unwrap()
            .proposals(&a_app.handlers())
            .unwrap()
            .is_empty()
    );

    // B has no channel to C yet: the reply goes when C connects to B.
    let b_listener = listen_taking(&b, &b_app);
    let (c_to_b, from_c_on_b) = connect_proposer(&b_listener, &c, "node b", false);
    let replies = wait_got(&c_to_b, Kind::ProposalReply);
    assert_eq!(replies.len(), 1);
    assert_eq!(answer_of(&replies[0]), "DECLINED");
    std::thread::sleep(Duration::from_millis(200));
    assert!(got_of(&c_to_a, Kind::ProposalReply).is_empty());
    assert!(got_of(&c_to_a, Kind::Error).is_empty());
    assert!(got_of(&c_to_b, Kind::Error).is_empty());

    for connection in [&c_to_b, &c_to_a, &to_a] {
        connection.close();
        closed(connection);
    }
    closed(&from_c_on_b);
    closed(&from_c);
    closed(&from_b);
}
