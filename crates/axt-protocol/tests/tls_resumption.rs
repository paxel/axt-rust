//! A live connection never resumes a TLS session (AXT `spec/transports.md`, section 4.3),
//! checked against another TLS stack: Python's `ssl`, run by `tls_resumption_peer.py`.
//! Without resumption there is no 0-RTT either. The tests are skipped where `python3` is
//! missing.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axt_protocol::{
    AxtNode, Callbacks, Connection, ConnectionEvent, EncryptionSeed, Error, NodeConfig, QrLocal,
    QrPayload, SigningSeed, Store, Value,
};

/// A store in memory.
#[derive(Default)]
struct AppStore(BTreeMap<String, Vec<u8>>);

impl Store for AppStore {
    type Error = std::io::Error;

    fn read(&self, key: &str) -> Result<Option<Vec<u8>>, Self::Error> {
        Ok(self.0.get(key).cloned())
    }

    fn write(&mut self, key: &str, value: &[u8]) -> Result<(), Self::Error> {
        self.0.insert(key.to_owned(), value.to_vec());
        Ok(())
    }

    fn delete(&mut self, key: &str) -> Result<(), Self::Error> {
        self.0.remove(key);
        Ok(())
    }

    fn list(&self, prefix: &str) -> Result<Vec<String>, Self::Error> {
        Ok(self
            .0
            .keys()
            .filter(|k| k.starts_with(prefix))
            .cloned()
            .collect())
    }

    fn transaction<T>(
        &mut self,
        body: impl FnOnce(&mut Self) -> Result<T, Error>,
    ) -> Result<T, Error> {
        body(self)
    }
}

fn node() -> Arc<Mutex<AxtNode<AppStore>>> {
    let text = |t: &str| Value::String(t.into());
    let manifest = Value::Record(vec![
        ("app_name".into(), text("Resumption")),
        ("app_url".into(), Value::Null),
        ("formats".into(), Value::Array(vec![Value::Int(1)])),
        ("takes".into(), Value::Array(vec![])),
        ("any_type".into(), Value::Null),
        ("sends".into(), Value::Null),
        ("encryption_key".into(), Value::Null),
        ("relay".into(), Value::Null),
    ]);
    Arc::new(Mutex::new(AxtNode::open(
        AppStore::default(),
        SigningSeed::new([7; 32]),
        EncryptionSeed::new([7; 32]),
        NodeConfig::new(manifest),
    )))
}

fn callbacks() -> Callbacks<AppStore> {
    Callbacks {
        on_record: Box::new(|_, _| Ok(())),
        current_value: Box::new(|_, _, _| Ok(None)),
    }
}

/// The Python peer with `args`, its output piped; `None`, with a note, where `python3`
/// is missing.
fn peer(args: &[&str]) -> Option<Child> {
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/tls_resumption_peer.py");
    let spawned = Command::new("python3")
        .arg("-I")
        .arg(script)
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn();
    match spawned {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            println!("skipped: python3 is missing");
            None
        }
        spawned => Some(spawned.unwrap()),
    }
}

/// The lines the peer printed, after `before`, once it ended well.
fn lines(child: Child, before: &str) -> Vec<String> {
    let output = child.wait_with_output().unwrap();
    let stdout = before.to_owned() + &String::from_utf8(output.stdout).unwrap();
    assert!(
        output.status.success(),
        "the Python peer failed: {}{}",
        stdout,
        String::from_utf8_lossy(&output.stderr)
    );
    stdout.lines().map(str::to_owned).collect()
}

/// Waits until `connection` has ended.
fn closed(connection: &Connection<AppStore>) {
    loop {
        match connection.next_event_within(Duration::from_secs(30)) {
            Some(ConnectionEvent::Closed) => return,
            Some(_) => {}
            None => panic!("the connection did not end"),
        }
    }
}

#[test]
fn the_node_as_server_resumes_no_session_a_client_offers() {
    let node = node();
    let listener = AxtNode::listen(&node, "127.0.0.1:0", false, None).unwrap();
    let port = listener.local_addr().unwrap().port().to_string();
    let Some(child) = peer(&["client", &port]) else {
        return;
    };
    // The accepts run apart, so that a peer that never connects fails the test, not hangs it.
    std::thread::spawn(move || {
        for _ in 0..2 {
            let connection = listener.accept(callbacks()).unwrap();
            closed(&connection);
        }
    });
    assert_eq!(lines(child, ""), ["reused=False", "reused=False"]);
}

#[test]
fn the_node_as_client_resumes_no_session_of_a_server() {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let certificate = rcgen::CertificateParams::new(Vec::<String>::new())
        .unwrap()
        .self_signed(&key)
        .unwrap();
    let directory = Path::new(env!("CARGO_TARGET_TMPDIR")).join("tls_resumption");
    std::fs::create_dir_all(&directory).unwrap();
    let (cert_path, key_path) = (directory.join("cert.der"), directory.join("key.der"));
    std::fs::write(&cert_path, certificate.der()).unwrap();
    std::fs::write(&key_path, key.serialize_der()).unwrap();
    let Some(mut child) = peer(&[
        "server",
        cert_path.to_str().unwrap(),
        key_path.to_str().unwrap(),
    ]) else {
        return;
    };
    let mut stdout = BufReader::new(child.stdout.take().unwrap());
    let mut printed = String::new();
    stdout.read_line(&mut printed).unwrap();
    let Ok(port) = printed.trim().parse::<u16>() else {
        lines(child, &printed);
        panic!("the Python peer printed no port: {printed:?}");
    };
    let code = QrPayload {
        // The peer sends no HELLO: its key does not matter.
        signing_key: [9; 32],
        encryption_key: None,
        local: Some(QrLocal {
            addresses: vec![std::net::Ipv4Addr::LOCALHOST.into()],
            port,
        }),
        relay: None,
        join: false,
    };
    let node = node();
    for _ in 0..2 {
        closed(&AxtNode::connect(&node, &code, callbacks(), None).unwrap());
    }
    stdout.read_to_string(&mut printed).unwrap();
    let printed = lines(child, &printed);
    assert_eq!(
        printed.get(1..),
        Some(&["reused=False", "reused=False", "hits=0"].map(String::from)[..])
    );
}
