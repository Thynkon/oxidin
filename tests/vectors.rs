#![cfg(feature = "test-vectors")]

use serde::Deserialize;

#[derive(Deserialize)]
struct VectorFile {
    vectors: Vec<Vector>,
}

#[derive(Deserialize)]
struct Vector {
    protocol_name: String,
    #[serde(default)]
    fallback: bool,
    init_prologue: String,
    init_static: Option<String>,
    init_ephemeral: String,
    init_remote_static: Option<String>,
    #[serde(default)]
    init_psks: Vec<String>,
    resp_prologue: String,
    resp_static: Option<String>,
    resp_ephemeral: Option<String>,
    resp_remote_static: Option<String>,
    #[serde(default)]
    resp_psks: Vec<String>,
    handshake_hash: Option<String>,
    messages: Vec<Message>,
}

#[derive(Deserialize)]
struct Message {
    payload: String,
    ciphertext: String,
}

fn h(s: &str) -> Vec<u8> {
    hex::decode(s).expect("bad hex in vector")
}

/// Glue between the harness and your crate.
/// The implementation handles the handshake -> transport switch internally.
trait Party {
    fn write(&mut self, payload: &[u8]) -> Vec<u8>;
    fn read(&mut self, message: &[u8]) -> Vec<u8>;
    /// Some(hash) once the handshake is complete, None before.
    fn handshake_hash(&self) -> Option<Vec<u8>>;
}

/// Return None if the protocol isn't supported by your crate (448, AESGCM...).
fn build(v: &Vector, initiator: bool) -> Option<Box<dyn Party>> {
    // TODO: parse v.protocol_name, configure your builder with
    // prologue, static, remote static, psks and fixed_ephemeral(...)
    // for the given role, wrap the result in a struct implementing Party.
    let _ = (v, initiator);
    None
}

fn is_one_way(protocol_name: &str) -> bool {
    let pattern = protocol_name.split('_').nth(1).unwrap_or("");
    let base: String = pattern
        .chars()
        .take_while(|c| c.is_ascii_uppercase())
        .collect();
    matches!(base.as_str(), "N" | "K" | "X")
}

fn check(v: &Vector) -> bool {
    let (Some(mut init), Some(mut resp)) = (build(v, true), build(v, false)) else {
        return false;
    };
    let one_way = is_one_way(&v.protocol_name);

    for (i, m) in v.messages.iter().enumerate() {
        let init_sends = one_way || i % 2 == 0;
        let (sender, receiver) = if init_sends {
            (&mut init, &mut resp)
        } else {
            (&mut resp, &mut init)
        };

        let ct = sender.write(&h(&m.payload));
        assert_eq!(
            hex::encode(&ct),
            m.ciphertext,
            "{} message {i}: ciphertext",
            v.protocol_name
        );

        let pt = receiver.read(&ct);
        assert_eq!(
            hex::encode(&pt),
            m.payload,
            "{} message {i}: payload",
            v.protocol_name
        );
    }

    if let Some(expected) = &v.handshake_hash {
        for (role, p) in [("init", &init), ("resp", &resp)] {
            let got = p.handshake_hash().expect("handshake not finished");
            assert_eq!(
                &hex::encode(got),
                expected,
                "{} {role}: handshake hash",
                v.protocol_name
            );
        }
    }
    true
}

fn run(path: &str) {
    let raw = std::fs::read_to_string(path).unwrap();
    let file: VectorFile = serde_json::from_str(&raw).unwrap();
    let (mut passed, mut skipped) = (0, 0);

    for v in &file.vectors {
        if v.fallback || !check(v) {
            skipped += 1;
        } else {
            passed += 1;
        }
    }
    eprintln!("{path}: {passed} passed, {skipped} skipped");
    assert!(passed > 0, "no vector was actually tested");
}

#[test]
fn cacophony() {
    run("tests/vectors/cacophony.txt");
}

#[test]
fn snow() {
    run("tests/vectors/snow.txt");
}
