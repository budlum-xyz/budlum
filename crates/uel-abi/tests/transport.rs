//! The coordinator <-> worker round trip over a real Unix socket, with the mock
//! environment on the worker side.

#![cfg(unix)]
// A panic is how a test reports a broken invariant; the node-wide panic gate is for
// production code (the same exemption the root manifest documents for tests).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use budlum_uel_abi::frame::{read_frame, write_frame, ABI_VERSION};
use budlum_uel_abi::mock::{op, MemoryHost, MockEe, MOCK_NAMESPACE};
use budlum_uel_abi::pb;
use budlum_uel_abi::transport::{
    panic_digest, serve_connection, EeClient, ServeEnd, TransportError,
};
use budlum_uel_abi::{
    BlockContext, BudAmount, EeCall, EeCallKind, EeId, EeIdentity, EeOutcome, EeQuery, HostRead,
    Namespace, OutcomeStatus, RefusalCode, UniversalResult, WireError,
};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

static SOCKET_SEQ: AtomicU32 = AtomicU32::new(0);

fn socket_path() -> PathBuf {
    let n = SOCKET_SEQ.fetch_add(1, Ordering::SeqCst);
    std::env::temp_dir().join(format!("uel-abi-{}-{n}.sock", std::process::id()))
}

/// A worker that builds a fresh engine per connection, as a restarted worker
/// process does, and keeps accepting after a fault.
fn spawn_worker(factory: impl Fn() -> MockEe + Send + 'static) -> PathBuf {
    let path = socket_path();
    let _ = std::fs::remove_file(&path);
    let listener = UnixListener::bind(&path).expect("bind");
    thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(stream) = stream else { return };
            let mut ee = factory();
            let _ = serve_connection(stream, &mut ee);
        }
    });
    path
}

fn ctx() -> BlockContext {
    BlockContext {
        chain_id: 45261,
        height: 7,
        timestamp_ms: 1_700_000_000_000,
    }
}

fn who(byte: u8) -> EeIdentity {
    EeIdentity::new(EeId::EVM, vec![byte; 20]).expect("identity")
}

fn call(input: Vec<u8>) -> EeCall {
    EeCall {
        kind: EeCallKind::Call,
        caller: who(1),
        target: who(2),
        value: BudAmount(0),
        input,
        gas_limit: 1_000_000,
        depth: 0,
        tx_hash: [9u8; 32],
    }
}

fn ns() -> Namespace {
    Namespace::new(MOCK_NAMESPACE).expect("ns")
}

#[test]
fn uel_abi_mock_round_trip() {
    let path = spawn_worker(|| MockEe::new(EeId::EVM));
    let mut client = EeClient::new(&path, EeId::EVM);
    let mut host = MemoryHost::new(10_000_000);

    // Deploy validation: info, then the two refusals.
    let info = client.validate_deploy(b"code").unwrap().unwrap();
    assert_eq!(info.abi_tag, "mock/1");
    let refusal = client.validate_deploy(b"").unwrap().unwrap_err();
    assert_eq!(refusal.code, RefusalCode::InvalidCode);
    let big = vec![0u8; budlum_uel_abi::mock::MOCK_MAX_CODE_BYTES + 1];
    assert_eq!(
        client.validate_deploy(&big).unwrap().unwrap_err().code,
        RefusalCode::TooLarge
    );

    // Echo.
    let out = client
        .execute(&ctx(), &call(vec![op::ECHO, 5, 6]), &mut host)
        .unwrap()
        .unwrap();
    assert_eq!(out.status, OutcomeStatus::Success);
    assert_eq!(out.output, vec![5, 6]);

    // A write reaches the coordinator's host, and a read comes back from it.
    let out = client
        .execute(&ctx(), &call(vec![op::WRITE, 3, 0xAA, 0xBB]), &mut host)
        .unwrap()
        .unwrap();
    assert_eq!(out.status, OutcomeStatus::Success);
    assert_eq!(host.read(&ns(), &[3]).unwrap(), Some(vec![0xAA, 0xBB]));
    let out = client
        .execute(&ctx(), &call(vec![op::READ, 3]), &mut host)
        .unwrap()
        .unwrap();
    assert_eq!(out.output, vec![0xAA, 0xBB]);

    // Gas is charged on the coordinator, and base gas is part of gas_used.
    assert!(host.gas_charged <= 10_000_000);
    let out = client
        .execute(&ctx(), &call(vec![op::REVERT, 1]), &mut host)
        .unwrap()
        .unwrap();
    assert_eq!(out.status, OutcomeStatus::Revert);
    assert_eq!(out.output, vec![1]);

    // Logs and transfers.
    client
        .execute(&ctx(), &call(vec![op::LOG, 4, 1, 2]), &mut host)
        .unwrap()
        .unwrap();
    assert_eq!(host.logs.len(), 1);
    assert_eq!(host.logs[0].topics, vec![vec![4u8]]);
    assert_eq!(host.logs[0].data, vec![1, 2]);
    host.balances.insert(who(1), 500);
    let mut transfer = call(vec![op::TRANSFER]);
    transfer.value = BudAmount(300);
    let out = client
        .execute(&ctx(), &transfer, &mut host)
        .unwrap()
        .unwrap();
    assert_eq!(out.status, OutcomeStatus::Success);
    assert_eq!(host.balances[&who(1)], 200);
    assert_eq!(host.balances[&who(2)], 300);
    transfer.value = BudAmount(1_000);
    let out = client
        .execute(&ctx(), &transfer, &mut host)
        .unwrap()
        .unwrap();
    assert_eq!(out.status, OutcomeStatus::Revert, "a short balance reverts");
    assert_eq!(host.balances[&who(1)], 200);

    // A universal call goes back to the coordinator and its result returns.
    let mut host = MemoryHost::new(10_000_000).with_universal_handler(Box::new(|c| {
        Ok(UniversalResult {
            success: true,
            output: [c.input.as_slice(), &[c.to_ee.0]].concat(),
            gas_used: 7,
        })
    }));
    let out = client
        .execute(&ctx(), &call(vec![op::UNIVERSAL, 3, 9, 9]), &mut host)
        .unwrap()
        .unwrap();
    assert_eq!(out.output, vec![9, 9, 3]);
    assert_eq!(out.gas_used, budlum_uel_abi::mock::MOCK_BASE_GAS + 7);
    assert_eq!(host.universal_calls.len(), 1);
    assert_eq!(host.universal_calls[0].to_ee, EeId::SVM);

    // Out of gas: the host refuses the charge and the environment reports it.
    let mut poor = MemoryHost::new(50);
    let mut input = vec![op::CHARGE];
    input.extend_from_slice(&1_000u64.to_be_bytes());
    let out = client
        .execute(&ctx(), &call(input), &mut poor)
        .unwrap()
        .unwrap();
    assert_eq!(out.status, OutcomeStatus::OutOfGas);

    // A query reads through the read-only host.
    let query = EeQuery {
        target: who(2),
        input: vec![3],
    };
    assert_eq!(
        client
            .query(&ctx(), &query, &host_with(3, &[1, 2]))
            .unwrap()
            .unwrap(),
        vec![1, 2]
    );
    let refusal = client
        .query(
            &ctx(),
            &EeQuery {
                target: who(2),
                input: vec![],
            },
            &host_with(3, &[]),
        )
        .unwrap()
        .unwrap_err();
    assert_eq!(refusal.code, RefusalCode::Unsupported);
}

fn host_with(key: u8, value: &[u8]) -> MemoryHost {
    let mut host = MemoryHost::new(0);
    host.state
        .insert((MOCK_NAMESPACE.to_string(), vec![key]), value.to_vec());
    host
}

#[test]
fn uel_abi_panic_becomes_a_fault_and_the_worker_restarts() {
    let first = Arc::new(AtomicU32::new(0));
    let flag = Arc::clone(&first);
    let path = spawn_worker(move || {
        // Only the first engine instance is told to panic: the restarted worker is clean.
        if flag.fetch_add(1, Ordering::SeqCst) == 0 {
            MockEe::new(EeId::EVM).with_panic_on_call(1)
        } else {
            MockEe::new(EeId::EVM)
        }
    });
    let mut client = EeClient::new(&path, EeId::EVM);
    let mut host = MemoryHost::new(1_000_000);

    let fault = client
        .execute(&ctx(), &call(vec![op::ECHO, 1]), &mut host)
        .expect("a caught panic is not a transport failure")
        .expect_err("the engine panicked");
    assert_eq!(fault.ee, EeId::EVM);
    assert_eq!(
        fault.panic_digest,
        panic_digest(EeId::EVM, "mock environment injected panic")
    );
    assert_ne!(
        fault.panic_digest,
        panic_digest(EeId::SVM, "mock environment injected panic"),
        "the digest is bound to the environment"
    );

    // The next call finds the worker restarted and reconnects by itself.
    let out = client
        .execute(&ctx(), &call(vec![op::ECHO, 2]), &mut host)
        .unwrap()
        .unwrap();
    assert_eq!(out.output, vec![2]);
    assert_eq!(
        first.load(Ordering::SeqCst),
        2,
        "a second engine instance served"
    );

    // The opcode-driven panic and the injected fault take the same road.
    let fault = client
        .execute(&ctx(), &call(vec![op::PANIC]), &mut host)
        .unwrap()
        .unwrap_err();
    assert_eq!(fault.ee, EeId::EVM);
}

#[test]
fn uel_abi_a_returned_fault_is_a_fault() {
    let path = spawn_worker(|| MockEe::new(EeId::MOVE).with_fault_on_call(1));
    let mut client = EeClient::new(&path, EeId::MOVE);
    let mut host = MemoryHost::new(1_000);
    let fault = client
        .execute(&ctx(), &call(vec![op::ECHO]), &mut host)
        .unwrap()
        .unwrap_err();
    assert_eq!(fault.ee, EeId::MOVE);
}

#[test]
fn uel_abi_watchdog_trips_the_nondeterministic_class() {
    let path = socket_path();
    let _ = std::fs::remove_file(&path);
    let listener = UnixListener::bind(&path).expect("bind");
    thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { return };
            // Handshake, then go silent.
            let Ok(hello) = read_frame(&mut stream) else {
                return;
            };
            let reply = pb::Envelope {
                abi_version: ABI_VERSION,
                request_id: hello.request_id,
                body: Some(pb::envelope::Body::Hello(pb::Hello { ee: 1 })),
            };
            let _ = write_frame(&mut stream, &reply);
            let _ = read_frame(&mut stream);
            thread::sleep(Duration::from_secs(5));
        }
    });
    let mut client = EeClient::new(&path, EeId::EVM).with_timeout(Duration::from_millis(300));
    let mut host = MemoryHost::new(1_000);
    let started = std::time::Instant::now();
    let error = client
        .execute(&ctx(), &call(vec![op::ECHO]), &mut host)
        .expect_err("a silent worker is a transport failure, never an outcome");
    assert_eq!(error, TransportError::Timeout);
    assert!(started.elapsed() < Duration::from_secs(2));
    assert!(!client.is_connected(), "a failed call drops the connection");
    assert_eq!(budlum_uel_abi::transport::WATCHDOG, Duration::from_secs(2));
}

#[test]
fn uel_abi_handshake_response_must_match_request_id() {
    let path = socket_path();
    let _ = std::fs::remove_file(&path);
    let listener = UnixListener::bind(&path).expect("bind");
    thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept");
        let hello = read_frame(&mut stream).expect("hello");
        write_frame(
            &mut stream,
            &pb::Envelope {
                abi_version: ABI_VERSION,
                request_id: hello.request_id.wrapping_add(1),
                body: Some(pb::envelope::Body::Hello(pb::Hello { ee: 1 })),
            },
        )
        .expect("mismatched hello reply");

        // Answering the next request ensures the assertion cannot pass merely
        // because the peer disconnected.
        if let Ok(request) = read_frame(&mut stream) {
            let response = pb::ValidateDeployResponse {
                result: Some(pb::validate_deploy_response::Result::Info(pb::CodeInfo {
                    code_hash: vec![0; 32],
                    abi_tag: "unexpected/1".into(),
                })),
            };
            let _ = write_frame(
                &mut stream,
                &pb::Envelope {
                    abi_version: ABI_VERSION,
                    request_id: request.request_id,
                    body: Some(pb::envelope::Body::ValidateDeployResponse(response)),
                },
            );
        }
    });

    let mut client = EeClient::new(&path, EeId::EVM);
    let error = client
        .validate_deploy(b"x")
        .expect_err("a response to another request is not a valid handshake");
    assert!(matches!(
        error,
        TransportError::Protocol(message)
            if message.contains("handshake response for request")
    ));
    assert!(!client.is_connected());
}

#[test]
fn uel_abi_wrong_environment_is_refused() {
    let path = spawn_worker(|| MockEe::new(EeId::WASM));
    let mut client = EeClient::new(&path, EeId::EVM);
    let error = client.validate_deploy(b"x").unwrap_err();
    assert_eq!(
        error,
        TransportError::WrongEnvironment {
            expected: EeId::EVM,
            got: EeId::WASM
        }
    );
}

#[test]
fn uel_abi_a_worker_on_another_abi_version_is_refused() {
    let path = socket_path();
    let _ = std::fs::remove_file(&path);
    let listener = UnixListener::bind(&path).expect("bind");
    thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { return };
            let Ok(hello) = read_frame(&mut stream) else {
                return;
            };
            // Speak version 2 by hand: the writer in this crate refuses to.
            let reply = pb::Envelope {
                abi_version: ABI_VERSION + 1,
                request_id: hello.request_id,
                body: Some(pb::envelope::Body::Hello(pb::Hello { ee: 1 })),
            };
            let body = prost::Message::encode_to_vec(&reply);
            let mut wire = u32::try_from(body.len()).unwrap().to_be_bytes().to_vec();
            wire.extend_from_slice(&body);
            let _ = std::io::Write::write_all(&mut stream, &wire);
        }
    });
    let mut client = EeClient::new(&path, EeId::EVM);
    let error = client.validate_deploy(b"x").unwrap_err();
    assert!(matches!(
        error,
        TransportError::Frame(budlum_uel_abi::frame::FrameError::VersionMismatch { got, want })
            if got == ABI_VERSION + 1 && want == ABI_VERSION
    ));
    assert!(!client.is_connected());
}

#[test]
fn uel_abi_missing_worker_exhausts_the_connection_budget() {
    let path = socket_path();
    let mut client = EeClient::new(&path, EeId::EVM).with_timeout(Duration::from_millis(50));
    let started = std::time::Instant::now();
    let error = client
        .validate_deploy(b"x")
        .expect_err("an absent worker exhausts the connection budget");
    // A worker that never appears is a budget exhaustion, not an instant
    // connect error: the startup wait is retried inside the deadline.
    assert_eq!(error, TransportError::Timeout);
    assert!(
        started.elapsed() >= Duration::from_millis(45),
        "the wait used the budget"
    );
    assert!(!client.is_connected());
}

/// A worker that a supervisor has just restarted binds its socket a moment
/// later. The client waits for it inside the request deadline instead of
/// failing the first call after a restart.
#[test]
fn uel_abi_a_restarted_worker_is_reached_once_it_binds() {
    let path = socket_path();
    let _ = std::fs::remove_file(&path);
    let worker_path = path.clone();
    let worker = thread::spawn(move || {
        thread::sleep(Duration::from_millis(100));
        let listener = UnixListener::bind(&worker_path).expect("bind starting worker");
        let (stream, _) = listener.accept().expect("accept");
        let _ = serve_connection(stream, &mut MockEe::new(EeId::EVM));
    });
    let mut client = EeClient::new(&path, EeId::EVM).with_timeout(Duration::from_secs(2));
    let result = client.validate_deploy(b"code");
    assert!(
        !matches!(
            result,
            Err(TransportError::Timeout | TransportError::Connect(_))
        ),
        "the restarted worker was not reached: {result:?}"
    );
    drop(client);
    let _ = worker.join();
    let _ = std::fs::remove_file(&path);
}

#[test]
fn uel_abi_a_query_cannot_write() {
    // A fake worker sends a write host request during a query; the coordinator
    // must answer Denied and the query still completes.
    let path = socket_path();
    let _ = std::fs::remove_file(&path);
    let listener = UnixListener::bind(&path).expect("bind");
    let (tx, rx) = std::sync::mpsc::channel();
    thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept");
        let hello = read_frame(&mut stream).expect("hello");
        write_frame(
            &mut stream,
            &pb::Envelope {
                abi_version: ABI_VERSION,
                request_id: hello.request_id,
                body: Some(pb::envelope::Body::Hello(pb::Hello { ee: 1 })),
            },
        )
        .expect("hello reply");
        let request = read_frame(&mut stream).expect("query");
        let id = request.request_id;
        write_frame(
            &mut stream,
            &pb::Envelope {
                abi_version: ABI_VERSION,
                request_id: id,
                body: Some(pb::envelope::Body::HostRequest(pb::HostRequest {
                    op: Some(pb::host_request::Op::Write(pb::HostWrite {
                        namespace: "mock/state".into(),
                        key: vec![1],
                        has_value: true,
                        value: vec![2],
                    })),
                })),
            },
        )
        .expect("host request");
        let answer = read_frame(&mut stream).expect("host response");
        tx.send(answer).expect("send");
        write_frame(
            &mut stream,
            &pb::Envelope {
                abi_version: ABI_VERSION,
                request_id: id,
                body: Some(pb::envelope::Body::QueryResponse(pb::QueryResponse {
                    result: Some(pb::query_response::Result::Output(vec![1])),
                })),
            },
        )
        .expect("query response");
    });
    let mut client = EeClient::new(&path, EeId::EVM);
    let host = MemoryHost::new(0);
    let output = client
        .query(
            &ctx(),
            &EeQuery {
                target: who(2),
                input: vec![1],
            },
            &host,
        )
        .unwrap()
        .unwrap();
    assert_eq!(output, vec![1]);
    let answer = rx.recv().expect("answer");
    let Some(pb::envelope::Body::HostResponse(response)) = answer.body else {
        panic!("not a host response");
    };
    let Some(pb::host_response::Result::Error(error)) = response.result else {
        panic!("a write in a query was not refused");
    };
    assert_eq!(error.code, pb::HostErrorCode::Denied as i32);
    assert!(host.state.is_empty());
}

#[test]
fn uel_abi_wire_values_are_bounded() {
    assert_eq!(Namespace::new(""), Err(WireError::BadNamespace));
    assert_eq!(Namespace::new("Upper"), Err(WireError::BadNamespace));
    assert_eq!(
        Namespace::new(&"a".repeat(65)),
        Err(WireError::BadNamespace)
    );
    assert!(Namespace::new("uel/alias").is_ok());
    assert!(EeIdentity::new(EeId::EVM, vec![0; 65]).is_err());
    assert!(EeIdentity::new(EeId::EVM, vec![0; 64]).is_ok());

    // From the wire: a bad tx hash length, an undefined enum, too many topics, an id past a byte.
    let mut bad_call: pb::Call = (&call(vec![])).into();
    bad_call.tx_hash = vec![0; 31];
    assert!(EeCall::try_from(bad_call).is_err());
    let mut bad_kind: pb::Call = (&call(vec![])).into();
    bad_kind.kind = 99;
    assert!(matches!(
        EeCall::try_from(bad_kind),
        Err(WireError::BadEnum { .. })
    ));
    let log = pb::Log {
        emitter: Some((&who(1)).into()),
        topics: vec![vec![0]; 9],
        data: vec![],
    };
    assert!(budlum_uel_abi::EeLog::try_from(log).is_err());
    let id = pb::Identity {
        ee: 300,
        id: vec![],
    };
    assert_eq!(EeIdentity::try_from(id), Err(WireError::BadEeId));
    let missing = pb::Call::default();
    assert!(matches!(
        EeCall::try_from(missing),
        Err(WireError::BadEnum { .. } | WireError::Missing { .. })
    ));
    let _: Option<UnixStream> = None;
    let _ = ServeEnd::Closed;
}

#[test]
fn uel_abi_partial_request_write_is_not_retried() {
    use std::io::Read;
    use std::net::Shutdown;
    use std::sync::mpsc;

    let path = socket_path();
    let listener = UnixListener::bind(&path).expect("bind");
    let (connected_tx, connected_rx) = mpsc::channel();
    let worker = thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("first connection");
        let hello = read_frame(&mut stream).expect("hello");
        write_frame(
            &mut stream,
            &pb::Envelope {
                abi_version: ABI_VERSION,
                request_id: hello.request_id,
                body: Some(pb::envelope::Body::Hello(pb::Hello { ee: 1 })),
            },
        )
        .expect("hello reply");
        let request = read_frame(&mut stream).expect("first request");
        write_frame(
            &mut stream,
            &pb::Envelope {
                abi_version: ABI_VERSION,
                request_id: request.request_id,
                body: Some(pb::envelope::Body::ValidateDeployResponse(
                    pb::ValidateDeployResponse {
                        result: Some(pb::validate_deploy_response::Result::Info(pb::CodeInfo {
                            code_hash: vec![0; 32],
                            abi_tag: "mock/1".into(),
                        })),
                    },
                )),
            },
        )
        .expect("first response");
        // Read a prefix and close while a large frame is still being sent.
        let mut prefix = [0u8; 32];
        stream.read_exact(&mut prefix).expect("request prefix");
        stream.shutdown(Shutdown::Both).expect("shutdown");
        drop(stream);
        let (stream, _) = listener.accept().expect("next connection");
        connected_tx.send(()).expect("notify");
        let _ = serve_connection(stream, &mut MockEe::new(EeId::EVM));
    });

    let mut client = EeClient::new(&path, EeId::EVM).with_timeout(Duration::from_millis(300));
    client
        .validate_deploy(b"first")
        .expect("transport")
        .expect("valid");
    assert!(client.validate_deploy(&vec![7; 8 * 1024 * 1024]).is_err());
    assert!(!client.is_connected());
    assert!(
        connected_rx.try_recv().is_err(),
        "failed request was retried"
    );
    client
        .validate_deploy(b"next")
        .expect("reconnect")
        .expect("valid");
    connected_rx
        .recv_timeout(Duration::from_secs(1))
        .expect("new connection");
    drop(client);
    worker.join().expect("worker");
    std::fs::remove_file(path).expect("remove socket");
}

#[test]
fn uel_abi_rejects_cross_ee_namespace_access() {
    let path = socket_path();
    let _ = std::fs::remove_file(&path);
    let listener = UnixListener::bind(&path).expect("bind");
    let (tx, rx) = std::sync::mpsc::channel();
    thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept");
        let hello = read_frame(&mut stream).expect("hello");
        write_frame(
            &mut stream,
            &pb::Envelope {
                abi_version: ABI_VERSION,
                request_id: hello.request_id,
                body: Some(pb::envelope::Body::Hello(pb::Hello { ee: 1 })),
            },
        )
        .expect("hello reply");
        let request = read_frame(&mut stream).expect("execute");
        let id = request.request_id;
        for op in [
            pb::host_request::Op::Read(pb::HostRead {
                namespace: "ee/wasm/store".into(),
                key: vec![1],
            }),
            pb::host_request::Op::Write(pb::HostWrite {
                namespace: "ee/wasm/store".into(),
                key: vec![1],
                has_value: true,
                value: vec![2],
            }),
            pb::host_request::Op::Read(pb::HostRead {
                namespace: "ee/evm/storage".into(),
                key: vec![3],
            }),
        ] {
            write_frame(
                &mut stream,
                &pb::Envelope {
                    abi_version: ABI_VERSION,
                    request_id: id,
                    body: Some(pb::envelope::Body::HostRequest(pb::HostRequest {
                        op: Some(op),
                    })),
                },
            )
            .expect("host request");
            let answer = read_frame(&mut stream).expect("host response");
            tx.send(answer).expect("send");
        }
        write_frame(
            &mut stream,
            &pb::Envelope {
                abi_version: ABI_VERSION,
                request_id: id,
                body: Some(pb::envelope::Body::ExecuteResponse(pb::ExecuteResponse {
                    result: Some(pb::execute_response::Result::Outcome(
                        (&EeOutcome {
                            status: OutcomeStatus::Success,
                            output: vec![],
                            gas_used: 100,
                        })
                            .into(),
                    )),
                })),
            },
        )
        .expect("execute response");
    });

    let mut client = EeClient::new(&path, EeId::EVM);
    let mut host = MemoryHost::new(0);
    host.state
        .insert(("ee/wasm/store".into(), vec![1]), vec![0xAA]);
    host.state
        .insert(("ee/evm/storage".into(), vec![3]), vec![0xBB]);
    let outcome = client
        .execute(&ctx(), &call(vec![]), &mut host)
        .expect("transport")
        .expect("outcome");
    assert_eq!(outcome.status, OutcomeStatus::Success);

    for label in ["cross-EE read", "cross-EE write"] {
        let pb::envelope::Body::HostResponse(resp) = rx.recv().expect(label).body.unwrap() else {
            panic!("not a host response");
        };
        let Some(pb::host_response::Result::Error(err)) = resp.result else {
            panic!("{label} was not denied");
        };
        assert_eq!(err.code, pb::HostErrorCode::Denied as i32);
    }

    let pb::envelope::Body::HostResponse(own_resp) = rx.recv().expect("own read").body.unwrap()
    else {
        panic!("not a host response");
    };
    let Some(pb::host_response::Result::Read(read)) = own_resp.result else {
        panic!("own-EE read was denied");
    };
    assert_eq!(read.value, vec![0xBB]);
    drop(client);
    std::fs::remove_file(path).expect("remove socket");
}

#[test]
fn namespace_rejects_dot_dot_traversal_and_empty_segments() {
    for bad in [
        "..",
        ".",
        "/ee/evm/storage",
        "ee/evm/storage/",
        "ee//evm/storage",
        "ee/evm/../wasm/store",
        "ee/evm/./storage",
    ] {
        assert_eq!(
            Namespace::new(bad),
            Err(WireError::BadNamespace),
            "Namespace::new must reject path-traversal or empty segment `{bad}`"
        );
    }
    for good in [
        "uel/alias",
        "mock/state",
        "ee/evm/storage",
        "ee/budzero/prog_v1.bin",
    ] {
        assert!(
            Namespace::new(good).is_ok(),
            "legitimate namespace `{good}` must remain valid"
        );
    }
}

#[test]
fn execute_rejects_spoofed_fault_ee_and_bad_hello_ee() {
    // 1. Worker serving EVM attempts to return an ExecuteResponse::Fault blaming BUDZERO.
    let path = socket_path();
    let _ = std::fs::remove_file(&path);
    let listener = UnixListener::bind(&path).expect("bind");
    thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept");
        let hello = read_frame(&mut stream).expect("hello");
        write_frame(
            &mut stream,
            &pb::Envelope {
                abi_version: ABI_VERSION,
                request_id: hello.request_id,
                body: Some(pb::envelope::Body::Hello(pb::Hello {
                    ee: u32::from(EeId::EVM.0),
                })),
            },
        )
        .expect("hello reply");
        let req = read_frame(&mut stream).expect("execute req");
        write_frame(
            &mut stream,
            &pb::Envelope {
                abi_version: ABI_VERSION,
                request_id: req.request_id,
                body: Some(pb::envelope::Body::ExecuteResponse(pb::ExecuteResponse {
                    result: Some(pb::execute_response::Result::Fault(pb::Fault {
                        ee: u32::from(EeId::BUDZERO.0),
                        panic_digest: vec![0xAA; 32],
                    })),
                })),
            },
        )
        .expect("spoofed fault");
    });

    let mut client = EeClient::new(&path, EeId::EVM);
    let mut host = MemoryHost::new(1_000);
    let err = client
        .execute(&ctx(), &call(vec![]), &mut host)
        .expect_err("spoofed Fault.ee != expected must be rejected as TransportError");
    assert_eq!(
        err,
        TransportError::WrongEnvironment {
            expected: EeId::EVM,
            got: EeId::BUDZERO,
        }
    );
    assert!(!client.is_connected());
    let _ = std::fs::remove_file(&path);

    // 2. Worker `serve_connection` must reject out-of-range Hello { ee: 300 } as BadEeId.
    let (mut coord, worker_sock) = UnixStream::pair().expect("pair");
    let handle = thread::spawn(move || serve_connection(worker_sock, &mut MockEe::new(EeId::EVM)));
    write_frame(
        &mut coord,
        &pb::Envelope {
            abi_version: ABI_VERSION,
            request_id: 1,
            body: Some(pb::envelope::Body::Hello(pb::Hello { ee: 300 })),
        },
    )
    .expect("write bad hello");
    drop(coord);
    let serve_res = handle.join().expect("worker join");
    assert_eq!(serve_res, Err(TransportError::Wire(WireError::BadEeId)));
}

#[test]
fn wire_bounds_code_info_refusal_and_non_minimal_version_varint() {
    use budlum_uel_abi::frame::{decode_frame, FrameError};
    use budlum_uel_abi::{CodeInfo, EeRefusal};

    // 1. Overlong varint encoding `[0x08, 0x81, 0x00]` for abi_version=1 must be rejected.
    let overlong_body = [0x08u8, 0x81, 0x00, 0x10, 0x01, 0x52, 0x02, 0x08, 0x01];
    let mut overlong_frame = (overlong_body.len() as u32).to_be_bytes().to_vec();
    overlong_frame.extend_from_slice(&overlong_body);
    assert!(
        matches!(
            decode_frame(&overlong_frame),
            Err(FrameError::Decode(_) | FrameError::VersionMismatch { .. })
        ),
        "non-minimal overlong abi_version varint must be rejected"
    );

    // 2. CodeInfo must reject empty, oversized (>64), or control-byte abi_tag.
    assert!(CodeInfo::try_from(pb::CodeInfo {
        code_hash: vec![0x11; 32],
        abi_tag: String::new(),
    })
    .is_err());
    assert!(CodeInfo::try_from(pb::CodeInfo {
        code_hash: vec![0x11; 32],
        abi_tag: "a".repeat(65),
    })
    .is_err());
    assert!(CodeInfo::try_from(pb::CodeInfo {
        code_hash: vec![0x11; 32],
        abi_tag: "evm/\0bad".into(),
    })
    .is_err());
    assert!(CodeInfo::try_from(pb::CodeInfo {
        code_hash: vec![0x11; 32],
        abi_tag: "evm/1".into(),
    })
    .is_ok());

    // 3. EeRefusal must reject oversized message (>1024 bytes).
    assert!(EeRefusal::try_from(pb::Refusal {
        code: pb::RefusalCode::Denied as i32,
        message: "x".repeat(1025),
    })
    .is_err());
}
