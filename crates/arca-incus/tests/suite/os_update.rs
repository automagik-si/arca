//! Tests for [`arca_incus::UnixOsUpdate`] against [`arca_incus::FakeIncus`]'s `/os/1.0/...` endpoints.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

const FIXTURE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/state.json");

fn fixture() -> FakeState {
    FakeState::load(Path::new(FIXTURE)).expect("load fixture")
}

use arca_incus::os_update::{
    IncusOsUpdate, NextBootVersion, SYSTEM_REBOOT_PATH, UPDATE_CHECK_PATH, UPDATE_RETRY_PATH,
    UnixOsUpdate,
};
use arca_incus::{FakeIncus, FakeState, IncusError, OsUpdateCall};
use serde_json::json;

struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .subsec_nanos();
        let dir = std::env::temp_dir().join(format!(
            "arca-incus-osupdate-{}-{nanos}-{tag}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("create scratch dir");
        Self(dir)
    }

    fn dir(&self) -> &Path {
        &self.0
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn non_arca_os_host_answers_404_on_all_os_update_endpoints() {
    let scratch = Scratch::new("404");
    let fake = FakeIncus::start(scratch.dir(), fixture()).expect("fake");
    let client = UnixOsUpdate::new(fake.socket().to_path_buf());

    for err in [
        client.get_update().unwrap_err(),
        client.get_os().unwrap_err(),
        client.check_os_only().unwrap_err(),
        client.retry_version("202611050000").unwrap_err(),
        client.reboot(NextBootVersion::Newest).unwrap_err(),
    ] {
        assert!(
            matches!(err, IncusError::Status { code: 404, .. }),
            "expected 404, got {err:?}"
        );
    }
    assert!(fake.os_update_calls().is_empty());
}

#[test]
fn live_reads_and_check_retry_reboot_posts_round_trip_against_fake() {
    let scratch = Scratch::new("ok");
    let fake = FakeIncus::start(scratch.dir(), fixture()).expect("fake");
    fake.set_os_document(json!({
        "environment": { "os_name": "Arca OS", "os_version": "202611010000" }
    }));
    fake.set_os_update(json!({
        "config": { "channel": "stable", "check_frequency": "6h" },
        "state": {
            "status": "OS update check completed",
            "needs_reboot": false,
            "health": {
                "current_version": "202611010000",
                "previous_version": "202610150000",
                "failed_versions": {
                    "202611050000": "health check failed"
                }
            }
        }
    }));
    fake.set_os_update_after_check(json!({
        "config": { "channel": "stable", "check_frequency": "6h" },
        "state": {
            "status": "Arca OS has been updated to version 202611080000",
            "needs_reboot": true,
            "health": {
                "current_version": "202611010000",
                "previous_version": "202610150000",
                "pending_version": "202611080000",
                "failed_versions": {
                    "202611050000": "health check failed"
                }
            }
        }
    }));

    let client = UnixOsUpdate::new(fake.socket().to_path_buf());
    assert_eq!(
        client.get_os().expect("os")["environment"]["os_version"],
        json!("202611010000")
    );
    assert_eq!(
        client.get_update().expect("update")["state"]["needs_reboot"],
        json!(false)
    );

    client.check_os_only().expect(":check");
    let after_check = client.get_update().expect("after check");
    assert_eq!(after_check["state"]["needs_reboot"], json!(true));
    assert_eq!(
        after_check["state"]["health"]["pending_version"],
        json!("202611080000")
    );

    client.retry_version("202611050000").expect(":retry");
    let after_retry = client.get_update().expect("after retry");
    assert!(
        after_retry["state"]["health"]["failed_versions"]
            .as_object()
            .expect("failed_versions object")
            .is_empty()
    );

    client
        .reboot(NextBootVersion::Newest)
        .expect("reboot newest");
    client
        .reboot(NextBootVersion::Oldest)
        .expect("reboot oldest");
    client
        .reboot(NextBootVersion::Current)
        .expect("reboot current");

    assert_eq!(
        fake.os_update_calls(),
        vec![
            OsUpdateCall {
                endpoint: UPDATE_CHECK_PATH.to_string(),
                body: json!({ "os_only": true }),
            },
            OsUpdateCall {
                endpoint: UPDATE_RETRY_PATH.to_string(),
                body: json!({ "version": "202611050000" }),
            },
            OsUpdateCall {
                endpoint: SYSTEM_REBOOT_PATH.to_string(),
                body: json!({ "next_boot_version": "newest" }),
            },
            OsUpdateCall {
                endpoint: SYSTEM_REBOOT_PATH.to_string(),
                body: json!({ "next_boot_version": "oldest" }),
            },
            OsUpdateCall {
                endpoint: SYSTEM_REBOOT_PATH.to_string(),
                body: json!({ "next_boot_version": "current" }),
            },
        ]
    );
}

#[test]
fn post_errors_propagate_and_invalid_retry_version_is_refused_locally() {
    let scratch = Scratch::new("err");
    let fake = FakeIncus::start(scratch.dir(), fixture()).expect("fake");
    fake.set_os_update(json!({
        "config": {},
        "state": { "status": "OS update check completed", "health": { "current_version": "202611010000" } }
    }));
    fake.fail_os_update_check(500, "updater busy");
    fake.fail_os_update_retry(400, "unknown failed version");
    fake.fail_os_system_reboot(500, "cannot set boot entry");

    let client = UnixOsUpdate::new(fake.socket().to_path_buf());
    assert!(matches!(
        client.retry_version(""),
        Err(IncusError::Refused(_))
    ));
    assert!(matches!(
        client.retry_version("bad\nver"),
        Err(IncusError::Refused(_))
    ));
    assert!(fake.os_update_calls().is_empty());

    assert_eq!(
        client.check_os_only().unwrap_err(),
        IncusError::Status {
            code: 500,
            message: "updater busy".to_string(),
        }
    );
    assert_eq!(
        client.retry_version("202611050000").unwrap_err(),
        IncusError::Status {
            code: 400,
            message: "unknown failed version".to_string(),
        }
    );
    assert_eq!(
        client.reboot(NextBootVersion::Oldest).unwrap_err(),
        IncusError::Status {
            code: 500,
            message: "cannot set boot entry".to_string(),
        }
    );
}

#[test]
fn post_with_empty_or_non_sync_200_envelope_fails_closed() {
    use std::io::{Read, Write};
    use std::os::unix::net::UnixListener;
    use std::thread;

    for raw_body in [
        "{}",
        r#"{"type":"sync"}"#,
        r#"{"type":"sync","status_code":202,"metadata":{}}"#,
        r#"{"type":"async","status_code":100,"metadata":{}}"#,
    ] {
        let scratch = Scratch::new("bad-env");
        let sock = scratch.dir().join("raw.sock");
        let listener = UnixListener::bind(&sock).expect("bind raw socket");
        let body = raw_body.to_string();
        let server = thread::spawn(move || {
            for _ in 0..3 {
                let (mut stream, _) = listener.accept().expect("accept");
                let mut buf = [0u8; 4096];
                let _ = stream.read(&mut buf);
                let reply = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(reply.as_bytes());
            }
        });
        let client = UnixOsUpdate::new(sock);
        assert!(
            matches!(client.check_os_only(), Err(IncusError::Decode(_))),
            "{raw_body}: :check must fail closed"
        );
        assert!(
            matches!(
                client.retry_version("202611050000"),
                Err(IncusError::Decode(_))
            ),
            "{raw_body}: :retry must fail closed"
        );
        assert!(
            matches!(
                client.reboot(NextBootVersion::Newest),
                Err(IncusError::Decode(_))
            ),
            "{raw_body}: :reboot must fail closed"
        );
        server.join().expect("server thread");
    }
}
