use arca_plugin_host::{
    discovery::{Manifest, Protocol, Verified, list},
    rpc::{Policy, Reply, Session},
    sha,
};
use serde_json::{Value, json};
use std::{
    fs, io,
    os::unix::fs::{DirBuilderExt, PermissionsExt, symlink},
    path::{Path, PathBuf},
    sync::atomic::{AtomicUsize, Ordering},
    time::Duration,
};

enum Example {}
impl Protocol for Example {
    const IMAGE_NAME: &'static str = "test-plugin";
    fn accepts(manifest: &Manifest) -> bool {
        manifest.protocol == "example/v1" && manifest.capabilities == ["read"]
    }
}

struct Install(PathBuf);
impl Drop for Install {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn mode(path: &Path, bits: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(bits)).unwrap();
}

impl Install {
    fn new(body: &str) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "plugin-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
        let script = format!("#!/bin/sh\nread -r request\n{body}\n");
        fs::write(path.join("run"), &script).unwrap();
        mode(&path.join("run"), 0o700);
        let manifest = json!({"name":"sample","protocol":"example/v1","executable":"run",
            "sha256":sha(script.as_bytes()),"capabilities":["read"]});
        fs::write(path.join("sample.json"), manifest.to_string()).unwrap();
        mode(&path.join("sample.json"), 0o600);
        Self(path)
    }

    fn load(&self) -> io::Result<Verified<Example>> {
        Verified::load(&self.0, "sample")
    }

    fn start(&self, frame: usize) -> Session {
        Session::start(&self.load().unwrap(), &self.0, frame, policy()).unwrap()
    }
}

fn policy() -> Policy {
    Policy::Strict {
        methods: vec!["read".into()],
    }
}

#[test]
fn directory_and_both_files_must_be_trusted_regular_entries() {
    let install = Install::new("exit 0");
    let dir = &install.0;
    for path in [dir.clone(), dir.join("run"), dir.join("sample.json")] {
        for bits in [0o720, 0o702] {
            mode(&path, bits);
            assert!(install.load().is_err());
        }
        mode(&path, 0o700);
    }
    mode(&dir.join("run"), 0o600);
    assert_eq!(
        install.load().err().unwrap().to_string(),
        "plugin is not executable"
    );
    mode(&dir.join("run"), 0o700);
    assert!(install.load().is_ok());
    symlink(dir, dir.join("alias")).unwrap();
    assert!(Verified::<Example>::load(&dir.join("alias"), "sample").is_err());
    for entry in ["run", "sample.json"] {
        let path = dir.join(entry);
        let real = dir.join("real");
        fs::rename(&path, &real).unwrap();
        symlink(&real, &path).unwrap();
        assert!(install.load().is_err());
        fs::remove_file(&path).unwrap();
        fs::create_dir(&path).unwrap();
        assert_eq!(
            install.load().err().unwrap().to_string(),
            "unsafe plugin file"
        );
        fs::remove_dir(&path).unwrap();
        fs::rename(real, path).unwrap();
    }
}

#[test]
fn duplicate_names_traversal_and_size_limits() {
    let install = Install::new("exit 0");
    let dir = &install.0;
    let json = dir.join("sample.json");
    let toml = dir.join("sample.toml");
    fs::copy(&json, &toml).unwrap();
    assert_eq!(
        install.load().err().unwrap().to_string(),
        "duplicate plugin manifest"
    );
    assert_eq!(
        list::<Example>(dir).unwrap(),
        json!([{"name":"sample","verified":false}])
    );
    fs::remove_file(toml).unwrap();
    let original = fs::read_to_string(&json).unwrap();
    fs::write(&json, original.replace("\"run\"", "\"../run\"")).unwrap();
    assert_eq!(
        install.load().err().unwrap().to_string(),
        "expected a plugin directory entry"
    );
    let mut padded = original.as_bytes().to_vec();
    padded.resize(65536, b' ');
    fs::write(&json, &padded).unwrap();
    assert!(install.load().is_ok());
    padded.push(b' ');
    fs::write(&json, padded).unwrap();
    assert_eq!(
        install.load().err().unwrap().to_string(),
        "manifest too large"
    );
    fs::write(json, original).unwrap();
    fs::File::create(dir.join("run"))
        .unwrap()
        .set_len((256 << 20) + 1)
        .unwrap();
    assert_eq!(
        install.load().err().unwrap().to_string(),
        "plugin too large"
    );
}

const TIME: Duration = Duration::from_secs(5);

#[tokio::test]
async fn only_the_sealed_image_executes_even_after_replacement() {
    let install = Install::new(
        r#"
        test "$LC_ALL" = C && test -z "$HOME" && test -z "$CARGO_TARGET_DIR" || exit 1
        echo '{"id":1,"jsonrpc":"2.0","result":true}'
    "#,
    );
    let verified = install.load().unwrap();
    let path = install.0.join("run");
    fs::write(&path, "#!/bin/sh\nexit 1\n").unwrap();
    fs::rename(&path, install.0.join("old")).unwrap();
    fs::write(&path, "#!/bin/sh\nexit 2\n").unwrap();
    mode(&path, 0o700);
    assert_eq!(
        install.load().err().unwrap().to_string(),
        "plugin SHA-256 mismatch"
    );
    let mut client = Session::start(&verified, &install.0, 128, policy()).unwrap();
    assert!(matches!(
        client
            .call::<bool>("read", Value::Null, TIME)
            .await
            .unwrap(),
        Reply::Result(true)
    ));
}

#[tokio::test]
async fn faults_close_the_session_and_never_echo_diagnostics() {
    for frame in [
        r#"{"id":2,"jsonrpc":"2.0","result":1}\n"#,
        r#"{"id":1,"jsonrpc":"1.0","result":1}\n"#,
        r#"{"id":1,"jsonrpc":"2.0","result":1,"error":null}\n"#,
        r#"{"id":1,"jsonrpc":"2.0","result":1}"#,
        r#"{"id":2,"id":1,"jsonrpc":"2.0","result":1}\n"#,
        r#"{"id":1,"jsonrpc":"2.0","result":[{"x":0,"x":1}]}\n"#,
        r#"{"id":1,"jsonrpc":"2.0","result":1}\nextra\n"#,
        r#"{"id":1,"jsonrpc":"2.0","error":{"code":"bad","message":"private"}}\n"#,
        r#"{"id":1,"jsonrpc":"2.0","result":"\377"}\n"#,
        r#"garbage\n"#,
    ] {
        let install = Install::new(&format!("echo private >&2\nprintf '{frame}'"));
        let mut client = install.start(128);
        let err = client
            .call::<Value>("read", Value::Null, TIME)
            .await
            .err()
            .expect(frame);
        assert_eq!(err.kind(), io::ErrorKind::InvalidData, "{frame}");
        assert!(!err.to_string().contains("private"));
        assert_eq!(
            client
                .call::<Value>("read", Value::Null, TIME)
                .await
                .err()
                .unwrap()
                .to_string(),
            "plugin session closed"
        );
    }
}

#[tokio::test]
async fn frame_budget_includes_lf_and_policy_precedes_dispatch() {
    let request = r#"{"id":1,"jsonrpc":"2.0","method":"read","params":null}"#;
    let reply = format!(
        "{:width$}",
        r#"{"id":1,"jsonrpc":"2.0","result":1}"#,
        width = request.len()
    );
    let install = Install::new(&format!("printf '{reply}\\n'"));
    let mut exact = install.start(request.len() + 1);
    assert!(
        exact
            .call::<Value>("write", Value::Null, TIME)
            .await
            .is_err()
    );
    assert!(matches!(
        exact.call::<u64>("read", Value::Null, TIME).await.unwrap(),
        Reply::Result(1)
    ));
    let mut short = install.start(request.len());
    assert_eq!(
        short
            .call::<Value>("read", Value::Null, TIME)
            .await
            .err()
            .unwrap()
            .to_string(),
        "request exceeds frame limit"
    );
    let long = Install::new(&format!("printf '{reply} \\n'"));
    assert_eq!(
        long.start(request.len() + 1)
            .call::<Value>("read", Value::Null, TIME)
            .await
            .err()
            .unwrap()
            .to_string(),
        "incomplete or oversized plugin frame"
    );
}

#[tokio::test]
async fn remote_error_preserves_code_and_data_only() {
    let install = Install::new(
        r#"echo '{"id":1,"jsonrpc":"2.0","error":{"code":-32000,"message":"private","data":{"retry":3}}}'"#,
    );
    let mut client = install.start(256);
    let Reply::Error { code, data } = client
        .call::<Value>("read", Value::Null, TIME)
        .await
        .unwrap()
    else {
        panic!("expected refusal")
    };
    assert_eq!(code, -32000);
    assert_eq!(data, Some(json!({"retry":3})));
}

#[tokio::test]
async fn progress_restarts_the_limit_on_silence() {
    const SILENCE: Duration = Duration::from_millis(600);
    let beat = r#"echo '{"jsonrpc":"2.0","method":"progress"}'"#;
    let answer = r#"echo '{"id":1,"jsonrpc":"2.0","result":1}'"#;
    let install = Install::new(&format!(
        "for i in 1 2 3 4 5 6; do sleep 0.2; {beat}; done; {answer}; read -r next; {beat}; sleep 30"
    ));
    let open = || {
        Session::start(
            &install.load().unwrap(),
            &install.0,
            128,
            Policy::Compatible,
        )
        .unwrap()
    };
    let mut client = open();
    let started = std::time::Instant::now();
    let reply = client
        .call_with_progress::<u64>("read", Value::Null, SILENCE)
        .await
        .unwrap();
    assert!(matches!(reply, Reply::Result(1)));
    assert!(started.elapsed() > SILENCE * 2);
    let err = client
        .call_with_progress::<u64>("read", Value::Null, SILENCE)
        .await
        .err()
        .unwrap();
    assert_eq!(err.kind(), io::ErrorKind::TimedOut);
    let err = client.call::<u64>("read", Value::Null, TIME).await.err();
    assert_eq!(err.unwrap().to_string(), "plugin session closed");
    // Every other call keeps its fixed limit, and a strict session has no such messages.
    assert!(open().call::<u64>("read", Value::Null, TIME).await.is_err());
    assert!(
        install
            .start(128)
            .call_with_progress::<u64>("read", Value::Null, SILENCE)
            .await
            .is_err()
    );
}

#[tokio::test]
async fn timeout_and_drop_stop_the_entire_process_group() {
    for timeout in [false, true] {
        let install = Install::new(
            r#"
            sleep 30 &
            printf '{"id":1,"jsonrpc":"2.0","result":%s}\n' "$!"
            wait
        "#,
        );
        let mut client = install.start(128);
        let Reply::Result(pid) = client.call::<u32>("read", Value::Null, TIME).await.unwrap()
        else {
            panic!("expected pid")
        };
        let status = format!("/proc/{pid}/stat");
        assert!(Path::new(&status).exists());
        if timeout {
            let err = client
                .call::<Value>("read", Value::Null, Duration::from_millis(30))
                .await
                .err()
                .unwrap();
            assert_eq!(err.to_string(), "plugin timed out");
        } else {
            drop(client);
        }
        tokio::time::timeout(TIME, async {
            while let Ok(stat) = fs::read_to_string(&status) {
                if stat.split_whitespace().nth(2) == Some("Z") {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("descendant still running");
    }
}
