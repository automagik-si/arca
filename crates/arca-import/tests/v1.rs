//! Fixed arca.import/v1 vectors shared by both manifest formats.
use arca_import::{
    Artifact, Evidence, FRAME, Kind, METHODS, PROTOCOL,
    discovery::{self, Verified},
    rpc::Session,
    sha, staging,
};
use serde_json::json;
use std::{
    fs,
    os::unix::fs::{DirBuilderExt, PermissionsExt},
    path::PathBuf,
};

const MANIFEST: &str = r#"{"name":"sample","protocol":"arca.import/v1","executable":"fixture","sha256":"HASH","capabilities":["inspect","plan","extract","verify","rollback"]}"#;
const RECEIPT: &str = r#"{"plan_digest":"plan","artifact_id":"disk","bytes":3,"sha256":"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"}"#;

struct Scratch(PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn install(name: &str, script: &[u8]) -> Scratch {
    let path = std::env::temp_dir().join(format!("import-v1-{name}-{}", std::process::id()));
    fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
    let binary = path.join("fixture");
    fs::write(&binary, script).unwrap();
    fs::set_permissions(&binary, fs::Permissions::from_mode(0o700)).unwrap();
    Scratch(path)
}

#[test]
fn independent_plugin_reads_exact_frames_and_returns_a_verified_receipt() {
    assert_eq!(PROTOCOL, "arca.import/v1");
    assert_eq!(
        METHODS,
        ["inspect", "plan", "extract", "verify", "rollback"]
    );
    assert_eq!(FRAME, 2_097_152);
    let script = include_bytes!("v1.py");
    let scratch = install("golden", script);
    let path = &scratch.0;
    let hash = sha(script);
    let toml = r#"name = "sample"
protocol = "arca.import/v1"
executable = "fixture"
sha256 = "HASH"
capabilities = ["inspect", "plan", "extract", "verify", "rollback"]
"#;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    for (ext, template) in [("json", MANIFEST), ("toml", toml)] {
        let manifest = path.join(format!("sample.{ext}"));
        fs::write(&manifest, template.replace("HASH", &hash.to_uppercase())).unwrap();
        fs::set_permissions(&manifest, fs::Permissions::from_mode(0o600)).unwrap();
        let plugin = Verified::load(path, "sample").unwrap();
        assert_eq!(
            serde_json::to_string(&plugin.manifest).unwrap(),
            MANIFEST.replace("HASH", &hash)
        );
        assert_eq!(
            discovery::list(path).unwrap(),
            json!([{"name":"sample","verified":true,"sha256":hash}])
        );
        runtime.block_on(async {
            let mut session = Session::start(&plugin, path).unwrap();
            let disk = Artifact {
                id: "disk".into(),
                kind: Kind::Ext4,
                expected_bytes: 3,
                expected_sha256: None,
            };
            let receipt = staging::extract(&mut session, &disk, "plan", &path.join("out"), false)
                .await
                .unwrap();
            assert_eq!(serde_json::to_string(&receipt).unwrap(), RECEIPT);
            let evidence: Evidence = session
                .call("verify", json!({"receipt":receipt}))
                .await
                .unwrap();
            assert!(evidence.ok);
        });
        fs::write(
            &manifest,
            template.replace("HASH", &hash).replace("rollback", "other"),
        )
        .unwrap();
        assert_eq!(
            Verified::load(path, "sample").err().unwrap().to_string(),
            "invalid plugin manifest fields"
        );
        fs::remove_file(manifest).unwrap();
    }
}

#[test]
fn a_silent_copy_ends_in_plain_words() {
    let script = b"#!/bin/sh\nread -r request\nsleep 30\n";
    let scratch = install("silent", script);
    let manifest = scratch.0.join("sample.json");
    fs::write(&manifest, MANIFEST.replace("HASH", &sha(script))).unwrap();
    fs::set_permissions(&manifest, fs::Permissions::from_mode(0o600)).unwrap();
    let plugin = Verified::load(&scratch.0, "sample").unwrap();
    let text = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            let mut session = Session::start(&plugin, &scratch.0).unwrap();
            session.allow_silence(std::time::Duration::from_millis(100));
            session
                .call::<serde_json::Value>("extract", json!({}))
                .await
                .unwrap_err()
                .to_string()
        });
    assert!(
        text.contains("no progress") && text.contains("--max-silence"),
        "{text}"
    );
}

#[test]
fn refusal_is_redacted_and_rollback_can_still_run() {
    let script = br#"#!/bin/sh
read -r request
echo '{"id":1,"jsonrpc":"2.0","error":{"code":-32000,"message":"private"}}'
read -r request
echo '{"id":2,"jsonrpc":"2.0","result":{"ok":true}}'
read -r request
echo '{"id":3,"jsonrpc":"2.0","error":{"code":-32000,"message":"private","data":{"other":"private"}}}'
read -r request
echo '{"id":4,"jsonrpc":"2.0","error":{"code":-32000,"message":"private","data":{"uncopied_mounts":["/srv/my data (ext4)","/a\u001b[2J (xfs)","3","4","5","6","7","8","9"]}}}'
read -r request
echo '{"id":5,"jsonrpc":"2.0","error":{"code":-32000,"message":"private","data":{"earlier_copy":true}}}'
"#;
    let scratch = install("refusal", script);
    let manifest = scratch.0.join("sample.json");
    fs::write(&manifest, MANIFEST.replace("HASH", &sha(script))).unwrap();
    fs::set_permissions(&manifest, fs::Permissions::from_mode(0o600)).unwrap();
    let plugin = Verified::load(&scratch.0, "sample").unwrap();
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            let mut session = Session::start(&plugin, &scratch.0).unwrap();
            let err = session
                .call::<serde_json::Value>("extract", json!({}))
                .await
                .unwrap_err();
            assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
            assert_eq!(
                err.to_string(),
                "plugin refused request or returned an invalid response"
            );
            let evidence: Evidence = session.call("rollback", json!({})).await.unwrap();
            assert!(evidence.ok);
            let mut refused = async || {
                session
                    .call::<serde_json::Value>("inspect", json!({}))
                    .await
                    .unwrap_err()
                    .to_string()
            };
            assert_eq!(
                refused().await,
                "plugin refused request or returned an invalid response"
            );
            assert_eq!(
                refused().await,
                "the source has filesystems that the import does not copy: /srv/my data (ext4), /a\\u{1b}[2J (xfs), 3, 4, 5, 6, 7, 8 and 1 more"
            );
            let text = refused().await;
            assert!(
                text.contains("earlier copy") && text.contains("5 minutes"),
                "{text}"
            );
        });
}
