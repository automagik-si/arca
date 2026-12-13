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

const RECEIPT: &str = r#"{"plan_digest":"plan","artifact_id":"disk","bytes":3,"sha256":"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"}"#;

struct Scratch(PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn independent_plugin_reads_exact_frames_and_returns_a_verified_receipt() {
    assert_eq!(PROTOCOL, "arca.import/v1");
    assert_eq!(
        METHODS,
        ["inspect", "plan", "extract", "verify", "rollback"]
    );
    assert_eq!(FRAME, 2_097_152);
    let path = std::env::temp_dir().join(format!("import-v1-{}", std::process::id()));
    fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
    let _scratch = Scratch(path.clone());
    let script = include_bytes!("v1.py");
    let binary = path.join("fixture");
    fs::write(&binary, script).unwrap();
    fs::set_permissions(&binary, fs::Permissions::from_mode(0o700)).unwrap();
    let hash = sha(script);
    let json = r#"{"name":"sample","protocol":"arca.import/v1","executable":"fixture","sha256":"HASH","capabilities":["inspect","plan","extract","verify","rollback"]}"#;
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
    for (ext, template) in [("json", json), ("toml", toml)] {
        let manifest = path.join(format!("sample.{ext}"));
        fs::write(&manifest, template.replace("HASH", &hash.to_uppercase())).unwrap();
        fs::set_permissions(&manifest, fs::Permissions::from_mode(0o600)).unwrap();
        let plugin = Verified::load(&path, "sample").unwrap();
        assert_eq!(
            serde_json::to_string(&plugin.manifest).unwrap(),
            json.replace("HASH", &hash)
        );
        assert_eq!(
            discovery::list(&path).unwrap(),
            json!([{"name":"sample","verified":true,"sha256":hash}])
        );
        runtime.block_on(async {
            let mut session = Session::start(&plugin, &path).unwrap();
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
            Verified::load(&path, "sample").err().unwrap().to_string(),
            "invalid plugin manifest fields"
        );
        fs::remove_file(manifest).unwrap();
    }
}
