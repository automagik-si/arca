use arca_import::{Chunk, ImportPlan, Inventory, hash_reader, sha, staging};
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use std::{
    fs::{self, File},
    io::{BufRead, BufReader, Read, Seek, SeekFrom, Write},
    path::PathBuf,
    process::{Child, ChildStdin, ChildStdout, Command, Stdio},
};
struct Guest(PathBuf);
impl Drop for Guest {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
struct Plugin {
    proc: Child,
    input: ChildStdin,
    out: BufReader<ChildStdout>,
    id: u32,
}
impl Plugin {
    fn start(guest: &Guest) -> Self {
        let mut proc = Command::new(env!("CARGO_BIN_EXE_arca-import-kvm-block"))
            .current_dir(&guest.0)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        Self {
            input: proc.stdin.take().unwrap(),
            out: BufReader::new(proc.stdout.take().unwrap()),
            proc,
            id: 0,
        }
    }
    fn rpc<T: DeserializeOwned>(&mut self, method: &str, params: Value) -> T {
        self.id += 1;
        writeln!(
            self.input,
            "{}",
            json!({"jsonrpc":"2.0","method":method,"id":self.id,"params":params})
        )
        .unwrap();
        let mut line = String::new();
        self.out.read_line(&mut line).unwrap();
        let response: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(response["id"], self.id);
        assert!(response.get("error").is_none(), "{method}");
        serde_json::from_value(response["result"].clone()).unwrap()
    }
}
impl Drop for Plugin {
    fn drop(&mut self) {
        let _ = self.proc.kill();
        let _ = self.proc.wait();
    }
}
#[test]
fn raw_plugin_accepts_a_checkpoint_in_a_new_session_and_cleans_only_its_snapshot() {
    let guest = Guest(std::env::temp_dir().join(format!("arca-block-rpc-{}", std::process::id())));
    staging::private_dir(&guest.0).unwrap();
    let path = guest.0.join("disk.raw");
    File::create(&path).unwrap().set_len(8 << 20).unwrap();
    let tree = guest.0.join("tree");
    fs::create_dir_all(tree.join("etc")).unwrap();
    fs::create_dir_all(tree.join("usr/lib")).unwrap();
    fs::write(tree.join("etc/fstab"), "/dev/vda / ext4 defaults 0 1\n").unwrap();
    fs::write(tree.join("usr/lib/os-release"), "PRETTY_NAME=Debian\n").unwrap();
    assert!(
        Command::new("mkfs.ext4")
            .args(["-q", "-d"])
            .arg(&tree)
            .arg(&path)
            .status()
            .unwrap()
            .success()
    );
    let descriptor = guest.0.join("source.json");
    fs::write(
        &descriptor,
        json!({"name":"linux","vcpu":2,"mem_mib":1024,"source":{"kind":"raw","path":path}})
            .to_string(),
    )
    .unwrap();
    let open = || {
        let mut p = Plugin::start(&guest);
        let i: Inventory = p.rpc("inspect", json!({"sourceRef":descriptor}));
        assert_eq!(i.mounts, ["/"]);
        assert_eq!(i.os, "Debian");
        let plan: ImportPlan = p.rpc("plan", json!({"inventory":i,"options":{"rehearsal":true}}));
        (p, plan.digest().unwrap())
    };
    let (mut p, digest) = open();
    let first: Chunk = p.rpc(
        "extract",
        json!({"planDigest":digest,"artifactId":"root-disk","cursor":0}),
    );
    assert_eq!(first.next_cursor, arca_import::CHUNK as u64);
    assert!(first.final_sha256.is_none());
    drop(p);
    let (mut p, again) = open();
    assert_eq!(again, digest);
    let end: Chunk = p.rpc(
        "extract",
        json!({"planDigest":digest,"artifactId":"root-disk","cursor":(8<<20)-4096}),
    );
    let expected = hash_reader(File::open(&path).unwrap()).unwrap();
    let mut file = File::open(&path).unwrap();
    file.seek(SeekFrom::End(-4096)).unwrap();
    let mut tail = vec![];
    file.read_to_end(&mut tail).unwrap();
    assert_eq!(end.sha256, sha(&tail));
    assert_eq!(end.final_sha256.as_deref(), Some(expected.as_str()));
    let receipt = json!({"receipt":{"plan_digest":digest,"artifact_id":"root-disk","bytes":8<<20,"sha256":expected}});
    assert!(
        p.rpc::<Value>("verify", receipt.clone())["ok"]
            .as_bool()
            .unwrap()
    );
    assert!(p.rpc::<Value>("rollback", receipt)["ok"].as_bool().unwrap());
    assert!(!guest.0.join("snapshot").exists());
    assert!(path.is_file());
}
