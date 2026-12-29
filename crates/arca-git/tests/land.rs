//! What the Lander promises, on real repositories with the real git and the real sandbox.

use arca_git::config::Policy;
use arca_git::git::Git;
use arca_git::land::{LEDGER, Lander, Update};
use arca_git::wire::{ConflictKind, Metadata, Outcome, SCHEMA, parse_request};
use arca_git::{Error, Result};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

fn sha(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

struct World {
    dir: PathBuf,
    lander: Lander,
}

impl Drop for World {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

/// The policy most tests use: `a` must not hold `bad`, and `a` and `b` must not both be `new`.
const POLICY: &str = r#"{"checks":[
  {"name":"words","run":"date +%N; ! grep -q bad a"},
  {"name":"together","run":"test \"$(cat a b | grep -c new)\" -lt 2"}],
  "keep":["out"],"protected":["rules/","one"]}"#;

/// `None` where the sandbox cannot run. With ARCA_REQUIRE_BWRAP=1 that is a failure.
fn world(name: &str, policy: &str) -> Option<World> {
    let works = Command::new("bwrap")
        .args(["--unshare-all", "--ro-bind", "/", "/", "true"])
        .status()
        .is_ok_and(|s| s.success());
    if !works {
        assert!(
            std::env::var_os("ARCA_REQUIRE_BWRAP").is_none(),
            "bwrap does not work here"
        );
        println!("SKIP: bwrap does not work here");
        return None;
    }
    let dir = std::env::temp_dir().join(format!("arca-git-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let world = World {
        lander: Lander::new(dir.join("root")),
        dir,
    };
    let git = Git::init(&world.dir.join("agent"), &["--initial-branch=dev"]).unwrap();
    for (key, value) in [("user.name", "Ada"), ("user.email", "ada@example.org")] {
        git.run(&["config", key, value]).unwrap();
    }
    world.commit(
        &[("a", "one\n"), ("b", "one\n"), (".arca/land.json", policy)],
        "Start",
    );
    world
        .lander
        .init("app", world.dir.join("agent").to_str().unwrap(), "dev")
        .unwrap();
    git.run(&[
        "remote",
        "add",
        "arca",
        world.lander.repo_dir("app").to_str().unwrap(),
    ])
    .unwrap();
    Some(world)
}

impl World {
    fn agent(&self) -> Git {
        Git::new(self.dir.join("agent"))
    }

    fn main(&self) -> Git {
        Git::new(self.lander.repo_dir("app"))
    }

    fn tip(&self) -> String {
        self.main().line(&["rev-parse", "refs/heads/dev"]).unwrap()
    }

    fn show(&self, path: &str) -> String {
        self.main().line(&["show", &format!("dev:{path}")]).unwrap()
    }

    fn commit(&self, files: &[(&str, &str)], message: &str) {
        for (path, text) in files {
            let path = self.dir.join("agent").join(path);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, text).unwrap();
        }
        self.agent().run(&["add", "-A"]).unwrap();
        self.agent().run(&["commit", "-q", "-m", message]).unwrap();
    }

    /// Starts again from the landed branch.
    fn fresh(&self) {
        self.agent().run(&["fetch", "-q", "arca"]).unwrap();
        self.agent()
            .run(&["reset", "-q", "--hard", "arca/dev"])
            .unwrap();
    }

    fn bundle(&self, id: &str, base: &str) -> (Metadata, Vec<u8>) {
        let git = self.agent();
        let head = git.line(&["rev-parse", "HEAD"]).unwrap();
        let base = git.line(&["merge-base", base, &head]).unwrap();
        let name = format!("refs/alex/land/{id}");
        git.run(&["update-ref", &name, &head]).unwrap();
        let file = self.dir.join("change.bundle");
        git.run(&[
            "bundle",
            "create",
            "-q",
            file.to_str().unwrap(),
            &name,
            &format!("^{base}"),
        ])
        .unwrap();
        let bundle = fs::read(file).unwrap();
        let patch = git
            .run(&[
                "diff-tree",
                "-r",
                "-p",
                "--full-index",
                "--no-ext-diff",
                "--no-textconv",
                "--no-renames",
                "--no-color",
                "--unified=3",
                "--diff-algorithm=myers",
                "--src-prefix=a/",
                "--dst-prefix=b/",
                &base,
                &head,
            ])
            .unwrap();
        let meta = Metadata {
            schema: SCHEMA.into(),
            repo: "app".into(),
            target_branch: "dev".into(),
            change_id: id.into(),
            base_commit: base,
            head_tree: git.line(&["rev-parse", "HEAD^{tree}"]).unwrap(),
            head_commit: head,
            patch_sha256: sha(&patch),
            bundle_sha256: sha(&bundle),
            bundle_bytes: bundle.len() as u64,
        };
        (meta, bundle)
    }

    fn land(&self, id: &str) -> Result<Outcome> {
        self.agent().run(&["fetch", "-q", "arca"]).unwrap();
        let (meta, bundle) = self.bundle(id, "arca/dev");
        self.lander.land(&meta, &bundle)
    }
}

#[track_caller]
fn landed(outcome: Result<Outcome>) -> (String, String) {
    match outcome {
        Ok(Outcome::Landed {
            commit_sha,
            receipt_sha256,
            ledger_ref,
        }) => {
            assert_eq!(ledger_ref, LEDGER);
            (commit_sha, receipt_sha256)
        }
        other => panic!("did not land: {other:?}"),
    }
}

#[track_caller]
fn failed(outcome: Result<Outcome>) -> Vec<(String, bool)> {
    match outcome {
        Ok(Outcome::GateFailed { checks, .. }) => {
            checks.into_iter().map(|c| (c.name, c.passed)).collect()
        }
        other => panic!("the gate did not fail: {other:?}"),
    }
}

#[track_caller]
fn refused(outcome: Result<Outcome>) -> (u16, String) {
    match outcome {
        Err(Error::Refused(code, why)) => (code, why),
        other => panic!("not refused: {other:?}"),
    }
}

#[test]
fn a_change_lands_as_one_commit_with_a_receipt() {
    let Some(w) = world("lands", POLICY) else {
        return;
    };
    let start = w.tip();
    w.commit(&[("a", "two\n")], "Change a\n\nBecause.");
    let (commit, receipt) = landed(w.land("c1"));
    assert_eq!(w.tip(), commit);
    assert_eq!(w.show("a"), "two");
    let facts = w
        .main()
        .line(&["log", "-1", "--format=%P|%an|%ae|%cn|%B", "dev"])
        .unwrap();
    assert_eq!(
        facts,
        format!(
            "{start}|Ada|ada@example.org|Arca Lander|Change a\n\nBecause.\n\nAlex-Receipt-Sha256: {receipt}"
        )
    );

    // Two commits land as one, which lists both.
    w.fresh();
    w.commit(&[("c", "1\n")], "Add c");
    w.commit(&[("c", "2\n")], "Finish c");
    let (second, _) = landed(w.land("c2"));
    let body = w
        .main()
        .line(&["log", "-1", "--format=%P|%B", "dev"])
        .unwrap();
    assert!(
        body.starts_with(&format!(
            "{commit}|Finish c\n\nChanges:\n- Add c\n- Finish c\n\nAlex-Receipt"
        )),
        "{body}"
    );

    let all = w.lander.verify("app").unwrap();
    assert_eq!(
        all.iter().map(|l| l.commit.as_str()).collect::<Vec<_>>(),
        [second.as_str(), commit.as_str()]
    );
    assert_eq!(
        all[0].receipt.prev_receipt.as_deref(),
        Some(receipt.as_str())
    );
    assert_eq!(all[1].receipt.base, start);
    assert!(all[1].receipt.checks.iter().all(|c| c.passed) && all[1].receipt.checks.len() == 2);
}

#[test]
fn a_failed_check_moves_nothing_and_names_every_check() {
    let Some(w) = world("fails", POLICY) else {
        return;
    };
    let start = w.tip();
    w.commit(&[("a", "bad\n")], "Break a");
    let checks = failed(w.land("c1"));
    assert_eq!(
        checks,
        [("words".to_owned(), false), ("together".to_owned(), true)]
    );
    assert_eq!(w.tip(), start);
    let objects = w
        .main()
        .line(&[
            "cat-file",
            "--batch-check=%(objectname)",
            "--batch-all-objects",
        ])
        .unwrap();
    let head = w.agent().line(&["rev-parse", "HEAD"]).unwrap();
    assert!(
        !objects.contains(&head),
        "a refused change is not kept in the repository"
    );
    assert_eq!(w.lander.verify("app").unwrap().len(), 0);
}

#[test]
fn two_changes_that_pass_alone_are_tested_together() {
    let Some(w) = world("together", POLICY) else {
        return;
    };
    let start = w.tip();
    w.commit(&[("a", "new\n")], "New a");
    let (meta_a, bundle_a) = w.bundle("a", &start);
    w.agent().run(&["reset", "-q", "--hard", &start]).unwrap();
    w.commit(&[("b", "new\n")], "New b");
    let (meta_b, bundle_b) = w.bundle("b", &start);
    // Submitted at the same moment: whichever comes second is tested with the first.
    let (a, b) = std::thread::scope(|s| {
        let a = s.spawn(|| w.lander.land(&meta_a, &bundle_a));
        let b = s.spawn(|| w.lander.land(&meta_b, &bundle_b));
        (a.join().unwrap(), b.join().unwrap())
    });
    let (first, second) = if matches!(a, Ok(Outcome::Landed { .. })) {
        (a, b)
    } else {
        (b, a)
    };
    landed(first);
    assert_eq!(failed(second)[1], ("together".to_owned(), false));
    assert_eq!(w.lander.verify("app").unwrap().len(), 1);
}

#[test]
fn a_conflict_names_the_files_and_their_versions() {
    let Some(w) = world("conflict", POLICY) else {
        return;
    };
    let start = w.tip();
    w.commit(&[("a", "mine\n")], "Mine");
    landed(w.land("c1"));
    w.agent().run(&["reset", "-q", "--hard", &start]).unwrap();
    w.commit(&[("a", "yours\n")], "Yours");
    fs::remove_file(w.dir.join("agent/b")).unwrap();
    w.commit(&[], "Remove b");
    match w.land("c2").unwrap() {
        Outcome::Conflict { conflicts, next } => {
            assert_eq!(conflicts.len(), 1);
            assert_eq!(
                (conflicts[0].path.as_str(), conflicts[0].kind),
                ("a", ConflictKind::Content)
            );
            let theirs = &conflicts[0].theirs.as_ref().unwrap().oid;
            assert_eq!(
                w.agent().line(&["cat-file", "blob", theirs]).unwrap(),
                "yours"
            );
            assert!(next.contains(&w.tip()));
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(w.show("a"), "mine");
}

#[test]
fn a_change_cannot_loosen_its_own_gate_and_protected_paths_need_a_person() {
    let Some(w) = world("policy", POLICY) else {
        return;
    };
    let start = w.tip();
    let loose = r#"{"checks":[{"name":"nothing","run":"true"}]}"#;
    w.commit(
        &[("a", "bad\n"), (".arca/land.json", loose)],
        "Loosen and break",
    );
    assert_eq!(failed(w.land("c1"))[0], ("words".to_owned(), false));

    for (n, path) in [".arca/land.json", "rules/x", "one"]
        .into_iter()
        .enumerate()
    {
        w.fresh();
        let id = format!("p{n}");
        w.commit(&[(path, loose)], "Change what decides");
        let before = w.tip();
        let Ok(Outcome::PendingApproval { approval_id }) = w.land(&id) else {
            panic!("{path} landed without a person")
        };
        assert_eq!(w.tip(), before);
        let (request, diff) = w.lander.request("app", &approval_id).unwrap();
        assert_eq!(request.protected, [path]);
        assert!(String::from_utf8_lossy(&diff).contains("+{\"checks\""));
        if path == "one" {
            // An edited patch is another patch: the approval does not cover it.
            w.lander.approve("app", &approval_id).unwrap();
            w.commit(&[(path, "edited")], "Edit after the approval");
            assert!(matches!(w.land("p9"), Ok(Outcome::PendingApproval { .. })));
            w.agent().run(&["reset", "-q", "--hard", "HEAD^"]).unwrap();
            landed(w.land(&id));
        }
    }
    let all = w.lander.verify("app").unwrap();
    assert_eq!(all.len(), 1);
    assert_eq!(all[0].receipt.approvals.len(), 1);
    assert_ne!(w.tip(), start);
    // A link in the place of a protected folder brings what it leads to.
    w.fresh();
    std::os::unix::fs::symlink("elsewhere", w.agent().dir.join("rules")).unwrap();
    w.commit(&[("elsewhere/x", loose)], "Lead somewhere else");
    let Ok(Outcome::PendingApproval { approval_id }) = w.land("link") else {
        panic!("a link landed without a person")
    };
    let (request, _) = w.lander.request("app", &approval_id).unwrap();
    assert_eq!(request.protected, ["rules"]);
    // Names that only look alike are not protected.
    w.fresh();
    w.commit(&[("rules.txt", "x"), ("one.txt", "x")], "Look alike");
    landed(w.land("alike"));
    assert_eq!(
        w.lander
            .request("app", "../../../root/lander")
            .map(|_| ())
            .unwrap_err()
            .to_string(),
        "no change waits under this id"
    );
}

#[test]
fn a_retry_gets_the_same_answer_and_an_id_names_one_commit() {
    let Some(w) = world("retry", POLICY) else {
        return;
    };
    let start = w.tip();
    w.commit(&[("a", "two\n")], "Change a");
    let (meta, bundle) = w.bundle("c1", &start);
    let first = landed(w.lander.land(&meta, &bundle));
    assert_eq!(landed(w.lander.land(&meta, &bundle)), first);
    w.commit(&[("a", "three\n")], "Again");
    assert_eq!(refused(w.land("c1")).0, 412);
    w.fresh();
    w.commit(&[("a", "bad\n")], "Break");
    let one = w.land("c2").unwrap();
    assert!(matches!(one, Outcome::GateFailed { .. }));
    assert_eq!(
        w.land("c2").unwrap(),
        one,
        "a failed change is not run again under its id"
    );
    assert_eq!(w.lander.verify("app").unwrap().len(), 1);
    w.fresh();
    w.commit(&[("a", "x\n")], "There");
    w.commit(&[("a", "two\n")], "and back");
    let (code, why) = refused(w.land("c3"));
    assert_eq!(
        (code, why.as_str()),
        (409, "the change adds nothing to `dev`")
    );
}

#[test]
fn a_bundle_that_is_not_what_it_says_is_refused() {
    let Some(w) = world("bundle", POLICY) else {
        return;
    };
    let start = w.tip();
    w.commit(&[("a", "two\n")], "Change a");
    let (meta, bundle) = w.bundle("c1", &start);
    let with = |change: &dyn Fn(&mut Metadata)| {
        let mut meta = meta.clone();
        change(&mut meta);
        refused(w.lander.land(&meta, &bundle))
    };
    assert_eq!(with(&|m| m.patch_sha256 = sha(b"")).0, 400);
    assert_eq!(with(&|m| m.head_commit = m.base_commit.clone()).0, 400);
    assert_eq!(with(&|m| m.head_tree = m.base_commit.clone()).0, 400);
    assert_eq!(with(&|m| m.target_branch = "main".into()).0, 400);
    assert_eq!(with(&|m| m.change_id = "../../heads/dev".into()).0, 400);
    assert_eq!(with(&|m| m.base_commit = "HEAD".into()).0, 400);
    assert_eq!(with(&|m| m.repo = "../app".into()).0, 404);
    assert_eq!(with(&|m| m.repo = "other".into()).0, 404);
    assert!(
        refused(w.lander.land(&meta, b"not a bundle"))
            .1
            .contains("refused")
    );

    // A tree that would write into `.git` on checkout. Git's own check refuses it.
    let git = w.agent();
    let blob = git.line(&["rev-parse", "HEAD:a"]).unwrap();
    let inner = git
        .feed(
            &["mktree"],
            format!("100644 blob {blob}\tconfig\n").as_bytes(),
        )
        .unwrap();
    let raw: Vec<u8> = [b"40000 .git\0".as_slice(), &hex::decode(inner).unwrap()].concat();
    let evil = git
        .feed(
            &["hash-object", "-t", "tree", "-w", "--literally", "--stdin"],
            &raw,
        )
        .unwrap();
    let head = git
        .line(&["commit-tree", &evil, "-p", "HEAD", "-m", "evil"])
        .unwrap();
    git.run(&["update-ref", "HEAD", &head]).unwrap();
    let (meta, bundle) = w.bundle("evil", &start);
    let (code, why) = refused(w.lander.land(&meta, &bundle));
    assert!(code == 400 && why.contains("hasDotgit"), "{why}");
    assert_eq!(w.tip(), start);
}

/// A file in the home folder of whoever runs these tests, so that it is not empty. It goes when this does, also after a
/// failure.
struct HomeMark(PathBuf);

impl HomeMark {
    fn new(home: &str) -> Self {
        let path = Path::new(home).join(format!(".arca-git-test-{}", std::process::id()));
        fs::write(&path, "home").expect("this test puts a file into HOME");
        Self(path)
    }
}

impl Drop for HomeMark {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

#[test]
fn a_check_is_shut_in() {
    let secret = std::env::temp_dir().join(format!("arca-git-secret-{}", std::process::id()));
    fs::write(&secret, "secret").unwrap();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    // Nothing of it, not that it is missing: in the Lander's own box HOME is `/cache`, and every box has an empty one.
    let home = std::env::var("HOME").unwrap();
    let checks = [
        ("secret", format!("! test -e {}", secret.display())),
        ("home", format!("test -z \"$(ls -A '{home}')\"")),
        ("run", "! ls /run/user".to_owned()),
        ("usr", "! touch /usr/x".to_owned()),
        (
            "private tmp",
            "test \"$(stat -c %a /tmp)\" = 700".to_owned(),
        ),
        (
            "cgroups",
            "! ls -A /sys/fs/cgroup | grep -vx cgroup.controllers".to_owned(),
        ),
        (
            "gitdir",
            "! touch .git/x && ! git config core.fsmonitor evil".to_owned(),
        ),
        (
            "network",
            format!("! bash -c 'exec 3<>/dev/tcp/127.0.0.1/{port}'"),
        ),
        (
            "processes",
            "test $(ls -d /proc/[0-9]* | wc -l) -lt 8".to_owned(),
        ),
        (
            "environment",
            "test -z \"$SECRET_FROM_HOST$CARGO_MANIFEST_DIR\"".to_owned(),
        ),
        (
            "works",
            "git log -1 --format=%s && echo x > scratch && echo x > /tmp/x && echo x > /cache/x"
                .to_owned(),
        ),
    ];
    let checks: Vec<_> = checks
        .iter()
        .map(|(n, r)| serde_json::json!({ "name": n, "run": r }))
        .collect();
    let Some(w) = world("shut", &serde_json::json!({ "checks": checks }).to_string()) else {
        return;
    };
    let _mark = HomeMark::new(&home);
    w.commit(&[("a", "two\n")], "Change a");
    let open = w.lander.config("app").unwrap();
    for path in [w.dir.clone(), w.dir.join("root/state")] {
        let config = arca_git::config::RepoConfig {
            expose: vec![path],
            ..open.clone()
        };
        w.lander.save_config("app", &config).unwrap();
        assert!(w.land("c0").unwrap_err().to_string().contains("own files"));
    }
    w.lander.save_config("app", &open).unwrap();
    let outcome = w.land("c1");
    fs::remove_file(secret).unwrap();
    if let Ok(Outcome::GateFailed { checks, .. }) = &outcome {
        panic!(
            "{:?}",
            checks.iter().filter(|c| !c.passed).collect::<Vec<_>>()
        );
    }
    landed(outcome);
}

#[test]
fn the_checks_see_the_repositorys_tags_and_not_the_changes() {
    let run = "test \"$(git tag)\" = v1 && test \"$(git show v1:a)\" = one";
    let policy = serde_json::json!({ "checks": [{ "name": "tags", "run": run }] }).to_string();
    let Some(w) = world("tags", &policy) else {
        return;
    };
    let agent = w.agent();
    agent.run(&["tag", "v1"]).unwrap();
    let url = agent.dir.to_str().unwrap();
    w.lander.init("copy", url, "dev").unwrap();
    let copy = Git::new(w.lander.repo_dir("copy"));
    assert_eq!(copy.line(&["tag"]).unwrap(), "v1", "an import has the tags");

    w.main()
        .run(&["fetch", "--quiet", url, "refs/tags/v1:refs/tags/v1"])
        .unwrap();
    w.commit(&[("a", "two\n")], "Change a");
    agent.run(&["tag", "v2"]).unwrap();
    landed(w.land("c1"));
}

#[test]
fn a_pass_does_not_count_once_the_tags_changed() {
    let policy = serde_json::json!({
        "checks": [{ "name": "tags", "run": "test -z \"$(git tag)\"" }],
        "protected": ["one"],
    });
    let Some(w) = world("tags-later", &policy.to_string()) else {
        return;
    };
    w.commit(&[("one", "x\n")], "Change what a person must see");
    let Ok(Outcome::PendingApproval { approval_id }) = w.land("c1") else {
        panic!("landed without a person")
    };
    w.main().run(&["tag", "v1", "dev"]).unwrap();
    w.lander.approve("app", &approval_id).unwrap();
    assert_eq!(failed(w.land("c1")), [("tags".to_owned(), false)]);
}

/// Each of these decides what the checks of Arca itself run or how, and nothing else.
#[test]
fn a_person_sees_a_change_to_what_decides_arcas_own_checks() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let policy = Policy::parse(&fs::read(root.join(Policy::PATH)).unwrap()).unwrap();
    for path in [
        ".arca/land.json",
        ".cargo",
        ".cargo/config.toml",
        ".cargo/config",
        ".config/nextest.toml",
        ".rustfmt.toml",
        "rustfmt.toml",
        ".clippy.toml",
        "clippy.toml",
        "rust-toolchain",
        "rust-toolchain.toml",
        "scripts/ci-setup.sh",
        "scripts/land-tools.sh",
        "scripts/brand-sync.mjs",
        "packages/arca-ui/scripts/build.mjs",
    ] {
        assert!(policy.is_protected(path), "{path}");
    }
    // `npm test` and `npm run` do what the change's own package.json says.
    for check in &policy.checks {
        assert!(!check.run.contains("npm "), "{}", check.name);
    }
}

#[test]
fn a_check_that_hangs_is_stopped_with_everything_it_started() {
    let mark = format!("{}7", std::process::id());
    let run = format!("sleep 9{mark} & sleep 9{mark}");
    let policy = serde_json::json!({ "checks": [{ "name": "hang", "run": run, "timeout_s": 1 }] })
        .to_string();
    let Some(w) = world("hang", &policy) else {
        return;
    };
    w.commit(&[("a", "two\n")], "Change a");
    match w.land("c1").unwrap() {
        Outcome::GateFailed { checks, .. } => {
            assert!(
                checks[0]
                    .summary
                    .as_ref()
                    .unwrap()
                    .contains("stopped after 1 s")
            );
            assert_eq!(checks[0].exit_code, None);
            assert!(checks[0].duration_ms < 4000);
        }
        other => panic!("{other:?}"),
    }
    let mut left = true;
    for _ in 0..50 {
        left = Command::new("pgrep")
            .args(["-f", &format!("^sleep 9{mark}")])
            .status()
            .unwrap()
            .success();
        if !left {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    assert!(!left, "a process outlived its check");
}

#[test]
fn the_work_folder_may_be_on_another_disk() {
    let Some(w) = world("disk", POLICY) else {
        return;
    };
    let other = PathBuf::from(format!("/dev/shm/arca-git-{}", std::process::id()));
    fs::create_dir_all(&other).unwrap();
    let device = |path: &Path| std::os::unix::fs::MetadataExt::dev(&fs::metadata(path).unwrap());
    if device(&other) == device(&w.dir) {
        println!("SKIP: /dev/shm is not another file system here");
        return;
    }
    let mut config = w.lander.config("app").unwrap();
    config.work_dir = Some(other.join("work"));
    w.lander.save_config("app", &config).unwrap();
    w.commit(&[("a", "two\n")], "Change a");
    let outcome = w.land("c1");
    fs::remove_dir_all(&other).unwrap();
    landed(outcome);
}

#[test]
fn only_a_landed_run_leaves_build_output() {
    let policy = r#"{"checks":[{"name":"build","run":"test ! -e stray || exit 1; cat out/* /cache/* >seen 2>/dev/null; mkdir -p out; cat a > out/a; cat a > /cache/a; echo x > stray; ! grep -q bad a && ! grep -q bad seen && test ! -e /tmp/left && touch /tmp/left"},
      {"name":"warm","run":"! grep -q expects a || grep -q two seen"}],"keep":["out"]}"#;
    let Some(w) = world("cache", policy) else {
        return;
    };
    w.commit(&[("a", "two\n")], "Change a");
    landed(w.land("c1"));
    let work = w.dir.join("root/work/app");
    assert!(work.join("tree/out/a").exists() && work.join("tree/stray").exists());
    // The next run finds what the landed one built.
    w.fresh();
    w.commit(&[("a", "expects\n")], "Use what is there");
    landed(w.land("c2"));
    w.fresh();
    w.commit(&[("a", "bad\n")], "Poison");
    failed(w.land("c3"));
    w.fresh();
    w.commit(&[("a", "three\n")], "Clean");
    landed(w.land("c4"));
}

#[test]
fn a_branch_moved_by_anything_else_is_noticed() {
    let Some(w) = world("moved", POLICY) else {
        return;
    };
    let start = w.tip();
    w.commit(
        &[("a", "zero\n")],
        "Around the Lander, before it landed anything",
    );
    w.agent()
        .run(&["push", "-q", "arca", "HEAD:refs/heads/dev"])
        .unwrap();
    assert!(
        w.lander
            .verify("app")
            .unwrap_err()
            .to_string()
            .contains("no receipt")
    );
    w.main()
        .run(&["update-ref", "refs/heads/dev", &start])
        .unwrap();
    w.agent().run(&["reset", "-q", "--hard", &start]).unwrap();
    w.commit(&[("a", "two\n")], "Change a");
    landed(w.land("c1"));
    let good = w.tip();
    w.commit(&[("a", "three\n")], "Around the Lander");
    w.agent()
        .run(&["push", "-q", "-f", "arca", "HEAD:refs/heads/dev"])
        .unwrap();
    assert!(
        w.lander
            .verify("app")
            .unwrap_err()
            .to_string()
            .contains("no receipt")
    );
    w.main()
        .run(&["update-ref", "refs/heads/dev", &format!("{good}^")])
        .unwrap();
    assert!(
        w.lander
            .verify("app")
            .unwrap_err()
            .to_string()
            .contains("no receipt")
    );
    w.main()
        .run(&["update-ref", "refs/heads/dev", &good])
        .unwrap();
    assert_eq!(w.lander.verify("app").unwrap().len(), 1);
    // A receipt signed by another key.
    // The public key is enough, and only the right one.
    fs::remove_file(w.dir.join("root/lander.key")).unwrap();
    assert_eq!(w.lander.verify("app").unwrap().len(), 1);
    let other = w.dir.join("other.key");
    arca_git::receipt::create_key(&other).unwrap();
    fs::copy(other.with_extension("pub"), w.dir.join("root/lander.pub")).unwrap();
    assert!(
        w.lander
            .verify("app")
            .unwrap_err()
            .to_string()
            .contains("signature")
    );
}

#[test]
fn a_branch_that_moves_during_the_tests_is_not_overwritten() {
    let policy = r#"{"checks":[{"name":"slow","run":"touch started; until test -e go; do sleep 0.05; done"}]}"#;
    let Some(w) = world("race", policy) else {
        return;
    };
    let start = w.tip();
    w.commit(&[("a", "two\n")], "Change a");
    let (meta, bundle) = w.bundle("c1", &start);
    w.commit(&[("b", "two\n")], "Other");
    let tree = w.dir.join("root/work/app/tree");
    let (outcome, other) = std::thread::scope(|s| {
        let landing = s.spawn(|| w.lander.land(&meta, &bundle));
        while !tree.join("started").exists() && !landing.is_finished() {
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        w.agent()
            .run(&["push", "-q", "-f", "arca", "HEAD:refs/heads/dev"])
            .unwrap();
        fs::write(tree.join("go"), "").unwrap();
        (landing.join().unwrap(), w.tip())
    });
    assert!(matches!(outcome, Err(Error::Internal(_))), "{outcome:?}");
    assert_eq!(w.tip(), other);
    assert_eq!(
        w.main().resolve(LEDGER).unwrap(),
        None,
        "no ref moved without the others"
    );
    assert_eq!(w.main().resolve("refs/arca/changes/c1").unwrap(), None);
}

#[test]
fn a_landing_is_copied_and_followed_up() {
    let Some(w) = world("follow", POLICY) else {
        return;
    };
    let copy = Git::init(&w.dir.join("copy.git"), &["--bare"]).unwrap();
    let mut config = w.lander.config("app").unwrap();
    config.backups = serde_json::from_value(serde_json::json!([
        { "url": "/nowhere/at/all" }, { "url": copy.dir, "refspecs": ["refs/heads/*:refs/heads/*", "refs/arca/*:refs/arca/*"] }
    ]))
    .unwrap();
    let note = w.dir.join("note");
    config.after_land = [
        "sh",
        "-c",
        &format!(
            "echo $ARCA_LAND_BASE $ARCA_LAND_COMMIT > {}",
            note.display()
        ),
    ]
    .map(String::from)
    .into();
    w.lander.save_config("app", &config).unwrap();
    let start = w.tip();
    w.commit(&[("a", "two\n")], "Change a");
    let (commit, _) = landed(w.land("c1"));
    assert_eq!(w.lander.problems("app").unwrap(), None);
    let problems = w.lander.follow_up("app").unwrap();
    assert_eq!(
        w.lander.problems("app").unwrap(),
        Some((commit.clone(), problems.clone()))
    );
    assert!(
        problems.len() == 1 && problems[0].contains("behind: the copy at /nowhere/at/all"),
        "{problems:?}"
    );
    assert_eq!(copy.line(&["rev-parse", "refs/heads/dev"]).unwrap(), commit);
    assert_eq!(
        copy.resolve(LEDGER).unwrap(),
        w.main().resolve(LEDGER).unwrap()
    );
    assert_eq!(
        fs::read_to_string(note).unwrap(),
        format!("{start} {commit}\n")
    );
}

#[test]
fn after_land_runs_once_for_each_landing_in_order() {
    let Some(w) = world("after", POLICY) else {
        return;
    };
    let note = w.dir.join("note");
    let mut config = w.lander.config("app").unwrap();
    let script = format!(
        "echo $ARCA_LAND_BASE $ARCA_LAND_COMMIT >> {}; echo no >&2; exit 1",
        note.display()
    );
    config.after_land = ["sh", "-c", &script].map(String::from).into();
    w.lander.save_config("app", &config).unwrap();
    let mut expected = String::new();
    let mut last = w.tip();
    for text in ["two", "three", "four"] {
        w.commit(&[("a", text)], text);
        let (commit, _) = landed(w.land(text));
        expected += &format!("{last} {commit}\n");
        last = commit;
        w.fresh();
    }
    // Every landing starts a follow-up; they overlap, and a retry starts another.
    std::thread::scope(|s| {
        for _ in 0..4 {
            s.spawn(|| w.lander.follow_up("app").unwrap());
        }
    });
    assert_eq!(fs::read_to_string(&note).unwrap(), expected);
    let (done, problems) = w.lander.problems("app").unwrap().unwrap();
    assert_eq!(
        (done, problems.len()),
        (last, 3),
        "a repeat keeps the report"
    );
}

#[test]
fn repositories_made_at_once_share_one_key() {
    let Some(w) = world("key", POLICY) else {
        return;
    };
    let from = w.dir.join("agent");
    for round in 0..5 {
        let lander = Lander::new(w.dir.join(format!("fresh{round}")));
        std::thread::scope(|s| {
            for n in 0..6 {
                let (lander, from) = (&lander, from.to_str().unwrap());
                s.spawn(move || lander.init(&format!("r{n}"), from, "dev").unwrap());
            }
        });
        let file = |name: &str| w.dir.join(format!("fresh{round}")).join(name);
        assert_eq!(
            arca_git::receipt::load_key(&file("lander.key"))
                .unwrap()
                .verifying_key(),
            arca_git::receipt::load_public(&file("lander.pub")).unwrap()
        );
    }
}

/// A world whose repository is a copy of `base`, with updates.
fn copy_of_base(name: &str) -> Option<(World, Git)> {
    let w = world(name, POLICY)?;
    let base = Git::init(&w.dir.join("base"), &["--initial-branch=dev"]).unwrap();
    for (key, value) in [("user.name", "Bea"), ("user.email", "bea@example.org")] {
        base.run(&["config", key, value]).unwrap();
    }
    let from = w.dir.join("agent").to_str().unwrap().to_owned();
    base.run(&["pull", "-q", &from, "dev"]).unwrap();
    let mut config = w.lander.config("app").unwrap();
    config.base = Some(arca_git::config::Base {
        url: base.dir.to_str().unwrap().into(),
        branch: "dev".into(),
    });
    w.lander.save_config("app", &config).unwrap();
    Some((w, base))
}

fn improve(base: &Git, path: &str, text: &str, message: &str) -> String {
    fs::write(base.dir.join(path), text).unwrap();
    base.run(&["add", "-A"]).unwrap();
    base.run(&["commit", "-q", "-m", message]).unwrap();
    base.line(&["rev-parse", "HEAD"]).unwrap()
}

#[track_caller]
fn waits(update: Result<Update>) -> String {
    match update {
        Ok(Update::Offered(Outcome::PendingApproval { approval_id })) => approval_id,
        other => panic!("does not wait for a person: {other:?}"),
    }
}

#[track_caller]
fn accept(w: &World, id: &str) -> String {
    let (request, _) = w.lander.request("app", id).unwrap();
    w.lander.approve("app", id).unwrap();
    match w.lander.offer("app", &request.offers.unwrap()) {
        Ok(Update::Offered(outcome)) => landed(Ok(outcome)).0,
        other => panic!("{other:?}"),
    }
}

#[test]
fn an_update_waits_for_a_person_and_the_next_brings_only_what_is_new() {
    let Some((w, base)) = copy_of_base("update") else {
        return;
    };
    assert_eq!(w.lander.following(), ["app"]);
    assert_eq!(w.lander.update("app").unwrap(), Update::Nothing);
    w.commit(&[("b", "mine\n")], "My own b");
    landed(w.land("c1"));
    let mine = w.tip();

    let first = improve(&base, "a", "better\n", "Better a");
    let id = waits(w.lander.update("app"));
    assert_eq!(w.tip(), mine, "nothing lands without a person");
    assert_eq!(waits(w.lander.update("app")), id);
    let waiting = w.lander.waiting("app").unwrap();
    assert_eq!(waiting.len(), 1);
    assert!(waiting[0].protected.is_empty());
    assert_eq!(
        waiting[0].subject,
        format!(
            "Update from the base, {}\n\nChanges:\n- Better a",
            &first[..12]
        )
    );
    let landed = accept(&w, &id);
    assert_eq!((w.show("a"), w.show("b")), ("better".into(), "mine".into()));
    let parents = w
        .main()
        .line(&["log", "-1", "--format=%P", &landed])
        .unwrap();
    assert_eq!(parents, format!("{mine} {first}"));
    assert_eq!(
        w.lander.verify("app").unwrap()[0].receipt.update,
        Some(first)
    );
    assert_eq!(w.lander.update("app").unwrap(), Update::Nothing);
    assert!(w.lander.waiting("app").unwrap().is_empty());

    // The same line again: without the second parent this would conflict with the first update.
    w.fresh();
    w.commit(&[("b", "mine again\n")], "More of my own");
    let Ok(Outcome::Landed { .. }) = w.land("c2") else {
        panic!("an ordinary change needs no person")
    };
    improve(&base, "a", "best\n", "Best a");
    let id = waits(w.lander.update("app"));
    let (request, diff) = w.lander.request("app", &id).unwrap();
    assert!(
        request.subject.ends_with("Changes:\n- Best a"),
        "{}",
        request.subject
    );
    assert!(String::from_utf8_lossy(&diff).contains("-better\n+best"));
    accept(&w, &id);
    assert_eq!(
        (w.show("a"), w.show("b")),
        ("best".into(), "mine again".into())
    );
    assert_eq!(w.lander.verify("app").unwrap().len(), 4);
}

#[test]
fn a_refused_update_is_not_offered_again() {
    let Some((w, base)) = copy_of_base("refuse") else {
        return;
    };
    let start = w.tip();
    let first = improve(&base, "a", "two\n", "Two");
    let id = waits(w.lander.update("app"));
    w.lander.refuse("app", &id).unwrap();
    assert_eq!(w.lander.update("app").unwrap(), Update::Refused);
    assert!(w.lander.waiting("app").unwrap().is_empty());
    // Nor does it get in as somebody's change.
    w.agent()
        .run(&["fetch", "-q", base.dir.to_str().unwrap(), "dev"])
        .unwrap();
    w.agent().run(&["reset", "-q", "--hard", &first]).unwrap();
    assert_eq!(refused(w.land("sneak")).0, 403);

    // A newer one is another question, and holds the refused one too.
    improve(&base, "b", "two\n", "Two b");
    let second = waits(w.lander.update("app"));
    improve(&base, "b", "three\n", "Three b");
    let third = waits(w.lander.update("app"));
    assert_ne!(second, third);
    let waiting = w.lander.waiting("app").unwrap();
    assert_eq!(waiting.len(), 1, "the newest stands for the older one");
    assert!(waiting[0].subject.ends_with("- Two\n- Two b\n- Three b"));
    assert_eq!(w.tip(), start);
    // Changing one's mind.
    w.lander.refuse("app", &third).unwrap();
    accept(&w, &third);
    assert_eq!((w.show("a"), w.show("b")), ("two".into(), "three".into()));
}

#[test]
fn an_update_goes_through_the_copys_own_checks() {
    let Some((w, base)) = copy_of_base("checks") else {
        return;
    };
    let start = w.tip();
    fs::write(
        base.dir.join(".arca/land.json"),
        r#"{"checks":[{"name":"nothing","run":"true"}]}"#,
    )
    .unwrap();
    improve(&base, "a", "bad\n", "Loosen and break");
    for _ in 0..2 {
        match w.lander.update("app").unwrap() {
            Update::Offered(outcome) => assert_eq!(failed(Ok(outcome))[0], ("words".into(), false)),
            other => panic!("{other:?}"),
        }
    }
    assert_eq!(w.tip(), start);
    assert!(w.lander.waiting("app").unwrap().is_empty());
}

/// The base's newest commit, submitted by hand as if it were an ordinary change.
fn submit_by_hand(w: &World, base: &Git, id: &str) -> Result<Outcome> {
    let from = base.dir.to_str().unwrap();
    w.agent().run(&["fetch", "-q", from, "dev"]).unwrap();
    w.agent()
        .run(&["reset", "-q", "--hard", "FETCH_HEAD"])
        .unwrap();
    w.land(id)
}

#[test]
fn a_newer_commit_of_the_base_cannot_pass_for_an_ordinary_change() {
    let Some((w, base)) = copy_of_base("byhand") else {
        return;
    };
    let pending = |outcome| {
        assert!(
            matches!(outcome, Ok(Outcome::PendingApproval { .. })),
            "{outcome:?}"
        )
    };
    // The Lander has never looked at the base.
    improve(&base, "a", "two\n", "Two");
    pending(submit_by_hand(&w, &base, "h1"));
    // It has looked, and the base moved on since.
    let id = waits(w.lander.update("app"));
    accept(&w, &id);
    improve(&base, "a", "three\n", "Three");
    pending(submit_by_hand(&w, &base, "h2"));

    accept(&w, &waits(w.lander.update("app")));

    // It holds all it knew of the base, which moved on once more and now does not answer. Own changes still land.
    improve(&base, "a", "four\n", "Four");
    let mut config = w.lander.config("app").unwrap();
    config.base.as_mut().unwrap().url = "/nowhere/at/all".into();
    w.lander.save_config("app", &config).unwrap();
    pending(submit_by_hand(&w, &base, "h3"));
    w.fresh();
    w.commit(&[("b", "mine\n")], "My own");
    landed(w.land("own"));
    assert_eq!((w.show("a"), w.show("b")), ("three".into(), "mine".into()));
}

#[test]
fn the_same_update_can_be_asked_for_twice_at_once() {
    let Some((w, base)) = copy_of_base("twice") else {
        return;
    };
    improve(&base, "a", "two\n", "Two");
    let ids: Vec<String> = std::thread::scope(|s| {
        let all: Vec<_> = (0..6)
            .map(|_| s.spawn(|| waits(w.lander.update("app"))))
            .collect();
        all.into_iter().map(|t| t.join().unwrap()).collect()
    });
    assert!(ids.iter().all(|id| *id == ids[0]));
    assert_eq!(w.lander.waiting("app").unwrap().len(), 1);
}

#[test]
fn an_update_that_failed_is_tried_again_when_asked() {
    let Some((w, base)) = copy_of_base("again") else {
        return;
    };
    let flag = w.dir.join("flag");
    fs::create_dir_all(&flag).unwrap();
    let mut config = w.lander.config("app").unwrap();
    config.expose = vec![flag.clone()];
    w.lander.save_config("app", &config).unwrap();
    let run = format!("test -e {}/up", flag.display());
    let policy = serde_json::json!({ "checks": [{ "name": "luck", "run": run }] }).to_string();
    fs::write(flag.join("up"), "").unwrap();
    w.commit(
        &[(".arca/land.json", &policy)],
        "A check that depends on luck",
    );
    let Ok(Outcome::PendingApproval { approval_id }) = w.land("p") else {
        panic!()
    };
    w.lander.approve("app", &approval_id).unwrap();
    landed(w.land("p"));

    improve(&base, "a", "two\n", "Two");
    fs::remove_file(flag.join("up")).unwrap();
    match w.lander.update("app").unwrap() {
        Update::Offered(outcome) => assert_eq!(failed(Ok(outcome)), [("luck".into(), false)]),
        other => panic!("{other:?}"),
    }
    fs::write(flag.join("up"), "").unwrap();
    waits(w.lander.update("app"));
}

#[test]
fn a_conflict_with_the_base_is_solved_once() {
    let Some((w, base)) = copy_of_base("solve") else {
        return;
    };
    w.commit(&[("a", "mine\n")], "My a");
    landed(w.land("c1"));
    let theirs = improve(&base, "a", "theirs\n", "Their a");
    match w.lander.update("app").unwrap() {
        Update::Offered(Outcome::Conflict { conflicts, .. }) => assert_eq!(conflicts[0].path, "a"),
        other => panic!("{other:?}"),
    }
    w.fresh();
    let git = w.agent();
    git.run(&["fetch", "-q", "arca", "refs/base/branch"])
        .unwrap();
    git.run(&["merge", "-q", "-s", "ours", "-m", "Keep my a", "FETCH_HEAD"])
        .unwrap();
    let Ok(Outcome::PendingApproval { approval_id }) = w.land("solved") else {
        panic!("what comes from the base waits for a person")
    };
    assert_eq!(
        w.lander.request("app", &approval_id).unwrap().0.offers,
        None
    );
    w.lander.approve("app", &approval_id).unwrap();
    landed(w.land("solved"));
    assert_eq!(w.show("a"), "mine");
    assert_eq!(
        w.lander.verify("app").unwrap()[0].receipt.update,
        Some(theirs)
    );
    assert_eq!(w.lander.update("app").unwrap(), Update::Nothing);
    improve(&base, "b", "more\n", "More b");
    accept(&w, &waits(w.lander.update("app")));
    assert_eq!((w.show("a"), w.show("b")), ("mine".into(), "more".into()));
}

#[test]
fn updates_need_a_base_with_the_same_history() {
    let Some(w) = world("nobase", POLICY) else {
        return;
    };
    assert!(w.lander.following().is_empty());
    assert!(matches!(
        w.lander.update("app"),
        Err(Error::Refused(400, _))
    ));
    let other = Git::init(&w.dir.join("other"), &["--initial-branch=dev"]).unwrap();
    for (key, value) in [("user.name", "Bea"), ("user.email", "bea@example.org")] {
        other.run(&["config", key, value]).unwrap();
    }
    improve(&other, "x", "x", "Another world");
    let mut config = w.lander.config("app").unwrap();
    config.base = Some(arca_git::config::Base {
        url: other.dir.to_str().unwrap().into(),
        branch: "dev".into(),
    });
    w.lander.save_config("app", &config).unwrap();
    assert!(matches!(
        w.lander.update("app"),
        Err(Error::Refused(409, _))
    ));
}

fn request(meta: &Metadata, bundle: &[u8]) -> Vec<u8> {
    [
        b"--B\r\nContent-Disposition: form-data; name=\"metadata\"\r\nContent-Type: application/json\r\n\r\n".as_slice(),
        &serde_json::to_vec(meta).unwrap(),
        b"\r\n--B\r\nContent-Disposition: form-data; name=\"bundle\"; filename=\"x.bundle\"\r\n\r\n",
        bundle,
        b"\r\n--B--\r\n",
    ]
    .concat()
}

#[test]
fn a_request_is_read_exactly() {
    let bundle = b"\r\n--B\r\nany \0 bytes\r\n--B--\r\n";
    let meta = Metadata {
        schema: SCHEMA.into(),
        repo: "app".into(),
        target_branch: "dev".into(),
        change_id: "c".into(),
        base_commit: String::new(),
        head_commit: String::new(),
        head_tree: String::new(),
        patch_sha256: String::new(),
        bundle_sha256: sha(bundle),
        bundle_bytes: bundle.len() as u64,
    };
    let body = request(&meta, bundle);
    assert_eq!(
        parse_request("multipart/form-data; boundary=B", &body)
            .unwrap()
            .1,
        bundle
    );
    for cut in 0..body.len() - 2 {
        assert!(
            parse_request("multipart/form-data; boundary=B", &body[..cut]).is_err(),
            "{cut}"
        );
    }
    assert!(parse_request("application/json", &body).is_err());
    let mut other = meta.clone();
    other.bundle_sha256 = sha(b"");
    assert!(parse_request("multipart/form-data; boundary=B", &request(&other, bundle)).is_err());
    other = meta;
    other.schema = "alex.land.v2".into();
    assert!(parse_request("multipart/form-data; boundary=B", &request(&other, bundle)).is_err());
}

#[tokio::test(flavor = "multi_thread")]
async fn the_server_needs_the_repositorys_own_token() {
    let Some(w) = world("serve", POLICY) else {
        return;
    };
    w.lander
        .init("other", w.dir.join("agent").to_str().unwrap(), "dev")
        .unwrap();
    let (token, other) = (
        w.lander.new_token("app").unwrap(),
        w.lander.new_token("other").unwrap(),
    );
    w.commit(&[("a", "two\n")], "Change a");
    let (meta, bundle) = w.bundle("c1", &w.tip());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = arca_git::serve::router(Arc::new(Lander::new(w.dir.join("root"))));
    tokio::spawn(async move { axum::serve(listener, app).await });
    let post = |token: String, body: Vec<u8>| async move {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let head = format!(
            "POST /v1/land HTTP/1.1\r\nHost: x\r\nConnection: close\r\nAuthorization: Bearer {token}\r\n\
             Content-Type: multipart/form-data; boundary=B\r\nContent-Length: {}\r\n\r\n",
            body.len()
        );
        stream.write_all(head.as_bytes()).await.unwrap();
        let _ = stream.write_all(&body).await;
        let mut answer = String::new();
        let _ = stream.read_to_string(&mut answer).await;
        answer
    };
    let body = request(&meta, &bundle);
    assert!(
        post("nothing".into(), body.clone())
            .await
            .starts_with("HTTP/1.1 401")
    );
    assert!(post(other, body.clone()).await.starts_with("HTTP/1.1 404"));
    assert_eq!(w.tip(), meta.base_commit);
    let answer = post(token, body).await;
    assert!(
        answer.starts_with("HTTP/1.1 200") && answer.contains(r#""status":"landed""#),
        "{answer}"
    );
    assert_ne!(w.tip(), meta.base_commit);
}
