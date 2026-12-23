//! One landing, step by step, and the check of everything landed so far.

use crate::config::{Base, Policy, RepoConfig, valid_change_id, valid_name, write_private};
use crate::gate::Gate;
use crate::git::Git;
use crate::receipt::{self, Approval, Receipt};
use crate::wire::{CheckResult, Conflict, ConflictKind, Metadata, Outcome, SCHEMA, Side};
use crate::{Error, Result, internal, now, refuse, sha256};
use rustix::fs::{FlockOperation, flock};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::path::{Path, PathBuf};

pub const LEDGER: &str = "refs/arca/ledger";
/// The base's branch, as last fetched.
pub const BASE: &str = "refs/base/branch";
const TRAILER: &str = "Alex-Receipt-Sha256:";

pub struct Lander {
    root: PathBuf,
}

/// The final answer to a change that did not land. A landed one is in the repository itself.
#[derive(Serialize, Deserialize)]
struct Answered {
    head_commit: String,
    outcome: Outcome,
}

/// A change that waits for a person.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Request {
    pub change_id: String,
    pub subject: String,
    pub protected: Vec<String>,
    pub patch_sha256: String,
    /// The base's commit, when this is an update the Lander itself offers.
    #[serde(default)]
    pub offers: Option<String>,
}

/// What `update` found.
#[derive(Debug, PartialEq, Eq)]
pub enum Update {
    /// The branch already holds everything the base has.
    Nothing,
    /// A person refused exactly this update.
    Refused,
    Offered(Outcome),
}

#[derive(Debug, Clone, Serialize)]
pub struct Landing {
    pub commit: String,
    pub subject: String,
    pub receipt_sha256: String,
    pub receipt: Receipt,
}

impl Lander {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    pub fn repo_dir(&self, repo: &str) -> PathBuf {
        self.root.join("repos").join(format!("{repo}.git"))
    }

    fn config_file(&self, repo: &str) -> PathBuf {
        self.root.join("repos").join(format!("{repo}.json"))
    }

    fn state(&self, repo: &str) -> PathBuf {
        self.root.join("state").join(repo)
    }

    pub fn config(&self, repo: &str) -> Result<RepoConfig> {
        if !valid_name(repo) {
            return refuse(404, "no such repository");
        }
        match fs::read(self.config_file(repo)) {
            Ok(bytes) => serde_json::from_slice(&bytes)
                .map_err(|e| Error::Internal(format!("{}: {e}", self.config_file(repo).display()))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => refuse(404, "no such repository"),
            Err(e) => Err(e.into()),
        }
    }

    pub fn save_config(&self, repo: &str, config: &RepoConfig) -> Result<()> {
        write_private(&self.config_file(repo), &serde_json::to_vec_pretty(config)?)
    }

    /// Imports `branch` from the repository at `from` (a path or a URL).
    pub fn init(&self, repo: &str, from: &str, branch: &str) -> Result<RepoConfig> {
        if !valid_name(repo) {
            return refuse(400, "a repository's name has only a-z, 0-9, - and _");
        }
        let _lock = self.lock(repo)?;
        let dir = self.repo_dir(repo);
        if dir.exists() {
            return refuse(409, format!("{} already exists", dir.display()));
        }
        {
            // All repositories share the key. No repository's name starts with a dot.
            let _lock = self.lock(".key")?;
            receipt::create_key(&self.root.join("lander.key"))?;
        }
        let new = self.root.join("repos").join(format!(".{repo}.new"));
        if new.exists() {
            fs::remove_dir_all(&new)?;
        }
        // Reftable moves several refs in one step, also across a crash.
        let git = Git::init(
            &new,
            &[
                "--bare",
                "--ref-format=reftable",
                "--initial-branch",
                branch,
            ],
        )?;
        let head = format!("refs/heads/{branch}");
        git.run(&[
            "fetch",
            "--quiet",
            "--no-tags",
            from,
            &format!("{head}:{head}"),
            "refs/tags/*:refs/tags/*",
        ])?;
        let config = RepoConfig {
            branch: branch.into(),
            imported: git.line(&["rev-parse", &head])?,
            token_sha256: None,
            committer_name: "Arca Lander".into(),
            committer_email: "lander@arca.invalid".into(),
            expose: Vec::new(),
            path: "/usr/local/bin:/usr/bin:/bin".into(),
            work_dir: None,
            base: None,
            backups: Vec::new(),
            after_land: Vec::new(),
        };
        self.save_config(repo, &config)?;
        fs::rename(&new, &dir)?;
        Ok(config)
    }

    /// Makes the token that may submit changes to `repo`, in place of the one before.
    pub fn new_token(&self, repo: &str) -> Result<String> {
        let _lock = self.lock(repo)?;
        let mut config = self.config(repo)?;
        let token = hex::encode(crate::random::<32>()?);
        config.token_sha256 = Some(sha256(token.as_bytes()));
        self.save_config(repo, &config)?;
        Ok(token)
    }

    /// Every repository with a readable configuration.
    fn repos(&self) -> Vec<(String, RepoConfig)> {
        let files = fs::read_dir(self.root.join("repos"));
        files
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|file| {
                let name = file.file_name().to_string_lossy().into_owned();
                let repo = name.strip_suffix(".json")?;
                Some((repo.to_owned(), self.config(repo).ok()?))
            })
            .collect()
    }

    pub fn knows_token(&self, token_sha256: &str) -> bool {
        self.repos()
            .iter()
            .any(|(_, c)| c.token_sha256.as_deref() == Some(token_sha256))
    }

    /// The repositories that get updates from a base.
    pub fn following(&self) -> Vec<String> {
        self.repos()
            .into_iter()
            .filter(|(_, c)| c.base.is_some())
            .map(|(repo, _)| repo)
            .collect()
    }

    /// One landing at a time per repository, across threads and processes.
    fn lock(&self, repo: &str) -> Result<File> {
        let dir = self.root.join("locks");
        fs::create_dir_all(&dir)?;
        let file = File::create(dir.join(repo))?;
        flock(&file, FlockOperation::LockExclusive).map_err(std::io::Error::from)?;
        Ok(file)
    }

    pub fn land(&self, meta: &Metadata, bundle: &[u8]) -> Result<Outcome> {
        let config = self.config(&meta.repo)?;
        if meta.target_branch != config.branch {
            return refuse(400, format!("changes land on `{}` only", config.branch));
        }
        let oid = |s: &String| s.len() == 40 && s.bytes().all(|b| b.is_ascii_hexdigit());
        if ![&meta.base_commit, &meta.head_commit, &meta.head_tree]
            .into_iter()
            .all(oid)
        {
            return refuse(400, "a commit or tree is not a full SHA-1");
        }
        if !valid_change_id(&meta.change_id) {
            return refuse(400, "invalid change id");
        }
        // Else a check could read the signing key.
        if config
            .expose
            .iter()
            .any(|path| self.root.starts_with(path) || path.starts_with(&self.root))
        {
            return internal("an `expose` path holds the Lander's own files");
        }
        let _lock = self.lock(&meta.repo)?;
        let answers = self
            .state(&meta.repo)
            .join("answers")
            .join(format!("{}.json", meta.change_id));
        if let Some(earlier) = self.answered(meta, &answers)? {
            return Ok(earlier);
        }
        let outcome = self.try_land(meta, &config, bundle)?;
        if matches!(
            outcome,
            Outcome::Conflict { .. } | Outcome::GateFailed { .. }
        ) {
            let answer = Answered {
                head_commit: meta.head_commit.clone(),
                outcome: outcome.clone(),
            };
            write_private(&answers, &serde_json::to_vec(&answer)?)?;
        }
        Ok(outcome)
    }

    fn answered(&self, meta: &Metadata, answers: &Path) -> Result<Option<Outcome>> {
        let git = Git::new(self.repo_dir(&meta.repo));
        let (head, outcome) = if let Some(entry) = git.resolve(&change_ref(&meta.change_id))? {
            let landing = self.landing(&git, &entry)?;
            let outcome = Outcome::Landed {
                commit_sha: landing.commit,
                receipt_sha256: landing.receipt_sha256,
                ledger_ref: LEDGER.into(),
            };
            (landing.receipt.source_head, outcome)
        } else if answers.exists() {
            let answer: Answered = serde_json::from_slice(&fs::read(answers)?)?;
            (answer.head_commit, answer.outcome)
        } else {
            return Ok(None);
        };
        if head != meta.head_commit {
            return refuse(
                412,
                "this change id was used for another commit; take a new one",
            );
        }
        Ok(Some(outcome))
    }

    fn try_land(&self, meta: &Metadata, config: &RepoConfig, bundle: &[u8]) -> Result<Outcome> {
        let main = Git::new(self.repo_dir(&meta.repo));
        let branch = format!("refs/heads/{}", config.branch);
        let state = self.state(&meta.repo);
        let quarantine = Scratch::new(&state)?;
        let git = quarantine.receive(&main, meta, bundle)?;
        // The lock keeps other landings out. If something else moved the branch, the last step refuses.
        let tip = main.line(&["rev-parse", "--verify", &branch])?;
        if !git.is_ancestor(&meta.base_commit, &tip)? {
            return refuse(
                409,
                format!(
                    "the change is not based on a commit of `{}`; fetch and rebase",
                    config.branch
                ),
            );
        }

        let tree = match merge(&git, &tip, &meta.head_commit)? {
            Ok(tree) => tree,
            Err(conflicts) => {
                let next = format!(
                    "fetch `{}`, merge or rebase onto {tip}, resolve, and land with a new change id",
                    config.branch
                );
                return Ok(Outcome::Conflict { conflicts, next });
            }
        };
        // The newest commit of the base that the change brings in. Landed as a second parent, it lets the next update
        // merge only what is new.
        // Looked up now: with an old answer, a newer commit of the base would pass for an ordinary change.
        let looked_up = match &config.base {
            Some(base) => fetch_base(&main, base).is_ok(),
            None => true,
        };
        let update = match (&config.base, main.resolve(BASE)?) {
            (Some(_), Some(base)) => git
                .merge_base(&base, &meta.head_commit)?
                .filter(|c| !git.is_ancestor(c, &tip).unwrap_or(false)),
            _ => None,
        };
        if update.is_none() && tree == git.line(&["rev-parse", &format!("{tip}^{{tree}}")])? {
            return refuse(
                409,
                format!("the change adds nothing to `{}`", config.branch),
            );
        }

        // From the branch, never from the change: a change cannot loosen the gate it goes through.
        let Some(blob) = git.resolve(&format!("{tip}:{}", Policy::PATH))? else {
            return refuse(
                422,
                format!(
                    "`{}` has no {}, so nothing can land",
                    config.branch,
                    Policy::PATH
                ),
            );
        };
        let policy_bytes = git.run(&["cat-file", "blob", &blob])?;
        let policy = Policy::parse(&policy_bytes)?;
        let policy_sha256 = sha256(&policy_bytes);

        let gate = Gate {
            config,
            policy: &policy,
            work: config
                .work_dir
                .clone()
                .unwrap_or_else(|| self.root.join("work").join(&meta.repo)),
            logs: state.join("logs"),
        };
        let trial = commit(&git, config, &tree, &[&tip], None, "gate")?;
        let tags = gate.checkout(&git.dir, &trial, &main.dir)?;
        let toolchain = gate.toolchain()?;
        let checks = self.checked(
            &gate,
            &state,
            &[
                &tree,
                &policy_sha256,
                &toolchain,
                &format!("{:?}", config.expose),
                &tags,
            ],
        )?;
        if let Some(failed) = checks.iter().find(|c| !c.passed) {
            let summary = format!(
                "`{}` failed on the merged result; `{}` did not move",
                failed.name, config.branch
            );
            return Ok(Outcome::GateFailed { checks, summary });
        }

        let changed = git.run(&[
            "diff-tree",
            "-r",
            "-z",
            "--name-only",
            "--no-renames",
            &tip,
            &tree,
        ])?;
        let protected: Vec<String> = changed
            .split(|b| *b == 0)
            .map(|path| String::from_utf8_lossy(path).into_owned())
            .filter(|path| policy.is_protected(path))
            .collect();
        let mut approvals = Vec::new();
        // Without an answer from the base, a change that starts from one of its commits may be the base's own.
        let unsure = !looked_up
            && match main.resolve(BASE)? {
                Some(base) => git
                    .merge_base(&tip, &meta.head_commit)?
                    .is_none_or(|from| git.is_ancestor(&from, &base).unwrap_or(true)),
                None => true,
            };
        // The base is somebody else's: what comes from it always waits for a person.
        if !protected.is_empty() || update.is_some() || unsure {
            if self
                .approval_file(&meta.repo, &meta.patch_sha256, "refused")
                .exists()
            {
                return refuse(403, "a person refused this change");
            }
            match self.approval(&meta.repo, &meta.patch_sha256)? {
                Some(approval) => approvals.push(approval),
                None => {
                    self.ask(&git, meta, &tip, protected, update.as_deref())?;
                    return Ok(Outcome::PendingApproval {
                        approval_id: meta.patch_sha256.clone(),
                    });
                }
            }
        }

        let prev = main.resolve(LEDGER)?;
        let prev_receipt = prev.as_ref().map(|p| {
            Ok::<_, Error>(sha256(&main.run(&[
                "cat-file",
                "blob",
                &format!("{p}:receipt.json"),
            ])?))
        });
        let signed = receipt::sign(
            &Receipt {
                repo: meta.repo.clone(),
                branch: config.branch.clone(),
                change_id: meta.change_id.clone(),
                base: tip.clone(),
                source_head: meta.head_commit.clone(),
                update: update.clone(),
                merged_tree: tree.clone(),
                patch_sha256: meta.patch_sha256.clone(),
                policy_sha256,
                toolchain,
                checks,
                approvals,
                landed_at: now(),
                prev_receipt: prev_receipt.transpose()?,
            },
            &receipt::load_key(&self.root.join("lander.key"))?,
        )?;
        let receipt_sha256 = sha256(&signed);

        let message = format!(
            "{}\n\n{TRAILER} {receipt_sha256}\n",
            message(&git, &tip, &meta.head_commit, update.as_deref())?
        );
        let parents: Vec<&str> = [Some(tip.as_str()), update.as_deref()]
            .into_iter()
            .flatten()
            .collect();
        let landed = commit(
            &git,
            config,
            &tree,
            &parents,
            Some(&meta.head_commit),
            &message,
        )?;
        let blob = git.feed(&["hash-object", "-w", "--stdin"], &signed)?;
        let entry_tree = git.feed(
            &["mktree"],
            format!("100644 blob {blob}\treceipt.json\n").as_bytes(),
        )?;
        let parents: Vec<&str> = prev.iter().map(String::as_str).collect();
        let entry = commit(
            &git,
            config,
            &entry_tree,
            &parents,
            None,
            &format!("{landed}\n"),
        )?;

        // The objects first, under names of their own, then every ref in one step.
        git.run(&["update-ref", "refs/new/branch", &landed])?;
        git.run(&["update-ref", "refs/new/ledger", &entry])?;
        let from = git.dir.to_string_lossy().into_owned();
        main.run(&[
            "fetch",
            "--quiet",
            "--no-tags",
            "--no-write-fetch-head",
            &from,
            "+refs/new/*:refs/incoming/*",
        ])?;
        let zero = "0".repeat(40);
        main.feed(
            &["update-ref", "--stdin"],
            format!(
                "start\nupdate {branch} {landed} {tip}\nupdate {LEDGER} {entry} {}\ncreate {} {entry}\n\
                 delete refs/incoming/branch\ndelete refs/incoming/ledger\nprepare\ncommit\n",
                prev.as_deref().unwrap_or(&zero),
                change_ref(&meta.change_id),
            )
            .as_bytes(),
        )?;
        gate.accept();
        Ok(Outcome::Landed {
            commit_sha: landed,
            receipt_sha256,
            ledger_ref: LEDGER.into(),
        })
    }

    /// The checks' results, reused when the same tree already passed the same policy with the same tools.
    fn checked(&self, gate: &Gate, state: &Path, key: &[&str]) -> Result<Vec<CheckResult>> {
        let known = state
            .join("passed")
            .join(format!("{}.json", sha256(key.join("\n").as_bytes())));
        if let Ok(bytes) = fs::read(&known) {
            return Ok(serde_json::from_slice(&bytes)?);
        }
        let checks = gate.checks()?;
        if checks.iter().all(|c| c.passed) {
            write_private(&known, &serde_json::to_vec(&checks)?)?;
        }
        Ok(checks)
    }

    fn approval_file(&self, repo: &str, patch: &str, kind: &str) -> PathBuf {
        self.state(repo)
            .join("approvals")
            .join(format!("{patch}.{kind}"))
    }

    fn approval(&self, repo: &str, patch: &str) -> Result<Option<Approval>> {
        let file = self.approval_file(repo, patch, "approved");
        if !file.exists() {
            return Ok(None);
        }
        Ok(Some(serde_json::from_slice(&fs::read(file)?)?))
    }

    fn ask(
        &self,
        git: &Git,
        meta: &Metadata,
        tip: &str,
        protected: Vec<String>,
        update: Option<&str>,
    ) -> Result<()> {
        let offers = update.filter(|u| *u == meta.head_commit).map(str::to_owned);
        if offers.is_some() {
            // It holds everything an older update that still waits holds.
            for old in self.waiting(&meta.repo)? {
                if old.offers.is_some() {
                    fs::remove_file(self.approval_file(&meta.repo, &old.patch_sha256, "request"))?;
                }
            }
        }
        let request = Request {
            change_id: meta.change_id.clone(),
            subject: if update.is_some() {
                message(git, tip, &meta.head_commit, update)?
            } else {
                git.line(&["log", "-1", "--format=%s", &meta.head_commit])?
            },
            protected,
            patch_sha256: meta.patch_sha256.clone(),
            offers,
        };
        let diff = git.run(&[
            "diff",
            "--no-ext-diff",
            "--no-textconv",
            &meta.base_commit,
            &meta.head_commit,
        ])?;
        write_private(
            &self.approval_file(&meta.repo, &meta.patch_sha256, "diff"),
            &diff,
        )?;
        write_private(
            &self.approval_file(&meta.repo, &meta.patch_sha256, "request"),
            &serde_json::to_vec(&request)?,
        )
    }

    /// The change that waits under `id`, and its diff.
    pub fn request(&self, repo: &str, id: &str) -> Result<(Request, Vec<u8>)> {
        self.config(repo)?;
        let file = self.approval_file(repo, id, "request");
        if id.len() != 64 || !id.bytes().all(|b| b.is_ascii_hexdigit()) || !file.exists() {
            return refuse(404, "no change waits under this id");
        }
        let diff = fs::read(self.approval_file(repo, id, "diff"))?;
        Ok((serde_json::from_slice(&fs::read(file)?)?, diff))
    }

    /// The changes that wait for a person.
    pub fn waiting(&self, repo: &str) -> Result<Vec<Request>> {
        self.config(repo)?;
        let dir = self.state(repo).join("approvals");
        if !dir.exists() {
            return Ok(Vec::new());
        }
        let mut all = Vec::new();
        for file in fs::read_dir(dir)? {
            let file = file?.path();
            if file.extension().is_some_and(|e| e == "request")
                && !file.with_extension("approved").exists()
                && !file.with_extension("refused").exists()
            {
                all.push(serde_json::from_slice(&fs::read(file)?)?);
            }
        }
        Ok(all)
    }

    /// Keeps the exact patch `id` from landing or being offered again, until somebody approves it.
    pub fn refuse(&self, repo: &str, id: &str) -> Result<()> {
        self.request(repo, id)?;
        let approved = self.approval_file(repo, id, "approved");
        if approved.exists() {
            fs::remove_file(approved)?;
        }
        write_private(&self.approval_file(repo, id, "refused"), b"")
    }

    /// Fetches the base's branch and offers what is new as a change.
    pub fn update(&self, repo: &str) -> Result<Update> {
        let config = self.config(repo)?;
        let Some(base) = &config.base else {
            return refuse(400, format!("`{repo}` has no base to get updates from"));
        };
        let git = Git::new(self.repo_dir(repo));
        {
            let _lock = self.lock(repo)?;
            fetch_base(&git, base)?;
        }
        self.offer(repo, &git.line(&["rev-parse", "--verify", BASE])?)
    }

    /// Submits the base's commit `new` as a change: merged, tested, and then waiting for a person.
    pub fn offer(&self, repo: &str, new: &str) -> Result<Update> {
        let config = self.config(repo)?;
        let git = Git::new(self.repo_dir(repo));
        let tip = git.line(&[
            "rev-parse",
            "--verify",
            &format!("refs/heads/{}", config.branch),
        ])?;
        if git.is_ancestor(new, &tip)? {
            return Ok(Update::Nothing);
        }
        let Some(from) = git.merge_base(new, &tip)? else {
            return refuse(409, "the base and this repository share no history");
        };
        let patch_sha256 = sha256(&patch(&git, &from, new)?);
        if self.approval_file(repo, &patch_sha256, "refused").exists() {
            return Ok(Update::Refused);
        }
        let change_id = format!("base-{}-{}", &new[..16], &tip[..16]);
        let answer = self
            .state(repo)
            .join("answers")
            .join(format!("{change_id}.json"));
        if answer.exists() {
            // Asked again on purpose: a check that failed by chance gets another run.
            fs::remove_file(answer)?;
        }
        // Two offers of the same update use the same names.
        let preparing = self.lock(&format!(".{repo}.offer"))?;
        let name = format!("refs/alex/land/{change_id}");
        let file = self.state(repo).join(format!("{change_id}.bundle"));
        fs::create_dir_all(self.state(repo))?;
        git.run(&["update-ref", &name, new])?;
        let bundled = git
            .run(&[
                "bundle",
                "create",
                "--quiet",
                &file.to_string_lossy(),
                &name,
                &format!("^{from}"),
            ])
            .and_then(|_| Ok(fs::read(&file)?));
        git.run(&["update-ref", "-d", &name])?;
        let _ = fs::remove_file(&file);
        let bundle = bundled?;
        drop(preparing);
        let meta = Metadata {
            schema: SCHEMA.into(),
            repo: repo.into(),
            target_branch: config.branch,
            change_id,
            base_commit: from,
            head_commit: new.into(),
            head_tree: git.line(&["rev-parse", &format!("{new}^{{tree}}")])?,
            patch_sha256,
            bundle_sha256: sha256(&bundle),
            bundle_bytes: bundle.len() as u64,
        };
        Ok(Update::Offered(self.land(&meta, &bundle)?))
    }

    /// Lets the exact patch `id` land. Its author submits it again. An edited patch has another id.
    pub fn approve(&self, repo: &str, id: &str) -> Result<()> {
        let (request, _) = self.request(repo, id)?;
        let approval = Approval {
            patch_sha256: request.patch_sha256,
            approved_at: now(),
        };
        let refused = self.approval_file(repo, id, "refused");
        if refused.exists() {
            fs::remove_file(refused)?;
        }
        write_private(
            &self.approval_file(repo, id, "approved"),
            &serde_json::to_vec(&approval)?,
        )
    }

    fn landing(&self, git: &Git, entry: &str) -> Result<Landing> {
        let signed = git.run(&["cat-file", "blob", &format!("{entry}:receipt.json")])?;
        let key = receipt::load_public(&self.root.join("lander.pub"))?;
        let commit = git.line(&["log", "-1", "--format=%s", entry])?;
        Ok(Landing {
            subject: git.line(&["log", "-1", "--format=%s", "--end-of-options", &commit])?,
            receipt: receipt::open(&signed, &key)?,
            receipt_sha256: sha256(&signed),
            commit,
        })
    }

    /// Every landing, newest first, after checking that the branch holds the imported history and those landings, each
    /// with its receipt, and nothing else.
    pub fn verify(&self, repo: &str) -> Result<Vec<Landing>> {
        let config = self.config(repo)?;
        let _lock = self.lock(repo)?;
        let git = Git::new(self.repo_dir(repo));
        let mut at = git.line(&[
            "rev-parse",
            "--verify",
            &format!("refs/heads/{}", config.branch),
        ])?;
        let entries = match git.resolve(LEDGER)? {
            Some(tip) => git.line(&["rev-list", "--first-parent", &tip])?,
            None => String::new(),
        };
        let mut landings = Vec::new();
        let mut expected: Option<String> = None;
        for entry in entries.lines() {
            let landing = self.landing(&git, entry)?;
            let receipt = &landing.receipt;
            let wrong = |what: &str| internal(format!("{}: {what}", landing.commit));
            if landing.commit != at {
                return internal(format!(
                    "`{}` holds {at}, which has no receipt",
                    config.branch
                ));
            }
            if expected
                .as_ref()
                .is_some_and(|e| *e != landing.receipt_sha256)
            {
                return wrong("the next receipt names another one before it");
            }
            let facts = git.line(&["log", "-1", "--format=%T %P", &landing.commit])?;
            let parents = match &receipt.update {
                Some(update) => format!("{} {update}", receipt.base),
                None => receipt.base.clone(),
            };
            if receipt.repo != repo || facts != format!("{} {parents}", receipt.merged_tree) {
                return wrong("its receipt is for another change");
            }
            let body = git.line(&["log", "-1", "--format=%B", &landing.commit])?;
            if !body.ends_with(&format!("{TRAILER} {}", landing.receipt_sha256)) {
                return wrong("its message names another receipt");
            }
            at = receipt.base.clone();
            expected = receipt.prev_receipt.clone();
            let last = expected.is_none();
            landings.push(landing);
            if last {
                break;
            }
        }
        if expected.is_some() || landings.len() != entries.lines().count() {
            return internal("the ledger does not end at its first receipt");
        }
        if at != config.imported {
            return internal(format!(
                "`{}` holds {at}, which has no receipt",
                config.branch
            ));
        }
        Ok(landings)
    }

    /// Pushes the second copies, then runs `after_land` once for each landing that has not had it, oldest first. One
    /// at a time per repository, so a retried or a slower request repeats and reorders nothing. A failure cannot undo a
    /// landing and is only reported.
    pub fn follow_up(&self, repo: &str) -> Result<Vec<String>> {
        let config = self.config(repo)?;
        let _lock = self.lock(&format!(".{repo}.after"))?;
        let git = Git::new(self.repo_dir(repo));
        let (mut done, earlier) = self
            .problems(repo)?
            .unwrap_or_else(|| (config.imported.clone(), Vec::new()));
        let new = git.line(&[
            "rev-list",
            "--reverse",
            "--first-parent",
            &format!("{done}..refs/heads/{}", config.branch),
        ])?;
        let mut problems = Vec::new();
        for backup in &config.backups {
            let mut cmd = git.command();
            if let Some(helper) = &backup.credential_helper {
                cmd.arg("-c").arg(format!("credential.helper={helper}"));
            }
            cmd.args(["push", "--quiet", "--", &backup.url]);
            if backup.refspecs.is_empty() {
                cmd.arg(format!("refs/heads/{0}:refs/heads/{0}", config.branch));
            }
            let out = cmd.args(&backup.refspecs).output()?;
            if !out.status.success() {
                let why = String::from_utf8_lossy(&out.stderr).trim().to_owned();
                problems.push(format!("{COPY_BEHIND}{}: {why}", backup.url));
            }
        }
        if new.is_empty() {
            // Nothing landed since: what `after_land` reported still stands.
            problems.extend(earlier.into_iter().filter(|p| !p.starts_with(COPY_BEHIND)));
        }
        let file = self.state(repo).join("follow-up.json");
        for commit in new.lines() {
            if let [program, args @ ..] = config.after_land.as_slice() {
                let out = std::process::Command::new(program)
                    .args(args)
                    .env("ARCA_LAND_COMMIT", commit)
                    .env("ARCA_LAND_BASE", &done)
                    .output();
                match out {
                    Ok(out) if out.status.success() => {}
                    Ok(out) => problems.push(format!(
                        "{program}, after {commit}: {}",
                        String::from_utf8_lossy(&out.stderr).trim()
                    )),
                    Err(e) => problems.push(format!("{program}, after {commit}: {e}")),
                }
            }
            commit.clone_into(&mut done);
            write_private(&file, &serde_json::to_vec(&(&done, &problems))?)?;
        }
        write_private(&file, &serde_json::to_vec(&(&done, &problems))?)?;
        Ok(problems)
    }

    /// What went wrong after the last landing: the commit and the problems.
    pub fn problems(&self, repo: &str) -> Result<Option<(String, Vec<String>)>> {
        match fs::read(self.state(repo).join("follow-up.json")) {
            Ok(bytes) => Ok(Some(serde_json::from_slice(&bytes)?)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    }
}

const COPY_BEHIND: &str = "behind: the copy at ";

fn change_ref(id: &str) -> String {
    format!("refs/arca/changes/{id}")
}

/// A change's own repository, thrown away after the landing: nothing refused ever enters the real one.
struct Scratch(PathBuf);

impl Scratch {
    fn new(state: &Path) -> Result<Self> {
        let all = state.join("quarantine");
        // The lock is held, so any other is left from a crash.
        if all.exists() {
            fs::remove_dir_all(&all)?;
        }
        fs::create_dir_all(&all)?;
        Ok(Self(all))
    }

    fn receive(&self, main: &Git, meta: &Metadata, bundle: &[u8]) -> Result<Git> {
        let file = self.0.join("bundle");
        fs::write(&file, bundle)?;
        let git = Git::init(&self.0.join("repo.git"), &["--bare"])?;
        let objects = fs::canonicalize(main.dir.join("objects"))?;
        fs::write(
            git.dir.join("objects/info/alternates"),
            format!("{}\n", objects.display()),
        )?;
        let bad = |why: &str| refuse(400, format!("the bundle is refused: {why}"));
        let spec = format!("refs/alex/land/{}:refs/change", meta.change_id);
        let file = file.to_string_lossy().into_owned();
        let out = git.output(&[
            "fetch",
            "--quiet",
            "--no-tags",
            "--no-write-fetch-head",
            &file,
            &spec,
        ])?;
        if !out.status.success() {
            return bad(String::from_utf8_lossy(&out.stderr).trim());
        }
        if git.line(&["rev-parse", "refs/change"])? != meta.head_commit
            || git.line(&["rev-parse", "refs/change^{tree}"])? != meta.head_tree
        {
            return bad("it holds another commit than the request names");
        }
        if !git.is_ancestor(&meta.base_commit, &meta.head_commit)? {
            return bad("its commit does not descend from its base");
        }
        if sha256(&patch(&git, &meta.base_commit, &meta.head_commit)?) != meta.patch_sha256 {
            return bad("its patch has another SHA-256");
        }
        Ok(git)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Merges without a checkout. The inner error lists the conflicts.
fn merge(
    git: &Git,
    ours: &str,
    theirs: &str,
) -> Result<std::result::Result<String, Vec<Conflict>>> {
    let out = git.output(&[
        "merge-tree",
        "--write-tree",
        "-z",
        "--no-messages",
        ours,
        theirs,
    ])?;
    let text = String::from_utf8_lossy(&out.stdout);
    let mut fields = text.split('\0').filter(|f| !f.is_empty());
    match (out.status.code(), fields.next()) {
        (Some(0), Some(tree)) => return Ok(Ok(tree.to_owned())),
        (Some(1), Some(_)) => {}
        _ => {
            return internal(format!(
                "git merge-tree failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
    }
    let mut paths: BTreeMap<String, [Option<Side>; 3]> = BTreeMap::new();
    for field in fields {
        // `mode oid stage TAB path`
        let parsed = field.split_once('\t').and_then(|(info, path)| {
            let mut info = info.split(' ');
            let side = Side {
                mode: info.next()?.into(),
                oid: info.next()?.into(),
            };
            Some((
                path,
                side,
                info.next()?
                    .parse::<usize>()
                    .ok()
                    .filter(|s| (1..=3).contains(s))?,
            ))
        });
        let Some((path, side, stage)) = parsed else {
            return internal("git merge-tree answered something unexpected");
        };
        paths.entry(path.to_owned()).or_default()[stage - 1] = Some(side);
    }
    let conflicts = paths.into_iter().map(|(path, [base, ours, theirs])| {
        let submodule = [&base, &ours, &theirs]
            .into_iter()
            .flatten()
            .any(|s| s.mode == "160000");
        let kind = match (submodule, &base, &ours, &theirs) {
            (true, ..) => ConflictKind::Submodule,
            (_, Some(_), Some(_), Some(_)) => ConflictKind::Content,
            (_, None, Some(_), Some(_)) => ConflictKind::AddAdd,
            (_, Some(_), Some(_), None) | (_, Some(_), None, Some(_)) => ConflictKind::ModifyDelete,
            _ => ConflictKind::Other,
        };
        Conflict {
            path,
            kind,
            base,
            ours,
            theirs,
        }
    });
    Ok(Err(conflicts.collect()))
}

fn fetch_base(git: &Git, base: &Base) -> Result<()> {
    git.run(&[
        // A server that stops answering must not hold up the landings.
        "-c",
        "http.lowSpeedLimit=1000",
        "-c",
        "http.lowSpeedTime=20",
        "fetch",
        "--quiet",
        "--no-tags",
        "--no-write-fetch-head",
        "--",
        &base.url,
        &format!("+refs/heads/{}:{BASE}", base.branch),
    ])?;
    Ok(())
}

/// A change's patch as the contract defines it; see the client.
fn patch(git: &Git, base: &str, head: &str) -> Result<Vec<u8>> {
    git.run(&[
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
        base,
        head,
    ])
}

/// The change's own message, or, for several commits, the last one's with the list of all.
fn message(git: &Git, tip: &str, head: &str, update: Option<&str>) -> Result<String> {
    let last = if update == Some(head) {
        format!("Update from the base, {}", &head[..12])
    } else {
        git.line(&["log", "-1", "--format=%B", head])?
    };
    let mut text: Vec<&str> = last.lines().filter(|l| !l.starts_with(TRAILER)).collect();
    let all = git.line(&[
        "log",
        "--reverse",
        "--no-merges",
        "--format=- %s",
        &format!("{tip}..{head}"),
    ])?;
    if all.lines().count() > 1 || update == Some(head) {
        text.extend(["", "Changes:"]);
        text.extend(all.lines());
    }
    Ok(text.join("\n").trim().to_owned())
}

/// Writes a commit. Its author is `author`'s, or the Lander.
fn commit(
    git: &Git,
    config: &RepoConfig,
    tree: &str,
    parents: &[&str],
    author: Option<&str>,
    message: &str,
) -> Result<String> {
    let mut cmd = git.command();
    let (mut name, mut email, mut date) = (
        config.committer_name.clone(),
        config.committer_email.clone(),
        None,
    );
    if let Some(author) = author {
        let facts = git.line(&["log", "-1", "--format=%an%x00%ae%x00%aI", author])?;
        if let [an, ae, at] = facts.split('\0').collect::<Vec<_>>()[..] {
            (name, email, date) = (an.into(), ae.into(), Some(at.to_owned()));
        }
    }
    cmd.env("GIT_AUTHOR_NAME", name)
        .env("GIT_AUTHOR_EMAIL", email);
    if let Some(date) = date {
        cmd.env("GIT_AUTHOR_DATE", date);
    }
    cmd.env("GIT_COMMITTER_NAME", &config.committer_name)
        .env("GIT_COMMITTER_EMAIL", &config.committer_email);
    cmd.args(["commit-tree", tree, "-m", message]);
    for parent in parents {
        cmd.args(["-p", parent]);
    }
    let out = cmd.output()?;
    if !out.status.success() {
        return internal(format!(
            "git commit-tree failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_owned())
}
