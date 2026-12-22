//! `--smoke <report.json>`, for testing only: the real shell, with real windows and web views, is driven through the
//! same messages the launcher panel sends (`query`, `enter`, `escape`), and what AppKit then reports is checked: how
//! many windows there are, which one is key, where they are, what page each one loaded, and which program is in front.
//! Nothing outside this process is driven. The report is written as JSON and the exit code is 0 when every step passed.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use arca_desktop::catalog::AppId;
use arca_desktop::launcher::Prior;
use objc2_app_kit::NSWorkspace;
use serde_json::{Value, json};
use tao::event_loop::EventLoopWindowTarget;
use tao::window::WindowId;

use super::{Pid, Shell, UserEvent};

const STEP_LIMIT: Duration = Duration::from_secs(15);
const ALEX: &str = "hx470/alex";
const AUTOMAGIK: &str = "hx470/automagik";

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Step {
    AppsLoaded,
    LauncherShows,
    AlexOpens,
    AutomagikOpens,
    PreviousWindowFocusedInPlace,
    EscRestoresWindow,
    CloseForgets,
    ReopenMakesOne,
    EscRestoresProgram,
    Done,
}

impl Step {
    fn next(self) -> Step {
        use Step::*;
        match self {
            AppsLoaded => LauncherShows,
            LauncherShows => AlexOpens,
            AlexOpens => AutomagikOpens,
            AutomagikOpens => PreviousWindowFocusedInPlace,
            PreviousWindowFocusedInPlace => EscRestoresWindow,
            EscRestoresWindow => CloseForgets,
            CloseForgets => ReopenMakesOne,
            ReopenMakesOne => EscRestoresProgram,
            EscRestoresProgram | Done => Done,
        }
    }
}

type Frame = ((i32, i32), (u32, u32));

pub struct Smoke {
    report: PathBuf,
    step: Step,
    began: Instant,
    acted: bool,
    results: Vec<Value>,
    /// The document title each window's page reports, read back from the page itself.
    titles: Arc<Mutex<HashMap<WindowId, String>>>,
    asked: HashMap<WindowId, Instant>,
    /// The program in front when the smoke began, if it was another one.
    external: Option<Pid>,
    detail: Value,
    alex: Option<(WindowId, Frame)>,
    automagik: Option<WindowId>,
    selected_by_default: Option<String>,
    /// The exit code, once the report is written.
    finished: Option<i32>,
}

impl Smoke {
    pub fn new(report: PathBuf) -> Smoke {
        Smoke {
            report,
            step: Step::AppsLoaded,
            began: Instant::now(),
            acted: false,
            results: Vec::new(),
            titles: Arc::default(),
            asked: HashMap::new(),
            external: None,
            detail: Value::Null,
            alex: None,
            automagik: None,
            selected_by_default: None,
            finished: None,
        }
    }

    /// One look at the shell. Some(exit code) when the smoke is over.
    pub fn tick(
        &mut self,
        shell: &mut Shell,
        target: &EventLoopWindowTarget<UserEvent>,
    ) -> Option<i32> {
        if let Some(code) = self.finished {
            return Some(code);
        }
        if self.step == Step::Done {
            return Some(self.finish());
        }
        if !self.acted {
            self.acted = true;
            self.began = Instant::now();
            self.act(shell, target);
        }
        match self.check(shell) {
            Ok(()) => {
                self.record(true, Value::Null);
                self.advance();
            }
            Err(why) if self.began.elapsed() > STEP_LIMIT => {
                self.record(false, json!(why));
                // A failed step leaves what follows meaningless.
                return Some(self.finish());
            }
            Err(_) => {}
        }
        None
    }

    fn advance(&mut self) {
        self.step = self.step.next();
        self.acted = false;
        self.detail = Value::Null;
    }

    fn record(&mut self, ok: bool, why: Value) {
        self.results.push(json!({
            "step": format!("{:?}", self.step),
            "ok": ok,
            "ms": self.began.elapsed().as_millis() as u64,
            "detail": self.detail,
            "why": why,
        }));
    }

    fn finish(&mut self) -> i32 {
        let ok = self.results.iter().all(|r| r["ok"] == true) && self.results.len() == 9;
        let report = json!({ "ok": ok, "steps": self.results });
        let _ = std::fs::write(
            &self.report,
            serde_json::to_vec_pretty(&report).unwrap_or_default(),
        );
        let code = if ok { 0 } else { 1 };
        self.finished = Some(code);
        code
    }

    fn ipc(shell: &mut Shell, target: &EventLoopWindowTarget<UserEvent>, msg: Value) {
        shell.ipc(&msg.to_string(), target);
    }

    fn act(&mut self, shell: &mut Shell, target: &EventLoopWindowTarget<UserEvent>) {
        match self.step {
            Step::AppsLoaded | Step::Done => {}
            Step::LauncherShows => {
                let prior = shell.prior();
                if let Prior::External(pid) = prior {
                    self.external = Some(pid);
                }
                self.detail = json!({ "priorWasAnotherProgram": self.external.is_some() });
                let effects = shell.launcher.show(prior);
                shell.apply(effects, target);
            }
            Step::AlexOpens | Step::ReopenMakesOne => self.open(shell, target, "alex"),
            Step::AutomagikOpens => self.open(shell, target, "automagik"),
            Step::PreviousWindowFocusedInPlace => {
                if let Some(id) = shell.launcher.window_of(&AppId(ALEX.into())).copied() {
                    self.alex = frame(shell, id).map(|f| (id, f));
                }
                let prior = shell.prior();
                let effects = shell.launcher.show(prior);
                shell.apply(effects, target);
                let entries = shell.launcher.entries();
                self.selected_by_default = entries
                    .get(shell.launcher.selected())
                    .map(|e| e.id.0.clone());
                self.detail = json!({ "selectedByDefault": self.selected_by_default });
                // Enter with nothing typed.
                Self::ipc(shell, target, json!({"type": "enter"}));
            }
            Step::EscRestoresWindow => {
                let prior = shell.prior();
                self.detail = json!({ "priorWasAlex": matches!(prior, Prior::Window(id) if Some(id) == self.alex.map(|a| a.0)) });
                let effects = shell.launcher.show(prior);
                shell.apply(effects, target);
                Self::ipc(shell, target, json!({"type": "query", "text": "automagik"}));
                Self::ipc(shell, target, json!({"type": "escape"}));
            }
            Step::CloseForgets => {
                if let Some(id) = shell.launcher.window_of(&AppId(ALEX.into())).copied() {
                    shell.close_window(id);
                }
            }
            Step::EscRestoresProgram => {
                if let Some(pid) = self.external {
                    let effects = shell.launcher.show(Prior::External(pid));
                    shell.apply(effects, target);
                    Self::ipc(shell, target, json!({"type": "escape"}));
                }
            }
        }
    }

    fn open(&mut self, shell: &mut Shell, target: &EventLoopWindowTarget<UserEvent>, words: &str) {
        if !shell.launcher.is_visible() {
            let prior = shell.prior();
            let effects = shell.launcher.show(prior);
            shell.apply(effects, target);
        }
        Self::ipc(shell, target, json!({"type": "query", "text": words}));
        Self::ipc(shell, target, json!({"type": "enter"}));
    }

    /// The page's title, read from the page; asked again every half second until it answers.
    fn title(&mut self, shell: &Shell, id: WindowId) -> Option<String> {
        if let Some(t) = self
            .titles
            .lock()
            .ok()?
            .get(&id)
            .cloned()
            .filter(|t| !t.is_empty())
        {
            return Some(t);
        }
        let due = self
            .asked
            .get(&id)
            .is_none_or(|t| t.elapsed() > Duration::from_millis(500));
        if due && let Some(w) = shell.windows.get(&id) {
            self.asked.insert(id, Instant::now());
            let titles = self.titles.clone();
            let _ = w
                .webview
                .evaluate_script_with_callback("document.title", move |result| {
                    let title: String = serde_json::from_str(&result).unwrap_or_default();
                    if let Ok(mut map) = titles.lock() {
                        map.insert(id, title);
                    }
                });
        }
        None
    }

    fn check(&mut self, shell: &Shell) -> Result<(), String> {
        let alex = shell.launcher.window_of(&AppId(ALEX.into())).copied();
        let automagik = shell.launcher.window_of(&AppId(AUTOMAGIK.into())).copied();
        match self.step {
            Step::Done => Ok(()),
            Step::AppsLoaded => {
                let entries = shell.launcher.entries();
                let openable = |id: &str| entries.iter().any(|e| e.id.0 == id && e.openable);
                ensure(!shell.loading, "the apps are still loading")?;
                ensure(
                    openable(ALEX) && openable(AUTOMAGIK),
                    format!("rows: {entries:?}"),
                )
            }
            Step::LauncherShows => {
                ensure(shell.panel.is_visible(), "the panel is not visible")?;
                ensure(shell.panel.is_focused(), "the panel is not the key window")
            }
            Step::AlexOpens | Step::ReopenMakesOne => {
                let id = alex.ok_or("no Alex window")?;
                ensure(
                    shell.windows.len() == 2 - usize::from(self.step == Step::AlexOpens),
                    format!("{} windows", shell.windows.len()),
                )?;
                ensure(!shell.panel.is_visible(), "the panel is still visible")?;
                if self.step == Step::ReopenMakesOne {
                    ensure(
                        Some(id) != self.alex.map(|a| a.0),
                        "the closed window came back",
                    )?;
                }
                let title = self
                    .title(shell, id)
                    .ok_or("the Alex page has not answered")?;
                ensure(title == "Synthetic Alex", format!("title {title:?}"))?;
                ensure(
                    shell.windows[&id].window.is_focused(),
                    "the Alex window is not key",
                )?;
                self.detail = json!({ "windows": shell.windows.len(), "title": title });
                Ok(())
            }
            Step::AutomagikOpens => {
                let id = automagik.ok_or("no Automagik window")?;
                ensure(
                    shell.windows.len() == 2,
                    format!("{} windows", shell.windows.len()),
                )?;
                let title = self
                    .title(shell, id)
                    .ok_or("the Automagik page has not answered")?;
                ensure(title == "Synthetic Automagik", format!("title {title:?}"))?;
                ensure(
                    shell.windows[&id].window.is_focused(),
                    "the Automagik window is not key",
                )?;
                self.automagik = Some(id);
                self.detail = json!({ "windows": 2, "title": title });
                Ok(())
            }
            Step::PreviousWindowFocusedInPlace => {
                let (before_id, before) = self.alex.ok_or("Alex had no frame before")?;
                ensure(
                    self.selected_by_default.as_deref() == Some(ALEX),
                    format!("selected {:?}", self.selected_by_default),
                )?;
                ensure(
                    shell.windows.len() == 2,
                    format!("{} windows", shell.windows.len()),
                )?;
                ensure(alex == Some(before_id), "Alex is another window now")?;
                ensure(
                    shell.windows[&before_id].window.is_focused(),
                    "the Alex window is not key",
                )?;
                let after = frame(shell, before_id).ok_or("Alex has no frame")?;
                ensure(
                    after == before,
                    format!("moved or resized: {before:?} -> {after:?}"),
                )?;
                self.detail = json!({ "selectedByDefault": ALEX, "frame": format!("{after:?}"), "windows": 2 });
                Ok(())
            }
            Step::EscRestoresWindow => {
                let id = alex.ok_or("no Alex window")?;
                ensure(!shell.panel.is_visible(), "the panel is still visible")?;
                ensure(
                    shell.windows.len() == 2,
                    format!("{} windows", shell.windows.len()),
                )?;
                ensure(
                    shell.windows[&id].window.is_focused(),
                    "Alex did not get the focus back",
                )
            }
            Step::CloseForgets => {
                ensure(alex.is_none(), "Alex still has a window")?;
                ensure(
                    shell.windows.len() == 1 && automagik.is_some(),
                    format!("{} windows", shell.windows.len()),
                )?;
                ensure(
                    shell.launcher.open_windows() == 1,
                    "the launcher still counts the closed window",
                )
            }
            Step::EscRestoresProgram => {
                let Some(pid) = self.external else {
                    self.detail =
                        json!("skipped: no other program was in front when the smoke began");
                    return Ok(());
                };
                ensure(!shell.panel.is_visible(), "the panel is still visible")?;
                let front = NSWorkspace::sharedWorkspace()
                    .frontmostApplication()
                    .map(|a| a.processIdentifier());
                ensure(
                    front == Some(pid),
                    format!("front is {front:?}, expected {pid}"),
                )?;
                self.detail = json!({ "frontIsThePriorProgram": true });
                Ok(())
            }
        }
    }
}

fn frame(shell: &Shell, id: WindowId) -> Option<Frame> {
    let w = &shell.windows.get(&id)?.window;
    let p = w.outer_position().ok()?;
    let s = w.inner_size();
    Some(((p.x, p.y), (s.width, s.height)))
}

fn ensure(ok: bool, why: impl Into<String>) -> Result<(), String> {
    if ok { Ok(()) } else { Err(why.into()) }
}
