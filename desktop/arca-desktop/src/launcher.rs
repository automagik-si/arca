//! The launcher's state, apart from any window system. The shell tells it what happened (shown, typed, Enter, Esc, a
//! window opened, took focus or closed) and does the effects it answers, in order. Everything the launcher decides is
//! here, so it is tested without a screen.
//!
//! `W` is the shell's handle for one of its app windows; `P` is what it needs to bring another program back to the
//! front.

use std::collections::{HashMap, HashSet};

use serde::Serialize;

use crate::catalog::{App, AppId};
use crate::search::score;

/// What had the focus when the launcher was shown, and gets it back on Esc.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Prior<W, P> {
    /// One of this host's app windows.
    Window(W),
    /// Another program.
    External(P),
    Nothing,
}

/// What the shell does, in order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Effect<W, P> {
    ShowLauncher,
    HideLauncher,
    /// Bring an existing window to the front as it is: same window, same monitor, same place and size.
    Focus(W),
    /// Make the app's window: one window, of its own, that the person can move anywhere. The shell answers `opened` or
    /// `open_failed`.
    Open {
        id: AppId,
        title: String,
        url: String,
    },
    /// Give the focus back to what had it before the launcher was shown.
    Restore(Prior<W, P>),
    /// A sentence for the person, the launcher stays shown.
    Notice(String),
}

/// One row of the launcher.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Entry {
    pub id: AppId,
    pub title: String,
    pub detail: String,
    /// Whether it has a window already: those come first.
    pub open: bool,
    /// Whether Enter does anything: an app with no address and no window does not.
    pub openable: bool,
}

struct Window<W> {
    handle: W,
    app: App,
}

pub struct Launcher<W, P> {
    catalog: Vec<App>,
    windows: HashMap<AppId, Window<W>>,
    /// Identities with a window, the most recently focused first.
    recent: Vec<AppId>,
    /// Identities whose window is being made, so a second Enter never makes a second window.
    pending: HashSet<AppId>,
    visible: bool,
    prior: Prior<W, P>,
    query: String,
    rows: Vec<AppId>,
    selected: usize,
}

impl<W: Clone + PartialEq, P: Clone> Launcher<W, P> {
    pub fn new(catalog: Vec<App>) -> Self {
        let mut launcher = Launcher {
            catalog,
            windows: HashMap::new(),
            recent: Vec::new(),
            pending: HashSet::new(),
            visible: false,
            prior: Prior::Nothing,
            query: String::new(),
            rows: Vec::new(),
            selected: 0,
        };
        launcher.rank();
        launcher
    }

    /// A new list of apps. A window already open stays open and listed, whatever the list says.
    pub fn set_catalog(&mut self, catalog: Vec<App>) {
        self.catalog = catalog;
        self.rerank_keeping_selection();
    }

    /// The rows again, with the same app selected when it is still listed, so a row never changes under the person.
    fn rerank_keeping_selection(&mut self) {
        let keep = self.rows.get(self.selected).cloned();
        let index = self.selected;
        self.rank();
        self.selected = keep
            .and_then(|id| self.rows.iter().position(|r| *r == id))
            .unwrap_or_else(|| index.min(self.rows.len().saturating_sub(1)));
    }

    pub fn is_visible(&self) -> bool {
        self.visible
    }

    pub fn query(&self) -> &str {
        &self.query
    }

    pub fn selected(&self) -> usize {
        self.selected
    }

    pub fn window_of(&self, id: &AppId) -> Option<&W> {
        self.windows.get(id).map(|w| &w.handle)
    }

    pub fn id_of(&self, handle: &W) -> Option<&AppId> {
        self.windows
            .iter()
            .find(|(_, w)| w.handle == *handle)
            .map(|(id, _)| id)
    }

    pub fn open_windows(&self) -> usize {
        self.windows.len()
    }

    /// The app behind an identity: the list's, or the one its open window was made from.
    fn app(&self, id: &AppId) -> Option<&App> {
        self.catalog
            .iter()
            .find(|a| a.id == *id)
            .or_else(|| self.windows.get(id).map(|w| &w.app))
    }

    /// The rows for the query: apps with a window first, the most recently focused first, then the others by how well
    /// they match and by title.
    fn rank(&mut self) {
        let mut open: Vec<AppId> = self
            .recent
            .iter()
            .filter(|id| {
                self.app(id)
                    .is_some_and(|a| score(&self.query, a).is_some())
            })
            .cloned()
            .collect();
        let mut rest: Vec<(u32, String, AppId)> = self
            .catalog
            .iter()
            .filter(|a| !self.windows.contains_key(&a.id))
            .filter_map(|a| {
                score(&self.query, a).map(|s| (s, a.title.to_lowercase(), a.id.clone()))
            })
            .collect();
        rest.sort_by(|a, b| {
            b.0.cmp(&a.0)
                .then_with(|| a.1.cmp(&b.1))
                .then_with(|| a.2.cmp(&b.2))
        });
        open.extend(rest.into_iter().map(|(_, _, id)| id));
        self.rows = open;
    }

    /// The row selected when nothing is typed: the window used before the current one, as Cmd-Tab would pick, so Enter
    /// switches back. With another program in front, the most recent window; with no window, the first row.
    fn default_selection(&self) -> usize {
        let current = match &self.prior {
            Prior::Window(handle) => self.id_of(handle).cloned(),
            _ => None,
        };
        self.rows
            .iter()
            .position(|id| self.windows.contains_key(id) && Some(id) != current.as_ref())
            .unwrap_or(0)
    }

    pub fn entries(&self) -> Vec<Entry> {
        self.rows
            .iter()
            .filter_map(|id| {
                let app = self.app(id)?;
                let open = self.windows.contains_key(id);
                let detail = match (&app.url, app.template.is_empty()) {
                    (None, _) if !open => "no web address on the node".to_string(),
                    (_, false) => format!("{} · {}", app.template, app.id),
                    _ => app.id.to_string(),
                };
                Some(Entry {
                    id: id.clone(),
                    title: app.title.clone(),
                    detail,
                    open,
                    openable: open || app.url.is_some(),
                })
            })
            .collect()
    }

    /// The launcher is asked for (menu bar, or the shortcut when one is set). `prior` is what has the focus now.
    pub fn show(&mut self, prior: Prior<W, P>) -> Vec<Effect<W, P>> {
        if self.visible {
            return vec![Effect::ShowLauncher];
        }
        self.visible = true;
        self.prior = prior;
        self.query.clear();
        self.rank();
        self.selected = self.default_selection();
        vec![Effect::ShowLauncher]
    }

    /// Shown, it goes away as Esc does; hidden, it is shown.
    pub fn toggle(&mut self, prior: Prior<W, P>) -> Vec<Effect<W, P>> {
        if self.visible {
            self.escape()
        } else {
            self.show(prior)
        }
    }

    pub fn set_query(&mut self, query: &str) {
        self.query = query.to_string();
        self.rank();
        self.selected = if self.query.trim().is_empty() {
            self.default_selection()
        } else {
            0
        };
    }

    pub fn move_selection(&mut self, delta: isize) {
        if self.rows.is_empty() {
            self.selected = 0;
            return;
        }
        let n = self.rows.len() as isize;
        self.selected = ((self.selected as isize + delta).rem_euclid(n)) as usize;
    }

    pub fn select(&mut self, index: usize) {
        if index < self.rows.len() {
            self.selected = index;
        }
    }

    /// Enter: the selected app's window if it has one, as it is; otherwise its own new window.
    pub fn enter(&mut self) -> Vec<Effect<W, P>> {
        let Some(id) = self.rows.get(self.selected).cloned() else {
            return Vec::new();
        };
        if let Some(window) = self.windows.get(&id) {
            let handle = window.handle.clone();
            self.visible = false;
            self.touch(&id);
            return vec![Effect::HideLauncher, Effect::Focus(handle)];
        }
        if self.pending.contains(&id) {
            self.visible = false;
            return vec![Effect::HideLauncher];
        }
        let Some(app) = self.app(&id).cloned() else {
            return Vec::new();
        };
        let Some(url) = app.url.clone() else {
            return vec![Effect::Notice(format!(
                "{} has no web address the node names: publish it or give it a route.",
                app.title
            ))];
        };
        self.visible = false;
        self.pending.insert(id.clone());
        vec![
            Effect::HideLauncher,
            Effect::Open {
                id,
                title: app.title,
                url,
            },
        ]
    }

    /// Esc: the launcher goes and what had the focus before gets it back.
    pub fn escape(&mut self) -> Vec<Effect<W, P>> {
        if !self.visible {
            return Vec::new();
        }
        self.visible = false;
        let prior = match std::mem::replace(&mut self.prior, Prior::Nothing) {
            Prior::Window(handle) if self.id_of(&handle).is_none() => Prior::Nothing,
            other => other,
        };
        vec![Effect::HideLauncher, Effect::Restore(prior)]
    }

    /// The launcher lost the focus to something the person chose: it goes, and nothing is restored.
    pub fn blurred(&mut self) -> Vec<Effect<W, P>> {
        if !self.visible {
            return Vec::new();
        }
        self.visible = false;
        self.prior = Prior::Nothing;
        vec![Effect::HideLauncher]
    }

    /// The shell made the window an `Open` asked for.
    pub fn opened(&mut self, id: AppId, handle: W) {
        self.pending.remove(&id);
        let app = match self.app(&id).cloned() {
            Some(app) => app,
            None => return,
        };
        self.windows.insert(id.clone(), Window { handle, app });
        self.touch(&id);
    }

    pub fn open_failed(&mut self, id: &AppId) {
        self.pending.remove(id);
    }

    /// One of the app windows took the focus, by the launcher or by the person (a click, Cmd-Tab, Cmd-`).
    pub fn focused(&mut self, handle: &W) {
        if let Some(id) = self.id_of(handle).cloned() {
            self.touch(&id);
        }
    }

    /// An app window closed: it is forgotten, so the next Enter on that app makes one new window.
    pub fn closed(&mut self, handle: &W) -> Option<AppId> {
        let id = self.id_of(handle)?.clone();
        self.windows.remove(&id);
        self.recent.retain(|r| *r != id);
        if matches!(&self.prior, Prior::Window(h) if h == handle) {
            self.prior = Prior::Nothing;
        }
        self.rerank_keeping_selection();
        Some(id)
    }

    fn touch(&mut self, id: &AppId) {
        self.recent.retain(|r| r != id);
        self.recent.insert(0, id.clone());
        self.rerank_keeping_selection();
    }
}
