//! The macOS shell: the menu bar item, the launcher panel and one window per app, each a web view. It carries out what
//! [`Launcher`] decides and decides nothing itself.
//!
//! The host is a regular app: it has its own entry in Cmd-Tab and the Dock, and Cmd-` moves between its windows, so
//! Cmd-Tab keeps working as macOS has it. Nothing here reads keys outside its own windows except the shortcut a person
//! sets in the config (none by default), which macOS delivers without Accessibility permission.

use std::collections::HashMap;
use std::path::PathBuf;
use std::process::ExitCode;
use std::str::FromStr;

use arca_desktop::catalog::AppId;
use arca_desktop::config::{self, Config, Loaded};
use arca_desktop::launcher::{Effect, Launcher, Prior};
use global_hotkey::hotkey::HotKey;
use global_hotkey::{GlobalHotKeyEvent, GlobalHotKeyManager, HotKeyState};
use objc2_app_kit::{NSApplicationActivationOptions, NSRunningApplication, NSWorkspace};
use serde_json::{Value, json};
use tao::dpi::{LogicalPosition, LogicalSize};
use tao::event::{Event, StartCause, WindowEvent};
use tao::event_loop::{ControlFlow, EventLoopBuilder, EventLoopProxy, EventLoopWindowTarget};
use tao::platform::macos::{ActivationPolicy, EventLoopExtMacOS};
use tao::window::{Window, WindowBuilder, WindowId};
use tray_icon::menu::{AboutMetadata, Menu, MenuEvent, MenuItem, PredefinedMenuItem, Submenu};
use tray_icon::{Icon, MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent};
use wry::{WebView, WebViewBuilder};

mod smoke;

const LAUNCHER_HTML: &str = include_str!("launcher.html");
const LAUNCHER_SIZE: (f64, f64) = (640.0, 420.0);
const APP_SIZE: (f64, f64) = (1200.0, 820.0);

type Pid = i32;

enum UserEvent {
    Tray(TrayIconEvent),
    Menu(MenuEvent),
    HotKey(GlobalHotKeyEvent),
    Ipc(String),
    Loaded(u64, Loaded),
}

struct AppWindow {
    // Fields drop in order: the web view before its window.
    pub(super) webview: WebView,
    window: Window,
}

struct Shell {
    launcher: Launcher<WindowId, Pid>,
    panel_view: WebView,
    panel: Window,
    windows: HashMap<WindowId, AppWindow>,
    /// The app window that had the focus last, while this host was in front.
    focused: Option<WindowId>,
    /// What the last action could not do; cleared when the person types.
    notice: Option<String>,
    /// What the last load of the apps could not read.
    load_notice: Option<String>,
    loading: bool,
    /// The number of the latest load: an older one that answers late is dropped.
    generation: u64,
    config: Config,
    proxy: EventLoopProxy<UserEvent>,
    /// Kept so the menu bar item stays.
    tray: Option<TrayIcon>,
}

pub fn run(_path: PathBuf, config: Config, smoke_report: Option<PathBuf>) -> ExitCode {
    let mut event_loop = EventLoopBuilder::<UserEvent>::with_user_event().build();
    event_loop.set_activation_policy(ActivationPolicy::Regular);
    let proxy = event_loop.create_proxy();

    {
        let p = proxy.clone();
        TrayIconEvent::set_event_handler(Some(move |e| {
            let _ = p.send_event(UserEvent::Tray(e));
        }));
        let p = std::sync::Mutex::new(proxy.clone());
        MenuEvent::set_event_handler(Some(std::sync::Arc::new(move |e| {
            let _ = p.lock().map(|p| p.send_event(UserEvent::Menu(e)));
        })));
        let p = std::sync::Mutex::new(proxy.clone());
        GlobalHotKeyEvent::set_event_handler(Some(move |e| {
            let _ = p.lock().map(|p| p.send_event(UserEvent::HotKey(e)));
        }));
    }

    // The app's own menu, so copy, paste and close work in every window.
    let app_menu = Menu::new();
    let about = AboutMetadata {
        name: Some("Arca Desktop".into()),
        ..Default::default()
    };
    let _ = app_menu.append_items(&[
        &Submenu::with_items(
            "Arca Desktop",
            true,
            &[
                &PredefinedMenuItem::about(None, Some(about)),
                &PredefinedMenuItem::separator(),
                &PredefinedMenuItem::hide(None),
                &PredefinedMenuItem::hide_others(None),
                &PredefinedMenuItem::separator(),
                &PredefinedMenuItem::quit(None),
            ],
        )
        .expect("app submenu"),
        &Submenu::with_items(
            "Edit",
            true,
            &[
                &PredefinedMenuItem::undo(None),
                &PredefinedMenuItem::redo(None),
                &PredefinedMenuItem::separator(),
                &PredefinedMenuItem::cut(None),
                &PredefinedMenuItem::copy(None),
                &PredefinedMenuItem::paste(None),
                &PredefinedMenuItem::select_all(None),
            ],
        )
        .expect("edit submenu"),
        &Submenu::with_items(
            "Window",
            true,
            &[
                &PredefinedMenuItem::minimize(None),
                &PredefinedMenuItem::close_window(None),
            ],
        )
        .expect("window submenu"),
    ]);
    app_menu.init_for_nsapp();

    let open_item = MenuItem::new("Open Launcher", true, None);
    let reload_item = MenuItem::new("Reload Apps", true, None);
    let quit_item = MenuItem::new("Quit Arca Desktop", true, None);
    let tray_menu = Menu::new();
    let _ = tray_menu.append_items(&[
        &open_item,
        &reload_item,
        &PredefinedMenuItem::separator(),
        &quit_item,
    ]);

    let panel = WindowBuilder::new()
        .with_title("Arca")
        .with_decorations(false)
        .with_resizable(false)
        .with_always_on_top(true)
        .with_visible(false)
        .with_inner_size(LogicalSize::new(LAUNCHER_SIZE.0, LAUNCHER_SIZE.1))
        .build(&event_loop)
        .expect("the launcher panel");
    let p = proxy.clone();
    let panel_view = WebViewBuilder::new()
        .with_html(LAUNCHER_HTML)
        .with_ipc_handler(move |req| {
            let _ = p.send_event(UserEvent::Ipc(req.body().clone()));
        })
        .build(&panel)
        .expect("the launcher view");

    // No shortcut unless the config sets one. One that cannot be registered is said once; the menu bar item still
    // works.
    let mut hotkeys: Option<(GlobalHotKeyManager, HotKey)> = None;
    let mut start_notice = None;
    if let Some(text) = &config.shortcut {
        match (HotKey::from_str(text), GlobalHotKeyManager::new()) {
            (Ok(key), Ok(manager)) => match manager.register(key) {
                Ok(()) => hotkeys = Some((manager, key)),
                Err(e) => {
                    start_notice = Some(format!("The shortcut {text} could not be registered: {e}"))
                }
            },
            (Err(e), _) => {
                start_notice = Some(format!("The shortcut {text} is not understood: {e}"))
            }
            (_, Err(e)) => start_notice = Some(format!("Shortcuts are not available: {e}")),
        }
    }

    let mut shell = Shell {
        launcher: Launcher::new(Vec::new()),
        panel_view,
        panel,
        windows: HashMap::new(),
        focused: None,
        notice: start_notice,
        load_notice: None,
        loading: true,
        generation: 0,
        config,
        proxy,
        tray: None,
    };

    let mut smoke = smoke_report.map(smoke::Smoke::new);

    event_loop.run(move |event, target, control_flow| {
        *control_flow = ControlFlow::Wait;
        if let Some(run) = smoke.as_mut() {
            match run.tick(&mut shell, target) {
                Some(code) => *control_flow = ControlFlow::ExitWithCode(code),
                None => {
                    *control_flow = ControlFlow::WaitUntil(
                        std::time::Instant::now() + std::time::Duration::from_millis(100),
                    )
                }
            }
        }
        match event {
            Event::NewEvents(StartCause::Init) => {
                shell.tray = TrayIconBuilder::new()
                    .with_menu(Box::new(tray_menu.clone()))
                    .with_menu_on_left_click(false)
                    .with_tooltip("Arca Desktop")
                    .with_icon_templated(tray_glyph())
                    .build()
                    .ok();
                if shell.tray.is_none() {
                    eprintln!("arca-desktop: the menu bar item could not be made");
                }
                shell.reload();
            }
            Event::UserEvent(UserEvent::Tray(TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            })) => {
                let prior = shell.prior();
                let effects = shell.launcher.toggle(prior);
                shell.apply(effects, target);
            }
            Event::UserEvent(UserEvent::Tray(_)) => {}
            Event::UserEvent(UserEvent::HotKey(e)) => {
                if e.state == HotKeyState::Pressed
                    && hotkeys.as_ref().is_some_and(|(_, k)| k.id() == e.id)
                {
                    let prior = shell.prior();
                    let effects = shell.launcher.toggle(prior);
                    shell.apply(effects, target);
                }
            }
            Event::UserEvent(UserEvent::Menu(e)) => {
                if e.id == *open_item.id() {
                    let prior = shell.prior();
                    let effects = shell.launcher.show(prior);
                    shell.apply(effects, target);
                } else if e.id == *reload_item.id() {
                    shell.reload();
                } else if e.id == *quit_item.id() {
                    *control_flow = ControlFlow::Exit;
                }
            }
            Event::UserEvent(UserEvent::Ipc(body)) => shell.ipc(&body, target),
            Event::UserEvent(UserEvent::Loaded(generation, loaded)) => {
                if generation == shell.generation {
                    shell.loading = false;
                    shell.load_notice =
                        (!loaded.problems.is_empty()).then(|| loaded.problems.join(" · "));
                    shell.launcher.set_catalog(loaded.apps);
                    shell.render(false);
                }
            }
            Event::WindowEvent {
                window_id,
                event: WindowEvent::Focused(false),
                ..
            } if window_id == shell.panel.id() => {
                let effects = shell.launcher.blurred();
                shell.apply(effects, target);
            }
            Event::WindowEvent { window_id, .. } if window_id == shell.panel.id() => {}
            Event::WindowEvent {
                window_id, event, ..
            } => match event {
                WindowEvent::Focused(true) => {
                    shell.focused = Some(window_id);
                    shell.launcher.focused(&window_id);
                }
                // Minimised, or another window took the key: it is no longer the one in front.
                WindowEvent::Focused(false) if shell.focused == Some(window_id) => {
                    shell.focused = None;
                }
                WindowEvent::CloseRequested | WindowEvent::Destroyed => {
                    shell.close_window(window_id)
                }
                _ => {}
            },
            _ => {}
        }
    });
}

impl Shell {
    /// An app window closes: it is dropped and forgotten. Closing the last one keeps the host in the menu bar.
    fn close_window(&mut self, id: WindowId) {
        self.windows.remove(&id);
        if self.focused == Some(id) {
            self.focused = None;
        }
        self.launcher.closed(&id);
        self.render(false);
    }

    /// What has the focus now: another program, or one of this host's windows.
    fn prior(&self) -> Prior<WindowId, Pid> {
        let Some(front) = NSWorkspace::sharedWorkspace().frontmostApplication() else {
            return Prior::Nothing;
        };
        let pid = front.processIdentifier();
        if pid == std::process::id() as Pid {
            // AppKit's key window first: the focus events that keep `focused` arrive after the change they report.
            let key = self
                .windows
                .iter()
                .find(|(_, w)| w.window.is_focused())
                .map(|(id, _)| *id);
            match key.or(self.focused.filter(|id| self.windows.contains_key(id))) {
                Some(id) => Prior::Window(id),
                None => Prior::Nothing,
            }
        } else {
            Prior::External(pid)
        }
    }

    fn reload(&mut self) {
        self.loading = true;
        self.generation += 1;
        let generation = self.generation;
        let config = self.config.clone();
        let proxy = self.proxy.clone();
        std::thread::spawn(move || {
            let _ = proxy.send_event(UserEvent::Loaded(generation, config::load_apps(&config)));
        });
        self.render(false);
    }

    /// The panel's rows. `reset` also writes the search field, which happens only when the panel is shown: a render
    /// answering a keystroke never writes it, so typing fast or composing with an input method loses nothing.
    fn render(&self, reset: bool) {
        let state = json!({
            "query": self.launcher.query(),
            "reset": reset,
            "selected": self.launcher.selected(),
            "rows": self.launcher.entries(),
            "notice": self.notice.as_ref().or(self.load_notice.as_ref()),
            "loading": self.loading,
        });
        let _ = self
            .panel_view
            .evaluate_script(&format!("window.render && window.render({state})"));
    }

    fn ipc(&mut self, body: &str, target: &EventLoopWindowTarget<UserEvent>) {
        let Ok(msg) = serde_json::from_str::<Value>(body) else {
            return;
        };
        let effects = match msg["type"].as_str() {
            Some("query") => {
                self.notice = None;
                self.launcher.set_query(msg["text"].as_str().unwrap_or(""));
                Vec::new()
            }
            Some("move") => {
                self.launcher
                    .move_selection(msg["delta"].as_i64().unwrap_or(0) as isize);
                Vec::new()
            }
            Some("pick") => {
                self.launcher
                    .select(msg["index"].as_u64().map_or(usize::MAX, |i| i as usize));
                self.launcher.enter()
            }
            Some("enter") => self.launcher.enter(),
            Some("escape") => self.launcher.escape(),
            _ => Vec::new(),
        };
        self.apply(effects, target);
    }

    fn apply(
        &mut self,
        effects: Vec<Effect<WindowId, Pid>>,
        target: &EventLoopWindowTarget<UserEvent>,
    ) {
        for effect in effects {
            match effect {
                Effect::ShowLauncher => self.show_panel(),
                Effect::HideLauncher => self.panel.set_visible(false),
                Effect::Focus(id) => self.focus(id),
                Effect::Open { id, title, url } => self.open(id, &title, &url, target),
                Effect::Restore(Prior::Window(id)) => self.focus(id),
                Effect::Restore(Prior::External(pid)) => {
                    if let Some(app) =
                        NSRunningApplication::runningApplicationWithProcessIdentifier(pid)
                    {
                        app.activateWithOptions(NSApplicationActivationOptions::empty());
                    }
                }
                Effect::Restore(Prior::Nothing) => {}
                Effect::Notice(text) => self.notice = Some(text),
            }
        }
        self.render(false);
    }

    /// The panel, centred near the top of the screen it is on, in front, with the search field focused.
    fn show_panel(&mut self) {
        self.render(true);
        if let Some(monitor) = self
            .panel
            .current_monitor()
            .or_else(|| self.panel.primary_monitor())
        {
            let scale = monitor.scale_factor();
            let pos = monitor.position().to_logical::<f64>(scale);
            let size = monitor.size().to_logical::<f64>(scale);
            self.panel.set_outer_position(LogicalPosition::new(
                pos.x + (size.width - LAUNCHER_SIZE.0) / 2.0,
                pos.y + size.height * 0.2,
            ));
        }
        self.panel.set_visible(true);
        self.panel.set_focus();
        let _ = self.panel_view.focus();
        let _ = self
            .panel_view
            .evaluate_script("window.focusInput && window.focusInput()");
    }

    /// An existing window to the front as it is: never moved, resized or made again.
    fn focus(&self, id: WindowId) {
        if let Some(w) = self.windows.get(&id) {
            if w.window.is_minimized() {
                w.window.set_minimized(false);
                // tao's set_focus does nothing while the window is still animating out of the Dock, so the host is
                // brought to the front itself; the window becomes key as it comes back.
                NSRunningApplication::currentApplication()
                    .activateWithOptions(NSApplicationActivationOptions::empty());
            }
            w.window.set_focus();
        }
    }

    fn open(
        &mut self,
        id: AppId,
        title: &str,
        url: &str,
        target: &EventLoopWindowTarget<UserEvent>,
    ) {
        let window = match WindowBuilder::new()
            .with_title(title)
            .with_inner_size(LogicalSize::new(APP_SIZE.0, APP_SIZE.1))
            .build(target)
        {
            Ok(w) => w,
            Err(e) => {
                self.launcher.open_failed(&id);
                self.notice = Some(format!("{title}: the window could not be made: {e}"));
                return;
            }
        };
        let webview = match WebViewBuilder::new().with_url(url).build(&window) {
            Ok(v) => v,
            Err(e) => {
                self.launcher.open_failed(&id);
                self.notice = Some(format!("{title}: the page could not be opened: {e}"));
                return;
            }
        };
        let handle = window.id();
        window.set_focus();
        self.windows.insert(handle, AppWindow { webview, window });
        self.focused = Some(handle);
        self.launcher.opened(id, handle);
    }
}

/// The menu bar glyph: a ring open at the bottom, drawn as a template image so macOS colours it for light and dark menu
/// bars.
fn tray_glyph() -> Icon {
    const N: u32 = 36;
    let mut rgba = Vec::with_capacity((N * N * 4) as usize);
    let c = (N as f64 - 1.0) / 2.0;
    for y in 0..N {
        for x in 0..N {
            let d = ((x as f64 - c).powi(2) + (y as f64 - c).powi(2)).sqrt();
            let on = d <= 15.0 && !(d > 7.0 && d < 10.5 && y as f64 > c);
            rgba.extend_from_slice(&[0, 0, 0, if on { 255 } else { 0 }]);
        }
    }
    Icon::from_rgba(rgba, N, N).expect("the glyph")
}
