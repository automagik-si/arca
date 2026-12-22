//! What the launcher decides, with numbered windows standing for the shell's and numbered programs for other apps.

use arca_desktop::catalog::{App, AppId};
use arca_desktop::launcher::{Effect, Launcher, Prior};

type L = Launcher<u32, u32>;

fn app(id: &str, title: &str, template: &str, url: Option<&str>) -> App {
    App {
        id: AppId(id.into()),
        title: title.into(),
        template: template.into(),
        url: url.map(Into::into),
        state: "running".into(),
    }
}

fn catalog() -> Vec<App> {
    vec![
        app(
            "hx470/alex",
            "Alex",
            "alex",
            Some("https://alex.example.test/"),
        ),
        app(
            "hx470/automagik",
            "Automagik",
            "automagik",
            Some("https://arca-automagik.example.ts.net:8443/"),
        ),
        app("hx470/omni-api", "Omni (omni-api)", "omni-api", None),
        app("local/notes", "Notes", "", Some("http://127.0.0.1:8080/")),
    ]
}

fn id(s: &str) -> AppId {
    AppId(s.into())
}

fn titles(l: &L) -> Vec<String> {
    l.entries().into_iter().map(|e| e.title).collect()
}

/// Opens `query`'s first row from behind program 100, and has the shell answer with window `handle`.
fn open(l: &mut L, query: &str, handle: u32) {
    l.show(Prior::External(100));
    l.set_query(query);
    let effects = l.enter();
    let Some(Effect::Open { id, .. }) = effects.last().cloned() else {
        panic!("{query}: {effects:?}")
    };
    l.opened(id, handle);
}

#[test]
fn a_missing_app_gets_its_own_window_at_its_address() {
    let mut l = L::new(catalog());
    l.show(Prior::External(100));
    l.set_query("alex");
    assert_eq!(
        l.enter(),
        vec![
            Effect::HideLauncher,
            Effect::Open {
                id: id("hx470/alex"),
                title: "Alex".into(),
                url: "https://alex.example.test/".into()
            }
        ]
    );
    assert!(!l.is_visible());
}

#[test]
fn an_app_with_a_window_is_focused_and_never_opened_again() {
    let mut l = L::new(catalog());
    open(&mut l, "alex", 1);
    l.show(Prior::External(100));
    l.set_query("alex");
    let effects = l.enter();
    assert_eq!(effects, vec![Effect::HideLauncher, Effect::Focus(1)]);
    // Focus carries the window alone: there is no effect that moves, resizes or makes a window.
    assert!(!effects.iter().any(|e| matches!(e, Effect::Open { .. })));
    assert_eq!(l.open_windows(), 1);
}

#[test]
fn a_second_enter_while_the_window_is_being_made_makes_no_second_window() {
    let mut l = L::new(catalog());
    l.show(Prior::External(100));
    l.set_query("automagik");
    assert!(matches!(l.enter().last(), Some(Effect::Open { .. })));
    l.show(Prior::External(100));
    l.set_query("automagik");
    assert_eq!(l.enter(), vec![Effect::HideLauncher]);
}

#[test]
fn windows_already_open_come_first() {
    let mut l = L::new(catalog());
    l.show(Prior::Nothing);
    assert_eq!(
        titles(&l),
        ["Alex", "Automagik", "Notes", "Omni (omni-api)"]
    );
    open(&mut l, "notes", 1);
    open(&mut l, "automagik", 2);
    l.show(Prior::Window(2));
    assert_eq!(
        titles(&l),
        ["Automagik", "Notes", "Alex", "Omni (omni-api)"]
    );
    let open: Vec<bool> = l.entries().iter().map(|e| e.open).collect();
    assert_eq!(open, [true, true, false, false]);
}

#[test]
fn the_previous_window_is_selected_by_default_so_enter_switches_back() {
    let mut l = L::new(catalog());
    open(&mut l, "alex", 1);
    open(&mut l, "automagik", 2);
    // Automagik (2) is in front; the window used before it is Alex (1).
    l.show(Prior::Window(2));
    assert_eq!(l.entries()[l.selected()].title, "Alex");
    assert_eq!(l.enter(), vec![Effect::HideLauncher, Effect::Focus(1)]);
    // And back again: now Alex is in front, Automagik is the previous one.
    l.show(Prior::Window(1));
    assert_eq!(l.entries()[l.selected()].title, "Automagik");
    assert_eq!(l.enter(), vec![Effect::HideLauncher, Effect::Focus(2)]);
}

#[test]
fn with_another_program_in_front_the_most_recent_window_is_selected() {
    let mut l = L::new(catalog());
    open(&mut l, "alex", 1);
    open(&mut l, "automagik", 2);
    l.focused(&1);
    l.show(Prior::External(100));
    assert_eq!(l.entries()[l.selected()].title, "Alex");
}

#[test]
fn clearing_the_query_selects_the_previous_window_again() {
    let mut l = L::new(catalog());
    open(&mut l, "alex", 1);
    open(&mut l, "automagik", 2);
    l.show(Prior::Window(2));
    l.set_query("no");
    assert_eq!(l.selected(), 0);
    l.set_query("");
    assert_eq!(l.entries()[l.selected()].title, "Alex");
}

#[test]
fn focus_from_outside_the_launcher_counts_as_use() {
    let mut l = L::new(catalog());
    open(&mut l, "alex", 1);
    open(&mut l, "automagik", 2);
    open(&mut l, "notes", 3);
    // The person moves to Alex by a click or Cmd-`.
    l.focused(&1);
    l.show(Prior::Window(1));
    assert_eq!(titles(&l)[..3], ["Alex", "Notes", "Automagik"]);
    assert_eq!(l.entries()[l.selected()].title, "Notes");
}

#[test]
fn escape_gives_the_focus_back_to_another_program() {
    let mut l = L::new(catalog());
    l.show(Prior::External(42));
    l.set_query("al");
    assert_eq!(
        l.escape(),
        vec![Effect::HideLauncher, Effect::Restore(Prior::External(42))]
    );
    assert!(!l.is_visible());
    assert_eq!(l.escape(), vec![]);
}

#[test]
fn escape_gives_the_focus_back_to_the_app_window_that_had_it() {
    let mut l = L::new(catalog());
    open(&mut l, "alex", 7);
    l.show(Prior::Window(7));
    assert_eq!(
        l.escape(),
        vec![Effect::HideLauncher, Effect::Restore(Prior::Window(7))]
    );
}

#[test]
fn escape_restores_nothing_when_that_window_closed_meanwhile() {
    let mut l = L::new(catalog());
    open(&mut l, "alex", 7);
    l.show(Prior::Window(7));
    l.closed(&7);
    assert_eq!(
        l.escape(),
        vec![Effect::HideLauncher, Effect::Restore(Prior::Nothing)]
    );
}

#[test]
fn toggling_a_shown_launcher_is_escape() {
    let mut l = L::new(catalog());
    l.toggle(Prior::External(9));
    assert!(l.is_visible());
    assert_eq!(
        l.toggle(Prior::External(1)),
        vec![Effect::HideLauncher, Effect::Restore(Prior::External(9))]
    );
}

#[test]
fn losing_the_focus_hides_the_launcher_and_restores_nothing() {
    let mut l = L::new(catalog());
    l.show(Prior::External(9));
    assert_eq!(l.blurred(), vec![Effect::HideLauncher]);
    assert_eq!(l.blurred(), vec![]);
}

#[test]
fn a_closed_window_is_forgotten_and_reopening_makes_exactly_one() {
    let mut l = L::new(catalog());
    open(&mut l, "alex", 1);
    assert_eq!(l.closed(&1), Some(id("hx470/alex")));
    assert_eq!(l.open_windows(), 0);
    assert_eq!(l.window_of(&id("hx470/alex")), None);
    l.show(Prior::External(100));
    l.set_query("alex");
    let effects = l.enter();
    assert_eq!(
        effects
            .iter()
            .filter(|e| matches!(e, Effect::Open { .. }))
            .count(),
        1
    );
    l.opened(id("hx470/alex"), 5);
    assert_eq!(l.window_of(&id("hx470/alex")), Some(&5));
    // A second close of the old handle changes nothing.
    assert_eq!(l.closed(&1), None);
    assert_eq!(l.open_windows(), 1);
}

#[test]
fn a_failed_open_can_be_tried_again() {
    let mut l = L::new(catalog());
    l.show(Prior::Nothing);
    l.set_query("alex");
    l.enter();
    l.open_failed(&id("hx470/alex"));
    l.show(Prior::Nothing);
    l.set_query("alex");
    assert!(matches!(l.enter().last(), Some(Effect::Open { .. })));
}

#[test]
fn an_app_with_no_address_says_so_and_the_launcher_stays() {
    let mut l = L::new(catalog());
    l.show(Prior::Nothing);
    l.set_query("omni");
    let effects = l.enter();
    assert!(
        matches!(effects.as_slice(), [Effect::Notice(_)]),
        "{effects:?}"
    );
    assert!(l.is_visible());
    let e = &l.entries()[0];
    assert!(!e.openable);
}

#[test]
fn search_matches_title_template_and_letters_in_order() {
    let mut l = L::new(catalog());
    l.show(Prior::Nothing);
    l.set_query("AUTO");
    assert_eq!(titles(&l), ["Automagik"]);
    l.set_query("omni-api");
    assert_eq!(titles(&l), ["Omni (omni-api)"]);
    l.set_query("amk");
    assert_eq!(titles(&l), ["Automagik"]);
    l.set_query("zzz");
    assert!(l.entries().is_empty());
    assert_eq!(l.enter(), vec![]);
}

#[test]
fn moving_the_selection_wraps() {
    let mut l = L::new(catalog());
    l.show(Prior::Nothing);
    l.move_selection(-1);
    assert_eq!(l.selected(), 3);
    l.move_selection(1);
    assert_eq!(l.selected(), 0);
}

#[test]
fn an_open_window_stays_listed_when_its_app_leaves_the_catalog() {
    let mut l = L::new(catalog());
    open(&mut l, "alex", 1);
    l.set_catalog(vec![]);
    l.show(Prior::External(1));
    assert_eq!(titles(&l), ["Alex"]);
    assert_eq!(l.enter(), vec![Effect::HideLauncher, Effect::Focus(1)]);
}

#[test]
fn the_selected_app_stays_selected_when_a_window_closes_under_the_launcher() {
    let mut l = L::new(catalog());
    open(&mut l, "alex", 1);
    open(&mut l, "automagik", 2);
    open(&mut l, "notes", 3);
    l.show(Prior::External(100));
    l.set_query("");
    l.select(2);
    let chosen = l.entries()[2].id.clone();
    // A window above it closes while the launcher is shown.
    l.closed(&3);
    assert_eq!(l.entries()[l.selected()].id, chosen);
    // And a window taking focus re-sorts the rows without moving the selection off it.
    l.focused(&1);
    assert_eq!(l.entries()[l.selected()].id, chosen);
}
