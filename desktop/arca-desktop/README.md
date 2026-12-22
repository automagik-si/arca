# Arca Desktop

One installed host that opens every app deployed on Arca in a window of its own, from a launcher in the menu bar.
No app is installed on the Mac: Alex, Automagik and the rest stay on their node and open here as windows.

    cargo run --release                       # the menu bar launcher (macOS)
    cargo run -- --list                       # the apps and their addresses, as JSON, no window
    cargo run -- --resolve "alex"             # the rows the launcher would show for those words
    cargo run -- --check-config               # whether the config is valid

    scripts/bundle-macos.sh                   # builds target/release/Arca Desktop.app (ad-hoc signed, not installed)
    "target/release/Arca Desktop.app/Contents/MacOS/arca-desktop" --smoke report.json --config smoke.json

`--smoke` is for testing: it drives the real shell (real windows and web views) through the messages the launcher panel
sends and checks what AppKit reports. It opens Alex, then Automagik, Enter with nothing typed refocuses Alex in place,
Esc gives the focus back to Alex, closing Alex forgets it, reopening makes one new window, and Esc gives the focus back
to the program that was in front. The config must list `hx470/alex` and `hx470/automagik` with pages titled "Synthetic
Alex" and "Synthetic Automagik". It writes the report and exits 0 when all nine steps pass.

It is its own Cargo workspace with its own lockfile, so the node's workspace and its Linux CI do not build the GUI
crates. `cargo test` runs everywhere; the window shell compiles on macOS only.

## What the launcher does

- Click the menu bar item (or press the shortcut, if the config sets one) and type part of an app's name.
- Apps that already have a window come first, the most recently used first. With nothing typed, the row selected is
  the window used before the current one, so Enter switches back, as Cmd-Tab would.
- Enter on an app with a window brings that same window to the front where it is: never a second window, never moved
  or resized. A minimised window is restored.
- Enter on an app without one opens its web UI in a new window of its own, which can go to any monitor.
- Esc hides the launcher and gives the focus back to whatever had it, another program or one of these windows.
- Closing a window forgets it; the next Enter makes exactly one new window. Closing the last window keeps the host in
  the menu bar.
- The host is a regular app, so it has one Cmd-Tab entry and Cmd-` moves between its windows. Cmd-Tab is not touched.
  There is no global shortcut unless the config sets one; it is registered through the system's hot key service, with
  no Accessibility permission and no event tap.

## Config

`ARCA_DESKTOP_CONFIG`, or `~/Library/Application Support/Arca Desktop/config.json`. No file means no apps and no
shortcut.

```json
{
  "shortcut": null,
  "nodes": [{ "label": "hx470", "command": ["ssh", "hx470", "arca", "call"], "tailnet": "example" }],
  "apps": [{ "id": "local/notes", "title": "Notes", "url": "http://127.0.0.1:8080/" }]
}
```

A node's `command` is run with `service_list`, then `route_list`, appended, and must print the node's JSON answer: it
is the person's own `arca call`, so it reads its token where `arca call` reads it. No token is written in the config or
put on a command line by the launcher. A node that does not answer costs only its own apps.

An app's identity is `<node label>/<service name>`. Its address is, in order: a route to it in the service project from `route_list` (tailnet,
then lan, public, private), its published dash at `https://<node>.<tailnet>.ts.net:8443/` when the config names the
tailnet, or its lan proxy port at `http://<lanHost>:<lanPort>/` when the config names the host. With none of them the
app is listed and not openable; no address is guessed. Only http and https addresses without a user name are opened.
