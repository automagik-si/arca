//! Arca Desktop: one installed host that opens every app deployed on Arca in a window of its own, from a launcher in
//! the menu bar.
//!
//! The launcher's decisions live in [`launcher`], apart from any window system: an app with a window is focused as it
//! is, an app without one gets one new window, Esc gives the focus back, and the row selected first is the window used
//! before the current one. The macOS shell in `src/shell` only carries them out.

pub mod catalog;
pub mod config;
pub mod launcher;
pub mod search;
