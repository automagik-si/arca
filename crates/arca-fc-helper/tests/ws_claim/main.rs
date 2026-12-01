//! The workspace volume commands against a fake host: a temp state folder, a fake kernel mapping list and a fake
//! `rbd` ([`lab`]). No test runs a real host-changing tool.

mod answer;
mod lab;
mod map;
mod names;
mod state;
mod sweep;
mod unmap;
