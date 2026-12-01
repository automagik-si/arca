//! The keeper: the root service inside a workspace microVM that installs Automagik from its signed release lane, keeps
//! it current, and hands the gate its settings.
//!
//! Nothing here acts yet: each module names the part of the keeper's work it will hold.

pub mod follow;
pub mod install;
pub mod relay;
pub mod room;
pub mod run;
pub mod secrets;
pub mod settings;
pub mod status;
