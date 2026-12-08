//! Consolidated workspace, runner pool, installer, init, and release-script integration tests.

mod common;
mod templates_before;

#[path = "pools/automagik_workspace.rs"]
mod automagik_workspace;
#[path = "pools/gitlab_runner_pool.rs"]
mod gitlab_runner_pool;
#[path = "pools/install_incus.rs"]
mod install_incus;
#[path = "pools/install_script.rs"]
mod install_script;
#[path = "pools/release_scripts.rs"]
mod release_scripts;
#[path = "pools/runner_pool.rs"]
mod runner_pool;
