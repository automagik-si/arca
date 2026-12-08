//! Host files read beneath a pinned directory, without following a link at any step.
//!
//! [`PinnedDir::open`] opens its root (`/sys/fs/cgroup`, or `/proc`) as a directory once, then walks each relative
//! component with `openat(O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)` from the handle before it. No path is resolved by name
//! twice, and a link anywhere below the root (a component that is a symbolic link, or `..`) is refused rather than
//! followed. [`PinnedDir::read`] opens a leaf the same way with `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`, and
//! [`arca_metrics::cgroup::read_capped`] then requires a regular file on that handle and caps the read.

use std::fs::File;
use std::path::Path;

use arca_metrics::cgroup::{self, MissingReason, Signal};
use rustix::fs::{Mode, OFlags};
use rustix::io::Errno;

/// Why a directory could not be opened.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused {
    /// A component does not exist.
    NotFound,
    /// Anything else: a link, not a directory, a component that is not one plain name, or an I/O error.
    Unreadable,
}

/// A directory held open beneath its root.
#[derive(Debug)]
pub struct PinnedDir(std::os::fd::OwnedFd);

impl PinnedDir {
    /// `root`, then each of `components` below it, each opened from the handle before it without following a link.
    pub fn open<S: AsRef<str>>(root: &Path, components: &[S]) -> Result<PinnedDir, Refused> {
        let root = rustix::fs::open(
            root,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(refused)?;
        walk(root, components).map(PinnedDir)
    }

    /// Each of `components` below this directory, from this same handle: the directory is never looked up by name
    /// again, so what is opened is beneath the one already checked.
    pub fn open_below<S: AsRef<str>>(&self, components: &[S]) -> Result<PinnedDir, Refused> {
        let start = self.0.try_clone().map_err(|_| Refused::Unreadable)?;
        walk(start, components).map(PinnedDir)
    }

    /// The text of the file `leaf` in this directory: never a link, a regular file on its handle, capped.
    pub fn read(&self, leaf: &str) -> Signal<String> {
        if !plain_component(leaf) {
            return Err(MissingReason::Unreadable);
        }
        let file = rustix::fs::openat(
            &self.0,
            leaf,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|_| MissingReason::Unreadable)?;
        cgroup::read_capped(File::from(file))
    }
}

/// Each component opened from the handle before it with `O_DIRECTORY | O_NOFOLLOW`, starting at `dir`.
fn walk<S: AsRef<str>>(
    mut dir: std::os::fd::OwnedFd,
    components: &[S],
) -> Result<std::os::fd::OwnedFd, Refused> {
    for component in components {
        let component = component.as_ref();
        if !plain_component(component) {
            return Err(Refused::Unreadable);
        }
        dir = rustix::fs::openat(
            &dir,
            component,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(refused)?;
    }
    Ok(dir)
}

fn refused(error: Errno) -> Refused {
    if error == Errno::NOENT {
        Refused::NotFound
    } else {
        Refused::Unreadable
    }
}

/// One path component: not empty, not `.` or `..`, and no separator or NUL.
pub fn plain_component(component: &str) -> bool {
    !component.is_empty()
        && component != "."
        && component != ".."
        && !component.bytes().any(|byte| byte == b'/' || byte == 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;

    struct Scratch(PathBuf);

    impl Scratch {
        fn new(name: &str) -> Self {
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos();
            let dir = std::env::temp_dir().join(format!(
                "arca-cgroup-tree-{name}-{}-{nanos}",
                std::process::id()
            ));
            fs::create_dir_all(&dir).expect("scratch");
            Self(dir)
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn a_plain_tree_is_walked_and_read() {
        let root = Scratch::new("plain");
        fs::create_dir_all(root.0.join("a/b")).unwrap();
        fs::write(root.0.join("a/b/memory.max"), "1024\n").unwrap();
        let dir = PinnedDir::open(&root.0, &["a", "b"]).unwrap();
        assert_eq!(dir.read("memory.max"), Ok("1024\n".into()));
        assert_eq!(dir.read("absent"), Err(MissingReason::Unreadable));
        assert_eq!(
            PinnedDir::open(&root.0, &["a", "gone"]).unwrap_err(),
            Refused::NotFound
        );
    }

    #[test]
    fn an_intermediate_link_inside_the_root_is_refused() {
        let root = Scratch::new("link");
        let elsewhere = Scratch::new("link-target");
        fs::create_dir_all(elsewhere.0.join("b")).unwrap();
        fs::write(elsewhere.0.join("b/memory.max"), "1\n").unwrap();
        // `root/a` is a link to another tree that holds a well-formed `b/memory.max`.
        std::os::unix::fs::symlink(&elsewhere.0, root.0.join("a")).unwrap();
        assert!(root.0.join("a/b/memory.max").exists());
        assert_eq!(
            PinnedDir::open(&root.0, &["a", "b"]).unwrap_err(),
            Refused::Unreadable
        );
        // The last component a link: refused too.
        fs::create_dir_all(root.0.join("c")).unwrap();
        std::os::unix::fs::symlink(elsewhere.0.join("b"), root.0.join("c/d")).unwrap();
        assert_eq!(
            PinnedDir::open(&root.0, &["c", "d"]).unwrap_err(),
            Refused::Unreadable
        );
    }

    #[test]
    fn a_leaf_link_fifo_or_directory_is_refused() {
        let root = Scratch::new("leaf");
        let elsewhere = Scratch::new("leaf-target");
        fs::write(elsewhere.0.join("memory.pressure"), "some avg10=1.00\n").unwrap();
        std::os::unix::fs::symlink(
            elsewhere.0.join("memory.pressure"),
            root.0.join("memory.pressure"),
        )
        .unwrap();
        fs::create_dir(root.0.join("cpu.stat")).unwrap();
        rustix::fs::mknodat(
            rustix::fs::CWD,
            root.0.join("memory.current"),
            rustix::fs::FileType::Fifo,
            Mode::from_raw_mode(0o600),
            0,
        )
        .unwrap();
        let dir = PinnedDir::open::<&str>(&root.0, &[]).unwrap();
        for leaf in ["memory.pressure", "cpu.stat", "memory.current"] {
            assert_eq!(dir.read(leaf), Err(MissingReason::Unreadable), "{leaf}");
        }
    }

    #[test]
    fn a_directory_opened_below_a_pinned_root_stays_beneath_that_handle() {
        let root = Scratch::new("below");
        fs::create_dir_all(root.0.join("a/b")).unwrap();
        fs::write(root.0.join("a/b/memory.max"), "7\n").unwrap();
        let pinned = PinnedDir::open::<&str>(&root.0, &[]).unwrap();
        // The root's path is moved away and replaced: the pinned handle still walks the tree it checked.
        let moved = root.0.with_extension("moved");
        fs::rename(&root.0, &moved).unwrap();
        fs::create_dir_all(root.0.join("a/b")).unwrap();
        fs::write(root.0.join("a/b/memory.max"), "999\n").unwrap();
        let dir = pinned.open_below(&["a", "b"]).unwrap();
        assert_eq!(dir.read("memory.max"), Ok("7\n".into()));
        assert_eq!(
            pinned.open_below(&["a", ".."]).unwrap_err(),
            Refused::Unreadable
        );
        assert_eq!(pinned.open_below(&["gone"]).unwrap_err(), Refused::NotFound);
        let _ = fs::remove_dir_all(&moved);
    }

    #[test]
    fn a_component_that_is_not_one_plain_name_is_refused() {
        let root = Scratch::new("names");
        fs::create_dir_all(root.0.join("a")).unwrap();
        for component in ["..", ".", "", "a/..", "a\0"] {
            assert_eq!(
                PinnedDir::open(&root.0, &[component]).unwrap_err(),
                Refused::Unreadable,
                "{component:?}"
            );
        }
        let dir = PinnedDir::open(&root.0, &["a"]).unwrap();
        assert_eq!(dir.read("../a"), Err(MissingReason::Unreadable));
    }
}
