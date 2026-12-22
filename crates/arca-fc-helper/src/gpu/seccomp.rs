//! The system calls a GPU service may make: the list Docker gives a container that holds no capability (`moby/profiles`,
//! `seccomp/default.json`), for the host's own architecture only. A call that is not listed fails with `EPERM`.

use serde_json::{Value, json};

const ALLOWED: &str = "
    _llseek _newselect accept accept4 access adjtimex alarm bind brk cachestat capget capset chdir chmod chown
    chown32 clock_adjtime clock_adjtime64 clock_getres clock_getres_time64 clock_gettime clock_gettime64
    clock_nanosleep clock_nanosleep_time64 close close_range connect copy_file_range creat dup dup2 dup3
    epoll_create epoll_create1 epoll_ctl epoll_ctl_old epoll_pwait epoll_pwait2 epoll_wait epoll_wait_old
    eventfd eventfd2 execve execveat exit exit_group faccessat faccessat2 fadvise64 fadvise64_64 fallocate
    fanotify_mark fchdir fchmod fchmodat fchmodat2 fchown fchown32 fchownat fcntl fcntl64 fdatasync fgetxattr
    flistxattr flock fork fremovexattr fsetxattr fstat fstat64 fstatat64 fstatfs fstatfs64 fsync ftruncate
    ftruncate64 futex futex_requeue futex_time64 futex_wait futex_waitv futex_wake futimesat get_robust_list
    get_thread_area getcpu getcwd getdents getdents64 getegid getegid32 geteuid geteuid32 getgid getgid32
    getgroups getgroups32 getitimer getpeername getpgid getpgrp getpid getppid getpriority getrandom getresgid
    getresgid32 getresuid getresuid32 getrlimit getrusage getsid getsockname getsockopt gettid gettimeofday
    getuid getuid32 getxattr getxattrat inotify_add_watch inotify_init inotify_init1 inotify_rm_watch io_cancel
    io_destroy io_getevents io_pgetevents io_pgetevents_time64 io_setup io_submit ioctl ioprio_get ioprio_set
    ipc kill landlock_add_rule landlock_create_ruleset landlock_restrict_self lchown lchown32 lgetxattr link
    linkat listen listmount listxattr listxattrat llistxattr lremovexattr lseek lsetxattr lstat lstat64 madvise
    map_shadow_stack membarrier memfd_create memfd_secret mincore mkdir mkdirat mknod mknodat mlock mlock2
    mlockall mmap mmap2 mprotect mq_getsetattr mq_notify mq_open mq_timedreceive mq_timedreceive_time64
    mq_timedsend mq_timedsend_time64 mq_unlink mremap mseal msgctl msgget msgrcv msgsnd msync munlock munlockall
    munmap name_to_handle_at nanosleep newfstatat open openat openat2 pause pidfd_open pidfd_send_signal pipe
    pipe2 pkey_alloc pkey_free pkey_mprotect poll ppoll ppoll_time64 prctl pread64 preadv preadv2 prlimit64
    process_mrelease process_vm_readv process_vm_writev pselect6 pselect6_time64 ptrace pwrite64 pwritev
    pwritev2 read readahead readlink readlinkat readv recv recvfrom recvmmsg recvmmsg_time64 recvmsg
    remap_file_pages removexattr removexattrat rename renameat renameat2 restart_syscall rmdir rseq rt_sigaction
    rt_sigpending rt_sigprocmask rt_sigqueueinfo rt_sigreturn rt_sigsuspend rt_sigtimedwait
    rt_sigtimedwait_time64 rt_tgsigqueueinfo sched_get_priority_max sched_get_priority_min sched_getaffinity
    sched_getattr sched_getparam sched_getscheduler sched_rr_get_interval sched_rr_get_interval_time64
    sched_setaffinity sched_setattr sched_setparam sched_setscheduler sched_yield seccomp select semctl semget
    semop semtimedop semtimedop_time64 send sendfile sendfile64 sendmmsg sendmsg sendto set_robust_list
    set_thread_area set_tid_address setfsgid setfsgid32 setfsuid setfsuid32 setgid setgid32 setgroups
    setgroups32 setitimer setpgid setpriority setregid setregid32 setresgid setresgid32 setresuid setresuid32
    setreuid setreuid32 setrlimit setsid setsockopt setuid setuid32 setxattr setxattrat shmat shmctl shmdt
    shmget shutdown sigaltstack signalfd signalfd4 sigprocmask sigreturn socketcall splice stat stat64 statfs
    statfs64 statmount statx symlink symlinkat sync sync_file_range syncfs sysinfo tee tgkill time timer_create
    timer_delete timer_getoverrun timer_gettime timer_gettime64 timer_settime timer_settime64 timerfd_create
    timerfd_gettime timerfd_gettime64 timerfd_settime timerfd_settime64 times tkill truncate truncate64
    ugetrlimit umask uname unlink unlinkat uretprobe utime utimensat utimensat_time64 utimes vfork vmsplice
    wait4 waitid waitpid write writev
";

/// The namespace flags of `clone`: a service makes no namespace of its own.
const NEW_NAMESPACES: u64 = 0x7E02_0000;
const EPERM: u32 = 1;
const ENOSYS: u32 = 38;

pub fn profile() -> Value {
    let (arch, own): (&str, &[&str]) = if cfg!(target_arch = "aarch64") {
        ("SCMP_ARCH_AARCH64", &[])
    } else {
        ("SCMP_ARCH_X86_64", &["arch_prctl", "modify_ldt"])
    };
    let names: Vec<_> = ALLOWED
        .split_whitespace()
        .chain(own.iter().copied())
        .collect();
    let when = |call: &str, index: u32, value: u64, op: &str| {
        json!({"names": [call], "action": "SCMP_ACT_ALLOW",
            "args": [{"index": index, "value": value, "op": op}]})
    };
    let mut calls = vec![
        json!({"names": names, "action": "SCMP_ACT_ALLOW"}),
        json!({"names": ["clone"], "action": "SCMP_ACT_ALLOW",
            "args": [{"index": 0, "value": NEW_NAMESPACES, "valueTwo": 0, "op": "SCMP_CMP_MASKED_EQ"}]}),
        // Its flags are behind a pointer, which seccomp cannot read. C libraries fall back to `clone` on this answer.
        json!({"names": ["clone3"], "action": "SCMP_ACT_ERRNO", "errnoRet": ENOSYS}),
        // The socket families a service uses: local, IPv4, IPv6, and netlink for reading its own interfaces.
        when("socket", 0, 1, "SCMP_CMP_EQ"),
        when("socket", 0, 2, "SCMP_CMP_EQ"),
        when("socket", 0, 10, "SCMP_CMP_EQ"),
        when("socket", 0, 16, "SCMP_CMP_EQ"),
        when("socketpair", 0, 1, "SCMP_CMP_EQ"),
    ];
    for persona in [0, 0x8, 0x2_0000, 0x2_0008, 0xFFFF_FFFF] {
        calls.push(when("personality", 0, persona, "SCMP_CMP_EQ"));
    }
    json!({
        "defaultAction": "SCMP_ACT_ERRNO",
        "defaultErrnoRet": EPERM,
        "architectures": [arch],
        "syscalls": calls,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn calls_that_reach_the_shared_kernel_are_not_listed() {
        let profile = profile();
        let always: Vec<_> = profile["syscalls"][0]["names"]
            .as_array()
            .unwrap()
            .iter()
            .map(|name| name.as_str().unwrap())
            .collect();
        for call in [
            "mount",
            "umount2",
            "move_mount",
            "open_tree",
            "fsopen",
            "pivot_root",
            "setns",
            "unshare",
            "bpf",
            "perf_event_open",
            "init_module",
            "finit_module",
            "kexec_load",
            "keyctl",
            "add_key",
            "userfaultfd",
            "io_uring_setup",
            "open_by_handle_at",
            "reboot",
            "swapon",
            "clone",
            "clone3",
            "socket",
            "personality",
        ] {
            assert!(!always.contains(&call), "{call}");
        }
        for call in ["read", "ioctl", "mmap", "futex", "execve", "openat"] {
            assert!(always.contains(&call), "{call}");
        }
        assert_eq!(profile["defaultAction"], "SCMP_ACT_ERRNO");
        // The calls listed again are allowed only with these arguments: a clone that makes no namespace, and no socket of
        // a family that reaches the host's links (packet, 17) or its hypervisor (vsock, 40).
        let only = |call: &str| -> Vec<&Value> {
            let rules = profile["syscalls"].as_array().unwrap()[1..].iter();
            rules
                .filter(|rule| rule["names"] == json!([call]))
                .collect()
        };
        let [clone] = only("clone")[..] else {
            panic!("one rule for clone")
        };
        assert_eq!(
            clone["args"],
            json!([{"index": 0, "value": 0x7E02_0000, "valueTwo": 0, "op": "SCMP_CMP_MASKED_EQ"}])
        );
        assert_eq!(only("clone3")[0]["action"], "SCMP_ACT_ERRNO");
        for (call, families) in [("socket", vec![1, 2, 10, 16]), ("socketpair", vec![1])] {
            let rules = only(call);
            for (rule, family) in rules.iter().zip(&families) {
                let args = json!([{"index": 0, "value": family, "op": "SCMP_CMP_EQ"}]);
                assert_eq!(rule["args"], args, "{call}");
            }
            assert_eq!(rules.len(), families.len(), "{call}");
        }
    }
}
