/*
 * tj_launcher.c - low-level sandbox launcher for the Arbit.
 *
 * The Python judge (judge/sandbox.py) forks, redirects stdin/stdout/stderr
 * with dup2(), puts the child in its own session / cgroup and then exec()s
 * this launcher.  The launcher does the parts that need precise control over
 * system calls:
 *
 *   L (this process, outside the sandbox)
 *     |-- [optional] unshare(CLONE_NEWUSER) + uid/gid maps   (unprivileged mode)
 *     |-- [optional] unshare(NEWNS|NEWNET|NEWIPC|NEWUTS|NEWPID)
 *     `-- fork() -> B  ("box init": PID 1 of the new PID namespace, if any)
 *                    |-- make mounts private, build the chroot jail
 *                    |-- mount /proc for the new PID namespace
 *                    `-- fork() -> C  (the submission)
 *                                   |-- chroot + chdir
 *                                   |-- setrlimit(CPU, AS, FSIZE, NOFILE, NPROC, STACK, CORE)
 *                                   |-- setgroups/setgid/setuid  (when started as root)
 *                                   |-- Landlock file-system rules
 *                                   |-- PR_SET_NO_NEW_PRIVS + seccomp BPF filter
 *                                   `-- execve(program)
 *
 * B waits for C with wait4() and reports C's exit status and rusage
 * (CPU time, peak RSS) on file descriptor 3 (a pipe read by the judge).
 *
 * Why a separate C process instead of exec()ing the program straight from
 * Python?  ru_maxrss survives exec(): a child forked from the (large) Python
 * judge would report the judge's RSS as its own peak memory.  C is forked
 * from this tiny launcher, so its ru_maxrss is accurate.
 *
 * Protocol on fd 3 (one line per message):
 *   RESULT status=<wait status> utime_us=<n> stime_us=<n> maxrss_kb=<n>
 *   SETUP_ERROR <step>: <strerror>
 *   NOTE <text>
 *
 * Usage:
 *   tj_launcher --probe
 *   tj_launcher [options] -- /path/to/program [args...]
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <sched.h>
#include <signal.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <dirent.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#define REPORT_FD 3

/* ------------------------------------------------------------------ */
/* Landlock definitions (kept local so old kernel headers still work)   */
/* ------------------------------------------------------------------ */
#ifndef __NR_landlock_create_ruleset
#define __NR_landlock_create_ruleset 444
#endif
#ifndef __NR_landlock_add_rule
#define __NR_landlock_add_rule 445
#endif
#ifndef __NR_landlock_restrict_self
#define __NR_landlock_restrict_self 446
#endif

struct tj_landlock_ruleset_attr {
    uint64_t handled_access_fs;
};
struct tj_landlock_path_beneath_attr {
    uint64_t allowed_access;
    int32_t parent_fd;
} __attribute__((packed));

#define TJ_LANDLOCK_CREATE_RULESET_VERSION (1U << 0)
#define TJ_LANDLOCK_RULE_PATH_BENEATH 1

#define LL_EXECUTE      (1ULL << 0)
#define LL_WRITE_FILE   (1ULL << 1)
#define LL_READ_FILE    (1ULL << 2)
#define LL_READ_DIR     (1ULL << 3)
#define LL_REMOVE_DIR   (1ULL << 4)
#define LL_REMOVE_FILE  (1ULL << 5)
#define LL_MAKE_CHAR    (1ULL << 6)
#define LL_MAKE_DIR     (1ULL << 7)
#define LL_MAKE_REG     (1ULL << 8)
#define LL_MAKE_SOCK    (1ULL << 9)
#define LL_MAKE_FIFO    (1ULL << 10)
#define LL_MAKE_BLOCK   (1ULL << 11)
#define LL_MAKE_SYM     (1ULL << 12)
#define LL_REFER        (1ULL << 13)
#define LL_TRUNCATE     (1ULL << 14)

#define LL_ABI1_ALL ((1ULL << 13) - 1)
/* Rights that may be granted on a regular file (others only on directories). */
#define LL_FILE_RIGHTS (LL_EXECUTE | LL_WRITE_FILE | LL_READ_FILE | LL_TRUNCATE)

/* ------------------------------------------------------------------ */
/* Seccomp architecture constants                                     */
/* ------------------------------------------------------------------ */
#if defined(__x86_64__)
#define TJ_AUDIT_ARCH AUDIT_ARCH_X86_64
#define TJ_SECCOMP_SUPPORTED 1
#elif defined(__aarch64__)
#define TJ_AUDIT_ARCH AUDIT_ARCH_AARCH64
#define TJ_SECCOMP_SUPPORTED 1
#else
#define TJ_SECCOMP_SUPPORTED 0
#endif

#ifndef SECCOMP_RET_KILL_PROCESS
#define SECCOMP_RET_KILL_PROCESS 0x80000000U
#endif
#ifndef CLONE_THREAD
#define CLONE_THREAD 0x00010000
#endif

/* ------------------------------------------------------------------ */
/* Options                                                            */
/* ------------------------------------------------------------------ */
struct options {
    const char *workdir;      /* directory the program runs in (host path)       */
    const char *jail;         /* chroot jail directory, NULL = no chroot         */
    int ns_user, ns_mnt, ns_net, ns_ipc, ns_uts, ns_pid;
    long uid, gid;            /* -1 = keep current ids                           */
    long cpu_sec;             /* RLIMIT_CPU soft limit (hard = soft + 1)        */
    long long as_bytes;       /* RLIMIT_AS, 0 = unlimited                        */
    long long fsize_bytes;    /* RLIMIT_FSIZE                                    */
    long long stack_bytes;    /* RLIMIT_STACK                                    */
    long nofile;              /* RLIMIT_NOFILE                                   */
    long nproc;               /* RLIMIT_NPROC (extra processes allowed)          */
    int nproc_relative;       /* add the uid's current process count to nproc   */
    int landlock;             /* apply Landlock file-system rules                */
    int seccomp;              /* 0 = off, 1 = "run" profile                      */
    int compile_profile;      /* extra read-only paths needed by gcc/ld          */
    char **argv;              /* program argv                                    */
    char **envp;
    int envc;
    pid_t judge_pid, launcher_pid, box_pid;   /* for die_with_parent() */
};

static char *env_store[64];

static void report(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
static void report(const char *fmt, ...) {
    char buf[1024];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf, sizeof buf - 1, fmt, ap);
    va_end(ap);
    if (n < 0) return;
    if (n > (int)sizeof buf - 2) n = (int)sizeof buf - 2;
    buf[n++] = '\n';
    ssize_t off = 0;
    while (off < n) {
        ssize_t w = write(REPORT_FD, buf + off, (size_t)(n - off));
        if (w < 0) {
            if (errno == EINTR) continue;
            return;
        }
        off += w;
    }
}

/* Report a failed setup step from C and exit with the reserved code 127. */
static void setup_fail(const char *step) {
    report("SETUP_ERROR %s: %s", step, strerror(errno));
    _exit(127);
}

static long long parse_ll(const char *s) {
    char *end = NULL;
    errno = 0;
    long long v = strtoll(s, &end, 10);
    if (errno || !end || *end) {
        fprintf(stderr, "tj_launcher: bad number '%s'\n", s);
        exit(2);
    }
    return v;
}

/* ------------------------------------------------------------------ */
/* Small helpers                                                      */
/* ------------------------------------------------------------------ */
static int write_file(const char *path, const char *data) {
    int fd = open(path, O_WRONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    size_t len = strlen(data);
    ssize_t w = write(fd, data, len);
    int saved = errno;
    close(fd);
    errno = saved;
    return (w == (ssize_t)len) ? 0 : -1;
}

/* Count processes currently owned by uid (used for a relative RLIMIT_NPROC
 * when the sandbox runs as the same user as the judge). */
static long count_uid_processes(uid_t uid) {
    DIR *d = opendir("/proc");
    if (!d) return 0;
    long count = 0;
    struct dirent *e;
    while ((e = readdir(d)) != NULL) {
        if (e->d_name[0] < '0' || e->d_name[0] > '9') continue;
        char path[300];
        struct stat st;
        snprintf(path, sizeof path, "/proc/%s", e->d_name);
        if (stat(path, &st) == 0 && st.st_uid == uid) {
            /* each thread counts towards RLIMIT_NPROC as well */
            char tpath[320];
            snprintf(tpath, sizeof tpath, "/proc/%s/task", e->d_name);
            DIR *t = opendir(tpath);
            if (t) {
                struct dirent *te;
                while ((te = readdir(t)) != NULL)
                    if (te->d_name[0] >= '0' && te->d_name[0] <= '9') count++;
                closedir(t);
            } else {
                count++;
            }
        }
    }
    closedir(d);
    return count;
}

/* Translate statvfs flags into mount flags that must be preserved when a
 * bind mount is remounted read-only (the kernel refuses to clear "locked"
 * flags inside a user namespace). */
static unsigned long locked_flags(const char *path) {
    struct statvfs sv;
    unsigned long f = 0;
    if (statvfs(path, &sv) != 0) return 0;
    if (sv.f_flag & ST_NOSUID) f |= MS_NOSUID;
    if (sv.f_flag & ST_NODEV) f |= MS_NODEV;
    if (sv.f_flag & ST_NOEXEC) f |= MS_NOEXEC;
#ifdef ST_NOATIME
    if (sv.f_flag & ST_NOATIME) f |= MS_NOATIME;
#endif
#ifdef ST_NODIRATIME
    if (sv.f_flag & ST_NODIRATIME) f |= MS_NODIRATIME;
#endif
#ifdef ST_RELATIME
    if (sv.f_flag & ST_RELATIME) f |= MS_RELATIME;
#endif
    return f;
}

/* Bind-mount src onto dst (dst must already exist inside the jail). */
static void bind_mount(const char *src, const char *dst, int readonly, int is_rw_workdir) {
    if (mount(src, dst, NULL, MS_BIND | MS_REC, NULL) != 0) setup_fail("bind mount");
    unsigned long flags = MS_BIND | MS_REMOUNT | locked_flags(src) | MS_NOSUID;
    if (readonly) flags |= MS_RDONLY;
    if (is_rw_workdir) flags |= MS_NODEV;
    if (mount(NULL, dst, NULL, flags, NULL) != 0) setup_fail("remount bind");
}

/* ------------------------------------------------------------------ */
/* Jail construction (runs in B, inside the new mount namespace)      */
/* ------------------------------------------------------------------ */
/*
 * The Python judge already created the directory skeleton of the jail
 * (empty directories / empty files used as mount points, and copies of
 * top-level symlinks such as /lib -> usr/lib).  Here we only mount.
 */
static void build_jail(const struct options *o) {
    static const char *ro_dirs[] = {"usr", "bin", "lib", "lib64", "lib32", "libx32", "sbin", NULL};
    static const char *ro_files_run[] = {"etc/ld.so.cache", NULL};
    static const char *ro_files_compile[] = {"etc/ld.so.cache", "etc/ld.so.conf", NULL};
    static const char *dev_files[] = {"dev/null", "dev/zero", "dev/urandom", "dev/random", NULL};
    char dst[4096], src[4096];
    struct stat st_src, st_dst;

    /* Make the jail directory a mount point of its own, so that its root
     * can be made read-only at the end (only /work stays writable). */
    if (mount(o->jail, o->jail, NULL, MS_BIND, NULL) != 0) setup_fail("bind jail root");

    for (int i = 0; ro_dirs[i]; i++) {
        snprintf(src, sizeof src, "/%s", ro_dirs[i]);
        snprintf(dst, sizeof dst, "%s/%s", o->jail, ro_dirs[i]);
        /* Only mount when the host path is a real directory and the jail
         * has a real directory there (symlinks were copied by Python). */
        if (lstat(src, &st_src) != 0 || !S_ISDIR(st_src.st_mode)) continue;
        if (lstat(dst, &st_dst) != 0 || !S_ISDIR(st_dst.st_mode)) continue;
        bind_mount(src, dst, 1, 0);
    }
    const char **files = o->compile_profile ? ro_files_compile : ro_files_run;
    for (int i = 0; files[i]; i++) {
        snprintf(src, sizeof src, "/%s", files[i]);
        snprintf(dst, sizeof dst, "%s/%s", o->jail, files[i]);
        if (stat(src, &st_src) != 0 || lstat(dst, &st_dst) != 0) continue;
        bind_mount(src, dst, 1, 0);
    }
    if (o->compile_profile) {
        snprintf(dst, sizeof dst, "%s/etc/ld.so.conf.d", o->jail);
        if (stat("/etc/ld.so.conf.d", &st_src) == 0 && lstat(dst, &st_dst) == 0 && S_ISDIR(st_dst.st_mode))
            bind_mount("/etc/ld.so.conf.d", dst, 1, 0);
    }
    for (int i = 0; dev_files[i]; i++) {
        snprintf(src, sizeof src, "/%s", dev_files[i]);
        snprintf(dst, sizeof dst, "%s/%s", o->jail, dev_files[i]);
        if (stat(src, &st_src) != 0 || lstat(dst, &st_dst) != 0) continue;
        /* device nodes: must keep dev access, so no MS_NODEV here */
        if (mount(src, dst, NULL, MS_BIND, NULL) != 0) setup_fail("bind dev");
    }
    /* The per-test working directory becomes /work inside the jail. */
    snprintf(dst, sizeof dst, "%s/work", o->jail);
    bind_mount(o->workdir, dst, 0, 1);

    /* A private /proc that only shows the sandbox's own PID namespace. */
    if (o->ns_pid) {
        snprintf(dst, sizeof dst, "%s/proc", o->jail);
        if (lstat(dst, &st_dst) == 0 &&
            mount("proc", dst, "proc", MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL) != 0) {
            /* Not fatal: some container runtimes forbid a fresh proc mount. */
            report("NOTE proc mount skipped: %s", strerror(errno));
        }
    }

    /* Finally the jail root itself becomes read-only (non-recursive: the
     * mounts on top of it keep their own flags, /work stays read-write). */
    if (mount(NULL, o->jail, NULL, MS_BIND | MS_REMOUNT | MS_RDONLY | MS_NOSUID | MS_NODEV | locked_flags(o->jail), NULL) != 0)
        setup_fail("remount jail root read-only");
}

/* ------------------------------------------------------------------ */
/* Landlock                                                           */
/* ------------------------------------------------------------------ */
static int landlock_abi(void) {
    long abi = syscall(__NR_landlock_create_ruleset, NULL, 0, TJ_LANDLOCK_CREATE_RULESET_VERSION);
    return abi < 0 ? -1 : (int)abi;
}

static void ll_allow(int ruleset, const char *path, uint64_t access, uint64_t handled) {
    int fd = open(path, O_PATH | O_CLOEXEC);
    if (fd < 0) return; /* path does not exist on this system: nothing to allow */
    struct stat st;
    if (fstat(fd, &st) != 0) { close(fd); return; }
    if (!S_ISDIR(st.st_mode)) access &= LL_FILE_RIGHTS;
    access &= handled;
    if (access == 0) { close(fd); return; }
    struct tj_landlock_path_beneath_attr attr = {.allowed_access = access, .parent_fd = fd};
    if (syscall(__NR_landlock_add_rule, ruleset, TJ_LANDLOCK_RULE_PATH_BENEATH, &attr, 0) != 0) {
        int saved = errno;
        close(fd);
        errno = saved;
        setup_fail("landlock_add_rule");
    }
    close(fd);
}

/* Paths are those visible to the program: inside the jail when chrooted. */
static void apply_landlock(const struct options *o, const char *workdir_visible) {
    int abi = landlock_abi();
    if (abi < 1) { errno = ENOSYS; setup_fail("landlock unavailable"); }
    uint64_t handled = LL_ABI1_ALL;
    if (abi >= 2) handled |= LL_REFER;
    if (abi >= 3) handled |= LL_TRUNCATE;

    struct tj_landlock_ruleset_attr ra = {.handled_access_fs = handled};
    int rs = (int)syscall(__NR_landlock_create_ruleset, &ra, sizeof ra, 0);
    if (rs < 0) setup_fail("landlock_create_ruleset");

    const uint64_t RX = LL_READ_FILE | LL_READ_DIR | LL_EXECUTE;
    const uint64_t RO = LL_READ_FILE | LL_READ_DIR;
    const uint64_t RW_ALL = handled & ~(LL_MAKE_CHAR | LL_MAKE_BLOCK | LL_MAKE_SOCK | LL_MAKE_FIFO);

    static const char *rx_dirs[] = {"/usr", "/bin", "/lib", "/lib64", "/lib32", "/libx32", "/sbin", NULL};
    for (int i = 0; rx_dirs[i]; i++) ll_allow(rs, rx_dirs[i], RX, handled);
    ll_allow(rs, "/etc/ld.so.cache", LL_READ_FILE, handled);
    if (o->compile_profile) {
        ll_allow(rs, "/etc/ld.so.conf", LL_READ_FILE, handled);
        ll_allow(rs, "/etc/ld.so.conf.d", RO, handled);
    }
    ll_allow(rs, "/dev/null", LL_READ_FILE | LL_WRITE_FILE | LL_TRUNCATE, handled);
    ll_allow(rs, "/dev/zero", LL_READ_FILE, handled);
    ll_allow(rs, "/dev/urandom", LL_READ_FILE, handled);
    ll_allow(rs, "/dev/random", LL_READ_FILE, handled);
    if (o->ns_pid && o->jail) ll_allow(rs, "/proc", RO, handled); /* private proc only */
    ll_allow(rs, workdir_visible, RW_ALL, handled);

    if (syscall(__NR_landlock_restrict_self, rs, 0) != 0) setup_fail("landlock_restrict_self");
    close(rs);
}

/* ------------------------------------------------------------------ */
/* Seccomp                                                            */
/* ------------------------------------------------------------------ */
#if TJ_SECCOMP_SUPPORTED
#define MAX_FILTER 256
struct filter_builder {
    struct sock_filter f[MAX_FILTER];
    int n;
};
static void emit(struct filter_builder *b, struct sock_filter ins) {
    if (b->n >= MAX_FILTER) { errno = E2BIG; setup_fail("seccomp filter too large"); }
    b->f[b->n++] = ins;
}
#define LOAD_NR()   emit(b, (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)))
#define LOAD_ARG0() emit(b, (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[0])))
#define RET(v)      emit(b, (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, (v)))

/* "if nr == sysno return action" */
static void deny(struct filter_builder *b, long sysno, uint32_t action) {
    emit(b, (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)sysno, 0, 1));
    RET(action);
}

/*
 * The "run" profile.  Default action is ALLOW (a denylist), because the
 * syscalls a C/C++/Python program legitimately needs vary between libc and
 * interpreter versions.  Blocked:
 *   - networking (socket, connect, ...)              -> kill the process (SIGSYS)
 *   - kernel / namespace / mount administration      -> kill the process (SIGSYS)
 *   - creating processes (fork, vfork, clone w/o CLONE_THREAD) -> EAGAIN
 *     (threads are still allowed)
 *   - clone3                                          -> ENOSYS (glibc falls back to clone)
 *   - kill/tkill/tgkill on anything but itself        -> EPERM
 *   - setsid/setpgid (would escape the judge's process group) -> EPERM
 */
static void install_seccomp(pid_t self) {
    struct filter_builder bb = {.n = 0};
    struct filter_builder *b = &bb;
    const uint32_t KILL = SECCOMP_RET_KILL_PROCESS;
    const uint32_t EPERM_ = SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA);
    const uint32_t EAGAIN_ = SECCOMP_RET_ERRNO | (EAGAIN & SECCOMP_RET_DATA);
    const uint32_t ENOSYS_ = SECCOMP_RET_ERRNO | (ENOSYS & SECCOMP_RET_DATA);

    /* 1. architecture check: a syscall made with another ABI is killed */
    emit(b, (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch)));
    emit(b, (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, TJ_AUDIT_ARCH, 1, 0));
    RET(KILL);
    LOAD_NR();
#if defined(__x86_64__)
    /* x32 syscalls share the x86_64 arch value; reject them explicitly */
    emit(b, (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, 0x40000000U, 0, 1));
    RET(KILL);
#endif

    /* 2. syscalls that kill the process */
    static const long kill_list[] = {
        __NR_socket, __NR_socketpair, __NR_connect, __NR_bind, __NR_listen, __NR_accept, __NR_accept4,
        __NR_ptrace, __NR_mount, __NR_umount2, __NR_pivot_root, __NR_chroot, __NR_unshare, __NR_setns,
        __NR_reboot, __NR_kexec_load, __NR_init_module, __NR_finit_module, __NR_delete_module,
        __NR_swapon, __NR_swapoff, __NR_sethostname, __NR_setdomainname, __NR_bpf, __NR_perf_event_open,
        __NR_keyctl, __NR_add_key, __NR_request_key, __NR_userfaultfd, __NR_process_vm_readv,
        __NR_process_vm_writev, __NR_acct, __NR_quotactl, __NR_open_by_handle_at, __NR_name_to_handle_at,
        __NR_io_uring_setup, __NR_mknodat,
#ifdef __NR_kexec_file_load
        __NR_kexec_file_load,
#endif
#ifdef __NR_iopl
        __NR_iopl,
#endif
#ifdef __NR_ioperm
        __NR_ioperm,
#endif
#ifdef __NR_mknod
        __NR_mknod,
#endif
#ifdef __NR_fsopen
        __NR_fsopen, __NR_fsmount, __NR_move_mount, __NR_open_tree,
#endif
    };
    for (size_t i = 0; i < sizeof kill_list / sizeof kill_list[0]; i++) deny(b, kill_list[i], KILL);

    /* 3. process creation: fail with EAGAIN like an exhausted RLIMIT_NPROC */
#ifdef __NR_fork
    deny(b, __NR_fork, EAGAIN_);
#endif
#ifdef __NR_vfork
    deny(b, __NR_vfork, EAGAIN_);
#endif
#ifdef __NR_clone3
    deny(b, __NR_clone3, ENOSYS_);
#endif
    deny(b, __NR_setsid, EPERM_);
    deny(b, __NR_setpgid, EPERM_);

    /* clone: allow only threads (CLONE_THREAD set in flags = args[0]) */
    emit(b, (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_clone, 0, 3));
    LOAD_ARG0();
    emit(b, (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, CLONE_THREAD, 1, 0));
    RET(EAGAIN_);
    /* falls through here only for threads; reload nr and continue */
    LOAD_NR();

    /* kill / tkill / tgkill: only signals to itself (args[0] == own pid) */
    static const long sig_calls[] = {__NR_kill, __NR_tkill, __NR_tgkill};
    for (int i = 0; i < 3; i++) {
        emit(b, (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)sig_calls[i], 0, 4));
        LOAD_ARG0();
        emit(b, (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)self, 1, 0));
        RET(EPERM_);
        RET(SECCOMP_RET_ALLOW);
    }

    RET(SECCOMP_RET_ALLOW);

    struct sock_fprog prog = {.len = (unsigned short)b->n, .filter = b->f};
    if (prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog) != 0) setup_fail("seccomp filter");
}
#endif

/* Die (SIGKILL) as soon as the parent process dies, so nothing survives a
 * judge that was itself SIGKILLed.  "parent" is the parent's pid as seen
 * before fork(); 0 = parent is outside our PID namespace (cannot check). */
static void die_with_parent(pid_t parent) {
    if (prctl(PR_SET_PDEATHSIG, SIGKILL, 0, 0, 0) != 0) setup_fail("PR_SET_PDEATHSIG");
    pid_t now = getppid();
    if (parent > 0 && now != 0 && now != parent) _exit(127);   /* parent already gone */
}

/* ------------------------------------------------------------------ */
/* C: the submission process                                          */
/* ------------------------------------------------------------------ */
static void set_limit(int res, rlim_t soft, rlim_t hard, const char *name) {
    struct rlimit rl = {.rlim_cur = soft, .rlim_max = hard};
    if (setrlimit(res, &rl) != 0) setup_fail(name);
}

static void run_submission(const struct options *o) {
    const char *workdir_visible = o->workdir;

    /* Ignored signals and the signal mask survive execve().  The Python judge
     * ignores SIGPIPE and SIGXFSZ, so reset every signal to its default
     * action: a file-size bomb must die with SIGXFSZ, not get EFBIG. */
    for (int sig = 1; sig < NSIG; sig++) {
        if (sig == SIGKILL || sig == SIGSTOP) continue;
        signal(sig, SIG_DFL);
    }
    sigset_t empty;
    sigemptyset(&empty);
    sigprocmask(SIG_SETMASK, &empty, NULL);

    /* fd 3 must not leak into the program, nor any other inherited fd */
    for (int fd = 3; fd < 1024; fd++) {
        if (fd == REPORT_FD) continue;
        close(fd);
    }
    if (fcntl(REPORT_FD, F_SETFD, FD_CLOEXEC) != 0) setup_fail("cloexec report fd");

    if (o->jail) {
        if (chroot(o->jail) != 0) setup_fail("chroot");
        workdir_visible = "/work";
    }
    if (chdir(workdir_visible) != 0) setup_fail("chdir");

    /* ---- resource limits ---- */
    set_limit(RLIMIT_CORE, 0, 0, "RLIMIT_CORE");
    if (o->cpu_sec > 0) set_limit(RLIMIT_CPU, (rlim_t)o->cpu_sec, (rlim_t)o->cpu_sec + 1, "RLIMIT_CPU");
    if (o->as_bytes > 0) set_limit(RLIMIT_AS, (rlim_t)o->as_bytes, (rlim_t)o->as_bytes, "RLIMIT_AS");
    if (o->fsize_bytes >= 0) set_limit(RLIMIT_FSIZE, (rlim_t)o->fsize_bytes, (rlim_t)o->fsize_bytes, "RLIMIT_FSIZE");
    if (o->stack_bytes > 0) set_limit(RLIMIT_STACK, (rlim_t)o->stack_bytes, (rlim_t)o->stack_bytes, "RLIMIT_STACK");
    if (o->nofile > 0) set_limit(RLIMIT_NOFILE, (rlim_t)o->nofile, (rlim_t)o->nofile, "RLIMIT_NOFILE");
    if (o->nproc > 0) {
        /* nproc_relative was resolved in main(), before any namespace/chroot */
        set_limit(RLIMIT_NPROC, (rlim_t)o->nproc, (rlim_t)o->nproc, "RLIMIT_NPROC");
    }

    /* ---- drop privileges (only possible / needed when started as root) ---- */
    if (o->gid >= 0) {
        if (setgroups(0, NULL) != 0) setup_fail("setgroups");
        if (setresgid((gid_t)o->gid, (gid_t)o->gid, (gid_t)o->gid) != 0) setup_fail("setgid");
    }
    if (o->uid >= 0) {
        if (setresuid((uid_t)o->uid, (uid_t)o->uid, (uid_t)o->uid) != 0) setup_fail("setuid");
    }
    /* changing credentials clears the parent-death signal: set it (again) now */
    die_with_parent(o->box_pid);

    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) setup_fail("no_new_privs");
    if (o->landlock) apply_landlock(o, workdir_visible);
#if TJ_SECCOMP_SUPPORTED
    if (o->seccomp) install_seccomp(getpid());
#else
    if (o->seccomp) { errno = ENOSYS; setup_fail("seccomp unsupported arch"); }
#endif

    execve(o->argv[0], o->argv, o->envp);
    setup_fail("execve");
}

/* ------------------------------------------------------------------ */
/* B: box init                                                        */
/* ------------------------------------------------------------------ */
static void box_init(const struct options *o) {
    if (o->ns_mnt) {
        /* never let our mounts propagate back to the host */
        if (mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL) != 0) setup_fail("make mounts private");
    }
    if (o->ns_uts) {
        static const char host[] = "arbit";
        if (sethostname(host, sizeof host - 1) != 0) setup_fail("sethostname");
    }
    if (o->jail) build_jail(o);

    ((struct options *)o)->box_pid = getpid();
    pid_t c = fork();
    if (c < 0) setup_fail("fork submission");
    if (c == 0) {
        run_submission(o);
        _exit(127);
    }

    int status = 0;
    struct rusage ru;
    memset(&ru, 0, sizeof ru);
    for (;;) {
        pid_t r = wait4(c, &status, 0, &ru);
        if (r == c) break;
        if (r < 0 && errno == EINTR) continue;
        setup_fail("wait4");
    }
    long long ut = (long long)ru.ru_utime.tv_sec * 1000000LL + ru.ru_utime.tv_usec;
    long long stt = (long long)ru.ru_stime.tv_sec * 1000000LL + ru.ru_stime.tv_usec;
    report("RESULT status=%d utime_us=%lld stime_us=%lld maxrss_kb=%ld", status, ut, stt, ru.ru_maxrss);
    _exit(0);
}

/* ------------------------------------------------------------------ */
/* L: namespace setup                                                 */
/* ------------------------------------------------------------------ */
static void setup_user_ns(void) {
    uid_t uid = getuid();
    gid_t gid = getgid();
    char buf[64];
    if (unshare(CLONE_NEWUSER) != 0) setup_fail("unshare user ns");
    if (write_file("/proc/self/setgroups", "deny") != 0 && errno != ENOENT) setup_fail("setgroups deny");
    snprintf(buf, sizeof buf, "%u %u 1\n", (unsigned)uid, (unsigned)uid);
    if (write_file("/proc/self/uid_map", buf) != 0) setup_fail("uid_map");
    snprintf(buf, sizeof buf, "%u %u 1\n", (unsigned)gid, (unsigned)gid);
    if (write_file("/proc/self/gid_map", buf) != 0) setup_fail("gid_map");
}

static int ns_flags(const struct options *o) {
    int f = 0;
    if (o->ns_mnt) f |= CLONE_NEWNS;
    if (o->ns_net) f |= CLONE_NEWNET;
    if (o->ns_ipc) f |= CLONE_NEWIPC;
    if (o->ns_uts) f |= CLONE_NEWUTS;
    if (o->ns_pid) f |= CLONE_NEWPID;
    return f;
}

static int launcher_main(const struct options *o) {
    die_with_parent(o->judge_pid);
    if (o->ns_user) setup_user_ns();
    int f = ns_flags(o);
    if (f && unshare(f) != 0) setup_fail("unshare namespaces");

    ((struct options *)o)->launcher_pid = getpid();
    pid_t b = fork();
    if (b < 0) setup_fail("fork box init");
    if (b == 0) {
        die_with_parent(o->launcher_pid);
        box_init(o);
        _exit(127);
    }
    int status;
    for (;;) {
        pid_t r = waitpid(b, &status, 0);
        if (r == b) break;
        if (r < 0 && errno == EINTR) continue;
        setup_fail("waitpid box init");
    }
    if (!(WIFEXITED(status) && WEXITSTATUS(status) == 0))
        report("NOTE box init ended with status %d", status);
    return 0;
}

/* ------------------------------------------------------------------ */
/* --probe: which isolation features work on this machine?            */
/* ------------------------------------------------------------------ */
static int probe_child(int (*fn)(void)) {
    pid_t p = fork();
    if (p < 0) return 0;
    if (p == 0) _exit(fn() == 0 ? 0 : 1);
    int st;
    if (waitpid(p, &st, 0) != p) return 0;
    return WIFEXITED(st) && WEXITSTATUS(st) == 0;
}

static int try_root_ns(void) {
    if (geteuid() != 0) return 1;
    if (unshare(CLONE_NEWNS | CLONE_NEWNET | CLONE_NEWIPC | CLONE_NEWUTS | CLONE_NEWPID) != 0) return 1;
    if (mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL) != 0) return 1;
    if (mount("/usr", "/mnt", NULL, MS_BIND, NULL) != 0 && errno != ENOENT) return 1;
    return 0;
}

static int try_user_ns(void) {
    uid_t uid = getuid();
    gid_t gid = getgid();
    char buf[64];
    if (unshare(CLONE_NEWUSER) != 0) return 1;
    if (write_file("/proc/self/setgroups", "deny") != 0 && errno != ENOENT) return 1;
    snprintf(buf, sizeof buf, "%u %u 1\n", (unsigned)uid, (unsigned)uid);
    if (write_file("/proc/self/uid_map", buf) != 0) return 1;
    snprintf(buf, sizeof buf, "%u %u 1\n", (unsigned)gid, (unsigned)gid);
    if (write_file("/proc/self/gid_map", buf) != 0) return 1;
    if (unshare(CLONE_NEWNS | CLONE_NEWNET | CLONE_NEWIPC | CLONE_NEWUTS | CLONE_NEWPID) != 0) return 1;
    /* A bind mount actually needs the capabilities: AppArmor-restricted
     * user namespaces (Ubuntu 24.04+) pass unshare() but fail here. */
    if (mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL) != 0) return 1;
    char tmpl[] = "/tmp/tj-probe-XXXXXX";
    if (!mkdtemp(tmpl)) return 1;
    int ok = mount("/usr", tmpl, NULL, MS_BIND | MS_REC, NULL) == 0;
    if (ok) umount2(tmpl, MNT_DETACH);
    rmdir(tmpl);
    return ok ? 0 : 1;
}

static int try_seccomp(void) {
#if TJ_SECCOMP_SUPPORTED
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) return 1;
    struct sock_filter f[] = {BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW)};
    struct sock_fprog p = {.len = 1, .filter = f};
    return prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &p) == 0 ? 0 : 1;
#else
    return 1;
#endif
}

static int do_probe(void) {
    int abi = landlock_abi();
    printf("{\"euid\": %d, \"root_ns\": %s, \"user_ns\": %s, \"landlock_abi\": %d, \"seccomp\": %s}\n",
           (int)geteuid(),
           (geteuid() == 0 && probe_child(try_root_ns)) ? "true" : "false",
           probe_child(try_user_ns) ? "true" : "false",
           abi < 0 ? 0 : abi,
           probe_child(try_seccomp) ? "true" : "false");
    return 0;
}

/* ------------------------------------------------------------------ */
/* Argument parsing                                                   */
/* ------------------------------------------------------------------ */
static void usage(void) {
    fprintf(stderr,
            "usage: tj_launcher --probe\n"
            "       tj_launcher --workdir=DIR [--jail=DIR] [--ns=user,mnt,net,ipc,uts,pid]\n"
            "                   [--uid=N --gid=N] [--cpu=SEC] [--as=BYTES] [--fsize=BYTES]\n"
            "                   [--stack=BYTES] [--nofile=N] [--nproc=N] [--nproc-relative]\n"
            "                   [--landlock] [--seccomp] [--compile-profile] [--env=K=V]...\n"
            "                   -- PROGRAM [ARGS...]\n");
    exit(2);
}

int main(int argc, char **argv) {
    struct options o;
    memset(&o, 0, sizeof o);
    o.uid = o.gid = -1;
    o.fsize_bytes = -1;
    int i;
    for (i = 1; i < argc; i++) {
        const char *a = argv[i];
        if (strcmp(a, "--") == 0) { i++; break; }
        if (strcmp(a, "--probe") == 0) return do_probe();
        else if (strncmp(a, "--workdir=", 10) == 0) o.workdir = a + 10;
        else if (strncmp(a, "--jail=", 7) == 0) o.jail = a + 7;
        else if (strncmp(a, "--ns=", 5) == 0) {
            const char *s = a + 5;
            o.ns_user = strstr(s, "user") != NULL;
            o.ns_mnt = strstr(s, "mnt") != NULL;
            o.ns_net = strstr(s, "net") != NULL;
            o.ns_ipc = strstr(s, "ipc") != NULL;
            o.ns_uts = strstr(s, "uts") != NULL;
            o.ns_pid = strstr(s, "pid") != NULL;
        }
        else if (strncmp(a, "--uid=", 6) == 0) o.uid = (long)parse_ll(a + 6);
        else if (strncmp(a, "--gid=", 6) == 0) o.gid = (long)parse_ll(a + 6);
        else if (strncmp(a, "--cpu=", 6) == 0) o.cpu_sec = (long)parse_ll(a + 6);
        else if (strncmp(a, "--as=", 5) == 0) o.as_bytes = parse_ll(a + 5);
        else if (strncmp(a, "--fsize=", 8) == 0) o.fsize_bytes = parse_ll(a + 8);
        else if (strncmp(a, "--stack=", 8) == 0) o.stack_bytes = parse_ll(a + 8);
        else if (strncmp(a, "--nofile=", 9) == 0) o.nofile = (long)parse_ll(a + 9);
        else if (strncmp(a, "--nproc=", 8) == 0) o.nproc = (long)parse_ll(a + 8);
        else if (strcmp(a, "--nproc-relative") == 0) o.nproc_relative = 1;
        else if (strcmp(a, "--landlock") == 0) o.landlock = 1;
        else if (strcmp(a, "--seccomp") == 0) o.seccomp = 1;
        else if (strcmp(a, "--compile-profile") == 0) o.compile_profile = 1;
        else if (strncmp(a, "--env=", 6) == 0) {
            if (o.envc >= (int)(sizeof env_store / sizeof env_store[0]) - 1) usage();
            env_store[o.envc++] = (char *)(a + 6);
        }
        else usage();
    }
    if (i >= argc || !o.workdir) usage();
    if (o.workdir[0] != '/' || (o.jail && o.jail[0] != '/')) {
        fprintf(stderr, "tj_launcher: --workdir and --jail must be absolute paths\n");
        return 2;
    }
    if (o.jail && !o.ns_mnt) {
        fprintf(stderr, "tj_launcher: --jail requires the mnt namespace\n");
        return 2;
    }
    /* RLIMIT_NPROC counts every process of the real UID.  When the program
     * keeps the judge's UID, allow "nproc" processes on top of the ones the
     * user already has (counted here, while the host /proc is visible). */
    if (o.nproc > 0 && o.nproc_relative && o.uid < 0)
        o.nproc += count_uid_processes(getuid());
    env_store[o.envc] = NULL;
    o.envp = env_store;
    o.judge_pid = getppid();
    o.argv = &argv[i];
    return launcher_main(&o);
}
