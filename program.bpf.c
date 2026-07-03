// SPDX-License-Identifier: GPL-2.0
// Copyright 2026 The Inspektor Gadget authors

// audit_immutable audits which processes modify the host /usr, aggregated into a
// table keyed by (mount namespace, executable path, comm). It is meant to find
// the processes/services that need fixing before migrating to an immutable OS
// where /usr is read-only.
//
// Instead of streaming realtime events, it accumulates into a hash map exposed
// via GADGET_ITER: the first /usr path each process touches is kept as an
// example and a counter records how many modifications it attempted.

#include <vmlinux.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>

#include <gadget/buffer.h>
#include <gadget/common.h>
#include <gadget/filter.h>
#include <gadget/filesystem.h>
#include <gadget/macros.h>
#include <gadget/types.h>

#define MAX_ENTRIES 10240

// From include/linux/fs.h (not in vmlinux.h, which only has types). Stable.
#define FMODE_WRITE   0x2
#define FMODE_CREATED 0x100000

// Two modes, selected by the "debug" param:
//   debug=false (default): metrics mode  -> aggregate into the "processes" map
//                                           iterator (one row per process).
//   debug=true:            debug mode    -> emit one "events" trace per /usr
//                                           modification, realtime.
const volatile bool debug = false;
GADGET_PARAM(debug);

// Host /usr anchor: the inode number and device of the host's /usr directory,
// supplied by the caller (e.g. `stat -Lc %i /usr` + the kernel-encoded device;
// the Makefile run targets compute both). When set, any modification whose
// target dentry has /usr as an ancestor -- matched by (i_ino, s_dev), which is
// invariant across bind mounts and namespaces -- is caught and flagged
// host=true, no matter where the host /usr is mounted inside a container. 0
// (default) disables anchor matching and falls back to the overlay heuristic.
const volatile __u64 host_usr_ino = 0;
GADGET_PARAM(host_usr_ino);
const volatile __u32 host_usr_dev = 0;
GADGET_PARAM(host_usr_dev);

// scope selects which modifications to report by target: "both" (default),
// "host" (only host /usr writes, host=true) or "guest" (only a container's own
// /usr writes, host=false). Matched on the first byte (b/h/g are distinct).
const volatile char scope[6] = "both";
GADGET_PARAM(scope);

// Heuristic self-seeded /usr anchor, used only when host_usr_ino is unset.
// Plain writable globals (.bss) -> direct access, no map lookup on the hot path.
bool ia_seeded = false;
__u64 ia_seeded_ino = 0;
__u32 ia_seeded_dev = 0;

// Kind of filesystem modification recorded as the example operation.
// Named *_raw so IG auto-generates a human-readable "op" string column.
enum op {
	WRITE,
	CREATE,
	UNLINK,
	MKDIR,
	RMDIR,
	RENAME,
	SYMLINK,
	LINK,
	TRUNCATE,
	CHMOD,
	CHOWN,
};

// One row per (container, binary, comm). exepath is the full executable path;
// comm is the short task name (they can differ via argv0/symlinks).
struct proc_key {
	gadget_mntns_id mntns_id; // drives per-container counting + enrichment
	char exepath[GADGET_PATH_MAX];
	gadget_comm comm[TASK_COMM_LEN];
	bool host; // target is on the host's /usr filesystem (see is_host_usr)
};

struct proc_stat {
	gadget_pid pid; // an example pid that did the modification
	enum op example_op_raw; // op of that first hit
	__u64 count; // total modifications observed
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, MAX_ENTRIES);
	__type(key, struct proc_key);
	__type(value, struct proc_stat);
} stats SEC(".maps");

GADGET_MAPITER(processes, stats);

// Debug-mode event: one per /usr modification, emitted realtime.
struct event {
	gadget_timestamp timestamp_raw;
	struct gadget_process proc;
	enum op op_raw;
	bool host; // target is on the host's /usr filesystem
	char path[GADGET_PATH_MAX]; // path as seen in the writer's mount namespace
	char host_path[GADGET_PATH_MAX]; // canonical host /usr path; empty if host=false
};

GADGET_TRACER_MAP(events, 1024 * 256);
GADGET_TRACER(modification, events, event);

// Scratch lives in a per-CPU map because proc_key + path exceed the 512-byte
// BPF stack limit.
struct ia_scratch {
	struct proc_key key;
	char path[GADGET_PATH_MAX];
	char canon[GADGET_PATH_MAX]; // canonical "/usr/..." path for off-mount writes
};

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, u32);
	__type(value, struct ia_scratch);
} scratch_map SEC(".maps");

static struct proc_stat zero_stat = {};

// hardcoded /usr. Add a prefix param if auditing other dirs is needed.
static __always_inline bool under_usr(const char *p)
{
	return p[0] == '/' && p[1] == 'u' && p[2] == 's' && p[3] == 'r' &&
	       (p[4] == '/' || p[4] == '\0');
}

// True when the modified file lives on the host's /usr filesystem rather than a
// container's own /usr. Signal: the filesystem type. A container's root (and so
// its /usr) is an overlay mount, while the host's /usr -- or a host /usr
// bind-mounted into a container -- is a real filesystem (ext4/xfs/btrfs/...).
// So "not overlay" == host. This needs no host reference, which matters because
// ig's loader rejects typed data ksyms (init_task), ruling out a superblock
// comparison against the host root.
//
// caveat: overlay-vs-real heuristic. Ceilings: a container using a non-overlay
// storage driver (btrfs/zfs/devicemapper/vfs) reads host=true, and a host whose
// root is itself overlay reads host=false. Overlay is the default runtime
// backing, so both are rare; upgrade path is a superblock/device comparison once
// the loader supports typed ksyms.
static __always_inline bool is_host_usr(struct dentry *dentry)
{
	const char *name = BPF_CORE_READ(dentry, d_sb, s_type, name);
	char fstype[8]; // "overlay" is 7 chars + NUL
	if (bpf_probe_read_kernel_str(fstype, sizeof(fstype), name) < 0)
		return false;
	bool overlay = fstype[0] == 'o' && fstype[1] == 'v' &&
		       fstype[2] == 'e' && fstype[3] == 'r' &&
		       fstype[4] == 'l' && fstype[5] == 'a' &&
		       fstype[6] == 'y' && fstype[7] == '\0';
	return !overlay;
}

// Number of dentry ancestors to walk looking for the host /usr anchor. The
// match sits at the /usr directory, so this bounds how deeply below /usr a file
// may be and still be attributed to host /usr.
#define MAX_ANCESTOR_WALK 40

// Depth (>= 0) at which the effective anchor -- the host_usr_ino/dev param if
// given, else the self-seeded value -- matches an ancestor of `dentry` (0 means
// `dentry` itself is the /usr directory), or -1 if there is no anchor yet or no
// match. Bind mounts share the same dentry/inode objects, so the anchor matches
// regardless of where the host /usr is mounted inside a container, and it also
// catches /bin,/lib,/sbin writes that are symlinks into /usr.
//
// *taillen is set to the byte length of the path below /usr (the sum of the
// "/name" of each component between the target and /usr), so the reported path
// can be canonicalized without a second string scan.
static __always_inline int host_usr_depth(struct dentry *dentry, int *taillen)
{
	__u64 aino = host_usr_ino ? host_usr_ino : ia_seeded_ino;
	__u32 adev = host_usr_ino ? host_usr_dev : ia_seeded_dev;
	*taillen = 0;
	if (!aino)
		return -1;

	int tl = 0;
	struct dentry *d = dentry;
#pragma unroll
	for (int i = 0; i < MAX_ANCESTOR_WALK; i++) {
		struct inode *inode = BPF_CORE_READ(d, d_inode);
		if (inode &&
		    BPF_CORE_READ(inode, i_ino) == aino &&
		    BPF_CORE_READ(inode, i_sb, s_dev) == adev) {
			*taillen = tl;
			return i;
		}

		// d is a component below /usr: its "/name" is part of the tail.
		tl += BPF_CORE_READ(d, d_name.len) + 1;

		struct dentry *parent = BPF_CORE_READ(d, d_parent);
		if (!parent || parent == d)
			break;
		d = parent;
	}
	return -1;
}

// Rewrite an off-mountpoint host /usr path into its canonical host form: a
// container that bind-mounts host /usr at e.g. /host/usr resolves a write to
// "/host/usr/a", but the file is really the host's /usr/a. The tail (the last
// `taillen` bytes of the resolved path) is the real path below /usr regardless
// of the mountpoint name, so canonical = "/usr" + that tail. plen is
// strlen(s->path). Returns true if s->canon was filled.
static __always_inline bool canonicalize_usr(struct ia_scratch *s, int plen, int taillen)
{
	s->canon[0] = '/';
	s->canon[1] = 'u';
	s->canon[2] = 's';
	s->canon[3] = 'r';
	if (taillen == 0) { // the target dentry is /usr itself
		s->canon[4] = '\0';
		return true;
	}

	int start = plen - taillen;
	if (start < 0)
		return false; // unexpected (truncated path); keep the raw path
	start &= (GADGET_PATH_MAX - 1);
	bpf_probe_read_kernel_str(&s->canon[4], sizeof(s->canon) - 4, &s->path[start]);
	return true;
}

// IG's mntns discard honors --host / -c container filtering. We apply it only in
// param mode; in heuristic (self-seeding) mode we manage host-vs-container
// ourselves via the container map and must see host events, so we bypass it.
static __always_inline bool ia_discard(void)
{
	return host_usr_ino && gadget_should_discard_data_current();
}

// True if this dentry is a directory named exactly "usr".
static __always_inline bool dentry_named_usr(struct dentry *d)
{
	struct qstr name = BPF_CORE_READ(d, d_name);
	if (name.len != 3)
		return false;
	char c[3];
	if (bpf_probe_read_kernel(c, sizeof(c), name.name) < 0)
		return false;
	return c[0] == 'u' && c[1] == 's' && c[2] == 'r';
}

// Heuristic self-seed of the host /usr anchor, used only when no anchor param
// was given. Learns (i_ino, s_dev) of the host /usr from an open by a host
// process -- current mntns is not a tracked container, on a real (non-overlay)
// filesystem -- by walking to the top-level "usr" directory. Runs until seeded;
// afterwards the read path is a two-global-check fast path.
//
// It reads IG's container mntns map, which is only populated in non-host mode --
// so heuristic seeding must NOT be run with --host (see README).
static __always_inline void ia_try_seed(struct dentry *dentry)
{
	gadget_mntns_id mntns = gadget_get_current_mntns_id();
	if (bpf_map_lookup_elem(&gadget_mntns_filter_map, &mntns))
		return; // a tracked container -> not the host
	if (!is_host_usr(dentry))
		return; // overlay/virtual fs -> not the host /usr

	struct dentry *d = dentry;
#pragma unroll
	for (int i = 0; i < MAX_ANCESTOR_WALK; i++) {
		struct dentry *parent = BPF_CORE_READ(d, d_parent);
		if (!parent || parent == d)
			break;
		// top-level "usr": named "usr" with a filesystem root as its parent.
		if (dentry_named_usr(d) &&
		    BPF_CORE_READ(parent, d_parent) == parent) {
			struct inode *in = BPF_CORE_READ(d, d_inode);
			ia_seeded_ino = BPF_CORE_READ(in, i_ino);
			ia_seeded_dev = BPF_CORE_READ(in, i_sb, s_dev);
			ia_seeded = true;
			bpf_printk("audit_immutable: seeded host /usr anchor (ino=%llu dev=%u)\n",
				   ia_seeded_ino, ia_seeded_dev);
			return;
		}
		d = parent;
	}
}

// Resolve the target path, filter on /usr, then either emit a realtime event
// (debug mode) or upsert the per-process counter (metrics mode).
static __always_inline void handle(void *ctx, struct dentry *dentry,
				   struct vfsmount *mnt, enum op op)
{
	u32 zero = 0;
	struct ia_scratch *s = bpf_map_lookup_elem(&scratch_map, &zero);
	if (!s)
		return;

	struct path tp;
	tp.dentry = dentry;
	tp.mnt = mnt;
	char *cp = get_path_str(&tp);
	int plen = cp ? bpf_probe_read_kernel_str(s->path, sizeof(s->path), cp) : -1;
	if (plen < 0)
		return;

	// The resolved path is relative to the caller's mount-namespace root, so a
	// host /usr bind-mounted at e.g. /host/usr resolves to "/host/usr/..." and
	// fails under_usr(). The anchor catches it by inode identity instead.
	int taillen;
	int depth = host_usr_depth(dentry, &taillen);
	bool host_usr = depth >= 0;
	bool under = under_usr(s->path);
	if (!under && !host_usr)
		return;

	// With an anchor (param or self-seeded), host-ness is exact; before an
	// anchor exists, fall back to the filesystem-type heuristic.
	bool host = (host_usr_ino || ia_seeded) ? host_usr : is_host_usr(dentry);

	// scope filter: "host" keeps only host /usr writes, "guest" only container
	// /usr writes, "both" (default) keeps everything.
	if ((scope[0] == 'h' && !host) || (scope[0] == 'g' && host))
		return;

	if (debug) {
		struct event *ev = gadget_reserve_buf(&events, sizeof(*ev));
		if (!ev)
			return;
		ev->timestamp_raw = bpf_ktime_get_boot_ns();
		gadget_process_populate(&ev->proc);
		ev->op_raw = op;
		ev->host = host;
		// path: in-container (writer's namespace) view; host_path: the canonical
		// host /usr path, populated only for host /usr writes. An off-mountpoint
		// write (e.g. /host/usr/a) is canonicalized to /usr/a.
		bpf_probe_read_kernel_str(ev->path, sizeof(ev->path), s->path);
		if (host_usr) {
			const char *hp = s->path;
			if (!under && canonicalize_usr(s, plen - 1, taillen))
				hp = s->canon;
			bpf_probe_read_kernel_str(ev->host_path,
						  sizeof(ev->host_path), hp);
		} else {
			ev->host_path[0] = '\0';
		}
		gadget_submit_buf(ctx, &events, ev, sizeof(*ev));
		return;
	}

	struct task_struct *task = (struct task_struct *)bpf_get_current_task();

	__builtin_memset(&s->key, 0, sizeof(s->key));
	s->key.mntns_id = BPF_CORE_READ(task, nsproxy, mnt_ns, ns.inum);
	s->key.host = host;
	bpf_get_current_comm(s->key.comm, sizeof(s->key.comm));

	struct file *exe = BPF_CORE_READ(task, mm, exe_file);
	if (exe) {
		char *ep = get_path_str(&exe->f_path);
		if (ep)
			bpf_probe_read_kernel_str(s->key.exepath,
						  sizeof(s->key.exepath), ep);
	}

	struct proc_stat *st = bpf_map_lookup_elem(&stats, &s->key);
	if (!st) {
		bpf_map_update_elem(&stats, &s->key, &zero_stat, BPF_NOEXIST);
		st = bpf_map_lookup_elem(&stats, &s->key);
		if (!st)
			return;
		// example pid/op captured from the first hit only.
		st->pid = bpf_get_current_pid_tgid() >> 32;
		st->example_op_raw = op;
	}
	__sync_fetch_and_add(&st->count, 1);
}

// A file opened for writing (or creating) under /usr. security_file_open fires
// on every open in process context, carries the resolved path, and only needs
// CONFIG_SECURITY (on in every mainstream distro) -- so this is the only program
// in the writes-only build. It captures intent (the open would fail with EROFS
// on a read-only /usr), including creates and truncates-via-open, which is the
// signal we want; it does not see writes to fds opened before tracing started.
SEC("kprobe/security_file_open")
int BPF_KPROBE(ig_ia_open, struct file *file)
{
	fmode_t mode = BPF_CORE_READ(file, f_mode);

	if (!(mode & FMODE_WRITE)) {
		// Read-only open: only used to self-seed the host /usr anchor when no
		// param was given, and only until seeded. Two global checks otherwise.
		if (!host_usr_ino && !ia_seeded)
			ia_try_seed(BPF_CORE_READ(file, f_path.dentry));
		return 0;
	}

	if (ia_discard())
		return 0;

	// FMODE_CREATED is set when this open created the file.
	enum op op = (mode & FMODE_CREATED) ? CREATE : WRITE;
	handle(ctx, BPF_CORE_READ(file, f_path.dentry),
	       BPF_CORE_READ(file, f_path.mnt), op);
	return 0;
}

// The namespace/metadata hooks below use the security_path_* LSM functions,
// which only exist when the kernel is built with CONFIG_SECURITY_PATH
// (AppArmor/Tomoyo). ig aborts the whole gadget if a program cannot attach, so
// on kernels without it (e.g. SELinux-only Fedora/RHEL) these are compiled out
// by building with -DIA_WRITES_ONLY, leaving a gadget that still tracks
// writes/creates via security_file_open above.
//
// File creation is intentionally NOT hooked here: it is already covered by
// security_file_open + FMODE_CREATED, so adding security_path_mknod would
// double-count creates.
#ifndef IA_WRITES_ONLY

static __always_inline void handle_path(void *ctx, const struct path *path,
					enum op op)
{
	handle(ctx, BPF_CORE_READ(path, dentry), BPF_CORE_READ(path, mnt), op);
}

// security_path_* take a const struct path * (version-stable, unlike the vfs_*
// helpers which gained mnt_idmap).
SEC("kprobe/security_path_unlink")
int BPF_KPROBE(ig_ia_unlink, const struct path *dir, struct dentry *dentry)
{
	if (ia_discard())
		return 0;
	handle(ctx, dentry, BPF_CORE_READ(dir, mnt), UNLINK);
	return 0;
}

SEC("kprobe/security_path_mkdir")
int BPF_KPROBE(ig_ia_mkdir, const struct path *dir, struct dentry *dentry)
{
	if (ia_discard())
		return 0;
	handle(ctx, dentry, BPF_CORE_READ(dir, mnt), MKDIR);
	return 0;
}

SEC("kprobe/security_path_rmdir")
int BPF_KPROBE(ig_ia_rmdir, const struct path *dir, struct dentry *dentry)
{
	if (ia_discard())
		return 0;
	handle(ctx, dentry, BPF_CORE_READ(dir, mnt), RMDIR);
	return 0;
}

SEC("kprobe/security_path_symlink")
int BPF_KPROBE(ig_ia_symlink, const struct path *dir, struct dentry *dentry)
{
	if (ia_discard())
		return 0;
	handle(ctx, dentry, BPF_CORE_READ(dir, mnt), SYMLINK);
	return 0;
}

// security_path_link(old_dentry, new_dir, new_dentry): record the link target.
SEC("kprobe/security_path_link")
int BPF_KPROBE(ig_ia_link, struct dentry *old_dentry,
	       const struct path *new_dir, struct dentry *new_dentry)
{
	if (ia_discard())
		return 0;
	handle(ctx, new_dentry, BPF_CORE_READ(new_dir, mnt), LINK);
	return 0;
}

// security_path_rename(old_dir, old_dentry, new_dir, new_dentry, flags):
// record the destination.
SEC("kprobe/security_path_rename")
int BPF_KPROBE(ig_ia_rename, const struct path *old_dir,
	       struct dentry *old_dentry, const struct path *new_dir,
	       struct dentry *new_dentry)
{
	if (ia_discard())
		return 0;
	handle(ctx, new_dentry, BPF_CORE_READ(new_dir, mnt), RENAME);
	return 0;
}

SEC("kprobe/security_path_truncate")
int BPF_KPROBE(ig_ia_truncate, const struct path *path)
{
	if (ia_discard())
		return 0;
	handle_path(ctx, path, TRUNCATE);
	return 0;
}

SEC("kprobe/security_path_chmod")
int BPF_KPROBE(ig_ia_chmod, const struct path *path)
{
	if (ia_discard())
		return 0;
	handle_path(ctx, path, CHMOD);
	return 0;
}

SEC("kprobe/security_path_chown")
int BPF_KPROBE(ig_ia_chown, const struct path *path)
{
	if (ia_discard())
		return 0;
	handle_path(ctx, path, CHOWN);
	return 0;
}

#endif /* !IA_WRITES_ONLY */

char LICENSE[] SEC("license") = "GPL";
