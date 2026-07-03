# audit_immutable

An [Inspektor Gadget](https://inspektor-gadget.io) gadget that audits which
processes modify the host `/usr`, to find **which processes/services need fixing
before migrating to an immutable OS** (where `/usr` is read-only).

It is distributed as an OCI image and runs with `ig` (or `kubectl gadget`); no
in-tree build of Inspektor Gadget required.

## Modes

The `debug` param selects the output:

- **metrics mode** (default): results are aggregated into a table (the
  `processes` datasource, a map iterator). Each row is keyed by
  `(mount namespace, executable path, comm, host)`; a counter records how many
  modifications the process attempted, alongside an example pid and the kind of
  the first modification. (The per-write path is only emitted in debug mode.)
- **debug mode** (`--debug`): one realtime event is emitted per `/usr`
  modification (the `modification` datasource), trace-style. Each event carries
  both `path` (the writer's mount-namespace view) and `host_path` (the canonical
  host `/usr` path).

The `scope` param filters which modifications are reported by **write target**
(`host` reflects what was modified, not where the process runs):

- `both` (default) -- every `/usr` modification;
- `host` -- only writes to the host `/usr` (`host=true`), whether the writer is a
  host process or a container writing a bind-mounted host `/usr`;
- `guest` -- only writes to a container's own `/usr` (`host=false`).

It watches:

- files opened for writing or created under `/usr` (`security_file_open`,
  filtered on `FMODE_WRITE`). This is the intent that fails with `EROFS` on a
  read-only `/usr`, and it covers writes, creates and truncate-via-open.
- unlink / mkdir / rmdir / symlink / hardlink / rename / truncate / chmod /
  chown into `/usr` (via the `security_path_*` LSM hooks)

Both datasources carry a `host` column: it is `true` when the modification
targets the host's `/usr`, and `false` for a container's own `/usr`.

### Catching the host `/usr` wherever it is mounted

The paths the gadget resolves are relative to the writing process's own mount
namespace, so a container that bind-mounts the host `/usr` at, say, `/host/usr`
writes to `/host/usr/...` -- a different string from `/usr`. To catch those, the
gadget matches the host `/usr` directory's **inode + device** `(i_ino, s_dev)` up
each modified file's parent chain. Bind mounts share the same inode objects, so
this identifies the host `/usr` regardless of where -- or whether -- it is
bind-mounted, and also catches `/bin`, `/lib`, `/sbin` writes that are symlinks
into `/usr`. A container's own `/usr` has a different inode/device, so it stays
`host=false`.

Such an off-mountpoint write reports **both** paths in debug mode: `path` is the
view from the writing process's mount namespace (e.g. `/host/usr/a`), and
`host_path` is the canonical host path (`/usr/a`) -- the same regardless of where
the host `/usr` was mounted. `host_path` is empty when `host` is false.

There are two ways to give the gadget that anchor:

**1. Param mode (exact) -- pass the anchor + `--host`:**

```bash
sudo ig run ghcr.io/your-org/audit_immutable:latest --host \
  --host-usr-ino="$(stat -Lc '%i' /usr)" \
  --host-usr-dev="$(D=$(stat -Lc '%d' /usr); echo $(( (((D>>8)&0xfff)<<20) | ((D&0xff)|((D>>12)&0xfffff00)) )))"
```

Both values are plain `stat` + shell arithmetic (no python): the inode is
`stat`'s `%i`, and the device is the kernel-internal `MKDEV(major,minor) =
(major<<20)|minor`, decoded from `stat`'s glibc `st_dev` (`%d`). Compute the
anchor **at each start** -- the device number is not stable across reboots
(btrfs/overlay/LVM reassign it), so never persist a baked value. The
`make run` / `make run-debug` targets recompute it for you.

**2. Heuristic mode (zero-config) -- self-seed from reads:**

```bash
sudo ig run ghcr.io/your-org/audit_immutable:latest   # no anchor, no --host
```

When no anchor param is set, the gadget learns the host `/usr` `(i_ino, s_dev)`
from ordinary reads (every binary/library load under `/usr`) by a host process,
identified as a process whose mount namespace is **not** one of the containers
IG tracks, on a real (non-`overlay`) filesystem. Seeding happens within the
first moments of activity and re-learns on every start, so it is reboot-proof.

> **Caveat: do not use `--host` with heuristic mode.** The self-seeding reads
> IG's container mount-namespace map, which IG only populates in non-`--host`
> mode. Under `--host` that map is empty, so the "not a container" check can no
> longer exclude containers and may seed from the wrong `/usr`. Heuristic mode
> therefore runs *without* `--host` and audits the host plus all containers
> system-wide (IG's `-c` container filtering does not apply in this mode).

Until an anchor exists (no param, and heuristic not yet seeded), `host` falls
back to a filesystem-type heuristic: a container's root `/usr` is an `overlay`
mount, the host's is a real filesystem. (Fallback ceilings: a container on a
non-overlay storage driver reads `host=true`, and a host whose root is itself
`overlay` reads `host=false`.)

## Requirements

- A Linux kernel >= 5.4 with BTF.
- `ig` ([install docs](https://www.inspektor-gadget.io/docs/latest/reference/install-linux)).
- `security_file_open` needs `CONFIG_SECURITY=y`, which is on in every mainstream
  distro (it is what any LSM requires), so the writes-only image runs
  essentially anywhere.
- The full image additionally uses the `security_path_*` LSM functions, which
  exist only when the kernel is built with `CONFIG_SECURITY_PATH=y` (selected by
  AppArmor or Tomoyo). `ig` aborts the whole gadget if a program cannot attach,
  so on kernels **without** it (e.g. SELinux-only Fedora/RHEL) the full image
  fails to load; use the **writes-only** image there (see below).

## Image variants

Two images are published from the same source:

| Image tag | Hooks | Use when |
|---|---|---|
| `audit_immutable:<tag>` | `security_file_open` + all `security_path_*` | kernel has `CONFIG_SECURITY_PATH` (Ubuntu/Debian/SUSE, AppArmor) |
| `audit_immutable:<tag>-writes-only` | `security_file_open` only | kernel lacks `CONFIG_SECURITY_PATH` (SELinux-only Fedora/RHEL) |

The writes-only image is the same gadget built with `-DIA_WRITES_ONLY`
(`program-writes-only.bpf.c` + `build-writes-only.yaml`), which compiles out the
`security_path_*` programs. It still tracks writes and creates under `/usr`
(via `security_file_open`), just not pure metadata operations
(rename/unlink/chmod/...).

## Run

Pull and run the published image directly:

```bash
# metrics mode (aggregated table)
sudo ig run ghcr.io/your-org/audit_immutable:latest

# debug mode (realtime events); -o processes:none hides the empty metrics table
sudo ig run ghcr.io/your-org/audit_immutable:latest --debug -o processes:none

# on a kernel without CONFIG_SECURITY_PATH (e.g. Fedora), use the writes-only image
sudo ig run ghcr.io/your-org/audit_immutable:latest-writes-only
```

Then, in another terminal, generate a `/usr` modification:

```bash
sudo touch /usr/immutable-test && echo data | sudo tee -a /usr/immutable-test
sudo rm /usr/immutable-test
```

## Build

The gadget is built into an OCI image with `ig image build`, which uses a builder
container (so Docker must be available):

```bash
make build-all IMAGE=ghcr.io/your-org/audit_immutable TAG=latest
# or directly:
sudo ig image build -t ghcr.io/your-org/audit_immutable:latest .
```

## Test

`make test` builds the image and runs a smoke test (`test/smoke.sh`) that runs
the gadget, writes to `/usr`, and asserts an event is captured. It must run as
root on the same kernel `ig` attaches to (e.g. a CI runner):

```bash
make test IMAGE=ghcr.io/your-org/audit_immutable
```

## Publish

```bash
echo "$GITHUB_TOKEN" | docker login ghcr.io -u <user> --password-stdin
make push IMAGE=ghcr.io/your-org/audit_immutable TAG=v0.1.0
```

## Server-side logging

When run under the gadget service (e.g. `kubectl-gadget` / `ig daemon`), the
**logs operator** can export the gadget's output to the server's logs. Both
datasources are picked up automatically; for the `processes` map iterator the
gadget sets `logs.array-handling: elements`, so each `/usr`-modifying process is
emitted as its own log record (individually indexable for audit/SIEM) rather
than one array per snapshot. The `modification` event stream (debug mode) is
already one record per event and is the best fit for log-based auditing.

## CI

Two GitHub workflows are included:

- `.github/workflows/ci.yml`: on pull requests and pushes, builds the gadget and
  runs the smoke test.
- `.github/workflows/release.yml`: on every `push`, builds and pushes the image
  to `ghcr.io/<owner>/<repo>` using the repository's `GITHUB_TOKEN`, tagged by ref:
  - a `v*` tag publishes `<version>` and moves `latest`;
  - `main` publishes `latest`;
  - **any other branch publishes a single branch-named tag** (e.g. pushing
    `feature/foo` publishes `ghcr.io/<owner>/<repo>:feature-foo`, sanitized to a
    valid OCI tag), with no `latest` move -- so you can push a branch and then
    `ig run ghcr.io/<owner>/<repo>:feature-foo` (plus its `-writes-only` variant).

  The image name is derived from the GitHub repository name, so renaming the repo
  renames the published image automatically. A per-ref `concurrency` group cancels
  superseded builds so rapid pushes don't race on the same tag.

### First release to ghcr.io

Gadget images carry an OCI `artifactType`. ghcr.io returns HTTP 500 on the
**first** push of such a manifest when the package does not exist yet, but that
request still creates the package, so the very next push succeeds. The release
workflow handles this automatically by retrying the push.

After the first successful release, the new package is **private** by default.
To let others `ig run` it without credentials, open the package on GitHub
(`https://github.com/users/<owner>/packages/container/<repo>/settings`) and set
its visibility to **Public**.

## License

The repository is licensed under Apache-2.0 (see `LICENSE`). The eBPF program
(`program.bpf.c`) is licensed under GPL-2.0, as required for the kernel helpers
it uses (see its SPDX header).
