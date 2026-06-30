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
  `(mount namespace, executable path, comm)`; the first `/usr` path a process
  touches is kept as an example and a counter records how many modifications it
  attempted.
- **debug mode** (`--debug`): one realtime event is emitted per `/usr`
  modification (the `modification` datasource), trace-style.

It watches:

- files opened for writing or created under `/usr` (`security_file_open`,
  filtered on `FMODE_WRITE`). This is the intent that fails with `EROFS` on a
  read-only `/usr`, and it covers writes, creates and truncate-via-open.
- unlink / mkdir / rmdir / symlink / hardlink / rename / truncate / chmod /
  chown into `/usr` (via the `security_path_*` LSM hooks)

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
- `.github/workflows/release.yml`: on push to `main` (tag `latest`) and on
  `v*` tags (tag `<version>` and `latest`), builds and pushes the image to
  `ghcr.io/<owner>/<repo>` using the repository's `GITHUB_TOKEN`. The image name
  is derived from the GitHub repository name, so renaming the repo renames the
  published image automatically.

### First release to ghcr.io

Gadget images carry an OCI `artifactType`. ghcr.io returns HTTP 500 on the
**first** push of such a manifest when the package does not exist yet, but that
request still creates the package, so the very next push succeeds. The release
workflow handles this automatically by retrying the push.

After the first successful release, the new package is **private** by default.
To let others `ig run` it without credentials, open the package on GitHub
(`https://github.com/users/<owner>/packages/container/<repo>/settings`),
set its visibility to **Public**, and connect it to this repository.

## License

The repository is licensed under Apache-2.0 (see `LICENSE`). The eBPF program
(`program.bpf.c`) is licensed under GPL-2.0, as required for the kernel helpers
it uses (see its SPDX header).
