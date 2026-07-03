# Image coordinates. Override on the command line or via env, e.g.:
#   make build IMAGE=ghcr.io/my-org/audit_immutable TAG=v0.1.0
IMAGE ?= ghcr.io/your-org/audit_immutable
TAG   ?= latest
IG    ?= ig

IMAGE_REF    := $(IMAGE):$(TAG)
IMAGE_REF_WO := $(IMAGE):$(TAG)-writes-only

# Host /usr anchor for the param-mode run targets: inode + kernel-encoded device
# of the local /usr. Passing these lets the gadget catch writes to this host's
# /usr even when a container bind-mounts it at another path. Recomputed on every
# run (the device number is not stable across reboots -- do not persist it).
# Override to audit a different /usr.
HOST_USR_INO ?= $(shell stat -Lc '%i' /usr)
# Kernel-encoded device MKDEV(major,minor) = (major<<20)|minor, decoded from
# stat's glibc st_dev (%d) in plain shell arithmetic -- no python, and works for
# any filesystem type (btrfs/overlay/tmpfs have no /dev node to inspect).
HOST_USR_DEV ?= $(shell D=`stat -Lc '%d' /usr`; echo $$(( (((D>>8)&0xfff)<<20) | ((D&0xff)|((D>>12)&0xfffff00)) )))
ANCHOR       := --host --host-usr-ino=$(HOST_USR_INO) --host-usr-dev=$(HOST_USR_DEV)

.PHONY: build build-writes-only build-all \
        push push-writes-only push-all \
        run run-debug run-heuristic run-writes-only test clean

# --- build (needs docker for the ig builder container) ---

# Full image: vfs_write + all security_path_* hooks (needs CONFIG_SECURITY_PATH).
build:
	sudo -E $(IG) image build -t $(IMAGE_REF) .

# Writes-only image: vfs_write only, for kernels without CONFIG_SECURITY_PATH.
build-writes-only:
	sudo -E $(IG) image build -f build-writes-only.yaml -t $(IMAGE_REF_WO) .

build-all: build build-writes-only

# --- push (run `docker login` / CI login first) ---

push:
	sudo -E $(IG) image push $(IMAGE_REF)

push-writes-only:
	sudo -E $(IG) image push $(IMAGE_REF_WO)

push-all: push push-writes-only

# --- run ---
# Two ways to identify the host /usr:
#   * param mode (run/run-debug/run-writes-only): exact, pass the /usr anchor and
#     --host. Recomputes the anchor each run (device number is not reboot-stable).
#   * heuristic mode (run-heuristic): zero-config, self-seeds the anchor from
#     reads. Must NOT use --host (it needs IG's container map, populated only in
#     non-host mode).

# Metrics mode (aggregated table), param anchor.
run:
	sudo -E $(IG) run $(IMAGE_REF) $(ANCHOR)

# Debug mode (one realtime event per /usr modification), param anchor.
run-debug:
	sudo -E $(IG) run $(IMAGE_REF) $(ANCHOR) --debug -o processes:none

# Zero-config heuristic mode: no anchor, no --host (self-seeds from reads).
run-heuristic:
	sudo -E $(IG) run $(IMAGE_REF)

# Writes-only image, metrics mode, param anchor.
run-writes-only:
	sudo -E $(IG) run $(IMAGE_REF_WO) $(ANCHOR)

# Build both images then smoke-test each.
test: build-all
	sudo IG=$(IG) bash test/smoke.sh $(IMAGE_REF)
	sudo IG=$(IG) bash test/smoke.sh $(IMAGE_REF_WO)

clean:
	sudo -E $(IG) image remove $(IMAGE_REF) || true
	sudo -E $(IG) image remove $(IMAGE_REF_WO) || true
