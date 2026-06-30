# Image coordinates. Override on the command line or via env, e.g.:
#   make build IMAGE=ghcr.io/my-org/audit_immutable TAG=v0.1.0
IMAGE ?= ghcr.io/your-org/audit_immutable
TAG   ?= latest
IG    ?= ig

IMAGE_REF    := $(IMAGE):$(TAG)
IMAGE_REF_WO := $(IMAGE):$(TAG)-writes-only

.PHONY: build build-writes-only build-all \
        push push-writes-only push-all \
        run run-debug run-writes-only test clean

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

# Metrics mode (aggregated table).
run:
	sudo -E $(IG) run $(IMAGE_REF)

# Debug mode (one realtime event per /usr modification).
run-debug:
	sudo -E $(IG) run $(IMAGE_REF) --debug -o processes:none

# Writes-only image, metrics mode.
run-writes-only:
	sudo -E $(IG) run $(IMAGE_REF_WO)

# Build both images then smoke-test each.
test: build-all
	sudo IG=$(IG) bash test/smoke.sh $(IMAGE_REF)
	sudo IG=$(IG) bash test/smoke.sh $(IMAGE_REF_WO)

clean:
	sudo -E $(IG) image remove $(IMAGE_REF) || true
	sudo -E $(IG) image remove $(IMAGE_REF_WO) || true
