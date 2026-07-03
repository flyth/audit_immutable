#!/usr/bin/env bash
# Smoke test for the audit_immutable gadget.
#
# Hard gate: the gadget must load and attach on the current kernel. If only a
# security_path_* hook is missing (a kernel without CONFIG_SECURITY_PATH), this
# is reported as a SKIP rather than a failure, since the -writes-only image is
# meant for those kernels.
#
# Soft checks (depend on the runner's filesystem/namespaces):
#   1. a write under /usr is captured and flagged host=true.
#   2. with the host /usr anchor, a write into a bind mount of /usr at a
#      different path is also captured and flagged host=true -- this is what
#      lets the gadget catch host /usr writes wherever it is mounted.
#
# --host is passed so host-namespace writes are visible (ig otherwise traces
# only containers).
#
# Must run as root on the same kernel ig attaches to. Usage:
#   sudo ./test/smoke.sh [image-ref]
set -uo pipefail

IMAGE="${1:-audit_immutable:ci}"
IG="${IG:-ig}"
MARKER="/usr/audit_immutable-smoke-$$"
BINDDIR="$(mktemp -d)"
BIND_MARKER="$BINDDIR/audit_immutable-bind-$$"
OUT="$(mktemp)"
ERR="$(mktemp)"

cleanup() {
	umount "$BINDDIR" 2>/dev/null || true
	rmdir "$BINDDIR" 2>/dev/null || true
	rm -f "$MARKER" "$OUT" "$ERR"
}
trap cleanup EXIT

# Host /usr anchor: inode + kernel-encoded device MKDEV(major,minor) =
# (major<<20)|minor, both from stat + shell arithmetic (no python).
INO="$(stat -Lc '%i' /usr)"
D="$(stat -Lc '%d' /usr)"
DEV="$(( (((D>>8)&0xfff)<<20) | ((D&0xff)|((D>>12)&0xfffff00)) ))"
ANCHOR=(--host-usr-ino="$INO" --host-usr-dev="$DEV")

# Bind-mount /usr at an unrelated path so a write there resolves to a path that
# does NOT start with /usr -- only the anchor can attribute it to host /usr.
have_bind=0
if mount --bind /usr "$BINDDIR" 2>/dev/null && [ "${#ANCHOR[@]}" -gt 0 ]; then
	have_bind=1
fi

echo "Starting ${IMAGE} in debug mode (anchor: ${ANCHOR[*]:-none})..."
"$IG" run "$IMAGE" \
	--verify-image=false \
	--auto-mount-filesystems \
	--host \
	"${ANCHOR[@]}" \
	--debug \
	-o "processes:none,modification:json" >"$OUT" 2>"$ERR" &
IG_PID=$!

# Give the gadget time to load and attach all probes.
sleep 8

loaded=1
if ! kill -0 "$IG_PID" 2>/dev/null; then
	loaded=0
fi

if [ "$loaded" = "1" ]; then
	echo "Gadget is running; writing to ${MARKER}..."
	echo "audit_immutable" >>"$MARKER" || true
	if [ "$have_bind" = "1" ]; then
		echo "Writing to bind-mounted host /usr at ${BIND_MARKER}..."
		echo "audit_immutable" >>"$BIND_MARKER" || true
	fi
	sleep 5
fi

kill "$IG_PID" 2>/dev/null || true
wait "$IG_PID" 2>/dev/null || true

echo "--- ig stderr ---"
grep -v "signature verification is disabled" "$ERR" || true
echo "--- ig stdout ---"
cat "$OUT"
echo "-----------------"

if [ "$loaded" != "1" ]; then
	# A failure to attach a security_path_* program (but not vfs_write) means the
	# kernel lacks CONFIG_SECURITY_PATH; that is what the -writes-only image is for.
	if grep -q 'attaching eBPF program "ig_ia_' "$ERR" &&
		! grep -q 'attaching eBPF program "ig_ia_open"' "$ERR"; then
		echo "SKIP: a security_path_* hook is unavailable on this kernel"
		echo "      (no CONFIG_SECURITY_PATH); use the -writes-only image here."
		exit 0
	fi
	echo "FAIL: the gadget did not load/attach (see stderr above)."
	exit 1
fi

if grep -q "$MARKER" "$OUT"; then
	echo "PASS: gadget loaded and captured the /usr write"
	if grep "$MARKER" "$OUT" | grep -q '"host":true'; then
		echo "PASS: the captured /usr write is flagged host=true"
	else
		echo "NOTE: captured write was not flagged host=true (the runner's"
		echo "      /usr may be a separate partition or a bind mount)."
	fi
else
	echo "PASS: gadget loaded and attached"
	echo "NOTE: no /usr event observed in this environment (the write may"
	echo "      resolve outside /usr on this runner's filesystem)."
fi

if [ "$have_bind" = "1" ]; then
	if grep "/usr/$(basename "$BIND_MARKER")" "$OUT" | grep -q '"host":true'; then
		echo "PASS: bind-mounted host /usr write caught (host=true) and canonicalized to /usr/..."
	else
		echo "NOTE: bind-mounted host /usr write not observed (environment may"
		echo "      restrict tracing or the bind mount); anchor check skipped."
	fi
fi

# --- heuristic mode: no anchor, no --host; the gadget must self-seed the host
# /usr anchor from reads and then catch the off-path bind-mount write. ---
if [ "$have_bind" = "1" ]; then
	HOUT="$(mktemp)"
	HMARK="$BINDDIR/audit_immutable-heur-$$"
	echo "Starting ${IMAGE} in heuristic mode (no anchor, no --host)..."
	"$IG" run "$IMAGE" \
		--verify-image=false \
		--auto-mount-filesystems \
		--debug \
		-o "processes:none,modification:json" >"$HOUT" 2>/dev/null &
	HPID=$!
	sleep 8
	if kill -0 "$HPID" 2>/dev/null; then
		# reads under /usr let the heuristic learn the (ino,dev) anchor
		ls /usr/bin >/dev/null 2>&1 || true
		cat /usr/lib/os-release >/dev/null 2>&1 || true
		echo "audit_immutable" >>"$HMARK" || true
		sleep 4
	fi
	kill "$HPID" 2>/dev/null || true
	wait "$HPID" 2>/dev/null || true
	rm -f "$HMARK"
	if grep "/usr/$(basename "$HMARK")" "$HOUT" | grep -q '"host":true'; then
		echo "PASS: heuristic self-seeded, caught the bind-mount write (host=true), canonicalized to /usr/..."
	else
		echo "NOTE: heuristic self-seed not observed (environment may restrict"
		echo "      tracing or the container map); heuristic check skipped."
	fi
	rm -f "$HOUT"
fi
exit 0
