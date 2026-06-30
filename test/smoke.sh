#!/usr/bin/env bash
# Smoke test for the audit_immutable gadget.
#
# Hard gate: the gadget must load and attach on the current kernel. If only a
# security_path_* hook is missing (a kernel without CONFIG_SECURITY_PATH), this
# is reported as a SKIP rather than a failure, since the -writes-only image is
# meant for those kernels. Soft check: that a write under /usr is captured
# (depends on the runner's /usr being on the host root filesystem).
#
# Must run as root on the same kernel ig attaches to. Usage:
#   sudo ./test/smoke.sh [image-ref]
set -uo pipefail

IMAGE="${1:-audit_immutable:ci}"
IG="${IG:-ig}"
MARKER="/usr/audit_immutable-smoke-$$"
OUT="$(mktemp)"
ERR="$(mktemp)"

cleanup() {
	rm -f "$MARKER" "$OUT" "$ERR"
}
trap cleanup EXIT

echo "Starting ${IMAGE} in debug mode..."
"$IG" run "$IMAGE" \
	--verify-image=false \
	--auto-mount-filesystems \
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
	# A plain content write goes through vfs_write, which is always hooked.
	echo "audit_immutable" >>"$MARKER" || true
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
else
	echo "PASS: gadget loaded and attached"
	echo "NOTE: no /usr event observed in this environment (the write may"
	echo "      resolve outside /usr on this runner's filesystem)."
fi
exit 0
