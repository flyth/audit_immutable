// SPDX-License-Identifier: GPL-2.0
// Copyright 2026 The Inspektor Gadget authors

// Writes-only variant of audit_immutable: defining IA_WRITES_ONLY compiles out
// the security_path_* hooks, leaving only security_file_open. Use this build on
// kernels without CONFIG_SECURITY_PATH (e.g. SELinux-only Fedora/RHEL), where
// attaching the security_path_* kprobes would fail and abort the whole gadget.
#define IA_WRITES_ONLY
#include "program.bpf.c"
