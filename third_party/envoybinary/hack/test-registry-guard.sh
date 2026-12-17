#!/usr/bin/env bash
# Checks the push guard: only the calico registries, matched exactly.

set -euo pipefail

dir=$(cd "$(dirname "$0")/.." && pwd)
fail() { echo "FAIL: $*" >&2; exit 1; }
guard() { make -s -C "$dir" validate-envoybinary-registries "$@" >/dev/null 2>&1; }

printer=$(mktemp)
trap 'rm -f "$printer"' EXIT
printf 'print-reg:\n\t@echo $(DEV_REGISTRIES)\n' >"$printer"
[[ $(make -s -C "$dir" -f Makefile -f "$printer" print-reg 2>/dev/null | tail -1) == "quay.io/calico docker.io/calico" ]] \
	|| fail "default push targets are not quay.io/calico and docker.io/calico"
guard || fail "guard rejected the default registries"
guard ENVOYBINARY_REGISTRIES=quay.io/calico || fail "guard rejected quay.io/calico alone"
guard ENVOYBINARY_REGISTRIES=quay.io/tigera && fail "guard allowed quay.io/tigera"
guard ENVOYBINARY_REGISTRIES="quay.io/calico quay.io/tigeradev" && fail "guard allowed an extra registry"
guard ENVOYBINARY_REGISTRIES=quay.io/calico-evil && fail "guard allowed a look-alike org"
guard ENVOYBINARY_REGISTRIES=docker.io/calico/sub && fail "guard allowed a path under an allowed registry"

echo "PASS: registry guard"
