# shellcheck shell=bash
# Sourced by CI steps that run `go tool` (crane, yq) on the host. The runner
# image must provide Go; this fails rather than downloading one. Any Go from
# 1.21 on will do: GOTOOLCHAIN=auto has it fetch the toolchain go.mod asks for.
# Older Go does not know GOTOOLCHAIN, so it is treated as missing.
export GOTOOLCHAIN=auto

__go_minor="$(go env GOVERSION 2>/dev/null | sed -n 's/^go1\.\([0-9]*\).*/\1/p')"
if [ "${__go_minor:-0}" -lt 21 ]; then
  echo "ensure-go.sh: Go 1.21 or later is required on PATH; found: $(go version 2>&1)" >&2
  unset __go_minor
  return 1
fi
unset __go_minor

go version
