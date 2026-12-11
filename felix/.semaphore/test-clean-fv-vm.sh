#!/usr/bin/env bash
# Copyright (c) 2026 Tigera, Inc. All rights reserved.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

# Tests for felix/.semaphore/clean-fv-vm.  CI runs them before planning; to
# run them by hand:
#   felix/.semaphore/test-clean-fv-vm.sh
#
# The "VM" is the local machine: on-test-vm runs the remote script here, with
# docker, sudo and systemctl stubbed.  The docker stub holds containers in a
# file, one "<id> live|ghost" per line; a ghost is listed by `ps` but `rm`
# cannot find it, as dockerd can after some FV runs.
set -u
semaphore_dir="$(cd "$(dirname "$0")" && pwd)"
fails=0

check() {
  local desc="$1"
  shift
  if "$@"; then echo "PASS: $desc"; else
    echo "FAIL: $desc"
    fails=$((fails + 1))
  fi
}

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/felix/.semaphore" "$work/.semaphore/vms" "$work/bin"
cp "$semaphore_dir/clean-fv-vm" "$work/felix/.semaphore/"
cat >"$work/.semaphore/vms/on-test-vm" <<'STUB'
#!/usr/bin/env bash
exec bash -c "$1"
STUB
cat >"$work/bin/docker" <<'STUB'
#!/usr/bin/env bash
case "$1" in
  ps)
    case "$*" in
      *--format*) while read -r id _; do echo "$id Exited (0) fv-$id"; done <"$STUB_CONTAINERS" ;;
      *) while read -r id _; do echo "$id"; done <"$STUB_CONTAINERS" ;;
    esac ;;
  rm)
    shift
    [ "$1" = -f ] && shift
    for id in "$@"; do
      if grep -q "^$id live$" "$STUB_CONTAINERS"; then
        sed -i "/^$id /d" "$STUB_CONTAINERS"
      else
        echo "Error: No such container: $id" >&2
      fi
    done ;;
  network) ;;
  images)
    repo="${!#}"
    imgs="${STUB_IMAGES:-felix-test:latest-amd64}"
    [ "$imgs" = none ] && imgs=
    for i in $imgs; do [ "${i%:*}" = "$repo" ] && echo "$i"; done ;;
  run)
    echo "docker $*" >>"$STUB_LOG"
    [ "${STUB_RUN:-}" != fails ] ;;
  stop)
    echo "docker $*" >>"$STUB_LOG"
    [ "${STUB_STOP:-}" != fails ] ;;
  *) echo "unexpected: docker $*" >&2; exit 1 ;;
esac
STUB
# sudo hands systemctl to its stub and drops the rest, which would clean the
# host.
cat >"$work/bin/sudo" <<'STUB'
#!/usr/bin/env bash
[ "$1" = systemctl ] && exec "$@"
exit 0
STUB
cat >"$work/bin/systemctl" <<'STUB'
#!/usr/bin/env bash
echo "systemctl $*" >>"$STUB_LOG"
if [ "$*" = "restart docker" ]; then
  case "${STUB_RESTART:-}" in
    drops) : >"$STUB_CONTAINERS" ;;
    revives) sed -i 's/ ghost$/ live/' "$STUB_CONTAINERS" ;;
  esac
fi
exit 0
STUB
chmod +x "$work/bin/"* "$work/.semaphore/vms/on-test-vm" "$work/felix/.semaphore/clean-fv-vm"

# clean <containers> [drops|revives]: runs clean-fv-vm, with docker restarts
# doing what the second argument says to ghosts, and leaves its exit code in
# rc, its stderr in err and the systemctl and probe calls in log.
clean() {
  printf '%s' "$1" >"$work/containers"
  : >"$work/log"
  (cd "$work" && env -u CALICO_DIR_NAME PATH="$work/bin:$PATH" STUB_CONTAINERS="$work/containers" \
    STUB_LOG="$work/log" STUB_RESTART="${2:-}" STUB_STOP="${STUB_STOP:-}" STUB_IMAGES="${STUB_IMAGES:-}" STUB_RUN="${STUB_RUN:-}" \
    CLEAN_PROBE_IMAGE="${CLEAN_PROBE_IMAGE:-}" \
    felix/.semaphore/clean-fv-vm vm-1 2>"$work/err")
  rc=$?
  err="$(cat "$work/err")"
  log="$(cat "$work/log")"
}

clean ""
check "no containers: clean succeeds" [ "$rc" -eq 0 ]
check "no containers: docker is not restarted" bash -c '! grep -q systemctl <<<"$1"' _ "$log"
check "no containers: docker is probed with a stop" grep -q "^docker stop -t0 clean-fv-vm-probe$" <<<"$log"

STUB_STOP=fails clean ""
check "docker can't stop the probe: clean fails" [ "$rc" -ne 0 ]
check "docker can't stop the probe: it says so" grep -q "could not stop a probe" <<<"$err"

STUB_RUN=fails clean ""
check "docker can't start the probe: clean fails" [ "$rc" -ne 0 ]
check "docker can't start the probe: it says so" grep -q "could not start a probe" <<<"$err"

STUB_IMAGES=none clean ""
check "no felix-test image: clean fails" [ "$rc" -ne 0 ]
check "no felix-test image: it says so" grep -q "no felix-test image" <<<"$err"

STUB_IMAGES=calico/go-build:1.27 clean ""
check "only another image: clean fails" [ "$rc" -ne 0 ]

STUB_IMAGES=calico/go-build:1.27 CLEAN_PROBE_IMAGE=calico/go-build clean ""
check "a lane's own probe image: clean succeeds" [ "$rc" -eq 0 ]
check "a lane's own probe image: docker is probed with it" grep -q "^docker run .* calico/go-build:1.27 300$" <<<"$log"

CLEAN_PROBE_IMAGE=calico/go-build clean ""
check "no image of the lane's: it says which" grep -q "no calico/go-build image" <<<"$err"

clean $'a live\nb live\n'
check "removable containers: clean succeeds" [ "$rc" -eq 0 ]
check "removable containers: all removed" [ ! -s "$work/containers" ]
check "removable containers: docker is not restarted" bash -c '! grep -q systemctl <<<"$1"' _ "$log"

clean $'a live\ng1 ghost\ng2 ghost\n' drops
check "ghosts a restart drops: clean succeeds" [ "$rc" -eq 0 ]
check "ghosts a restart drops: docker is restarted" grep -q "^systemctl restart docker$" <<<"$log"

clean $'a live\ng1 ghost\n' revives
check "ghosts a restart revives: clean succeeds" [ "$rc" -eq 0 ]
check "ghosts a restart revives: all removed" [ ! -s "$work/containers" ]

clean $'g1 ghost\n'
check "ghosts that outlive a restart: clean fails" [ "$rc" -ne 0 ]
check "ghosts that outlive a restart: survivors are named" grep -q "^g1 Exited" <<<"$err"

if [ "$fails" -ne 0 ]; then
  echo "$fails check(s) failed"
  exit 1
fi
echo "All checks passed"
