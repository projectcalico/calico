#!/usr/bin/env bash
# Checks ci/build.sh's decisions with stub tools on PATH: PR runs build but
# never log in to quay or push, merges push only to the calico registries, and a
# build is skipped only when a merge finds its own tag. Nothing is built or
# pushed.

set -euo pipefail

dir=$(cd "$(dirname "$0")/.." && pwd)
script=$dir/ci/build.sh
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

fail() { echo "FAIL: $*" >&2; exit 1; }

TAG=v1.39.6-0123456789
stubs=$work/bin
mkdir -p "$stubs"

# crane: an image "exists" when its ref is listed in $work/published.
cat >"$stubs/crane" <<'EOF'
#!/usr/bin/env bash
[[ $1 == digest ]] || exit 2
grep -qxF "$2" "$WORK/published" && { echo sha256:abc; exit 0; }
echo "MANIFEST_UNKNOWN: manifest unknown" >&2; exit 1
EOF
# make: echo-tag prints the tag; anything else is recorded.
cat >"$stubs/make" <<'EOF'
#!/usr/bin/env bash
for a in "$@"; do [[ $a == echo-tag ]] && { echo "$TAG"; exit 0; }; done
echo "make $*" >>"$WORK/calls"
for a in "$@"; do [[ $a == smoke && -e $WORK/smoke-fails ]] && exit 1; done
exit 0
EOF
cat >"$stubs/docker" <<'EOF'
#!/usr/bin/env bash
echo "docker $*" >>"$WORK/calls"
EOF
chmod +x "$stubs"/*

run() {
	export RETRY_DELAY=0
	: >"$work/calls"
	env PATH="$stubs:$PATH" WORK="$work" TAG="$TAG" CRANE=crane CI_GIT_BRANCH=master \
		QUAY_USERNAME=u QUAY_TOKEN=t DOCKERHUB_USERNAME=u DOCKERHUB_PASSWORD=p \
		"$@" >"$work/out" 2>&1
}
calls() { cat "$work/calls"; }

R=quay.io/calico/envoybinary
H=docker.io/calico/envoybinary
REGS='ENVOYBINARY_REGISTRIES=quay.io/calico docker.io/calico'

# PR: builds the image locally, never logs in to quay, never pushes.
: >"$work/published"
run CI_GIT_REF_TYPE=PR "$script" build amd64 || { cat "$work/out"; fail "PR build exited non-zero"; }
calls | grep -q 'make .* image ARCH=amd64' || { calls; fail "PR build did not build the image"; }
calls | grep -q ' cd ' && fail "PR build pushed"
calls | grep -q 'docker login .*quay.io' && fail "PR build logged in to quay"

# PR: builds even when the tag is published, since files outside the hash
# (ci/, lib.Makefile) may be what changed.
printf '%s\n' "$R:$TAG-amd64" "$H:$TAG-amd64" >"$work/published"
run CI_GIT_REF_TYPE=PR "$script" build amd64
calls | grep -q 'make .* image ARCH=amd64' || fail "PR build skipped because the tag was published"

# Both events smoke-test the arch they built, and a merge does it before pushing.
: >"$work/published"
run CI_GIT_REF_TYPE=PR "$script" build arm64
calls | grep -q 'make .* smoke ARCH=arm64' || { calls; fail "PR build did not smoke-test"; }
run CI_GIT_REF_TYPE=MERGE "$script" build amd64
calls | awk '/ smoke ARCH=amd64/{s=NR} / cd ARCHES=amd64/{c=NR} END{exit !(s && c && s<c)}' || { calls; fail "merge did not smoke-test before pushing"; }
calls | awk '/ smoke ARCH=amd64/{s=NR} /docker login .*quay.io/{q=NR} END{exit !(s && q && s<q)}' || { calls; fail "merge logged in to quay before the build finished"; }
touch "$work/smoke-fails"
run CI_GIT_REF_TYPE=MERGE "$script" build amd64 && fail "merge build passed with a failing smoke test"
calls | grep -q ' cd ARCHES=' && fail "merge pushed after a failing smoke test"
rm "$work/smoke-fails"

# PR: publish pushes nothing.
run CI_GIT_REF_TYPE=PR "$script" publish || fail "PR publish failed"
calls | grep -q 'push-manifest' && fail "PR publish pushed a manifest"

# MERGE: pushes to both calico registries and nowhere else.
: >"$work/published"
run CI_GIT_REF_TYPE=MERGE "$script" build amd64 || { cat "$work/out"; fail "merge build failed"; }
calls | grep -qF "ARCHES=amd64 $REGS" || { calls; fail "merge build did not push to the calico registries"; }
calls | grep -q 'quay.io/tigera' && fail "merge build touched a tigera registry"

# MERGE, already published in both registries: skips (re-runs, or a copy of
# this dir in another repo).
printf '%s\n' "$R:$TAG-amd64" "$H:$TAG-amd64" >"$work/published"
run CI_GIT_REF_TYPE=MERGE "$script" build amd64
calls | grep -q ' cd ARCHES=' && fail "merge build ran although the image exists"

# Half-published: amd64 there, arm64 not. arm64 builds.
run CI_GIT_REF_TYPE=MERGE "$script" build arm64
calls | grep -q 'make .* cd .*ARCHES=arm64' || fail "arm64 did not build when only amd64 was published"

# The amd64 push also writes the bare tag as a single-arch image, so the bare
# tag existing says nothing about the manifest: publish must always push it.
printf '%s\n' "$R:$TAG" "$R:$TAG-amd64" "$R:$TAG-arm64" "$H:$TAG" "$H:$TAG-amd64" "$H:$TAG-arm64" >"$work/published"
run CI_GIT_REF_TYPE=MERGE "$script" publish || { cat "$work/out"; fail "publish failed"; }
calls | grep -qF "push-manifest $REGS" || fail "publish skipped the manifest because the bare tag existed"

# Fails closed: only a PR, or a merge to master or a release branch, may run.
: >"$work/published"
run CI_GIT_REF_TYPE=MERGE CI_GIT_BRANCH=release-v3.32 "$script" build amd64 || { cat "$work/out"; fail "release-branch merge failed"; }
calls | grep -q ' cd ARCHES=amd64' || fail "release-branch merge did not build"
for ref in "TAG master" "NIGHTLY master" "BRANCH master" "MERGE some-feature" " master"; do
	read -r type branch <<<"$ref"
	run CI_GIT_REF_TYPE="$type" CI_GIT_BRANCH="$branch" "$script" build amd64 && fail "ref '$type' on '$branch' was not refused"
	calls | grep -q -E ' (cd|image) ' && fail "ref '$type' on '$branch' built anyway"
done

echo "PASS: ci build"
