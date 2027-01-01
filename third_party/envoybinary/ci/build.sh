#!/usr/bin/env bash
# Builds and publishes calico/envoybinary from ArgoCI.
#
#   build <amd64|arm64>   build and smoke-test; a merge then pushes, unless the tag is there
#   publish               merge: push the multi-arch manifest
#
# A PR run only proves the build works; it never logs in to quay or pushes.
# Only a merge, from reviewed code, publishes. Reusing a PR image would let a
# commit the reviewer never saw (one that touched files outside the tag hash,
# then was reverted) ship under a clean tag.

set -euo pipefail

root=$(git -C "$(dirname "$0")" rev-parse --show-toplevel)
dir=$root/third_party/envoybinary

# Fails closed: anything that is not a PR, or a merge to a branch we release
# from, is refused rather than guessed at.
registries="quay.io/calico docker.io/calico"
case "${CI_GIT_REF_TYPE:-}:${CI_GIT_BRANCH:-}" in
	PR:*) push=false ;;
	MERGE:master | MERGE:release-*) push=true ;;
	*)
		echo "error: refusing to run for ref type '${CI_GIT_REF_TYPE:-}' on branch '${CI_GIT_BRANCH:-}'" >&2
		exit 1
		;;
esac

# The build VM's image may lack these; pods have them.
need_tools() {
	command -v make >/dev/null && command -v patch >/dev/null && command -v zstd >/dev/null && return
	sudo apt-get -o DPkg::Lock::Timeout=300 update -qq
	sudo apt-get -o DPkg::Lock::Timeout=300 install -y -qq make patch curl zstd
}
need_tools

if [[ -n ${CRANE:-} ]]; then
	crane=$CRANE
else
	make -s -C "$dir" bin/crane >&2
	crane=$root/bin/crane
fi

tag=$(make -s -C "$dir" echo-tag)

# The build needs Docker Hub for the pull rate limit, but not quay, so quay
# waits until the push.
hub_login() {
	echo "$DOCKERHUB_PASSWORD" | docker login --username "$DOCKERHUB_USERNAME" --password-stdin
}

quay_login() {
	echo "$QUAY_TOKEN" | docker login --username "$QUAY_USERNAME" --password-stdin quay.io
}

published() {
	"$root/hack/image-published" "$crane" "$registries" envoybinary "$1" "${2:-}"
}

# Envoy's build runs under docker compose, which the VM image may lack.
need_compose() {
	docker compose version >/dev/null 2>&1 && return
	sudo mkdir -p /usr/local/lib/docker/cli-plugins
	sudo curl -fsSL --retry 5 --retry-all-errors \
		-o /usr/local/lib/docker/cli-plugins/docker-compose \
		"https://github.com/docker/compose/releases/download/v5.5.1/docker-compose-linux-$(uname -m)"
	sudo chmod 0755 /usr/local/lib/docker/cli-plugins/docker-compose
}

build() {
	local arch=$1
	if $push && published "$tag-$arch"; then
		echo "envoybinary:$tag-$arch is already published, skipping the build"
		return
	fi
	need_compose
	hub_login
	retry make -C "$dir" image ARCH="$arch"
	# Before any push: a merge must never publish a binary that fails these.
	make -C "$dir" smoke ARCH="$arch"
	if $push; then
		quay_login
		retry make -C "$dir" cd ARCHES="$arch" ENVOYBINARY_REGISTRIES="$registries" CONFIRM=true
	fi
}

# Envoy's build pulls a lot over the network; most failures are transient.
retry() {
	local i
	for i in $(seq 1 10); do
		echo "---- attempt $i: $* ----"
		"$@" && return
		sleep "${RETRY_DELAY:-20}"
	done
	echo "error: failed 10 times: $*" >&2
	exit 1
}

# Always pushed: the amd64 push also writes the bare tag as a single-arch
# image, so the bare tag existing says nothing about the manifest. Re-pushing
# the same manifest is cheap and changes nothing.
publish() {
	if ! $push; then
		echo "PR run: nothing was pushed, so there is no manifest to publish"
		return
	fi
	hub_login
	quay_login
	make -C "$dir" push-manifest ENVOYBINARY_REGISTRIES="$registries" CONFIRM=true
}

case ${1:-} in
	build) build "${2:?usage: $0 build <amd64|arm64>}" ;;
	publish) publish ;;
	*) echo "usage: $0 {build <arch>|publish}" >&2; exit 2 ;;
esac
