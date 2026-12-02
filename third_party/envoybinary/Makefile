include ../../metadata.mk

PACKAGE_NAME ?= github.com/projectcalico/calico/third_party/envoybinary

ENVOYBINARY_IMAGE ?= envoybinary
BUILD_IMAGES ?= $(ENVOYBINARY_IMAGE)

ENVOY_VERSION=v1.39.6
# https://github.com/envoyproxy/envoy/issues/2181
ENVOY_COMMIT=aacd0340210b536e99ec44ebe59ab9d16b259552

# Envoy only ships these. `=` so an ARCHES from the environment can't widen it.
ARCHES = amd64 arm64

include ci/registry.mk

##############################################################################
# Include lib.Makefile before anything else
#   Additions to EXTRA_DOCKER_ARGS need to happen before the include since
#   that variable is evaluated when we declare DOCKER_RUN and siblings.
##############################################################################
include ../../lib.Makefile

##############################################################################
# Tag
##############################################################################
# The tag hashes the committed build inputs in this dir, with paths relative to
# it. The same inputs give the same tag in any repo or branch, which is what
# lets CI skip a build whose image is already published. Docs, CI policy and
# helpers, and the tests don't reach the binary, so editing them must not cost
# a build.
INPUT_HASH := $(shell git ls-tree -r HEAD . | awk -F'\t' '$$2 !~ /^(README\.md$$|\.gitignore$$|ci\/|hack\/)/' | sha256sum | cut -c1-10)
LATEST_IMAGE_TAG = $(ENVOY_VERSION)-$(INPUT_HASH)
BRANCH_NAME ?= $(LATEST_IMAGE_TAG)

.PHONY: echo-tag
echo-tag:
	@if [ -n "$$(git status --porcelain -- .)" ]; then \
		echo "warning: uncommitted changes in third_party/envoybinary are not in the tag" >&2; \
	fi
	@echo $(LATEST_IMAGE_TAG)

##############################################################################
# Build
##############################################################################
ENVOY_DOWNLOADED=.envoy.downloaded
ENVOY_TARBALL_URL=https://github.com/envoyproxy/envoy/archive/refs/tags/$(ENVOY_VERSION).tar.gz
PATCHES_DIR ?= patches

# -F0 drops patch's default fuzz: a patch whose context drifted upstream fails
# rather than landing somewhere approximate.
apply_patches = for p in $(PATCHES_DIR)/*.patch; do \
		patch -d $(1) -p1 -F0 --no-backup-if-mismatch < "$$p" >/dev/null || { echo "error: $$p does not apply to $(ENVOY_VERSION)" >&2; exit 1; }; \
	done

.PHONY: init-source
init-source: $(ENVOY_DOWNLOADED)
$(ENVOY_DOWNLOADED):
	rm -rf envoy && mkdir -p envoy
	$(call fetch_file,$(ENVOY_TARBALL_URL),/tmp/envoy-$(ENVOY_VERSION).tar.gz)
	tar xz --strip-components 1 -C envoy -f /tmp/envoy-$(ENVOY_VERSION).tar.gz && rm -f /tmp/envoy-$(ENVOY_VERSION).tar.gz
	$(call apply_patches,envoy)
	touch $@

# The PR-time stand-in for the full build: it catches a stale patch in a minute
# instead of after hours on the build VMs. Works in a temp dir, so it never
# disturbs an envoy/ tree a local build is using.
.PHONY: check-patches
check-patches:
	@tmp=$$(mktemp -d) && trap 'rm -rf "$$tmp"' EXIT && \
	$(call fetch_file,$(ENVOY_TARBALL_URL),$$tmp/envoy.tar.gz) >/dev/null && \
	mkdir "$$tmp/src" && tar xz --strip-components 1 -C "$$tmp/src" -f "$$tmp/envoy.tar.gz" && \
	$(call apply_patches,"$$tmp/src") && \
	echo "all patches in $(PATCHES_DIR) apply to $(ENVOY_VERSION)"

ENVOY_ARCH=$(ARCH)
ifeq ($(ARCH),amd64)
ENVOY_ARCH=x64
endif

.PHONY: build
build: init-source
	cd envoy && \
	echo -n $(ENVOY_COMMIT) > SOURCE_VERSION && \
	ENVOY_DOCKER_BUILD_DIR=$(CURDIR)/envoy/build ci/run_envoy_docker.sh "ci/do_ci.sh release.server_only"

.PHONY: clean
clean:
	rm -f $(ENVOY_DOWNLOADED) .envoybinary.created-*
	rm -fr envoy/
	-docker image rm -f $$(docker images $(ENVOYBINARY_IMAGE) -a -q)

##############################################################################
# Image
##############################################################################
ENVOYBINARY_IMAGE_CREATED=.envoybinary.created-$(ARCH)

.PHONY: image-all
image-all: $(addprefix sub-image-,$(VALIDARCHES))
sub-image-%:
	$(MAKE) image ARCH=$*

.PHONY: image
image: $(BUILD_IMAGES)

$(ENVOYBINARY_IMAGE): $(ENVOYBINARY_IMAGE_CREATED)
# Unpacked here rather than with ADD, which the repo's Dockerfile check bans.
ENVOY_RELEASE_DIR=envoy/build/envoy/$(ENVOY_ARCH)/bin
$(ENVOYBINARY_IMAGE_CREATED): Dockerfile build
	rm -rf $(ENVOY_RELEASE_DIR)/unpacked && mkdir -p $(ENVOY_RELEASE_DIR)/unpacked
	zstd -dc $(ENVOY_RELEASE_DIR)/release.tar.zst | tar -x --no-same-owner -C $(ENVOY_RELEASE_DIR)/unpacked
	$(DOCKER_BUILD) --build-arg ENVOY_ARCH=$(ENVOY_ARCH) \
		-t $(ENVOYBINARY_IMAGE):$(LATEST_IMAGE_TAG)-$(ARCH) -f Dockerfile .
	$(MAKE) retag-build-images-with-registries VALIDARCHES=$(ARCH) IMAGETAG=$(LATEST_IMAGE_TAG)
	touch $@

# Needs the image built for ARCH on a machine of that arch, and sudo.
.PHONY: smoke
smoke:
	IMAGE=$(ENVOYBINARY_IMAGE):$(LATEST_IMAGE_TAG)-$(ARCH) ARCH=$(ARCH) \
	ENVOY_VERSION=$(ENVOY_VERSION) ENVOY_COMMIT=$(ENVOY_COMMIT) CALICO_BASE=$(CALICO_BASE) \
		ci/smoke.sh

##############################################################################
# CI/CD
##############################################################################
.PHONY: cd
cd: image-all var-require-one-of-CONFIRM-DRYRUN
	$(MAKE) retag-build-images-with-registries push-images-to-registries IMAGETAG=$(LATEST_IMAGE_TAG) EXCLUDEARCH="$(EXCLUDEARCH)"

.PHONY: push-manifest
push-manifest:
	$(MAKE) push-manifests IMAGETAG=$(LATEST_IMAGE_TAG)
