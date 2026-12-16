include ../../metadata.mk

PACKAGE_NAME = github.com/projectcalico/calico/cmd/calico

CALICO_IMAGE ?= calico
BUILD_IMAGES ?= $(CALICO_IMAGE)

include ../../lib.Makefile

# Source files for the combined binary, derived from cmd/deps.txt.
SRC_FILES := $(call local-deps-go-files,cmd)

# Paths within the build container for BPF source (needed for CGO builds).
# Spelled as felix's: cgo's flags are part of a package's build cache key,
# character for character.
LIBBPF_CONTAINER_PATH = $(BUILD_REPO_ROOT)/felix/bpf-gpl/libbpf/src
BPFGPL_CONTAINER_PATH = $(BUILD_REPO_ROOT)/felix/bpf-gpl
LIBBPF_A = $(REPO_ROOT)/felix/bpf-gpl/libbpf/src/$(ARCH)/libbpf.a

# When cross-compiling, force lld as the linker — GNU ld is single-target,
# while lld natively links the cross-arch ELF objects produced by clang.
# (The cross sysroot itself is already supplied via CC's --sysroot flag.)
CROSS_CGO_LDFLAGS=
ifneq ($(CROSS_SYSROOT),)
	CROSS_CGO_LDFLAGS=$(CROSS_LDFLAGS)
endif
# Normalize userspace types to ensure consistency across architectures.
# On ppc64le the kernel UAPI defines __u64 as `unsigned long` unless
# __SANE_USERSPACE_TYPES__ is set, which makes cgo reject `C.ulonglong`
# arguments to __u64 parameters (felix/bpf/maps/syscall.go). Matches the
# same flag in felix/Makefile and node/Makefile.
ARCH_CGO_CFLAGS=
ifeq ($(ARCH),ppc64le)
	ARCH_CGO_CFLAGS=-D__SANE_USERSPACE_TYPES__
endif
CGO_LDFLAGS = "-L$(LIBBPF_CONTAINER_PATH)/$(ARCH) $(CROSS_CGO_LDFLAGS) -lbpf -lelf -lz"
CGO_CFLAGS = "-I$(LIBBPF_CONTAINER_PATH) -I$(BPFGPL_CONTAINER_PATH) $(ARCH_CGO_CFLAGS)"

BINDIR = bin
CONTAINER_MARKER = .image.created-$(ARCH)
IMAGE_TAG = latest

.PHONY: clean
clean:
	rm -rf bin .image.created-* .release-*
	-docker image rm -f $$(docker images $(CALICO_IMAGE) -a -q) 2>/dev/null

.PHONY: ut
ut:
	$(DOCKER_GO_BUILD) sh -c "CGO_ENABLED=0 go test -cover -count=1 ."

.PHONY: build build-cgo build-race
build: $(BINDIR)/calico-$(ARCH) $(BINDIR)/calico-health-$(ARCH)
build-cgo: $(BINDIR)/calico-cgo-$(ARCH)
build-race: $(BINDIR)/calico-race-$(ARCH)

$(BINDIR)/calico-$(ARCH): $(SRC_FILES)
	$(call build_binary, ./, $@)

# Small exec-probe binary shipped next to the combined one. It links only the
# standard library, so it skips the combined binary's package inits on every
# probe. See cmd/calico-health.
$(BINDIR)/calico-health-$(ARCH): $(SRC_FILES)
	$(call build_binary, ../calico-health, $@)

$(BINDIR)/calico-cgo-$(ARCH): $(LIBBPF_A) $(SRC_FILES)
	$(call build_cgo_binary, ./, $@)

# Race-enabled combined binary for Felix FV runs. The race detector requires
# CGO so we always build with CGO_ENABLED=1 and pull in libbpf the same way
# the cgo variant does.
ifeq ($(NATIVE_GO_BUILD),true)
RACE_BUILD_RUN = env CGO_ENABLED=1 $(if $(CROSS_CC),CC="$(CROSS_CC)") CGO_CFLAGS=$(CGO_CFLAGS) CGO_LDFLAGS=$(CGO_LDFLAGS)
else
RACE_BUILD_RUN = $(DOCKER_RUN) \
	-e CGO_ENABLED=1 \
	$(if $(CROSS_CC),-e CC="$(CROSS_CC)") \
	-e CGO_CFLAGS=$(CGO_CFLAGS) \
	-e CGO_LDFLAGS=$(CGO_LDFLAGS) \
	$(CALICO_BUILD)
endif

$(BINDIR)/calico-race-$(ARCH): $(LIBBPF_A) $(SRC_FILES)
	mkdir -p $(BINDIR)
	$(RACE_BUILD_RUN) sh -c '$(GIT_CONFIG_SSH) go build -race -o $@ -v -buildvcs=false -ldflags "$(LDFLAGS)" ./'

$(BINDIR)/LICENSE: $(REPO_ROOT)/LICENSE.md
	mkdir -p $(BINDIR)
	cp $(REPO_ROOT)/LICENSE.md $@

REGISTRAR_BIN = $(REPO_ROOT)/pod2daemon/bin/node-driver-registrar-$(ARCH)
$(REGISTRAR_BIN):
	$(MAKE) -C $(REPO_ROOT)/pod2daemon bin/node-driver-registrar-$(ARCH)

.PHONY: image image-all
image: $(CONTAINER_MARKER)

$(CONTAINER_MARKER): $(REPO_ROOT)/docker/calico/Dockerfile $(BINDIR)/calico-$(ARCH) $(BINDIR)/calico-health-$(ARCH) $(BINDIR)/LICENSE $(REGISTRAR_BIN) | register
	$(DOCKER_BUILD) --build-arg BIN_DIR=cmd/calico/$(BINDIR) --build-arg TARGETARCH=$(ARCH) -t $(CALICO_IMAGE):$(IMAGE_TAG)-$(ARCH) -f $(REPO_ROOT)/docker/calico/Dockerfile $(REPO_ROOT)
	$(MAKE) retag-build-images-with-registries VALIDARCHES=$(ARCH) IMAGETAG=$(IMAGE_TAG) LATEST_IMAGE_TAG=$(IMAGE_TAG)
	touch $@

image-all: $(addprefix sub-image-,$(VALIDARCHES))
sub-image-%:
	$(MAKE) image ARCH=$*

###############################################################################
# CI/CD
###############################################################################
## Deploys images to registry
.PHONY: cd
cd: image-all cd-common

###############################################################################
# Release
###############################################################################
## Produces the combined calico image at the specified version. Clean first for a fresh build.
.PHONY: release-build release-publish
release-build: .release-$(VERSION).created
.release-$(VERSION).created:
	$(MAKE) image-all RELEASE=true
	$(MAKE) retag-build-images-with-registries RELEASE=true IMAGETAG=$(VERSION)
	$(MAKE) retag-build-images-with-registries RELEASE=true IMAGETAG=latest
	touch $@

## Pushes the combined calico image to the registries.
.PHONY: release-publish
release-publish: release-prereqs bin/crane
	@if $(REPO_ROOT)/hack/image-published $(CRANE_CMD) "$(DEV_REGISTRIES)" "$(BUILD_IMAGES)" "$(VERSION)" "$(VALIDARCHES)"; then \
		echo "$(BUILD_IMAGES):$(VERSION) is already published, skipping"; \
	else \
		$(MAKE) push-images-to-registries push-manifests IMAGETAG=$(VERSION) RELEASE=$(RELEASE) CONFIRM=$(CONFIRM); \
	fi
