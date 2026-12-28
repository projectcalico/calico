include ../../metadata.mk

PACKAGE_NAME?=github.com/projectcalico/calico/test-tools/policyscale

# The policyscale CLI renders a generated policy set for a cluster, and flowgen sends traffic at
# it from the same fixture; scale tests run both from this image. CI publishes it with `make
# publish` on merge to master and release branches.
IMAGE_NAME  ?=policyscale
BUILD_IMAGES          ?=$(IMAGE_NAME)

###############################################################################
# Shortcut targets
###############################################################################
default: build image

###############################################################################
# Variables controlling the image
###############################################################################
CONTAINER_CREATED=.container.created-$(ARCH)
BINARIES=./bin/test-tools/policyscale-$(ARCH) ./bin/test-tools/flowgen-$(ARCH)

###############################################################################
# Include ../../lib.Makefile
#   Additions to EXTRA_DOCKER_ARGS need to happen before the include since
#   that variable is evaluated when we declare DOCKER_RUN and siblings.
###############################################################################
include ../../lib.Makefile

# No debug info: it is a third of the binaries' size, and nobody debugs these in a pod.
LDFLAGS += -s -w

# The architectures the published manifest list covers. := rather than ?=, since the include
# above has already set ARCHES to every architecture Calico builds.
ARCHES := amd64 arm64

###############################################################################
## Clean enough that a new release build will be clean
###############################################################################
.PHONY: clean
clean:
	find . -name '*.created' -exec rm -f {} +
	find . -name '*.created-$(ARCH)' -exec rm -f {} +
	rm -rf .go-pkg-cache bin
	-docker rmi $(IMAGE_NAME):latest-$(ARCH)

###############################################################################
# Building the binaries
###############################################################################
.PHONY: build
## Build the binaries for the current architecture
build: $(BINARIES)
# The binaries link much of the repo, so they always build and the Go build cache decides what
# is stale.
bin/test-tools/policyscale-%: FORCE
	$(call build_binary, ../../hack/cmd/policyscale, $@)
bin/test-tools/flowgen-%: FORCE
	$(call build_binary, ../../hack/cmd/flowgen, $@)
.PHONY: FORCE
FORCE:

###############################################################################
# Building the image
###############################################################################
## Create the image for the current ARCH
image: $(IMAGE_NAME)

$(IMAGE_NAME): $(CONTAINER_CREATED)
# register is order-only: the Dockerfile runs apk, which needs binfmt to build another
# architecture's image, and setting it up shouldn't make the image stale.
$(CONTAINER_CREATED): Dockerfile $(BINARIES) | register
	$(DOCKER_BUILD) -t $(IMAGE_NAME):latest-$(ARCH) -f Dockerfile .
	$(MAKE) retag-build-images-with-registries VALIDARCHES=$(ARCH) IMAGETAG=latest
	touch $@

###############################################################################
# Publishing the image
###############################################################################
QUAY_REGISTRY ?= quay.io/tigeradev
PUBLISH_IMAGE = $(QUAY_REGISTRY)/$(IMAGE_NAME)
# CI exports BRANCH_NAME. On a detached HEAD the fallback is empty, and publish stops rather
# than pushing ":".
TAG_NAME ?= $(or $(BRANCH_NAME),$(shell git branch --show-current))

.PHONY: publish
## Push $(PUBLISH_IMAGE):$(TAG_NAME), one manifest list over ARCHES
publish: var-require-all-TAG_NAME $(addprefix push-image-,$(ARCHES))
	docker buildx imagetools create -t $(PUBLISH_IMAGE):$(TAG_NAME) \
		$(addprefix $(PUBLISH_IMAGE):$(TAG_NAME)-,$(ARCHES))
	@for a in $(ARCHES); do \
		docker buildx imagetools inspect $(PUBLISH_IMAGE):$(TAG_NAME) | grep -q "linux/$$a" \
			|| { echo "ERROR: $(PUBLISH_IMAGE):$(TAG_NAME) is missing linux/$$a"; exit 1; }; \
	done

push-image-%:
	$(MAKE) image ARCH=$*
	docker tag $(IMAGE_NAME):latest-$* $(PUBLISH_IMAGE):$(TAG_NAME)-$*
	docker push $(PUBLISH_IMAGE):$(TAG_NAME)-$*
