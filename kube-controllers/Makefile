# Copyright (c) 2016-2026 Tigera, Inc. All rights reserved.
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

include ../metadata.mk

PACKAGE_NAME = github.com/projectcalico/calico/kube-controllers

###############################################################################
# Download and include ../lib.Makefile
#   Additions to EXTRA_DOCKER_ARGS need to happen before the include since
#   that variable is evaluated when we declare DOCKER_RUN and siblings.
###############################################################################
include ../lib.Makefile

## SRC_FILES is auto-populated from deps.txt by lib.Makefile.

BINDIR=bin

###############################################################################

## Removes all build artifacts.
clean:
	find . -name '.*.created*' -type f -delete
	find . -name '.*.published*' -type f -delete
	rm -f report/*.xml
	rm -f tests/fv/fv.test
	rm -rf bin image.created-$(ARCH) build report/*.xml release-notes-*

###############################################################################
# Building the binary
###############################################################################
# The kube-controllers binary is only built standalone here for local
# development; in CI it ships inside the combined calico image.
build: $(BINDIR)/kube-controllers-linux-$(ARCH)

$(BINDIR)/kube-controllers-linux-$(ARCH): $(SRC_FILES)
	$(call build_binary, ./cmd/kube-controllers/, $@)

###############################################################################
# Static checks
###############################################################################
check-copyright:
	./check-copyrights.sh

###############################################################################
# Code generation
###############################################################################
.PHONY: gen-files
gen-files:
	# Prune stale CRDs so one whose Go type is gone leaves the tree too.
	rm -f pkg/apis/migration/v1/crd/*.yaml
	$(MAKE) -C $(REPO_ROOT) $(CALICO_CONTROLLER_GEN_BIN)
	$(DOCKER_GO_BUILD) sh -c '$(CALICO_CONTROLLER_GEN) crd paths=./pkg/apis/migration/... output:crd:dir=pkg/apis/migration/v1/crd/'
	$(DOCKER_GO_BUILD) sh -c '$(CALICO_CONTROLLER_GEN) object paths=./pkg/apis/migration/...'
	$(MAKE) fix-changed

###############################################################################
# Tests
###############################################################################
# Semaphore and ArgoCI spell the PR ref type differently.
ifneq ($(filter pull-request PR,$(SEMAPHORE_GIT_REF_TYPE) $(CI_GIT_REF_TYPE)),)
SPIDER_COMMIT_RANGE:=$(or $(CI_GIT_COMMIT_RANGE),$(SEMAPHORE_GIT_COMMIT_RANGE))
# A shallow clone can lack the range's base, and then there is nothing to diff.
SPIDER_BASE:=$(firstword $(subst .., ,$(subst ..., ,$(SPIDER_COMMIT_RANGE))))
SPIDER_BASE_PRESENT:=$(if $(SPIDER_BASE),$(shell git rev-parse -q --verify "$(SPIDER_BASE)^{commit}" >/dev/null && echo yes))
endif

ifneq ($(SPIDER_BASE_PRESENT),)
# Determine the tests to run using the test spider tool, which emits a list of impacted packages.
SPIDER_OUTPUT:=$(shell $(DOCKER_GO_BUILD) sh -c 'go run ../hack/test/spider -commit-range=$(SPIDER_COMMIT_RANGE) -filter-dir kube-controllers/')
ifeq ($(filter __SPIDER_OK__,$(SPIDER_OUTPUT)),)
$(error test spider did not complete - refusing to run zero tests. See its output above)
endif
MAYBE_WHAT:=$(filter-out __SPIDER_OK__,$(SPIDER_OUTPUT))
else
# By default, run all tests.
MAYBE_WHAT=.
endif

# Filter the list of directories to only those that have tests.
ifneq ("$(MAYBE_WHAT)","")
WHAT=$(shell find $(MAYBE_WHAT) -name "*_test.go" | xargs dirname | sort -u)
endif

# The list of test binaries to build.
# We pre-build the test binary so that we can run it outside a container and allow it
# to interact with docker.
TEST_BINARIES=$(addsuffix /ut.test,$(WHAT))

# The go.mod tool, as a binary: it runs on the host because run-uts invokes
# test binaries outside the container so they can talk to docker.
bin/gotestsum:
	$(DOCKER_GO_BUILD) go build -o $(BUILD_REPO_ROOT)/kube-controllers/bin/gotestsum gotest.tools/gotestsum

# gotestsum converts test output with this, and the host it runs on has no Go
# toolchain to reach `go tool test2json` in.
bin/test2json:
	$(DOCKER_GO_BUILD) go build -o $(BUILD_REPO_ROOT)/kube-controllers/bin/test2json cmd/test2json

# Specs labelled "docker" run etcd, an API server and the calico/calico image in
# containers, so they belong to fv, which needs a docker daemon and the image
# (loaded from the calico-image prerequisite in CI, or built locally via the
# marker rule in lib.Makefile). CI invokes fv-no-prereqs so a missing cached
# image fails loudly instead of triggering a silent rebuild.
test: ut

.PHONY: ut fv fv-prereqs fv-no-prereqs ut-no-prereqs
ut: $(TEST_BINARIES) setup-envtest bin/gotestsum bin/test2json
	$(call run_uts,!docker)

fv: fv-prereqs
	$(MAKE) fv-no-prereqs

fv-prereqs: $(REPO_ROOT)/cmd/calico/.image.created-$(ARCH)

# Plain go tests never need docker, so fv leaves them to ut.
fv-no-prereqs: $(TEST_BINARIES) setup-envtest bin/gotestsum bin/test2json $(K8S_BIN_FILES)
	GINKGO_ONLY=true REPORT_SUFFIX=_fv $(call run_uts,docker)

ut-no-prereqs: ut fv-no-prereqs

# Ginkgo keeps only the last --ginkgo.label-filter, so a caller's filter goes
# here, to be combined with the docker split. No spaces: run-uts word-splits it.
GINKGO_LABEL_FILTER ?=
run_uts = KUBE_IMAGE=$(CALICO_BUILD) \
		   K8S_BIN_DIR=$(K8S_BIN_DIR) \
		   ETCD_IMAGE=$(ETCD_IMAGE) \
		   CALICO_API_GROUP=$(CALICO_API_GROUP) \
		   CONTAINER_NAME=calico/calico:latest-$(ARCH) \
		   CRDS=$(REPO_ROOT)/$(CALICO_CRD_PATH) \
		   CERTS_PATH=$(CERTS_PATH) \
		   KUBEBUILDER_ASSETS=$$(ls -d $(ENVTEST_DIR)/k8s/*-$(BUILDOS)-$(BUILDARCH) | tail -1) \
		   GOTESTSUM=$(abspath bin/gotestsum) \
		   TEST2JSON=$(abspath bin/test2json) \
		   GINKGO_ARGS="$(GINKGO_ARGS) --ginkgo.label-filter=$(1)$(if $(GINKGO_LABEL_FILTER),&&($(GINKGO_LABEL_FILTER)))" \
		   ./run-uts $(WHAT)

# Produce test binaries for each package that needs them.
# ginkgo doesn't let you produce a single test binary with multiple packages.
# Only do this if there are .go files in the path.
%/ut.test: $(SRC_FILES)
	if [ $$(find ./$* -name '*.go' | wc -l) -gt 0 ]; then \
		$(DOCKER_GO_BUILD) env CGO_ENABLED=0 go test ./$* -c -o $@; \
	else \
		echo "Skipping $* as it has no .go files in it"; \
	fi

###############################################################################
# CI
###############################################################################
.PHONY: ci ci-no-prereqs
ci: clean mod-download static-checks ut fv

# The part of ci that needs no docker daemon.
.PHONY: ci-ut
ci-ut: mod-download static-checks ut

# CI entry point: skips the calico image rebuild and runs static checks plus
# the tests. The image must be preloaded from the GCS cache.
ci-no-prereqs: mod-download static-checks ut fv-no-prereqs
