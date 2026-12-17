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

PACKAGE_NAME = github.com/projectcalico/calico/libcalico-go

LOCAL_CHECKS = check-gen-files

KIND_CONFIG = $(KIND_DIR)/kind-single.config

NETPOL_CNP_VER = v0.3.1
NETPOL_CNP_CRD_URL = https://raw.githubusercontent.com/kubernetes-sigs/network-policy-api/refs/tags/$(NETPOL_CNP_VER)/config/crd/standard
NETPOL_CNP_CRD = policy.networking.k8s.io_clusternetworkpolicies.yaml

###############################################################################
# Download and include ../lib.Makefile
#   Additions to EXTRA_DOCKER_ARGS need to happen before the include since
#   that variable is evaluated when we declare DOCKER_RUN and siblings.
###############################################################################
include ../lib.Makefile

###############################################################################

BINDIR?=bin

# Create a list of files upon which the generated file depends, skip the generated file itself
APIS_SRCS := $(filter-out ./lib/apis/internalapi/zz_generated.deepcopy.go, $(wildcard ./lib/apis/internalapi/*.go))
MODEL_SRCS := $(filter-out ./lib/backend/model/zz_generated.deepcopy.go, $(wildcard ./lib/backend/model/*.go))

.PHONY: clean
clean:
	rm -rf $(BINDIR) checkouts
	find . -name 'coverprofile.out' -type f -delete

###############################################################################
# Building the binary
###############################################################################
GENERATED_FILES:=./lib/apis/internalapi/zz_generated.deepcopy.go \
	./lib/apis/internalapi/generated.openapi.go \
	./lib/apis/v1/generated.openapi.go \
	./lib/backend/model/zz_generated.deepcopy.go \
	./lib/selector/tokenizer/kind_string.go

.PHONY: gen-files
## Force rebuild generated go utilities (e.g. deepcopy-gen) and generated files
gen-files: gen-crds
	rm -rf $(GENERATED_FILES)
	$(MAKE) $(GENERATED_FILES)
	$(MAKE) fix-changed

## Force a rebuild of custom resource definition yamls
gen-crds:
	# Keep embed.go, which lives with the CRDs it embeds.
	rm -f config/crd/*.yaml
	# Generate CRDs using the in-repo Calico-patched controller-gen.
	$(MAKE) -C $(REPO_ROOT) $(CALICO_CONTROLLER_GEN_BIN)
	$(DOCKER_GO_BUILD) sh -c '$(GIT_CONFIG_SSH) $(CALICO_CONTROLLER_GEN) crd:allowDangerousTypes=true,crdVersions=v1 paths=./lib/apis/... output:crd:dir=config/crd/'
	rm -f config/crd/_.yaml
	rm -f config/crd/_nodes.yaml
	# Remove the first yaml separator line.
	$(DOCKER_GO_BUILD) sh -c 'find ./config/crd -name "*.yaml" | xargs sed -i 1d'
	# Add K8S ClusterNetworkPolicy CRD
	$(call fetch_file,$(NETPOL_CNP_CRD_URL)/$(NETPOL_CNP_CRD),./config/crd/$(NETPOL_CNP_CRD))
	$(call format_crd_yaml,config/crd)

./lib/apis/internalapi/zz_generated.deepcopy.go: $(APIS_SRCS) | $(K8S_CODEGEN_BIN)/.installed
	$(DOCKER_GO_BUILD) sh -c 'PATH=$(K8S_CODEGEN_DIR):$$PATH deepcopy-gen \
		--v 1 --logtostderr \
		--go-header-file "./docs/boilerplate.go.txt" \
		--output-file zz_generated.deepcopy.go \
		"$(PACKAGE_NAME)/lib/apis/internalapi"'

./lib/backend/model/zz_generated.deepcopy.go: $(MODEL_SRCS) | $(K8S_CODEGEN_BIN)/.installed
	$(DOCKER_GO_BUILD) sh -c 'PATH=$(K8S_CODEGEN_DIR):$$PATH deepcopy-gen \
		--v 1 --logtostderr \
		--go-header-file "./docs/boilerplate.go.txt" \
		--output-file zz_generated.deepcopy.go \
		"$(PACKAGE_NAME)/lib/backend/model"'

# Generate OpenAPI spec
./lib/apis/internalapi/generated.openapi.go: $(APIS_SRCS) | $(K8S_CODEGEN_BIN)/.installed
	$(DOCKER_GO_BUILD) \
           sh -c 'PATH=$(K8S_CODEGEN_DIR):$$PATH openapi-gen \
                --v 1 --logtostderr \
                --go-header-file "./docs/boilerplate.go.txt" \
				--output-dir "./lib/apis/internalapi" \
                --output-pkg "$(PACKAGE_NAME)/lib/apis/internalapi" \
                "$(PACKAGE_NAME)/lib/apis/internalapi" \
				"$(PACKAGE_NAME)/lib/apis/v1"'

	$(DOCKER_GO_BUILD) \
           sh -c 'PATH=$(K8S_CODEGEN_DIR):$$PATH openapi-gen \
                --v 1 --logtostderr \
                --go-header-file "./docs/boilerplate.go.txt" \
				--output-dir "./lib/apis/v1" \
                --output-pkg "$(PACKAGE_NAME)/lib/apis/v1" \
                "$(PACKAGE_NAME)/lib/apis/v1"'

./lib/selector/tokenizer/kind_string.go: ./lib/selector/tokenizer/tokenizer.go
	$(DOCKER_GO_BUILD) go generate ./lib/selector/tokenizer

###############################################################################
# Static checks
###############################################################################
# TODO: re-enable all linters
LINT_ARGS += --disable unused,errcheck,ineffassign,staticcheck

.PHONY: check-gen-files check-gen-go-files
check-gen-files: check-gen-go-files gen-crds
	@if [ "$$(git status --porcelain config/crd)" != "" ]; then \
	echo "The following CRD file updates to be added"; git status --porcelain config/crd; exit 1; fi

# Regenerated from scratch: a fresh checkout's timestamps can't say which are stale.
check-gen-go-files:
	rm -f $(GENERATED_FILES)
	$(MAKE) $(GENERATED_FILES) fix-changed
	git diff --exit-code -- $(GENERATED_FILES) || (echo "The generated targets changed, please 'make gen-files' and commit the results"; exit 1)

.PHONY: check-format
check-format:
	@if $(DOCKER_GO_BUILD) goimports -l lib | grep -v zz_generated | grep .; then \
	  echo "Some files in ./lib are not goimported"; \
	  false ;\
	else \
	  echo "All files in ./lib are goimported"; \
	fi

###############################################################################
# Tests
###############################################################################
.PHONY: ut-cover
## Run the UTs natively with code coverage.  This requires a local etcd and local kubernetes master to be running.
ut-cover:
	./run-uts

WHAT?=.
GINKGO_FOCUS?=.*
GINKGO_SKIP?=

.PHONY:ut
## Run the fast set of unit tests in a container.
ut:
	mkdir -p report
	$(DOCKER_GO_BUILD) \
		sh -c 'CALICO_API_GROUP=$(CALICO_API_GROUP) ginkgo -r --junit-report=libcalico_go_ut.xml --output-dir=report/ --skip "\[Datastore\]" --focus="$(GINKGO_FOCUS)" $(GINKGO_ARGS) $(WHAT)'

BENCH?=.
BENCHTIME?=1s
BENCHCOUNT?=1
BENCHARGS?=

.PHONY:benchmark
## Run Go benchmarks in a container, e.g. make benchmark WHAT=./lib/ipam/accounting/ BENCHCOUNT=10. BENCHARGS passes extra go test flags, such as -memprofile.
benchmark:
	$(DOCKER_RUN) $(CALICO_BUILD) \
		sh -c 'cd /go/src/$(PACKAGE_NAME) && go test -run=^$$ -bench="$(BENCH)" -benchmem -benchtime=$(BENCHTIME) -count=$(BENCHCOUNT) $(BENCHARGS) $(WHAT)'

.PHONY:fv
## Run functional tests against a real datastore in a container.
fv: fv-setup
	$(MAKE) fv-fast
	$(MAKE) fv-teardown

## Run the setup required to run the FVs, but don't run any FVs.
.PHONY:fv-setup
fv-setup: run-etcd run-etcd-tls cluster-create run-coredns

## Teardown the FVs resources.
fv-teardown: stop-etcd stop-etcd-tls kind-cluster-destroy stop-coredns

## Run the FVs without any setup or teardown. Useful when writing FVs.
.PHONY:fv-fast
fv-fast:
	mkdir -p report
	$(DOCKER_RUN) --privileged \
		-e KUBECONFIG=/kubeconfig.yaml \
		-e CALICO_API_GROUP=$(CALICO_API_GROUP) \
		-v $(KIND_KUBECONFIG):/kubeconfig.yaml \
		--dns $(shell docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' coredns) \
		$(CALICO_BUILD) sh -c 'cd /go/src/$(PACKAGE_NAME) && ginkgo -r --junit-report=libcalico_go_fv.xml --output-dir=report/ -skip "$(GINKGO_SKIP)" -focus "$(GINKGO_FOCUS).*\[Datastore\]|\[Datastore\].*$(GINKGO_FOCUS)" $(GINKGO_ARGS) $(WHAT)'

# Create a kind cluster, and deploy some resources required for the libcalico-go tests.
# TODO: Remove the need for this extra target, these should be created by the tests that need them.
cluster-create: kind-cluster-create
	@KUBECONFIG=$(KIND_KUBECONFIG) $(KUBECTL) apply -f test/mock-node.yaml
	@KUBECONFIG=$(KIND_KUBECONFIG) $(KUBECTL) apply -f test/namespaces.yaml

## Run an etcd with TLS enabled, needed for some libcalico-go UTs.
run-etcd-tls: stop-etcd-tls
	# TODO: We shouldn't need to enable the v2 API, but some of our test code
	# still relies on it.
	docker run --detach \
		-v $(CURDIR)/test/etcd-ut-certs:/root/etcd-certificates/ \
		--net=host \
		--entrypoint=/usr/local/bin/etcd \
		--name calico-etcd-tls $(ETCD_IMAGE)  \
		--listen-peer-urls https://127.0.0.1:5008 \
		--peer-cert-file=/root/etcd-certificates/server.crt \
		--peer-key-file=/root/etcd-certificates/server.key \
		--advertise-client-urls https://127.0.0.1:5007 \
		--listen-client-urls https://0.0.0.0:5007 \
		--trusted-ca-file=/root/etcd-certificates/ca.crt \
		--cert-file=/root/etcd-certificates/server.crt \
		--key-file=/root/etcd-certificates/server.key \
		--client-cert-auth=true \
		--enable-v2 \
		--data-dir=/var/lib/etcd

## Stop etcd with name calico-etcd-tls
stop-etcd-tls:
	-docker rm -f calico-etcd-tls

run-coredns: stop-coredns
	docker run \
		--detach \
		--name coredns \
		--rm \
		-v $(shell pwd)/test/coredns:/etc/coredns \
		-w /etc/coredns \
		coredns/coredns:$(COREDNS_VERSION)

stop-coredns:
	-docker rm -f coredns

st:
	@echo "No STs available"

###############################################################################
# CI
###############################################################################
.PHONY: ci ci-ut
## Run what CI runs
ci: clean static-checks test

# The part of ci that needs no docker daemon; check-manifests checks the CRDs.
ci-ut: check-gen-go-files golangci-lint ut
