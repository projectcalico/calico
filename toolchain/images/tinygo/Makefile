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

IMAGE ?= calico/tinygo
TINYGO_VERSION := $(shell awk '/^tinygo:/ {t = 1; next} t && $$1 == "version:" {print $$2; exit}' versions.yaml)
# A rebuild that keeps TINYGO_VERSION is published as <version>-1, -2 and so
# on. TINYGO_REV names that full tag, and applies only while its prefix is the
# current TinyGo, so a version bump needs no reset.
TINYGO_REV := 0.45.0-1
TAG := $(if $(filter $(TINYGO_VERSION)-%,$(TINYGO_REV)),$(TINYGO_REV),$(TINYGO_VERSION))
ARCHES := amd64 arm64
BUILD_ARGS :=
REV_VAR := TINYGO_REV in this Makefile
TAG_BASE := $(TINYGO_VERSION)

include ../../lib.mk

# Builds test/fixture against the image `make image` built, then checks the
# wasm with the image's own wasm-opt. The fixture links the prebuilt C and C++
# archives in wasilibs/go-re2, as downstream WAF builds do, so the link fails
# here when a TinyGo bump breaks it or the image loses its musl ctype sources.
# cre2.cpp is go-re2's cgo source for native RE2: TinyGo would compile it and
# fail on the RE2 headers, and the wasm build uses the prebuilt libcre2.a. An
# env.cre2_* import means Envoy would refuse to load the wasm with "missing
# import: env.cre2_new".
.PHONY: test
test:
	docker run --rm --platform linux/$(ARCH) --user $$(id -u):$$(id -g) -e HOME=/tmp \
		-v $(CURDIR)/test/fixture:/src:ro -w /src \
		$(IMAGE):$(TAG)-$(ARCH) \
		sh -ec 'go mod download; \
			re2=$$(go list -m -f "{{.Dir}}" github.com/wasilibs/go-re2); \
			chmod u+w "$$re2/internal/cre2"; rm "$$re2/internal/cre2/cre2.cpp"; \
			tinygo build \
				-target=wasip1 \
				-gc=precise -opt=2 -scheduler=none \
				-tags="nottinygc_envoy memoize_builders" \
				-o /tmp/fixture.wasm .; \
			file /tmp/fixture.wasm | grep -q WebAssembly; \
			wasm-opt --all-features --print /tmp/fixture.wasm > /tmp/fixture.wat; \
			grep -q "(import \"wasi_snapshot_preview1\" " /tmp/fixture.wat; \
			if grep "(import \"env\" \"cre2_" /tmp/fixture.wat >&2; then \
				echo >&2 "FAIL: fixture wasm imports cre2_* from env; libcre2.a was not linked"; \
				exit 1; \
			fi; \
			echo "OK: fixture wasm resolves cre2_* internally"'
