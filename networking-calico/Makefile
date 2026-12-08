include ../metadata.mk

###############################################################################
# TODO: Release
###############################################################################

export BUILDKIT_PROGRESS=plain

# The test environment, for both the container and a native run.
TEST_PYTHON_VERSION := 3.10
TEST_TOX_VERSION := 3.28.0
TEST_ETCD_VERSION := v3.6.0

# NATIVE_PYTHON=true runs tox on this machine rather than in a container, with
# the same interpreter, tox and etcd, so that the two kinds of run test the same
# thing.  Only executables and a stamp land under bin/; uv keeps the interpreter
# and tox outside the checkout.  Both are named for their versions, so bumping
# one replaces what an earlier run installed.
ifeq ($(NATIVE_PYTHON),true)
TEST_CODE_DIR := $(CURDIR)
NATIVE_BIN := $(CURDIR)/bin
UV := ../bin/uv
export UV_PYTHON_BIN_DIR := $(NATIVE_BIN)
export UV_TOOL_BIN_DIR := $(NATIVE_BIN)
TOX_STAMP := $(NATIVE_BIN)/.tox-py$(TEST_PYTHON_VERSION)-$(TEST_TOX_VERSION)

build-test-container: $(TOX_STAMP) $(NATIVE_BIN)/etcd

RUN_TEST_CONTAINER = env PATH=$(NATIVE_BIN):$$PATH $(if $(PIP_CONSTRAINT),PIP_CONSTRAINT=$(PIP_CONSTRAINT))

$(UV):
	$(MAKE) -C .. bin/uv

$(TOX_STAMP): $(UV)
	mkdir -p $(NATIVE_BIN)
	rm -f $(NATIVE_BIN)/.tox-*
	$(UV) python install $(TEST_PYTHON_VERSION)
	$(UV) tool install --python $(TEST_PYTHON_VERSION) tox==$(TEST_TOX_VERSION)
	touch $@

$(NATIVE_BIN)/etcd: $(NATIVE_BIN)/etcd-$(TEST_ETCD_VERSION)
	cp $< $@.tmp
	mv $@.tmp $@

$(NATIVE_BIN)/etcd-$(TEST_ETCD_VERSION):
	mkdir -p $(NATIVE_BIN)
	rm -f $(NATIVE_BIN)/etcd-*
	../hack/fetch-file https://github.com/etcd-io/etcd/releases/download/$(TEST_ETCD_VERSION)/etcd-$(TEST_ETCD_VERSION)-linux-amd64.tar.gz $@.tar.gz
	tar -xzf $@.tar.gz -O etcd-$(TEST_ETCD_VERSION)-linux-amd64/etcd > $@.tmp
	chmod +x $@.tmp
	mv $@.tmp $@
	rm -f $@.tar.gz
else
TEST_CODE_DIR := /code

build-test-container:
	docker build --quiet -t networking-calico-test \
		--build-arg PYTHON_VERSION=$(TEST_PYTHON_VERSION) \
		--build-arg TOX_VERSION=$(TEST_TOX_VERSION) \
		--build-arg ETCD_VERSION=$(TEST_ETCD_VERSION) .

RUN_TEST_CONTAINER = docker run -i --user `id -u`:`id -g` -v `pwd`:/code -w /code -e HOME=/code -e PIP_CONSTRAINT --rm networking-calico-test
endif

# tox-<release> and tox-fv-<release> test against an OpenStack release's
# upper-constraints, with a tox work directory for each release.  tox doesn't
# rebuild an environment when the constraints change, so otherwise one release
# would reuse the environment that another one had built.
TOX_WORKDIR_ARG = $(if $(TOX_WORKDIR),--workdir $(TOX_WORKDIR))

tox: build-test-container
	$(RUN_TEST_CONTAINER) tox $(TOX_WORKDIR_ARG) -e py310

tox-%: upper-constraints-%.txt
	$(MAKE) tox PIP_CONSTRAINT=$(TEST_CODE_DIR)/upper-constraints-$*.txt TOX_WORKDIR=.tox/$*

# Functional-verification tests.  Separate target because they spawn a
# real etcd subprocess and use eventlet's cooperative I/O, so they can't
# run alongside the standard unit-test discovery (see tox.ini's [testenv:fv]).
tox-fv: build-test-container
	$(RUN_TEST_CONTAINER) tox $(TOX_WORKDIR_ARG) -e fv

tox-fv-%: upper-constraints-%.txt
	$(MAKE) tox-fv PIP_CONSTRAINT=$(TEST_CODE_DIR)/upper-constraints-$*.txt TOX_WORKDIR=.tox/$*

upper-constraints-caracal.txt:
	../hack/fetch-file https://raw.githubusercontent.com/openstack/requirements/refs/heads/$$(./infer-openstack-branch.sh caracal requirements)/upper-constraints.txt $@

upper-constraints-gazpacho.txt:
	../hack/fetch-file https://raw.githubusercontent.com/openstack/requirements/refs/heads/$$(./infer-openstack-branch.sh gazpacho requirements)/upper-constraints.txt $@

fmtpy: build-test-container
	$(RUN_TEST_CONTAINER) tox -e black

flake8: build-test-container
	$(RUN_TEST_CONTAINER) tox -e flake8
