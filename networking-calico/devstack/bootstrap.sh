#!/bin/bash
# Copyright (c) 2015-2025 Tigera, Inc. All rights reserved.
#
#    Licensed under the Apache License, Version 2.0 (the "License"); you may
#    not use this file except in compliance with the License. You may obtain
#    a copy of the License at
#
#         http://www.apache.org/licenses/LICENSE-2.0
#
#    Unless required by applicable law or agreed to in writing, software
#    distributed under the License is distributed on an "AS IS" BASIS, WITHOUT
#    WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the
#    License for the specific language governing permissions and limitations
#    under the License.

set -ex

# The Semaphore agent image ships pip-installed setuptools and wheel that break
# the DevStack install, so take them out of the way there.  DevStack's venv uses
# --system-site-packages, so it sees the image's wheel, whose requirement on a
# newer packaging conflicts with the packaging pinned by upper-constraints, and
# legacy setup.py builds then fail.  Guarded because this is a property of that
# image, not of DevStack: a fresh machine has neither the offending packages nor
# pip itself, and the script runs with `set -e`, so elsewhere (for example the
# GCE VM used by the scheduled scale run) `sudo pip` would abort the bootstrap
# before it started.
if getent group semaphore >/dev/null 2>&1; then
    sudo pip uninstall -y setuptools wheel
    sudo rm -rf /usr/local/lib/python3.8/dist-packages/setuptools-*.dist-info
    sudo find / -name "*setuptools*" || true
    sudo pip list || true
fi

#------------------------------------------------------------------------------
# IMPORTANT - Review before use!
#
# This script can be used to bootstrap a single or multi-node Calico/DevStack
# cluster.  Please note that it has not been exhaustively reviewed or tested
# for safety, and is designed for use on a fresh Ubuntu Trusty VM, with no data
# that you would care about losing.  We recommend that you review the following
# code, before running the script.
#------------------------------------------------------------------------------

#------------------------------------------------------------------------------
# Environment Variables
#
# SERVICE_HOST
#
#     If the SERVICE_HOST environment variable is already set when ./stack.sh
#     is run, and is _different_ from the local machine's hostname, the
#     Calico DevStack plugin will interpret that as a request to set
#     up a compute-only node, that points to $SERVICE_HOST as its controller.
#
#     On the other hand, if SERVICE_HOST is not set, or is the _same_ as the
#     local hostname, the plugin will set up a combined controller and compute
#     node.
#
#     Therefore, to bring up a multi-node Calico/DevStack cluster, set and
#     export SERVICE_HOST in the environment, to the hostname for the chosen
#     controller node in your cluster, before invoking this script.
#
#     For a single node Calico/DevStack cluster, the environment should leave
#     SERVICE_HOST unset.
#
# OPENSTACK_RELEASE
#
#     The OpenStack release to test with, e.g. "yoga" or "caracal".  This is
#     used to calculate the value of DEVSTACK_BRANCH when not already set.
#
# DEVSTACK_BRANCH
#
#     By default this script uses the appropriate DevStack branch for
#     OPENSTACK_RELEASE.  To use a different branch, set the DEVSTACK_BRANCH
#     environment variable before running this script; for example:
#
#         export DEVSTACK_BRANCH=stable/liberty
#
# TEMPEST
#
#     By default this script is as minimal as possible, so it doesn't include
#     Tempest or the initial network setup that Tempest expects.  If TEMPEST is
#     set to 'true', Tempest will be installed and the required initial
#     networks created, ready for a Tempest run after the stack setup has
#     completed.
#
# TEMPEST_BRANCH
#
#     The Tempest release to use.  By default this script uses one that suits
#     OPENSTACK_RELEASE.
#
# SCALE_ONLY
#
#     By default this script runs the QoS responsiveness tests and the resync
#     concurrency test as well as the resync scale benchmark.  Set SCALE_ONLY
#     to 'true' to run only the scale benchmark.  This exists for the weekly
#     scheduled scale run, which uses a much larger port count and has a time
#     budget to meet; the tests it skips are covered by per-PR CI, which runs
#     the default ladder.  It also skips the final block, which runs Tempest
#     when TEMPEST is set and otherwise creates a demonstration Calico network
#     -- neither of which a benchmark run has any use for.
#
# CALICO_REPO_DIR
#
#     Path to the calico repo checkout on this machine.  Used as the working
#     directory for publishing perf results, and as the parent of the
#     artifacts/ directory the perf tests write into.  Defaults to the
#     Semaphore agent's checkout path; set it when running anywhere else.
#
# NC_PLUGIN_REPO
#
#     Repository for the Calico devstack plugin.  By default this is
#     https://github.com/projectcalico/calico.
#
# NC_PLUGIN_REF
#
#     Git ref for the Calico devstack plugin.  By default this is master.
#
# ------------------------------------------------------------------------------

export CALICO_REPO_DIR="${CALICO_REPO_DIR:-/home/semaphore/calico}"

if [ -z "${DEVSTACK_BRANCH}" ]; then
    DEVSTACK_BRANCH=$(./infer-openstack-branch.sh ${OPENSTACK_RELEASE} devstack)
fi

# Tempest is branchless, so we pin a release.  For Gazpacho that's the release
# that Tempest made for it.  Older releases keep the Tempest that we have long
# tested them with, which doesn't work with Gazpacho's DevStack: that builds
# Tempest's venv with master constraints, whose oslo.utils no longer has the md5
# that Tempest 29.1.0 imports.
if [ -z "${TEMPEST_BRANCH}" ]; then
    case "${OPENSTACK_RELEASE}" in
        gazpacho )
            TEMPEST_BRANCH=46.3.0
            ;;
        * )
            TEMPEST_BRANCH=29.1.0
            ;;
    esac
fi

# Set correct constraints for Tempest to use.  We need to do this because we're pinning to a
# different version of Tempest than the version that DevStack would naturally use.
case "${DEVSTACK_BRANCH}" in
    * )
        export UPPER_CONSTRAINTS_FILE=https://raw.githubusercontent.com/openstack/requirements/refs/heads/${DEVSTACK_BRANCH}/upper-constraints.txt
        ;;
esac

: ${NC_PLUGIN_REPO:=https://github.com/projectcalico/calico}
: ${NC_PLUGIN_REF:=master}

# Assume that we are starting from the home directory of a non-root
# user that can sudo, and hence is suitable for running DevStack.  For
# example, the 'ubuntu' user on Ubuntu.
cd

# Create a directory for DevStack bootstrap and testing.
mkdir -p devstack-bootstrap
cd devstack-bootstrap

# Ensure that Git is installed.
sudo apt-get update
sudo apt-get -y install git

# crudini is used by resync_concurrency_test.py's `startup` scenario to
# set/unset [calico] startup_resync_inject_per_item_delay_ms in neutron.conf
# across a neutron-server restart.  Install it now so the test can use it
# without needing a separate sudo block later.
sudo apt-get -y install crudini

# Enable IPv4 and IPv6 forwarding.
sudo sysctl -w net.ipv4.ip_forward=1
sudo sysctl -w net.ipv6.conf.all.forwarding=1

# Clone the DevStack repository (if not already present).
test -e devstack || \
    git clone -b ${DEVSTACK_BRANCH:-master} ${DEVSTACK_REPO:-https://github.com/openstack/devstack} --depth=1
cd devstack

# Prepare DevStack config.
cat > local.conf <<EOF
[[local|localrc]]
SERVICE_HOST=${SERVICE_HOST:-$HOST_IP}
ADMIN_PASSWORD=015133ea2bdc46ed434c
DATABASE_PASSWORD=d0060b07d3f3631ece78
RABBIT_PASSWORD=6366743536a8216bde26
SERVICE_PASSWORD=91eb72bcafb4ddf246ab
SERVICE_TOKEN=c5680feca5e2c9c8f820

enable_plugin calico $NC_PLUGIN_REPO $NC_PLUGIN_REF
disable_service horizon

LOGFILE=stack.log
LOG_COLOR=False

TEMPEST_BRANCH=${TEMPEST_BRANCH}

# Setting to prevent DevStack from configuring a value of dhcp_client that old Tempest code does not
# support.
SCENARIO_IMAGE_TYPE=ignore

# We clone from GitHub because we commonly used to hit GnuTLS errors when git cloning OpenStack
# repos from opendev.org (which is the default server), for example:
#
# Cloning into 'devstack'...
# remote: Enumerating objects: 28788, done.
# remote: Counting objects: 100% (28788/28788), done.
# remote: Compressing objects: 100% (9847/9847), done.
# error: RPC failed; curl 56 GnuTLS recv error (-9): A TLS packet with unexpected length was received.
GIT_BASE=https://github.com

LIBVIRT_TYPE=qemu

EOF

if ! ${TEMPEST:-false}; then
    cat >> local.conf <<EOF
disable_service tempest

# Devstack by default creates an initial Neutron network topology for VMs to
# attach to: a private tenant network, an external public network, and a
# Neutron router connecting these; and then VMs are attached to the tenant
# network.  This setup works fine with the Calico driver, and it is the setup
# that - for example - Tempest testing expects.  But for a first demonstration
# of Calico we prefer to use a simpler setup with only a public provider
# network: shared and with a 'local' network_type but no segmentation ID.  So
# for that demonstration we tell Devstack not to create those initial networks,
# and instead create a provider network with the 'neutron net-create' and
# 'neutron subnet-create' invocations below.
NEUTRON_CREATE_INITIAL_NETWORKS=False

EOF
fi

# Create stack user.
sudo tools/create-stack-user.sh
cd ..
sudo mkdir -p /opt/stack
sudo mv devstack /opt/stack
sudo chmod +x /opt/stack
sudo chown -R stack:stack /opt/stack
ls -ld /home/
ls -la /home/
ls -la ${CALICO_REPO_DIR}

# Allow the stack user to read the checkout's parent directory.  In the ubuntu2204 image on
# Semaphore, /home/semaphore permissions are "drwxr-x---", which means it can't be read by users
# outside the "semaphore" group.  Guarded because that user and group only exist on a Semaphore
# agent, and this script runs with `set -e`: elsewhere (for example the GCE VM used by the
# scheduled scale run) adduser would fail and abort the bootstrap.
if getent group semaphore >/dev/null 2>&1; then
    sudo adduser stack semaphore
else
    # Same problem, no shared group to solve it with: `useradd -m` gives a
    # home directory mode 0750 on Ubuntu, so the stack user cannot even
    # traverse into the checkout.  Reading the files is handled below.
    sudo chmod o+x "$(dirname ${CALICO_REPO_DIR})"
fi

# Guarantee that the stack user will be able to make a Git clone of the
# checkout.  Since we started using partial cloning, *.promisor files under
# .git/objects/pack naturally have permissions -rw-------, which means that
# stack won't be able to read them.  World-readable, not just group-readable:
# stack only shares the checkout's group on a Semaphore agent.
sudo chmod -R a+r ${CALICO_REPO_DIR}

# Stack!
sudo -u stack -H -E bash -x <<'EOF'
ls -la ${CALICO_REPO_DIR}
ls -ld /opt/stack
ls -la /opt/stack
cd /opt/stack/devstack
export FORCE=yes
./stack.sh
EOF

# We use fresh `sudo -u stack -H -E bash ...` invocations from here on, because with OpenStack Yoga
# it appears there is something in the stack.sh setup that closes stdin, and that means that bash
# doesn't read any further commands from stdin after the exit of the ./stack.sh line.

# Install the Python packages that the tests below need.  Hoisted out of the
# QoS block because resync_scale_test.py imports etcd3, openstack and pymysql
# as well, and the QoS block does not run when SCALE_ONLY is set.
sudo -u stack -H -E bash -x <<'EOF'
# protobuf<4 because etcd3 is unmaintained: its generated _pb2 modules were
# built with protoc older than 3.19, and a protobuf 4 runtime refuses to load
# them ("Descriptors cannot be created directly").  Pin rather than take the
# other documented workaround -- PROTOCOL_BUFFERS_PYTHON_IMPLEMENTATION=python
# swaps in the pure-Python parser, which would slow down every etcd operation
# this benchmark is timing and make the numbers incomparable with per-PR runs.
#
# These go in a venv of their own, because from Ubuntu 24.04 the system Python
# is externally managed (PEP 668), so pip won't install into it.
python3 -m venv /opt/stack/calico-test-venv
/opt/stack/calico-test-venv/bin/pip install openstacksdk etcd3 pymysql 'protobuf<4'
EOF

# Run QoS responsiveness tests
if ! ${SCALE_ONLY:-false}; then
sudo -u stack -H -E bash -x <<'EOF'
cd /opt/stack/devstack

echo "Running QoS responsiveness tests..."
cd /opt/stack/devstack
. openrc admin admin

export ETCD_HOST=${SERVICE_HOST}
/opt/stack/calico-test-venv/bin/python3 ../calico/networking-calico/devstack/qos_responsiveness_tests.py -v
EOF
fi

# Run resync concurrency test.  Prints one RESYNC_CONCURRENCY_RESULT
# line per scenario.  Non-zero exit (any scenario over the 2x ratio
# gate) propagates out of the heredoc and fails the bootstrap, so
# regressions block CI.
if ! ${SCALE_ONLY:-false}; then
sudo -u stack -H -E bash -x <<'EOF'
cd /opt/stack/devstack
. openrc admin admin

export ETCD_HOST=${SERVICE_HOST}
export RESYNC_CALICO_RESYNC=${DEVSTACK_VENV:-/usr/local}/bin/calico-resync
/opt/stack/calico-test-venv/bin/python3 ../calico/networking-calico/devstack/resync_concurrency_test.py
EOF
fi

# The benchmark runs as the stack user, which can't create directories in this
# checkout on Ubuntu 24.04, so create its output directory here and let stack
# write into it.  What it writes is readable by everyone, so that
# send-perf-results below, and CI collecting artifacts/perf, can read it.
mkdir -p ${CALICO_REPO_DIR}/artifacts/perf
chmod a+rwx ${CALICO_REPO_DIR}/artifacts/perf

# Run resync scale benchmark.  Prints one RESYNC_SCALE_RESULT line per
# scale; grep for that to extract the numbers.
sudo -u stack -H -E bash -x <<'EOF'
cd /opt/stack/devstack
. openrc admin admin

export ETCD_HOST=${SERVICE_HOST}

# calico-resync is installed alongside calico-dhcp-agent under
# ${DEVSTACK_VENV:-/usr/local}/bin, which is not necessarily on the
# stack user's PATH under sudo.  Pass the absolute path explicitly.
export RESYNC_CALICO_RESYNC=${DEVSTACK_VENV:-/usr/local}/bin/calico-resync

# Override via RESYNC_SCALES if a Semaphore run is too slow for the
# default 100,1000,3000 ladder.  The test drops per-iteration JSON
# files under artifacts/perf/benchmark_data_neutron_resync/; the
# send-perf-results call below picks them up.
export RESYNC_PERF_ARTIFACTS_DIR=${CALICO_REPO_DIR}/artifacts/perf
if ${SCALE_ONLY:-false}; then
    # Producing these numbers is the whole purpose of the scheduled run, so a
    # failure here has to fail the run.  Under `|| true` this test aborted on
    # an import error and the run still went green, with nothing published.
    /opt/stack/calico-test-venv/bin/python3 ../calico/networking-calico/devstack/resync_scale_test.py
else
    /opt/stack/calico-test-venv/bin/python3 ../calico/networking-calico/devstack/resync_scale_test.py || true
fi
EOF

# Publish perf measurements to Lens.  No-op unless ELASTICSEARCH_URL +
# credentials are wired in via the CI system's secrets; see hack/perf/README.md.
if ${SCALE_ONLY:-false}; then
    # For the scheduled run, publishing is the deliverable rather than a
    # by-product, so the publish step is a gate: --require-publication makes
    # both a missing credential and a failed send exit non-zero, and there is no
    # `|| true` here to swallow it.  Otherwise a run that measured everything
    # and published nothing would still go green, leaving a hole in the trend
    # that nobody notices until the dashboard is next read.
    (
      cd ${CALICO_REPO_DIR} && \
      make bin/send-perf-results && bin/send-perf-results \
         --dir artifacts/perf \
         --templates hack/perf/index-templates \
         --require-publication
    )
else
    # Elsewhere Lens stays observability rather than a critical path: a per-PR
    # run must not fail because the trend store was briefly unreachable.
    (
      cd ${CALICO_REPO_DIR} && \
      make bin/send-perf-results && bin/send-perf-results \
         --dir artifacts/perf \
         --templates hack/perf/index-templates
    ) || true
fi

# Run Tempest tests
if ! ${SCALE_ONLY:-false}; then
sudo -u stack -H -E bash -x <<'EOF'
cd /opt/stack/devstack
if ! ${TEMPEST:-false}; then
    if [ x${SERVICE_HOST:-$HOSTNAME} = x$HOSTNAME ]; then
        # We're not running Tempest tests, and we're on the controller node.
        # Create a Calico network, for demonstration purposes.
        . openrc admin admin
        neutron net-create --shared --provider:network_type local calico
        neutron subnet-create --gateway 10.65.0.1 --enable-dhcp --ip-version 4 --name calico-v4 calico 10.65.0.0/24
    fi
else
    source ../calico/devstack/devstackgaterc
    cd /opt/stack/tempest
    # Tempest imports pkg_resources, which setuptools dropped in 81, and the
    # recreate that pinning Tempest forces seeds the venv with something newer.
    tox -eall --notest
    .tox/tempest/bin/pip install 'setuptools<81'
    tox -eall -- $DEVSTACK_GATE_TEMPEST_REGEX --concurrency=$TEMPEST_CONCURRENCY
fi
EOF
fi

# Scan the Neutron server log for issues that should not appear in a
# healthy run.  This is a guard against regressions of code-quality
# fixes we have specifically landed in the Calico driver, plus a
# generic check for ERROR-level entries and tracebacks from the
# driver namespace.  Runs last so all the other tests have already
# exercised the driver paths first.
sudo -u stack -H -E bash <<'EOF'
# Strict mode: the outer script's `set -ex` does not propagate into this
# fresh bash invocation, so re-enable it here.  Without `-e`, a failure
# of `mktemp` or `journalctl` itself (e.g. service rename, permission
# change) would leave LOG empty, none of the greps below would match,
# and the script would fall through to the final "PASSED" echo --
# silently turning the check into a no-op.
set -e
# (deliberately *not* `pipefail`: the `grep | head -N` lines below would
# SIGPIPE grep when head closes its end after N matches, which under
# pipefail would abort the loop before all forbidden patterns have been
# checked.)
LOG=$(mktemp)
trap 'rm -f "${LOG}"' EXIT
# From OpenStack 2026.1 there is no neutron-server: its API, RPC workers and
# periodic workers, which run Calico's own workers, are three services.
UNITS=(devstack@q-svc)
if [ "$(systemctl show --property LoadState --value devstack@q-svc)" != loaded ]; then
  UNITS=(devstack@neutron-api devstack@neutron-rpc-server devstack@neutron-periodic-workers)
fi
sudo journalctl $(printf -- '-u %s ' "${UNITS[@]}") --no-pager > "${LOG}"
# Defence-in-depth against a journalctl that exits 0 but emits nothing
# (e.g. unit not found on a future devstack version): treat that as a
# check failure rather than an implicit PASS.
if [ ! -s "${LOG}" ]; then
  echo "FAIL: Neutron server journal capture (${UNITS[*]}) produced no output"
  exit 1
fi

# Patterns that should NEVER appear in a healthy run.  Each is
# something we have specifically fixed in driver code; reappearance
# is a regression we want to catch in CI.
FORBIDDEN_PATTERNS=(
  # CI-1895 / SQLAlchemy transaction hygiene -- the _txn_from_context
  # migration and CONTEXT_*.using wraps around raw context.session
  # queries removed these.  Reappearance means a code path is making
  # ORM queries outside a transaction again.
  "ORM session: SQL execution without transaction in progress"

  # Fairy-GC race (PR 13015 root-cause fix + fairy_gc_diagnostics
  # safety net).  Reappearance means a session is being leaked to GC
  # again -- see
  # networking_calico/plugins/ml2/drivers/calico/fairy_gc_diagnostics.py
  # for the full diagnosis.
  "Exception ignored in: <function _ConnectionRecord.checkout"
  "_thread_yield"
)

bad=0
for pattern in "${FORBIDDEN_PATTERNS[@]}"; do
  if grep -F -q -- "${pattern}" "${LOG}"; then
    echo "FAIL: forbidden pattern found in neutron-server log: ${pattern}"
    grep -F -n -- "${pattern}" "${LOG}" | head -5
    echo
    bad=1
  fi
done

# ERROR-level entries from any networking_calico module.  The
# oslo_log format places the logger name after the level word, so
# "ERROR networking_calico" matches our logger names without false-
# positives from other modules that happen to mention us.
if grep -E -q "ERROR networking_calico" "${LOG}"; then
  echo "FAIL: ERROR-level entries from networking_calico:"
  grep -E -n "ERROR networking_calico" "${LOG}" | head -20
  echo
  bad=1
fi

# Python tracebacks that mention networking_calico source files.
# A traceback frame is rendered as: File "/path/to/file.py", line N
if grep -E -q 'File ".*networking_calico' "${LOG}"; then
  echo "FAIL: Python tracebacks referencing networking_calico:"
  grep -E -B 5 -A 2 'File ".*networking_calico' "${LOG}" | head -80
  echo
  bad=1
fi

if [ ${bad} -ne 0 ]; then
  echo "============================================================"
  echo "Neutron server log check FAILED -- see above."
  echo "============================================================"
  exit 1
fi
echo "Neutron server log check PASSED."
EOF
