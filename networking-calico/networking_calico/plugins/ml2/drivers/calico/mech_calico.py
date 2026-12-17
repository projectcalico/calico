# -*- coding: utf-8 -*-
#
# Copyright (c) 2013 OpenStack Foundation
# Copyright (c) 2014-2026 Tigera, Inc. All rights reserved.
# All Rights Reserved.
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

# Calico/OpenStack Plugin
#
# This module is the OpenStack-specific implementation of the Plugin component
# of the new Calico architecture (described by the "Calico Architecture"
# document at https://docs.tigera.io/calico/latest/reference/architecture/overview).
#
# It is implemented as a Neutron/ML2 mechanism driver.
import inspect
import multiprocessing
import os
import queue
import socket
import threading
import time

from neutron.agent import rpc as agent_rpc
from neutron.conf.agent import common as config
from neutron.objects.qos import policy as policy_object
from neutron.plugins.ml2 import db as ml2_db
from neutron.plugins.ml2.drivers import mech_agent

from neutron_lib import constants
from neutron_lib import context as ctx
from neutron_lib import exceptions as n_exc
from neutron_lib.agent import topics
from neutron_lib.callbacks import events
from neutron_lib.callbacks import registry
from neutron_lib.callbacks import resources
from neutron_lib.plugins import directory as plugin_dir
from neutron_lib.plugins.ml2 import api

from oslo_config import cfg

import oslo_context

from oslo_db import exception as db_exc
from oslo_db import options as oslo_db_options

from oslo_log import log

from sqlalchemy import exc as sa_exc

from networking_calico import datamodel_v1
from networking_calico import datamodel_v2
from networking_calico import etcdv3
from networking_calico.common import config as calico_config
from networking_calico.common import intern_string
from networking_calico.logutils import logging_exceptions
from networking_calico.monotonic import monotonic_time
from networking_calico.plugins.ml2.drivers.calico import qos_driver
from networking_calico.plugins.ml2.drivers.calico.election import Elector
from networking_calico.plugins.ml2.drivers.calico.endpoints import (
    WorkloadEndpointSyncer,
    _port_is_endpoint_port,
)
from networking_calico.plugins.ml2.drivers.calico.policy import PolicySyncer
from networking_calico.plugins.ml2.drivers.calico.status import (
    AgentStatusWatcher,
    EndpointStatusWatcher,
)
from networking_calico.plugins.ml2.drivers.calico.subnets import SubnetSyncer
from networking_calico.plugins.ml2.drivers.calico.workers import (
    CalicoWorker,
    CalicoStartupResyncWorker,
    CalicoManagerWorker,
    CalicoAgentStatusWatcherWorker,
    CalicoEndpointStatusWatcherWorker,
)
from networking_calico.resync import scope as resync


# Register [AGENT] options, which we need in order to successfully use
# PluginReportStateAPI.
config.register_agent_state_opts_helper(cfg.CONF)

LOG = log.getLogger(__name__)


# Register Calico related configuration options
cfg.CONF.register_opts(calico_config.SHARED_OPTS, "calico")


calico_driver_opts = [
    cfg.StrOpt(
        "elector_name",
        # The node hostname is used as the default identity for leader election
        default=socket.gethostname(),
        help="A unique name to identify this node in leader election",
    ),
    cfg.IntOpt(
        "num_port_status_threads",
        default=4,
        help=(
            "Number of threads to use for writing port status updates to the database."
        ),
    ),
    cfg.IntOpt(
        "etcd_compaction_period_mins",
        default=60,
        help=(
            "Interval in minutes between periodic etcd compactions. "
            "A setting of 0 tells this Calico driver not to request "
            "any etcd compaction; in that case the deployment must "
            "take its own steps to prevent the etcd database from "
            "growing without any disk usage bound."
        ),
    ),
    cfg.IntOpt(
        "etcd_compaction_min_revisions",
        default=1000,
        help=(
            "The minimum number of revisions to keep when requesting "
            "an etcd compaction.  We also keep at least the history "
            "of the previous etcd_compaction_period_mins interval."
        ),
    ),
    cfg.IntOpt(
        "project_name_cache_max",
        default=100,
        help="The maximum allowed size of our cache of project names.",
    ),
    cfg.StrOpt(
        "startup_resync",
        default="always",
        choices=["always", "never"],
        help=(
            "Whether the driver should run a full Neutron DB -> etcd "
            "resync when neutron-server starts.  Note that a resync "
            "can also be run on demand using the calico-resync CLI."
        ),
    ),
    cfg.IntOpt(
        "resync_interval_secs",
        default=0,
        deprecated_for_removal=True,
        deprecated_reason=(
            "The driver no longer runs a periodic resync thread. "
            "Resync is now driven once on startup and on demand "
            "via the calico-resync CLI.  This option has no effect."
        ),
        help="Deprecated and unused.  Retained to avoid neutron.conf errors.",
    ),
    cfg.IntOpt(
        "resync_max_interval_secs",
        default=0,
        deprecated_for_removal=True,
        deprecated_reason=(
            "The driver no longer runs a periodic resync thread, so "
            "there is no inter-resync interval to police.  This option "
            "has no effect."
        ),
        help="Deprecated and unused.  Retained to avoid neutron.conf errors.",
    ),
    cfg.BoolOpt(
        "fairy_gc_diagnostics",
        default=False,
        help=(
            "DIAGNOSTIC: install SQLAlchemy event listeners that "
            "capture a stack trace at every connection-pool checkout "
            "and detect when a connection-checkin (typically fired by "
            "GC of a session) is happening in the eventlet hub "
            "greenlet -- a failure mode in which oslo.db's "
            "_thread_yield listener calls time.sleep(0) -> "
            "hub.switch() and deadlocks because the hub greenlet "
            "cannot switch to itself.  When the in-hub case is "
            "detected, the originating-checkout stack is logged at "
            "WARNING so the leaking code path can be identified.  See "
            "the module docstring in "
            "networking_calico/plugins/ml2/drivers/calico/"
            "fairy_gc_diagnostics.py for the full failure-mode "
            "explanation.  Default off because the per-checkout stack "
            "capture adds non-trivial overhead at high "
            "connection-churn rates; enable when investigating a "
            "suspected occurrence."
        ),
    ),
    cfg.IntOpt(
        "startup_resync_inject_per_item_delay_ms",
        default=0,
        min=0,
        help=(
            "TEST-ONLY: when non-zero, the start-of-day resync sleeps "
            "this many milliseconds between every step of its endpoints "
            "compare loop.  Used by the resync-concurrency test "
            "(CORE-12037) to stretch the resync to a known duration "
            "while dynamic operations are timed against it.  Never set "
            "this in production."
        ),
    ),
]
cfg.CONF.register_opts(calico_driver_opts, "calico")

# In order to rate limit warning logs about queue lengths, we check if we've
# already logged within this interval (seconds) before logging.
QUEUE_WARN_LOG_INTERVAL_SECS = 10

# An OpenStack agent type name for Felix, the Calico agent component in the new
# architecture.
AGENT_TYPE_FELIX = "Calico per-host agent (felix)"
AGENT_ID_FELIX = "calico-felix"

# Mapping from our endpoint status to neutron's port status.
PORT_STATUS_MAPPING = {
    datamodel_v1.ENDPOINT_STATUS_UP: constants.PORT_STATUS_ACTIVE,
    datamodel_v1.ENDPOINT_STATUS_DOWN: constants.PORT_STATUS_DOWN,
    datamodel_v1.ENDPOINT_STATUS_ERROR: constants.PORT_STATUS_ERROR,
}

# When we're not the master, how often we check if we have become the master.
MASTER_CHECK_INTERVAL_SECS = 5
# Delay before retrying a failed port status update to the Neutron DB.
PORT_UPDATE_RETRY_DELAY_SECS = 5

# Number of locks that serialize port status updates, each port hashing to one.
# Enough that unrelated ports being updated at once rarely share a lock, so that a
# writer seldom waits behind another port's DB round trip.
PORT_STATUS_LOCK_COUNT = 1024

# Set a low refresh interval on the master key.  This reduces the chance of
# the etcd event buffer wrapping while non-masters are waiting for the key to
# be refreshed.
MASTER_REFRESH_INTERVAL = 10
MASTER_TIMEOUT = 60

PRIORITY_HIGH = 0
PRIORITY_LOW = 1
PRIORITY_RETRY = 2


def _close_session_safely(context):
    """Close the session on an admin context, swallowing any error.

    Background threads (currently just _loop_writing_port_statuses)
    create their own admin contexts and are responsible for cleaning
    up the session when they're done with it for this cycle.  If we
    leave it open, GC may eventually trigger a rollback on the
    eventlet hub greenlet -- which raises an AssertionError from
    eventlet because the hub is not allowed to do blocking I/O.
    """
    try:
        session = getattr(context, "session", None)
        if session is not None:
            session.close()
    except Exception:
        LOG.exception("Failed to close admin context session; ignoring.")


def _check_mysql_driver():
    """One-shot validation that the configured MySQL driver is acceptable.

    Reads [database] connection from oslo.config directly so the check works
    before any context/session exists.  Since 2015 it has been expected
    that anyone using MySQL also uses the PyMySQL driver, to avoid the
    problem described in https://bugs.launchpad.net/oslo.db/+bug/1350149.

    Call once per process at start of day -- from
    CalicoMechanismDriver.initialize() for the driver path, and from
    networking_calico.resync.cli.main() / Scope.run() for the resync path.
    """
    # Ensure the [database] option group is registered.  In neutron-server's
    # startup, ML2 ``mechanism_manager.initialize()`` runs during plugin
    # __init__, before anything has imported oslo.db's enginefacade -- which
    # is what would otherwise side-effect-register this group.  Registering
    # the opts ourselves is idempotent and decouples us from Neutron's
    # startup ordering.
    cfg.CONF.register_opts(oslo_db_options.database_opts, "database")
    conn_url = (cfg.CONF.database.connection or "").lower()
    if conn_url.startswith("mysql:") or conn_url.startswith("mysql+mysqldb:"):
        msg = (
            "Unsupported MySQL driver detected in [database] connection: %s.  "
            "Use the 'mysql+pymysql' driver -- see "
            "https://bugs.launchpad.net/oslo.db/+bug/1350149 for details." % conn_url
        )
        LOG.error(msg)
        raise RuntimeError(msg)


def _start_thread(fn, *args):
    """Run ``fn(*args)`` in a new daemon thread, and return the thread.

    This is a stdlib thread, which is a green thread when eventlet has monkey-patched
    the process (neutron-server before Neutron 2026.1), and a real OS thread otherwise.
    """
    name = getattr(fn, "__name__", None)
    thread = threading.Thread(target=fn, args=args, name=name, daemon=True)
    thread.start()
    return thread


def _start_timer(delay, fn, *args):
    """Run ``fn(*args)`` in a new daemon thread after ``delay`` seconds."""
    timer = threading.Timer(delay, fn, args=args)
    timer.daemon = True
    timer.start()
    return timer


def _trigger_class(trigger):
    """Class of the bound-method ``trigger`` argument that Neutron passes to the
    AFTER_INIT callback.  Returns None for non-method triggers.

    Borrowed from neutron.common.ovn.utils; replicated here to avoid pulling in
    the ovn package as a dependency.
    """
    if not inspect.ismethod(trigger):
        return None
    return trigger.__self__.__class__


# The execution model of the Neutron server is complex.  It runs as multiple OS
# processes.  Before Neutron 2026.1, each of those has only one OS thread, but uses
# eventlet to run multiple green threads in parallel.  From 2026.1, eventlet is gone and
# there are multiple OS threads instead.  The Calico driver code (which, broadly, maps
# between configuration in the Neutron DB and corresponding Calico data in the etcd
# datastore) runs as part of the Neutron server, and so its entry points can be called
# from any of those contexts: from multiple OS processes, or from multiple threads
# within the same OS process, or from multiple green threads within the same OS thread.
# And the processing for such calls can be interleaved - e.g. one thread or green thread
# yields for a while and allows others to run.  This makes it difficult to follow
# through logs - for example, to tell if a given log line is part of an
# UPDATE_PORT_POSTCOMMIT for port A or an earlier UPDATE_PORT_POSTCOMMIT for port B, or
# some other trigger into our code.
#
# Happily OpenStack upstream has a solution for this kind of problem in its logging and
# 'context' libraries (oslo_log and oslo_context).  Logging honours format strings, for
# each log line, that include arbitrary keys (like `%(key)s`) and the context library
# permits setting thread-local values for those keys, where 'thread' means either OS
# thread or green thread, whichever of those is in use.  We can set values meaningful to
# us by creating an instance of oslo_context.context.RequestContext (or subclass) at the
# start of each of our driver entry points.
#
# But there are practical constraints:
#
# - We can't add a Calico-specific key, and customize the format strings to include
#   that, because the format strings apply to the whole of the Neutron server, and any
#   non-Calico context will be missing that key when it tries to log.  (Resulting in
#   tracebacks throughout the log file.)
#
# - Anyway, it's more convenient to piggy-back on a key that is already in the default
#   format strings, so that we don't need to customize those.
#
# Therefore we arrange for our RequestContext subclass to add Calico-specific context to
# the existing `request_id` key.  This then appears in all of the logs that are emitted
# within the processing of a Calico driver entry point, including common Neutron code as
# well as Calico-specific code.  For example:
#
# .. 14:19:44 ..INFO networking_calico.plugins.ml2.drivers.calico.subnets \
#                                           [None CALICO:2:CREATE_SUBNET_POSTCOMMIT ...
# .. 14:19:44 ..DEBUG networking_calico.etcdv3 \
#                                           [None CALICO:2:CREATE_SUBNET_POSTCOMMIT ...
# .. 14:19:44 ..DEBUG neutron.pecan_wsgi.hooks.policy_enforcement \
#                                           [None CALICO:2:CREATE_SUBNET_POSTCOMMIT ...
# .. 14:19:44 ..DEBUG neutron_lib.callbacks.manager \
#                                           [None CALICO:2:CREATE_SUBNET_POSTCOMMIT ...
#
# This helps to see that `CALICO:2:CREATE_SUBNET_POSTCOMMIT` is a different entry point
# than a later operation such as `CALICO:3:CREATE_SUBNET_POSTCOMMIT`, or than processing
# in a different thread such as `CALICO:3:RESYNC`.

task_id_lock = threading.Lock()
last_task_id = 0


class TrackTask(oslo_context.context.RequestContext):
    def __init__(self, log_string):
        super(TrackTask, self).__init__(overwrite=True)
        with task_id_lock:
            global last_task_id
            last_task_id += 1
            task_id = last_task_id
        self.log_string = f"CALICO:{task_id}:{log_string}"

    def get_logging_values(self):
        d = super(TrackTask, self).get_logging_values()
        if "request_id" in d:
            d["request_id"] = self.log_string + " " + d["request_id"]
        else:
            d["request_id"] = self.log_string
        return d


# Fallback tap-side MAC used when we can't parse the port's own MAC.  In normal
# operation ``get_vif_details`` overrides this per-port with a value derived from the
# port MAC -- see ``_tap_mac_for_port_mac``.
DEFAULT_TAP_MAC = "00:61:fe:ed:ca:fe"


def _tap_mac_for_port_mac(port_mac):
    """Derive the host-side tap MAC that older libvirt would have set.

    Older libvirt (before 9.5.0) did not have an explicit ``managed`` parameter for a
    domain interface: it always accepted a tap device that had already been created
    externally (as OpenStack does via Nova), and it always went on to set the MAC
    address on that tap by replacing the leading octet with ``0xfe`` and keeping the
    remaining five.  With OpenStack's default ``base_mac`` of ``fa:16:3e:xx:xx:xx`` this
    maps VM MAC ``fa:16:3e:aa:bb:cc`` to tap MAC ``fe:16:3e:aa:bb:cc``.

    libvirt 9.5.0 split those behaviours behind ``managed``: ``managed=yes`` (the new
    default) creates the tap and errors out if one already exists, while ``managed=no``
    accepts an externally-created tap but no longer sets its MAC.  OpenStack must use
    ``managed=no`` because Nova creates the tap, and that side-effect leaves the tap MAC
    at whatever Nova put in ``VIF_DETAILS_TAP_MAC_ADDRESS`` -- historically the static
    value in ``DEFAULT_TAP_MAC``.  Across a live migration between a pre-9.5.0 source
    and a post-9.5.0 destination that flips the on-wire tap MAC and the VM's ARP cache
    goes stale until it re-ARPs, causing tens of seconds of packet loss.

    Returns ``None`` on any parse failure so the caller can fall back to
    ``DEFAULT_TAP_MAC``.
    """
    if not port_mac:
        return None
    parts = port_mac.split(":")
    if len(parts) != 6 or any(len(p) != 2 for p in parts):
        return None
    return ":".join(["fe"] + parts[1:])


class CalicoMechanismDriver(mech_agent.SimpleAgentMechanismDriverBase):
    """Neutron/ML2 mechanism driver for Project Calico.

    CalicoMechanismDriver communicates information about endpoints and security
    configuration, via etcd, to the Felix and DHCP agent instances running on
    each compute host.
    """

    def __init__(self):
        super(CalicoMechanismDriver, self).__init__(
            AGENT_TYPE_FELIX,
            "tap",
            {"port_filter": True, "mac_address": DEFAULT_TAP_MAC},
        )
        qos_driver.register(self)
        # Generally initialize attributes to nil values.  They get initialized
        # properly, as needed, in post_fork_initialize().
        self.db = None
        self.elector = None
        self._agent_update_context = None
        self._my_pid = None
        # Variable shared across all processes that are forked for the
        # current Neutron server. Tracks whether or not this Neutron server
        # is the master for its OpenStack region.
        # "d" = double. Used for storing time.time(). See
        # https://docs.python.org/3/library/array.html#module-array
        self._is_master = multiprocessing.Value("d", 0)

        # RPC client for fanning out agent state reports.
        self.state_report_rpc = None

        # Last time we logged about a long port-status queue.  Used for rate
        # limiting.  Note: monotonic_time() uses its own epoch so it's only
        # safe to compare this with other values returned by monotonic_time().
        self._last_status_queue_log_time = monotonic_time()

        # Flag for telling workers to stop. Only applicable to the
        # calico worker processes and currently used for unit tests
        # only.
        self._stop_worker = False

        LOG.info("Created Calico mechanism driver %s", self)

    def initialize(self):
        """Called once by ML2 in the parent process, before any forks.

        We use this hook to subscribe to Neutron's process-AFTER_INIT callback so that
        we get a chance to run code in each worker process we own (see ``get_workers``)
        once it has been forked.

        Also validate the configured MySQL driver up front so a bad
        ``[database] connection`` fails the worker at startup rather than
        on the first port operation, and surface any deprecated-for-removal
        options that the operator still has set.
        """
        super(CalicoMechanismDriver, self).initialize()
        _check_mysql_driver()

        # Pass every list that feeds the [calico] group, not just this module's.  Miss
        # one and a deprecation there would go unreported.
        calico_config.read_deprecated_options(
            cfg.CONF,
            calico_config.SHARED_OPTS + calico_driver_opts,
        )

        if cfg.CONF.calico.fairy_gc_diagnostics:
            # Install once in the parent process before workers are forked.
            # The listeners attach to the SQLAlchemy Pool class; each forked
            # worker inherits them as part of its post-fork memory image, so
            # we do not need to re-install in each child.
            from networking_calico.plugins.ml2.drivers.calico import (
                fairy_gc_diagnostics,
            )

            fairy_gc_diagnostics.install()
        registry.subscribe(
            self.post_fork_initialize,
            resources.PROCESS,
            events.AFTER_INIT,
            cancellable=True,
        )

    def get_workers(self):
        """Workers that neutron-server should fork on our behalf.

        Returns a list of ``neutron_lib.worker.BaseWorker`` instances, each of which
        becomes one OS process.  (See workers.py for how.)

        Mastership architecture
        -----------------------
        Three of the four workers run continuous loops where "who is doing this work
        right now?" is decided dynamically by leader election against an etcd key (see
        ``Elector`` in election.py):

        * ``CalicoManagerWorker`` runs the elector itself, plus the periodic etcd
          compaction loop (compaction is gated on ``is_master()``).

        * ``CalicoAgentStatusWatcherWorker`` watches Felix uptime keys, gated on
          ``is_master()``.

        * ``CalicoEndpointStatusWatcherWorker`` watches per-port status keys, gated on
          ``is_master()``.

        Election is the right fit for these because failover matters: if the current
        master process dies, another neutron-server should automatically pick up the
        continuous work.

        The fourth worker is different:

        * ``CalicoStartupResyncWorker`` runs the one-shot Neutron-DB-to-etcd resync on
          process start, then idles.  There is no continuous loop to fail over, the
          resync runs exactly once per process lifetime, and we want each operator to
          consciously decide whether their deployment topology requires a startup resync
          at all.  The decision is therefore a static config switch (``[calico]
          startup_resync = always|never``) rather than dynamic election.  ``[calico]
          startup_resync = never`` suppresses the worker entirely so the operator can
          take responsibility for resync themselves -- typically by running
          ``calico-resync`` from a CD pipeline, or by leaving ``always`` set on exactly
          one neutron-server in the deployment.
        """
        # Each worker gets a back-reference to the driver, so that its start() can call
        # our start_worker(), and so that CalicoManagerWorker's stop() can reach
        # self.elector and step down cleanly on graceful shutdown.
        services = [
            CalicoManagerWorker(driver=self),
            CalicoAgentStatusWatcherWorker(driver=self),
            CalicoEndpointStatusWatcherWorker(driver=self),
        ]

        if cfg.CONF.calico.startup_resync != "never":
            services.append(CalicoStartupResyncWorker(driver=self))

        return services

    def post_fork_initialize(self, resource, event, trigger, payload=None):
        """Per-process initialisation, fired by Neutron after fork.

        ``trigger`` is the bound ``start`` method of the worker that is starting, or
        something else identifying the kind of process.

        * Our own workers -> nothing.  Each of them calls ``start_worker()`` from its
          ``start()``, which works whether or not Neutron publishes this notification
          for it.  (See workers.py.)

        * Anything else (API, RPC, state-report and similar) -> just the connection
          state, for our mechanism driver entry points.  Per PR #11580, API workers must
          never run master-only jobs, because their primary job is to serve API
          requests quickly: getting tied up running the master-only background threads
          (status watcher, port-status writers, periodic compaction) would hurt API
          response latency.
        """
        trigger_cls = _trigger_class(trigger)
        if trigger_cls is not None and issubclass(trigger_cls, CalicoWorker):
            return

        self._post_fork_init()
        LOG.info(
            "Calico mechanism driver initialisation done for class %s",
            trigger_cls.__name__ if trigger_cls else trigger_cls,
        )

    def start_worker(self, worker):
        """Start the activity for one of our workers.

        Called from the worker's ``start()``, in the worker's own process.

        * ``CalicoStartupResyncWorker`` -> just the one-shot resync.  That builds its
          own connection state, because it's also used by the ``calico-resync`` CLI.

        * Other workers -> connection state, plus the elector or master-only background
          threads that the worker is responsible for.
        """
        if isinstance(worker, CalicoStartupResyncWorker):
            self._init_start_calico_resource_syncer()
            return

        self._post_fork_init()
        self._stop_worker = False
        if isinstance(worker, CalicoManagerWorker):
            self._init_start_calico_manager()
        elif isinstance(worker, CalicoAgentStatusWatcherWorker):
            self._init_start_agent_status_watcher()
        elif isinstance(worker, CalicoEndpointStatusWatcherWorker):
            self._init_start_endpoint_status_watcher()
        else:
            raise ValueError("Unknown Calico worker %r" % worker)
        LOG.info("Calico worker %s started", type(worker).__name__)

    def is_master(self):
        """Check whether the current instance of neutron-server is the master.

        In order for a neutron-server to be considered as a master, it needs
        to aquire the election key and actively maintain it.
        """
        if self._is_master.value <= 0:
            # We were not elected. We are not the master.
            return False

        # Else, let's check if we refresh the time within timeout.
        time_since_last_refreshed = time.time() - self._is_master.value
        refreshed_in_time = time_since_last_refreshed < MASTER_TIMEOUT

        # If not, there is something wrong with elector!!
        if not refreshed_in_time:
            LOG.warning(
                "The elector hasn't refreshed the lease in "
                f"{time_since_last_refreshed}s."
            )

        return refreshed_in_time

    def _post_fork_init(self):
        """Common post fork initialization.

        Creates the connection state required for talking to the Neutron DB
        and to etcd.
        """
        # Init the DB.
        self.db = None
        self._get_db()

        # Create syncers.
        self.subnet_syncer = SubnetSyncer(self.db)
        self.policy_syncer = PolicySyncer(self.db)
        self.endpoint_syncer = WorkloadEndpointSyncer(self.db, self.policy_syncer)

    def _init_start_calico_resource_syncer(self):
        self.start_up_resync_thread = _start_thread(self._do_startup_resync)

    def _init_start_calico_manager(self):
        self.elector = Elector(
            cfg.CONF.calico.elector_name,
            datamodel_v2.neutron_election_key(calico_config.get_region_string()),
            self._is_master,
            old_key=datamodel_v1.NEUTRON_ELECTION_KEY,
            interval=MASTER_REFRESH_INTERVAL,
            ttl=MASTER_TIMEOUT,
        )

        self.election_thread = self.elector.start()

        if cfg.CONF.calico.etcd_compaction_period_mins > 0:
            self.periodic_compaction_thread = _start_thread(self.do_periodic_compaction)

    def _init_start_agent_status_watcher(self):
        # Admin context used by (only) the thread that updates Felix agent
        # status.
        self._agent_update_context = ctx.get_admin_context()

        # Get RPC connection for fanning out Felix state reports.
        try:
            state_report_topic = topics.REPORTS
        except AttributeError:
            # Older versions of OpenStack share the PLUGIN topic.
            state_report_topic = topics.PLUGIN
        self.state_report_rpc = agent_rpc.PluginReportStateAPI(state_report_topic)

        self.agent_status_watch_thread = _start_thread(
            self.watch_status_updates, AgentStatusWatcher
        )

    def _init_start_endpoint_status_watcher(self):
        # Mapping from (hostname, device_id, port-id) -- the identity of Felix's status
        # key -- to Calico's status for a port.  The hostname is included to
        # disambiguate between multiple copies of a port, which may exist during a
        # migration or a re-schedule.  The device_id changes when a port moves to
        # another VM.
        self._port_status_cache = {}

        # Queue used to fan out port status updates to worker threads.  Notes:
        # * the queue contains tuples (priority, <status key>); we use a
        #   higher priority for events and a lower priority for snapshot
        #   keys, so that current data skips the queue.
        self._port_status_queue = queue.PriorityQueue()
        self._port_status_locks = [
            threading.Semaphore() for _ in range(PORT_STATUS_LOCK_COUNT)
        ]
        self._port_status_queue_too_long = False

        self.endpoint_status_watch_thread = _start_thread(
            self.watch_status_updates, EndpointStatusWatcher
        )

        self.port_status_update_threads = []
        for _ in range(cfg.CONF.calico.num_port_status_threads):
            self.port_status_update_threads.append(
                _start_thread(self._loop_writing_port_statuses)
            )

    @logging_exceptions(LOG)
    def watch_status_updates(self, watcher):
        """watch_status_updates

        This method acts as a status updates handler logic for the
        Calico mechanism driver. Watches for felix updates in etcd
        and passes info to Neutron database.

        :param watcher: Watcher class to created to watch and update status.
        """
        TrackTask("STATUS_UPDATING")
        LOG.info("Status updating thread started for %s.", watcher.__name__)

        # The current watcher, and the thread running it, while we're the master.
        # These are local so that one process can run more than one of these loops.
        etcd_watcher = None
        etcd_watcher_thread = None

        while not self._stop_worker:
            # Only handle updates if we are the master node.
            if self.is_master():
                if etcd_watcher is None:
                    LOG.info(
                        "Became the master, starting %s",
                        watcher.__name__,
                    )
                    etcd_watcher = watcher(self)

                    def start_etcd_watcher(etcd_watcher):
                        TrackTask("STATUS_ETCD_WATCHER")
                        etcd_watcher.start()

                    etcd_watcher_thread = _start_thread(
                        start_etcd_watcher, etcd_watcher
                    )
                    LOG.info("Started %s as %s", etcd_watcher, etcd_watcher_thread)
                elif not etcd_watcher_thread.is_alive():
                    LOG.error(
                        "StatusWatcher %s died: %s",
                        etcd_watcher,
                        watcher.__name__,
                    )
                    etcd_watcher.stop()
                    etcd_watcher = None
            else:
                if etcd_watcher is not None:
                    LOG.warning(
                        "No longer master, stopping StatusWatcher: %s.",
                        watcher.__name__,
                    )
                    etcd_watcher.stop()
                    etcd_watcher = None
                # Short sleep interval before we check if we've become
                # the master.
            time.sleep(MASTER_CHECK_INTERVAL_SECS)

    def on_felix_alive(self, felix_hostname, new):
        LOG.info("Felix on host %s is alive; fanning out status report", felix_hostname)
        # Rather than writing directly to the database, we use the RPC
        # mechanism to fan out the request to another process.  This
        # distributes the DB write load and avoids turning the db-access lock
        # into a bottleneck.
        agent_state = felix_agent_state(felix_hostname, start_flag=new)
        self.state_report_rpc.report_state(
            self._agent_update_context, agent_state, use_call=False
        )

    def on_port_status_changed(
        self, hostname, port_id, calico_status, *, device_id, priority="low"
    ):
        """Called when etcd tells us that a port status has changed.

        :param hostname: hostname of the host containing the port.
        :param port_id: the port ID.
        :param calico_status: new status for the port, or None if the status
               was deleted.
        :param device_id: the device_id that Felix's status key was written under.
        """
        port_status_key = (hostname, device_id, port_id)

        # Check whether this update gives us new information to pass to
        # Neutron.  "high" priority updates come from changes spotted by Felix,
        # including interface flaps caused by, for example, VM rebuild.  In
        # those cases, we may be out-of-sync with Neutron because the
        # port can be marked as down/removed by another component.
        #
        # "low" priority updates come from datastore resyncs.  In those cases
        # we rely on our cache of port status to avoid spamming Neutron with
        # many no-op updates.  It _is_ possible for our cache to be out of
        # sync in the resync case too; however,
        #
        # - the impact on the database of sending port status updates to
        #   Neutron for all ports is significant (we do have to do it on
        #   startup, because our cache is empty)
        #
        # - the impact of an incorrect port status for a normal, live VM is
        #   minimal (and it shouldn't get out of sync unless another component
        #   updates the port anyway, in which case they'll have updated the
        #   database)
        #
        # - the impact of missing an update for a VM that is being (re)built
        #   is that the VM (re)build fails; but if we're doing a resync then
        #   we must have been disconnected from the datastore and that means
        #   the (re)build is already likely to fail due to the disconnection.
        if (
            priority == "high"
            or self._port_status_cache.get(port_status_key) != calico_status
        ):
            LOG.info(
                "Status of port %s on host %s changed to %s",
                port_status_key,
                hostname,
                calico_status,
            )
            # We write the update to our in-memory cache, which is shared with
            # the DB writer threads.  This means that the next write for a
            # particular key always goes directly to the correct state.
            # Python's dict is thread-safe for set and get, which is what we
            # need.
            if calico_status is not None:
                if calico_status in PORT_STATUS_MAPPING:
                    # Intern the status to avoid keeping thousands of copies
                    # of the status strings.  We know the .encode() is safe
                    # because we just checked this was one of our expected
                    # strings.
                    interned_status = intern_string(calico_status)
                    self._port_status_cache[port_status_key] = interned_status
                else:
                    LOG.error("Unknown port status: %r", calico_status)
                    self._port_status_cache.pop(port_status_key, None)
            else:
                self._port_status_cache.pop(port_status_key, None)
            # Defer the actual update to the background thread so that we don't
            # hold up reading from etcd.  In particular, we don't want to block
            # Felix status updates while we wait on the DB.
            sortable_priority = (
                PRIORITY_HIGH if priority == "high" else PRIORITY_LOW,
                monotonic_time(),
            )
            self._port_status_queue.put((sortable_priority, port_status_key))
            qsize = self._port_status_queue.qsize()
            if qsize > 10:
                now = monotonic_time()
                if (
                    now - self._last_status_queue_log_time
                    > QUEUE_WARN_LOG_INTERVAL_SECS
                ):
                    LOG.warning("Port status update queue length is high: %s", qsize)
                    self._last_status_queue_log_time = now
                    self._port_status_queue_too_long = True
                # Queue is getting large, make sure the DB writer threads
                # get CPU.
                time.sleep(0)
            elif self._port_status_queue_too_long and qsize < 5:
                self._port_status_queue_too_long = False
                LOG.warning("Port status update queue back to normal: %s", qsize)

    @logging_exceptions(LOG)
    def _loop_writing_port_statuses(self):
        TrackTask("PORT_STATUS_WRITE")
        LOG.info("Port status write thread started")
        admin_context = ctx.get_admin_context()
        try:
            while not self._stop_worker:
                # Wait for work to do.
                _, port_status_key = self._port_status_queue.get()
                # Actually do the update.  Catch all exceptions to avoid
                # terminating this long-lived loop.
                try:
                    self._try_to_update_port_status(admin_context, port_status_key)
                except Exception:
                    LOG.exception(
                        "Unexpected error updating port status for %s",
                        port_status_key,
                    )
                finally:
                    # Close the session after each update so that its
                    # connection is returned to the pool promptly.  This
                    # avoids the GC-on-hub rollback path; the next call
                    # transparently gets a fresh session from the pool.
                    _close_session_safely(admin_context)
        finally:
            _close_session_safely(admin_context)

    @staticmethod
    def _owning_hosts(port):
        """Return the hosts that currently have a Calico endpoint for ``port``.

        These are exactly the hosts where ``_wep_desired_present`` puts a WEP, so that
        status and WEP existence cannot disagree.  During a live migration that is both
        the source and the destination.  The binding host comes first, so that a caller
        wanting a single answer gets the host Neutron considers canonical.
        """
        candidates = [
            port.get("binding:host_id"),
            port.get("binding:profile", {}).get("migrating_to"),
        ]
        return [
            host
            for host in candidates
            if WorkloadEndpointSyncer._wep_desired_present(
                port, host, port.get("device_id")
            )
        ]

    def _neutron_status_for_port(self, port, hostname):
        """Work out the Neutron status to write for ``port``.

        Only statuses under the port's current device_id count; any other is for a VM
        the port has left.  ``hostname`` is the host whose Calico endpoint status just
        changed, which is not necessarily a host that still owns the port.  Calico keeps
        endpoint status per host, so across a live migration both the destination's "up"
        and the source's subsequent deletion arrive for the same Neutron port -- which
        has only a single status field.  If whichever landed last won, a completed
        migration would leave a healthy VM's port in ERROR.

        We therefore ignore who reported, and answer for the owning hosts instead: the
        port is ACTIVE if any owner has it up, and otherwise takes the status of the
        first owner that has one, the binding host first.  Only if no owner has a
        status, and the reporting host is one, is the port in ERROR.  Answering on
        behalf of a host that did not report is also what makes this self-healing,
        because a non-owner's deletion is precisely the event that re-asserts the
        owner's status: Felix writes a status key only when it changes, so the owner
        itself will not report again.

        Returns None if there is nothing worth writing.
        """
        owners = self._owning_hosts(port)
        device_id, port_id = port.get("device_id"), port["id"]
        statuses = [
            self._port_status_cache.get((host, device_id, port_id)) for host in owners
        ]

        if datamodel_v1.ENDPOINT_STATUS_UP in statuses:
            # The VM is running somewhere, which is all that Neutron's single status
            # field can usefully say.
            return constants.PORT_STATUS_ACTIVE

        for status in statuses:
            if status:
                return PORT_STATUS_MAPPING[status]

        # No owning host has a status for this port.  If the reporting host is itself an
        # owner, that is a genuine disagreement -- Neutron believes the port lives there
        # and Calico has no endpoint for it -- and ERROR is the right signal.  Otherwise
        # this is stale housekeeping from a host with nothing left to do with the port,
        # and we have no basis for an opinion; stay quiet and let an owner tell us.
        if hostname in owners:
            return constants.PORT_STATUS_ERROR

        return None

    def _try_to_update_port_status(self, admin_context, port_status_key):
        """Attempts to update the given port status.

        :param admin_context: Admin context to pass to Neutron.  Should be
               unique for each thread.
        :param port_status_key: tuple of hostname, device_id, port_id.
        """
        # A port's status is worked out from all its hosts' statuses, so two updates
        # for one port, from different keys, must not interleave: the one computed
        # first could otherwise be written last.  Serialized, each is computed from the
        # cache as it is when its turn comes, so the last write is also the latest.
        port_id = port_status_key[2]
        lock = self._port_status_locks[hash(port_id) % PORT_STATUS_LOCK_COUNT]
        with lock:
            self._update_port_status_from_cache(admin_context, port_status_key)

    def _update_port_status_from_cache(self, admin_context, port_status_key):
        hostname, device_id, port_id = port_status_key

        # Read the port once, up front.  Its device_id decides whether this status is
        # still the port's, its binding which hosts' reports count for it, and the same
        # read serves the live-migration check below.
        try:
            port = self.db.get_port(admin_context, port_id)
        except n_exc.PortNotFound:
            # The port has genuinely been deleted.  update_port_status() would ignore
            # us, so there is nothing useful to write.
            LOG.info("Port %s no longer exists; not reporting status", port_id)
            return
        except (db_exc.DBError, sa_exc.SQLAlchemyError) as e:
            # A transient DB failure must not swallow this update.  Our caller only
            # logs exceptions, and the status cache was already updated before this
            # was queued, so a later resync would see no change and never re-queue it.
            # Retry on the same terms as the write below.
            LOG.warning("Failed to read port %s due to %r.", port_id, e)
            _start_timer(
                PORT_UPDATE_RETRY_DELAY_SECS,
                self._retry_port_status_update,
                port_status_key,
            )
            return

        # A status under another device_id is for a VM the port has left (or not yet
        # reached), such as the old VM's status, deleted after the new VM's is set.
        if device_id != port.get("device_id"):
            LOG.info(
                "Ignoring status for port %s under device_id %s; it is now %s",
                port_id,
                device_id,
                port.get("device_id"),
            )
            return

        # Only now, after the port read, so that this and the owners' statuses come from
        # the same moment.
        calico_status = self._port_status_cache.get(port_status_key)
        neutron_status = self._neutron_status_for_port(port, hostname)
        if neutron_status is None:
            LOG.info(
                "Ignoring status report for port %s from host %s, which no longer"
                " owns it",
                port_id,
                hostname,
            )
            return

        LOG.info(
            "Updating port %s status to %s (reported by %s)",
            port_id,
            neutron_status,
            hostname,
        )

        try:
            # ``host`` stays the reporting host even when the status being written came
            # from a different owner.  Neutron only uses it to select a binding for DVR
            # ports, which these are not.
            self.db.update_port_status(
                admin_context, port_id, neutron_status, host=hostname
            )
        except db_exc.DBError as e:
            # Defensive: pre-Liberty, it was easy to cause deadlocks here if
            # any code path (in another loaded plugin, say) failed to take
            # the db-access lock.  Post-Liberty, we shouldn't see any
            # exceptions here because update_port_status() is wrapped with a
            # retry decorator in the neutron code.
            LOG.warning("Failed to update port status for %s due to %r.", port_id, e)
            # Queue up a retry after a delay.
            _start_timer(
                PORT_UPDATE_RETRY_DELAY_SECS,
                self._retry_port_status_update,
                port_status_key,
            )
        except sa_exc.SQLAlchemyError as e:
            # Defensive: pre-Liberty, it was easy to cause deadlocks here if
            # any code path (in another loaded plugin, say) failed to take
            # the db-access lock.  Post-Liberty, we shouldn't see any
            # exceptions here because update_port_status() is wrapped with a
            # retry decorator in the neutron code.
            LOG.warning("Failed to update port status for %s due to %r.", port_id, e)
            # Queue up a retry after a delay.
            _start_timer(
                PORT_UPDATE_RETRY_DELAY_SECS,
                self._retry_port_status_update,
                port_status_key,
            )
        else:
            LOG.debug("Updated port status for %s", port_id)

            # Keyed on the reporting host's own status rather than on the status we
            # just wrote: Nova is waiting to hear that the VIF is plugged on this host,
            # and a status redirected from another owner says nothing about that.
            if calico_status == datamodel_v1.ENDPOINT_STATUS_UP:
                migrating_to = port.get("binding:profile", {}).get("migrating_to")
                if migrating_to == hostname:
                    LOG.info(
                        "Live migration %s: destination port %s "
                        "active on %s, notifying Nova",
                        self.endpoint_syncer.live_migration_uid(port, migrating_to),
                        port_id,
                        hostname,
                    )
                    # notify_port_active_direct expects a db model (not a dict),
                    # matching the pattern used by OVN and ML2 RPC callers.
                    db_port = ml2_db.get_port(admin_context, port_id)
                    if db_port:
                        self.db.nova_notifier.notify_port_active_direct(db_port)

    @logging_exceptions(LOG)
    def _retry_port_status_update(self, port_status_key):
        TrackTask("RETRY_PORT_STATUS_UPDATE")
        LOG.info("Retrying update to port %s", port_status_key)
        # Queue up the update so that we'll go via the normal writer threads.
        # They will re-read the current state of the port from the cache.
        self._port_status_queue.put(
            ((PRIORITY_RETRY, monotonic_time()), port_status_key)
        )

    def _get_db(self):
        if not self.db:
            self.db = plugin_dir.get_plugin()
            LOG.info("db = %s" % self.db)

    def bind_port(self, context):
        """bind_port

        Checks that the DHCP agent is alive on the host and then defers
        to the superclass, which will check that felix is alive and then
        call back into our check_segment_for_agent() method, which does
        further checks.
        """
        # FIXME: Actually for now we don't check for a DHCP agent,
        # because we haven't yet worked out the future architecture
        # for this.  The key point is that we don't want to do this
        # via the Neutron database and RPC mechanisms, because that is
        # what causes the scaling problem that led us to switch to an
        # etcd-driven DHCP agent.
        return super(CalicoMechanismDriver, self).bind_port(context)

    def check_segment_for_agent(self, segment, agent):
        LOG.debug("Checking segment %s with agent %s" % (segment, agent))
        if segment[api.NETWORK_TYPE] in ["local", "flat"]:
            return True
        else:
            LOG.warning(
                "Calico does not support network type %s, on network %s",
                segment[api.NETWORK_TYPE],
                segment[api.ID],
            )
            return False

    def get_vif_details(self, context, agent, segment):
        # Nova reads ``vif_details['mac_address']`` at ``plug_tap`` time and sets that
        # on the host-side tap interface.  Derive the value from the port's own MAC so
        # it matches what older libvirt used to set implicitly; see
        # ``_tap_mac_for_port_mac`` for the background.  Fall back to the base-class
        # value (which is ``DEFAULT_TAP_MAC``) if we can't parse a port MAC.
        details = dict(
            super(CalicoMechanismDriver, self).get_vif_details(context, agent, segment)
        )
        port_mac = context.current.get("mac_address") if context.current else None
        derived = _tap_mac_for_port_mac(port_mac)
        if derived is not None:
            details["mac_address"] = derived
        return details

    def get_allowed_network_types(self, agent=None):
        return ("local", "flat")

    def get_mappings(self, agent):
        # We override this primarily to satisfy the ABC checker: this method
        # never actually gets called because we also override
        # check_segment_for_agent.
        assert False

    def create_network_postcommit(self, context):
        LOG.info("CREATE_NETWORK_POSTCOMMIT: %s" % context)
        # Nothing else needed here.  There cannot yet be any ports on a network that has
        # only just been created.

    def update_network_postcommit(self, context):
        TrackTask("UPDATE_NETWORK_POSTCOMMIT")
        LOG.info("UPDATE_NETWORK_POSTCOMMIT: %s" % context)

        # Determine if qos_policy_id is changing.  If not, no-op.
        old_qos_policy_id = context.original.get("qos_policy_id", None)
        new_qos_policy_id = context.current.get("qos_policy_id", None)
        if old_qos_policy_id == new_qos_policy_id:
            return

        network_id = context.current["id"]
        LOG.info(
            "qos_policy_id for network %r changing from %r to %r",
            network_id,
            old_qos_policy_id,
            new_qos_policy_id,
        )

        # Update the existing ports for this network and which don't have their own
        # qos_policy_id.  We do NOT wrap this in a writer/reader context: each upstream
        # call (``get_ports``, ``get_security_group_rules`` via the endpoint syncer,
        # etc.) is already decorated with ``@db_api.retry_if_session_inactive`` and
        # manages its own transaction plus retry.  Holding an outer writer here disables
        # that retry -- documented as an anti-pattern in Neutron's contributor devref:
        # "the retry context would be always called from inside an active transaction
        # making it useless."
        plugin_context = context._plugin_context
        ports = self.db.get_ports(
            plugin_context,
            filters={
                "network_id": [network_id],
            },
        )
        self.update_existing_ports(
            [p for p in ports if not p["qos_policy_id"]],
            plugin_context,
            "network changing qos_policy_id",
        )

    def update_existing_ports(self, ports, plugin_context, reason):
        # For each port, recompute and emit the WorkloadEndpoint for that port.
        LOG.info("Update %d port(s) for %s", len(ports), reason)
        for p in ports:
            if _port_is_endpoint_port(p):
                self.endpoint_syncer.sync_wep(
                    p, p.get("binding:host_id"), plugin_context
                )

    def handle_qos_policy_update(self, context, policy_id):
        TrackTask("HANDLE_QOS_POLICY_UPDATE")
        LOG.info("HANDLE_QOS_POLICY_UPDATE: %s %s", context, policy_id)

        # No outer writer/reader context here -- see the comment in
        # update_network_postcommit above for rationale.
        #
        # We use the OVO ``QosPolicy`` only to discover which networks and ports are
        # bound to this policy (``get_bound_networks`` / ``get_bound_ports``).  For the
        # port data itself we go through ``self.db.get_ports``, which returns API-flat
        # dicts with ``binding:host_id`` as a top-level key.  ``Port.get_objects(...)
        # .to_dict()`` would return the OVO native shape (``bindings: [ {host: ...}]``)
        # which the downstream sync code -- and the rest of the driver -- does not
        # understand.
        policy = policy_object.QosPolicy.get_policy_obj(context, policy_id)

        # Ports whose network uses this QoS policy and that don't have a port-specific
        # QoS policy.
        networks_ids = policy.get_bound_networks()
        ports = []
        if networks_ids:
            network_ports = self.db.get_ports(
                context, filters={"network_id": networks_ids}
            )
            ports = [p for p in network_ports if not p["qos_policy_id"]]

        # Ports that directly use this QoS policy.
        port_ids = policy.get_bound_ports()
        if port_ids:
            ports.extend(self.db.get_ports(context, filters={"id": port_ids}))

        self.update_existing_ports(ports, context, "network QoS policy rules changing")

    def delete_network_postcommit(self, context):
        LOG.info("DELETE_NETWORK_POSTCOMMIT: %s" % context)
        # Nothing else needed here.  If there were ports on this network, we would have
        # got separate callbacks for those ports being deleted.

    def create_subnet_postcommit(self, context):
        TrackTask("CREATE_SUBNET_POSTCOMMIT")
        LOG.info("CREATE_SUBNET_POSTCOMMIT: %s" % context)
        self.subnet_syncer.sync_subnet(context.current, context._plugin_context)

    def update_subnet_postcommit(self, context):
        TrackTask("UPDATE_SUBNET_POSTCOMMIT")
        LOG.info("UPDATE_SUBNET_POSTCOMMIT: %s" % context)
        self.subnet_syncer.sync_subnet(context.current, context._plugin_context)

    def delete_subnet_postcommit(self, context):
        TrackTask("DELETE_SUBNET_POSTCOMMIT")
        LOG.info("DELETE_SUBNET_POSTCOMMIT: %s" % context)
        self.subnet_syncer.sync_subnet(context.current, context._plugin_context)

    # Idealised method forms.
    def create_port_postcommit(self, context):
        """create_port_postcommit

        Called after Neutron has committed a port creation event to the database.

        Process this event by writing the corresponding WorkloadEndpoint (and any side
        data such as security-group policies) to etcd.  We deliberately do not wrap this
        in a writer/reader context: the inner calls into ``self.db.get_*`` are already
        ``@db_api.retry_if_session_inactive``-decorated and manage their own
        transactions plus retry behaviour.  Holding an outer writer here disables that
        retry -- see ``update_network_postcommit`` for the devref reference and PR
        #12898 for the regression history this avoids.
        """
        TrackTask("CREATE_PORT_POSTCOMMIT")
        LOG.info("CREATE_PORT_POSTCOMMIT: %s", context)
        port = context._port

        # Ignore if this is not an endpoint port.
        if not _port_is_endpoint_port(port):
            return

        # ML2 binds the port straight after this, in the same API call, and the bind's
        # ``update_port_postcommit`` writes the WEP.  Writing it here as well would
        # double the per-port cost of mass boots.
        if port["binding:vif_type"] == "unbound":
            LOG.info("Creating unbound port: no work required.")
            return

        plugin_context = context._plugin_context
        self.endpoint_syncer.sync_wep(port, port["binding:host_id"], plugin_context)

    def update_port_postcommit(self, context):
        """update_port_postcommit

        Called after Neutron has committed a port update event to the database.
        """
        TrackTask("UPDATE_PORT_POSTCOMMIT")
        LOG.info("UPDATE_PORT_POSTCOMMIT: %s", context)
        port = context._port
        original = context.original

        # Nova's detach of a pre-existing port clears ``device_owner`` in the same
        # update that clears ``binding:host_id``, so the old host still needs
        # reconciling when only the original was an endpoint port.
        if not (_port_is_endpoint_port(port) or _port_is_endpoint_port(original)):
            return

        # If this port update is purely for a status change, don't do anything:
        # we don't care about port statuses.
        if port_status_change(port, original):
            LOG.info(
                " port status changed from %s to %s, no action.",
                original.get("status"),
                port.get("status"),
            )
            return

        LOG.debug("Old = %r", original)
        LOG.debug("New = %r", port)

        # Sync every (port, host) WEP slot that could plausibly have changed: the old
        # binding host, the new binding host, and any current/previous live-migration
        # destination.  ``sync_wep`` is the single source of truth -- it re-reads the
        # port from the Neutron DB, decides present-or-absent for the slot, and
        # CAS-writes accordingly.  Same for ``sync_lm``.  This handles uniformly all the
        # cases the previous if/elif tree enumerated individually: create on bind,
        # delete on unbind, cold-migration cleanup, live-migration start, live-migration
        # end (success or failure), and the rare migration-target-switch case.
        #
        # We deliberately do NOT take a writer/reader context here: each
        # ``self.db.get_port`` inside the sync methods is
        # ``@db_api.retry_if_session_inactive``-decorated and manages its own
        # transaction.  See ``create_port_postcommit`` for rationale and PR #12898 for
        # the regression history.
        plugin_context = context._plugin_context
        old_host = original.get("binding:host_id")
        new_host = port.get("binding:host_id")
        old_migrating_to = original.get("binding:profile", {}).get("migrating_to")
        new_migrating_to = port.get("binding:profile", {}).get("migrating_to")

        # A slot is identified by its host and ``device_id``, so the original port names
        # the slots at the old hosts and the updated port those at the new ones.  When
        # ``device_id`` hasn't changed, an old and a new slot on the same host are the
        # same slot, and are synced once.
        def _ordered_slots(old_hosts, new_hosts):
            # Per slot: break first across hosts (a cold migration's WEPs share IPs on
            # different nodes), make first on the same host (one interface, which must
            # not be left without a WEP).
            old = [(original, h) for h in old_hosts]
            new = [(port, h) for h in new_hosts]
            slots = (
                [s for s in old if s[1] not in new_hosts]
                + new
                + [s for s in old if s[1] in new_hosts]
            )
            unique = {}
            for slot_port, host in slots:
                unique.setdefault((slot_port.get("device_id"), host), (slot_port, host))
            return list(unique.values())

        # The LiveMigration's UID correlates these logs with Felix's on the source and
        # target nodes.  A LiveMigration is identified by its device_id and migration
        # target, and exists when ``sync_lm`` would write it.
        def _lm(slot_port, dest_host):
            device_id = slot_port.get("device_id")
            if self.endpoint_syncer._lm_desired_present(
                slot_port, dest_host, device_id
            ):
                return (device_id, dest_host)
            return None

        old_lm = _lm(original, old_migrating_to)
        new_lm = _lm(port, new_migrating_to)

        # A migration completes when its LiveMigration goes away, and has succeeded if
        # the port is then bound to the migration target.  The binding host can move
        # there before ``migrating_to`` is cleared, so the source host is not always
        # known here.  The completion is logged before the syncs, because ``sync_lm``
        # deletes the LiveMigration whose UID the log needs, and because a sync that
        # raises would otherwise lose it for good.
        if old_lm is not None and new_lm != old_lm:
            if new_host == old_migrating_to:
                if old_host and old_host != new_host:
                    lm_completion_log = (
                        "succeeded, port %s migrated from %s to %s",
                        old_host,
                        new_host,
                    )
                else:
                    lm_completion_log = ("succeeded, port %s now on %s", new_host)
            elif not new_host:
                lm_completion_log = ("failed, port %s unbound",)
            elif new_host == old_host:
                lm_completion_log = ("failed, port %s remains on %s", new_host)
            else:
                lm_completion_log = ("failed, port %s now on %s", new_host)
            fmt, *args = lm_completion_log
            LOG.info(
                "Live migration %s: " + fmt,
                self.endpoint_syncer.live_migration_uid(original, old_migrating_to),
                port["id"],
                *args,
            )

        # LMs first, so that on a fresh migration Felix sees the LiveMigration before
        # the destination WEP.
        for slot_port, dest_host in _ordered_slots(
            [old_migrating_to], [new_migrating_to]
        ):
            self.endpoint_syncer.sync_lm(slot_port, dest_host, plugin_context)

        for slot_port, host in _ordered_slots(
            [old_host, old_migrating_to], [new_migrating_to, new_host]
        ):
            self.endpoint_syncer.sync_wep(slot_port, host, plugin_context)

        # A new LiveMigration's UID exists only once ``sync_lm`` has written it.
        if new_lm is not None and new_lm != old_lm:
            LOG.info(
                "Live migration %s: pre-migrate port %s from %s to %s",
                self.endpoint_syncer.live_migration_uid(port, new_migrating_to),
                port["id"],
                new_host,
                new_migrating_to,
            )

    def update_floatingip(self, plugin_context):
        """update_floatingip

        Called after a Neutron floating IP has been associated or
        disassociated from a port.
        """
        TrackTask("UPDATE_FLOATINGIP")
        LOG.info("UPDATE_FLOATINGIP: %s", plugin_context)

        # No outer writer/reader context here -- see create_port_postcommit for
        # rationale.
        port = self.db.get_port(plugin_context, plugin_context.fip_update_port_id)

        # Sync the WEP slot for this port at its current binding host.  ``sync_wep``
        # will CAS-write or CAS-delete based on a re-read of the port from Neutron.
        self.endpoint_syncer.sync_wep(port, port.get("binding:host_id"), plugin_context)

    def delete_port_postcommit(self, context):
        """delete_port_postcommit

        Called after Neutron has committed a port deletion event to the
        database.

        ``sync_wep`` and ``sync_lm`` re-read the port from the Neutron DB and find it
        missing -- ``PortNotFound`` -- so they CAS-delete each slot at the observed
        mod_revision (or no-op if the slot was never created).  We just enumerate the
        slots that could plausibly have existed for this port.
        """
        TrackTask("DELETE_PORT_POSTCOMMIT")
        LOG.info("DELETE_PORT_POSTCOMMIT: %s", context)
        port = context._port

        # Immediately halt processing if this is not an endpoint port.
        if not _port_is_endpoint_port(port):
            return

        plugin_context = context._plugin_context
        migrating_to = port.get("binding:profile", {}).get("migrating_to")

        # Deleting the port completes any migration in progress, so log that before
        # ``sync_lm`` deletes the LiveMigration whose UID the log needs.
        if self.endpoint_syncer._lm_desired_present(
            port, migrating_to, port.get("device_id")
        ):
            LOG.info(
                "Live migration %s: port %s deleted during migration, cleaning up",
                self.endpoint_syncer.live_migration_uid(port, migrating_to),
                port["id"],
            )

        # If a live migration was in progress, sync the LiveMigration and dest WEP at
        # the migration target (both will be CAS-deleted, since the port no longer
        # exists in the DB).
        self.endpoint_syncer.sync_lm(port, migrating_to, plugin_context)
        self.endpoint_syncer.sync_wep(port, migrating_to, plugin_context)

        if migrating_to != port.get("binding:host_id"):
            self.endpoint_syncer.sync_wep(
                port, port.get("binding:host_id"), plugin_context
            )

    def security_groups_updated(self, context):
        """Called whenever security group rules, membership or existence change."""
        TrackTask("SECURITY_GROUPS_UPDATED")
        LOG.info("SECURITY_GROUPS_UPDATED: %s", context)

        # No outer writer/reader context here -- see create_port_postcommit for
        # rationale.  ``sync_sgs_to_etcd`` calls ``self.db.get_security_group_rules``,
        # which is ``@retry_if_session_inactive``-decorated and triggers upstream
        # ``_ensure_default_security_group``'s race recovery when called without an
        # outer writer.
        self.policy_syncer.sync_sgs_to_etcd(context.sgids, context.plugin_context)

    @logging_exceptions(LOG)
    def _do_startup_resync(self):
        """Run one-shot resync.

        Called from ``post_fork_initialize`` inside the dedicated
        ``CalicoStartupResyncWorker`` process when ``[calico] startup_resync`` is
        ``always`` (the default).  Also called from the test framework to simulate the
        worker's behaviour.

        Failures are logged loudly but not retried.  Operators can drive a retry by
        running ``calico-resync`` (with no scope flags, which means resync everything)
        or by restarting neutron-server.
        """
        TrackTask("RESYNC")
        LOG.info("One-shot resync starting")

        # (Re)init the DB.  The resync worker is its own OS process and doesn't share
        # connection state with the API/RPC forks.  Scope.run() builds its own
        # subnet/policy/endpoint syncers from the DB; we don't need to set the
        # driver's syncer attributes here because nothing else in this worker
        # process uses them.
        self.db = None
        self._get_db()

        result = resync.Scope(
            self.db,
            inject_per_item_delay_ms=(
                cfg.CONF.calico.startup_resync_inject_per_item_delay_ms
            ),
        ).run()
        if result.ok:
            LOG.info("One-shot resync done: %s", result.to_dict())
        else:
            LOG.error(
                "One-shot resync FAILED: %s.  "
                "Run `calico-resync` (with no scope flags) to retry, or "
                "restart neutron-server.",
                result.to_dict(),
            )

    def do_periodic_compaction(self):
        """Periodic etcd compaction logic.

        On a fixed interval, requests etcd compaction to prevent unbounded disk usage
        growth.  Only the master node performs compaction.
        """
        TrackTask("COMPACTION")
        try:
            LOG.info("Periodic compaction thread started")
            while not self._stop_worker:
                # Only do the compaction if we are the master node.
                if self.is_master():
                    LOG.info("I am master: doing periodic compaction")

                    try:
                        # Possibly request an etcd compaction.
                        check_request_etcd_compaction()
                    except Exception:
                        LOG.exception("Error in periodic compaction thread")

                    # Reschedule ourselves.
                    time.sleep(60 * cfg.CONF.calico.etcd_compaction_period_mins)
                else:
                    # Shorter sleep interval before we check if we've become the master.
                    # Avoids waiting a whole etcd_compaction_period_mins if we just miss
                    # the master update.
                    LOG.debug("I am not master")
                    time.sleep(MASTER_CHECK_INTERVAL_SECS)
        except Exception:
            # TODO(nj) Should we tear down the process.
            LOG.exception("Periodic compaction thread died!")
            if self.elector:
                # Stop the elector so that we give up the mastership.
                self.elector.stop()
            raise
        else:
            LOG.warning("Periodic compaction thread exiting.")


def port_status_change(port, original):
    """port_status_change

    Checks whether a port update is being called for a port status change
    event.

    Port activation events are triggered by our own action: if the only change
    in the port dictionary is activation state, we don't want to do any
    processing.
    """
    # Be defensive here: if Neutron is going to use these port dicts later we
    # don't want to have taken away data they want. Take copies.
    port = port.copy()
    original = original.copy()

    for ignore_field in ["status", "updated_at", "revision_number"]:
        port.pop(ignore_field, None)
        original.pop(ignore_field, None)

    if port == original:
        return True
    else:
        return False


def felix_agent_state(hostname, start_flag=False):
    """felix_agent_state

    :param bool start_flag: True if this is a new felix, that is starting up.
           False if this is a refresh of an existing felix.
    :returns dict: agent status dict appropriate for inserting into Neutron DB.
    """
    state = {
        "agent_type": AGENT_TYPE_FELIX,
        "binary": AGENT_ID_FELIX,
        "host": hostname,
        "topic": constants.L2_AGENT_TOPIC,
    }
    if start_flag:
        # Felix has told us that it has only just started, report that to
        # neutron, which will use it to reset its view of the uptime.
        state["start_flag"] = True
    return state


COMPACTION_PREFIX = "/calico/compaction/v1/"
COMPACTION_TRIGGER_KEY = COMPACTION_PREFIX + "trigger"
COMPACTION_LAST_KEY = COMPACTION_PREFIX + "last"


def check_request_etcd_compaction():
    """Possibly request an etcd compaction.

    Without any compaction, etcd's disk usage will grow without bound because
    of it retaining previous revisions for all known keys.  Compaction, at a
    particular revision, tells etcd to forget the detailed information for all
    revisions before that, and so keeps etcd memory usage in check.

    By default, therefore, networking-calico requests an etcd compaction every
    60 minutes.  This period is controlled by the etcd_compaction_period_mins
    config setting, and requesting compaction can be disabled by setting that
    to 0.

    Each time we consider a compaction, we ensure that we retain history for
    the previous etcd_compaction_period_mins interval, and also for at least
    the last etcd_compaction_min_revisions revisions.

    We piggyback on the master election infrastructure so that only one thread
    of the Neutron server requests compaction, each time that it becomes due.
    """
    try:
        # Try to read the compaction trigger key.
        try:
            _, _, lease = etcdv3.get(COMPACTION_TRIGGER_KEY, with_lease=True)

            # No exception, so the key still exists.  Check that it still has a
            # lease and TTL as expected.  (For example, the lease could be
            # missing or have an unreasonably large TTL, if the etcd cluster
            # has been restarted after restoring from an incomplete or corrupt
            # backup.)
            if lease is None:
                # Start from scratch as though neither of the compaction keys
                # is present.
                LOG.warning("Compaction key has lost its lease; rewriting")
                write_compaction_keys(0)
                return

            # We're now going to sanity check the lease, but that involves
            # further requests to the etcd server, and it's possible for those
            # to fail if the lease is expiring _right now_.  We will catch that
            # and handle it the same as if the key was not there.
            try:
                ttl = lease.ttl()
                if ttl > cfg.CONF.calico.etcd_compaction_period_mins * 60:
                    # Start from scratch as though neither of the compaction
                    # keys is present.
                    LOG.warning("Unreasonably large lease TTL (%r)", ttl)
                    write_compaction_keys(0)
                    return

                # Lease is there and TTL is reasonable: just wait for more time
                # to pass then.
                LOG.info("Compaction trigger TTL is %r", ttl)
                return
            except (etcdv3.Etcd3Exception, KeyError) as e:
                # Etcd3Exception "Not Found" is expected if the lease has just
                # expired and been removed.  We can also get KeyError 'TTL'
                # because of JSON missing the 'TTL' field; for example here's
                # what we see if we create a lease with TTL 5s and then query
                # it every 0.5s:
                #
                # {..., 'grantedTTL': '5', 'ID': '75...', 'TTL': '4'}
                # {..., 'grantedTTL': '5', 'ID': '75...', 'TTL': '4'}
                # {..., 'grantedTTL': '5', 'ID': '75...', 'TTL': '3'}
                # {..., 'grantedTTL': '5', 'ID': '75...', 'TTL': '3'}
                # {..., 'grantedTTL': '5', 'ID': '75...', 'TTL': '2'}
                # {..., 'grantedTTL': '5', 'ID': '75...', 'TTL': '2'}
                # {..., 'grantedTTL': '5', 'ID': '75...', 'TTL': '1'}
                # {..., 'grantedTTL': '5', 'ID': '75...', 'TTL': '1'}
                # {..., 'ID': '75...', 'grantedTTL': '5'}
                # {..., 'ID': '75...', 'grantedTTL': '5'}
                # {..., 'ID': '75...', 'grantedTTL': '5'}
                # {..., 'ID': '75...', 'TTL': '-1'}
                # {..., 'ID': '75...', 'TTL': '-1'}
                # {..., 'ID': '75...', 'TTL': '-1'}
                #
                # Strange but true!
                LOG.info("Lease expired as we were checking it: %r", e)

                # Now fall through to the code below to consider requesting a
                # compaction.

        except etcdv3.KeyNotFound:
            # The key has timed out, so etcd_compaction_period_mins has passed
            # since the last time we considered compaction.  (Or else the key
            # has never existed yet.)
            pass

        # Find out when the last compaction happened, and what the current
        # revision was etcd_compaction_period_mins ago.
        try:
            last_compaction_rev, last_check_rev = etcdv3.get(COMPACTION_LAST_KEY)
            last_compaction_rev = int(last_compaction_rev)
            last_check_rev = int(last_check_rev)
            LOG.info(
                "Last compaction %r, last check %r", last_compaction_rev, last_check_rev
            )
        except etcdv3.KeyNotFound:
            # This is the first time we've checked for compaction.  No
            # possibility of compacting this time, because we always want to
            # keep history for at least one etcd_compaction_period_mins
            # interval, and we can't yet tell what that means.  Write the keys
            # so that we will be able to tell this next time round.
            LOG.info("First check")
            write_compaction_keys(0)
            return

        # Get the current revision.
        _, current_revision = etcdv3.get_status()
        current_revision = int(current_revision)
        LOG.info("Current etcd revision is %r", current_revision)

        # Defensive sanity check that the read last_compaction_rev is less than
        # the current revision.  Conceivably a user could restore from backup
        # and throw off the revisions.  In that case, rewrite the keys with
        # last_compaction 0 and returning without compacting.  (Note: it isn't
        # possible for last_check_rev to be similarly bogus, because it is
        # current etcd cluster metadata from the same source as
        # current_revision.)
        if last_compaction_rev > current_revision:
            LOG.info(
                "Bogus last compaction revision (%r > %r)",
                last_compaction_rev,
                current_revision,
            )
            write_compaction_keys(0)
            return

        # We must keep at least etcd_compaction_min_revisions of history.  If
        # there aren't that many yet, we can't compact.
        if current_revision <= cfg.CONF.calico.etcd_compaction_min_revisions:
            LOG.info(
                "Not enough revisions to compact yet (%r <= %r)",
                current_revision,
                cfg.CONF.calico.etcd_compaction_min_revisions,
            )
            # Note: there could still be a non-zero last_compaction_rev here,
            # if the Neutron server has been restarted with an increased value
            # of etcd_compaction_min_revisions.
            write_compaction_keys(last_compaction_rev)
            return

        # Calculate the amount of history to keep.  This must be at least
        # etcd_compaction_min_revisions.
        keep_revisions = cfg.CONF.calico.etcd_compaction_min_revisions
        # But must also be at least the history of the whole previous
        # etcd_compaction_period_mins interval.
        if keep_revisions < (current_revision - last_check_rev):
            keep_revisions = current_revision - last_check_rev

        # So that would mean compacting at:
        compact_revision = current_revision - keep_revisions

        if compact_revision <= last_compaction_rev:
            # We've already compacted at or after that revision.  Wait for more
            # time to pass, or history to accumulate.
            LOG.info(
                "No compactable history yet (%r <= %r)",
                compact_revision,
                last_compaction_rev,
            )
            write_compaction_keys(last_compaction_rev)
            return

        # Request compaction at that revision.
        LOG.info("Request compaction at %r", compact_revision)
        try:
            etcdv3.request_compaction(compact_revision)
        except etcdv3.Etcd3Exception as e3e:
            # An exception here most likely means that the revision we're
            # asking to compact at has already been compacted - which means
            # that there is some other service in the deployment which is also
            # taking some responsibility for etcd compaction.  (For example, it
            # could be libcalico-go.)
            #
            # In that case, and given that it isn't straightforward for us to
            # discover exactly what the current compacted revision is, just
            # imagine that it's the same as the current revision.  That means
            # that this code won't consider compacting again until another
            # etcd_compaction_min_revisions revisions and
            # etcd_compaction_period_mins minutes have passed.
            #
            # (On the other hand, if the exception is for some other reason
            # such as connectivity to the etcd cluster, the following write
            # will hit that too, and that will be handled below.)
            LOG.info("Someone else has requested etcd compaction:\n%s", e3e.detail_text)
            write_compaction_keys(current_revision)
            return

        # Record the new compaction revision.
        write_compaction_keys(compact_revision)
    except Exception:
        # Something wrong with etcd connectivity; clearly then we can't do any
        # compaction.  Just log, and we'll try again on the next resync.
        LOG.exception("Failed to check/request compaction")


def write_compaction_keys(compaction_revision):
    # Write the last key to record the last compaction and check revisions (the
    # latter implicitly, as mod_revision).
    if not etcdv3.put(COMPACTION_LAST_KEY, str(compaction_revision)):
        # Writing should always succeed; but in case it doesn't we will retry
        # as part of the next resync, so just a warning is sufficient here.
        LOG.warning("Failed to write %s", COMPACTION_LAST_KEY)

    # Write the trigger key, with TTL such that it will disappear again after
    # etcd_compaction_period_mins.
    lease = etcdv3.get_lease(cfg.CONF.calico.etcd_compaction_period_mins * 60)
    if not etcdv3.put(COMPACTION_TRIGGER_KEY, str(os.getpid()), lease=lease):
        # Writing should always succeed; but in case it doesn't we will retry
        # as part of the next resync, so just a warning is sufficient here.
        LOG.warning("Failed to write %s", COMPACTION_TRIGGER_KEY)
