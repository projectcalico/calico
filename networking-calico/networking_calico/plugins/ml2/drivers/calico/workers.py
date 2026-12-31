# -*- coding: utf-8 -*-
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
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or
# implied.  See the License for the specific language governing
# permissions and limitations under the License.

"""Neutron BaseWorker subclasses that the Calico mech driver returns from
``get_workers()``.

Each subclass corresponds to one OS process, with one specific job.  How that process
is started depends on the Neutron release:

* Before 2026.1 (Gazpacho), neutron-server runs under eventlet and forks a process for
  each worker whose ``worker_process_count`` is 1 or more.

* From 2026.1, Neutron runs without eventlet, and neither neutron-server nor its
  replacements (the neutron-api WSGI application, neutron-rpc-server) start plugin
  workers whose ``worker_process_count`` is 1 or more.  Only neutron-periodic-workers
  starts plugin workers, and only those whose ``worker_process_count`` is 0.  Despite
  the "thread" wording in neutron-lib, oslo.service's threading backend still gives each
  such worker its own child process, and restarts that process if it exits.

So our workers ask for one process if eventlet has monkey-patched this process, and
otherwise for 0 (see ``worker_process_count``).  Either way, each worker's ``start()``
runs in its own process and asks the mech driver to start that worker's activity.
"""

import threading

from neutron.common import config
from neutron_lib import worker
from oslo_log import log


LOG = log.getLogger(__name__)


def worker_process_count():
    """The ``worker_process_count`` to give our workers.

    1 when eventlet has monkey-patched this process -- which is what neutron-server
    does, before Neutron 2026.1 -- and otherwise 0.  See the module docstring.
    """
    try:
        import eventlet.patcher
    except ImportError:
        return 0
    return 1 if eventlet.patcher.is_monkey_patched("thread") else 0


class CalicoWorker(worker.BaseWorker):
    """Base class for the Calico workers.

    Holds a reference to the mech driver, and calls the driver's ``start_worker()`` from
    ``start()``.  We can't rely on Neutron's ``PROCESS AFTER_INIT`` notification for
    that, because ``BaseWorker.start()`` only publishes it when ``worker_process_count``
    is 1 or more.
    """

    # The name for the process title.  Set by each subclass.
    name = None

    def __init__(self, driver=None, **kwargs):
        kwargs.setdefault("worker_process_count", worker_process_count())
        super(CalicoWorker, self).__init__(**kwargs)
        self._driver = driver

    def start(self, name=None, desc=None):
        super(CalicoWorker, self).start(name or self.name, desc)
        LOG.info(
            "Starting %s (worker_process_count %d)",
            type(self).__name__,
            self.worker_process_count,
        )
        if self._driver is not None:
            self._driver.start_worker(self)

    def stop(self):
        super(CalicoWorker, self).stop()

    def wait(self):
        super(CalicoWorker, self).wait()

    def reset(self):
        config.reset_service()


class CalicoStartupResyncWorker(CalicoWorker):
    """Worker that runs the one-shot Neutron-DB-to-etcd resync.

    Started when ``[calico] startup_resync`` is ``always`` (the default).  Its
    ``start()`` asks the mech driver to run, in a background thread, the same
    ``Scope().run()`` entry point that the ``calico-resync`` CLI uses.  The worker
    process then idles until shutdown.

    Failures are logged loudly but not retried; an operator can drive a retry by running
    ``calico-resync`` with no scope flags (which means resync everything) or by
    restarting Neutron.

    The "do the work, then idle in wait()" pattern is intentional.  Neutron's worker
    supervisor expects long-running services and may respawn a worker that exits
    cleanly; blocking on a stop event in ``wait()`` keeps the process alive without
    doing anything until shutdown.

    ``threading.Event`` is cooperative when eventlet has monkey-patched the process, and
    a real thread primitive otherwise.  Either way, ``wait()`` blocks until ``set()`` is
    called.
    """

    name = "calico-startup-resync"

    def __init__(self, *args, **kwargs):
        super(CalicoStartupResyncWorker, self).__init__(*args, **kwargs)
        # Create the stop event here, not in start(), because oslo_service can call
        # wait() / stop() on the worker independently of start() - e.g. during
        # fork-and-supervise teardown if start() hasn't run in this process yet.  Having
        # _stop_event exist from __init__ makes wait() and stop() safe to call in any
        # order.
        self._stop_event = threading.Event()

    def wait(self):
        # Block until stop() is called.  This keeps the process alive so the Neutron
        # supervisor doesn't respawn us.
        self._stop_event.wait()

    def stop(self):
        # threading.Event.set() is idempotent.
        self._stop_event.set()


class CalicoManagerWorker(CalicoWorker):
    """Worker for election and compaction.

    ``stop()`` asks the elector to step down cleanly.  Without that, the election key
    would linger in etcd until its lease expired -- adding ttl seconds of delay before
    any node could win the next election.
    """

    name = "calico-manager"

    def stop(self):
        """Stop service.

        Step down from mastership before chaining to the base ``stop()``.  The elector's
        stop() waits for its thread to exit, which is what runs the ``finally:
        _attempt_step_down()`` that deletes the election key in etcd.  Guarded against
        the case where stop() fires before ``start_worker`` has populated
        ``driver.elector``.
        """
        elector = getattr(self._driver, "elector", None) if self._driver else None
        if elector is not None:
            try:
                elector.stop()
            except Exception:
                # Best-effort -- we are already on the shutdown path, and
                # the key will expire with its lease either way.
                LOG.exception("Error stopping elector during worker shutdown")
        super(CalicoManagerWorker, self).stop()


class CalicoAgentStatusWatcherWorker(CalicoWorker):
    """Worker for watching and updating calico-felix agent health."""

    name = "calico-agent-status-watcher"


class CalicoEndpointStatusWatcherWorker(CalicoWorker):
    """Worker for watching and updating endpoint status."""

    name = "calico-endpoint-status-watcher"
