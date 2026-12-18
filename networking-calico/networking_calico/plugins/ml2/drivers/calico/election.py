# -*- coding: utf-8 -*-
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

"""
Calico election code.
"""
import os
import random
import re
import threading

from etcd3gw.exceptions import Etcd3Exception

from oslo_log import log

from networking_calico import etcdv3


LOG = log.getLogger(__name__)

ETCD_DELETE_ACTIONS = set(["delete", "expire", "compareAndDelete"])

# How long Elector.stop() waits for the election thread to exit.
STOP_TIMEOUT_SECS = 10


def parse_master_id(master_id):
    """Parse the election key's value, as written by Elector._become_master.

    Returns (server_id, pid), or None if the value doesn't look like what
    _become_master writes.
    """
    match = re.match(r"^(?P<host>[^:]+):(?P<pid>\d+)$", master_id)
    if not match:
        return None

    return match.group("host"), int(match.group("pid"))


class RestartElection(Exception):
    """Exception indicating that we should start our leader election over."""

    pass


class Elector(object):
    def __init__(self, server_id, election_key, interval=30, ttl=60):
        """Class that manages elections.

        While we're the master, the election key holds "<server_id>:<pid>", where pid
        is this process's.  Other processes use MasterChecker to read that.

        :param server_id: Server ID. Must be unique to this server, and should
                          take a value that is meaningful in logs (e.g.
                          hostname)
        :param election_key: The etcd key used for the election - e.g.
                             "/calico/v2/no-region/election"
        :param interval: Interval (seconds) between checks on etcd. Must be > 0
        :param ttl: Time to live (seconds) for etcd values. Must be > interval.
        """
        self._server_id = server_id
        self._key = election_key
        self._interval = int(interval)
        self._ttl = int(ttl)
        self._stopped = False

        if self._interval <= 0:
            raise ValueError("Interval %r is <= 0" % interval)

        if self._ttl <= self._interval:
            raise ValueError("TTL %r is <= interval %r" % (ttl, interval))

        # Set by stop().  The election thread waits on this, rather than sleeping, so
        # that stop() can wake it.
        self._stop_event = threading.Event()
        self._thread = None

        # Where we are in the election, which _step() advances.  While we're the
        # master, _lease is the lease that holds our claim to the election key.  While
        # another server is the master, _master_revision is the election key's
        # revision when we last saw it.  Otherwise, for example at the start or after
        # an error, both are None.
        self._lease = None
        self._master_revision = None

    def start(self):
        # This is a stdlib thread, which is a green thread when eventlet has
        # monkey-patched the process (Neutron before 2026.1), and a real OS thread
        # otherwise.  It's a daemon thread so that it can't hold up process exit if
        # stop() isn't called, or times out.
        self._thread = threading.Thread(
            target=self._run, name="calico-elector", daemon=True
        )
        self._thread.start()
        return self._thread

    def _run(self):
        """Main election thread run routine."""
        try:
            while not self._stopped:
                wait = self._step()
                if wait:
                    self._stop_event.wait(wait)
            LOG.info("Elector told to stop.")
        except BaseException as e:
            if self._stopped:
                # We were told to stop while blocked in an etcd call, and that call
                # has since failed; there's nothing wrong.
                LOG.info("Elector told to stop (%r).", e)
                return
            # Election thread failed.
            LOG.exception("Election thread exiting: %r", e)
            # This is an unhandled situation, so we don't know what the situation is
            # - but it is certain that the Calico driver does not function correctly
            # once this leader election thread has died.  Hence our best option is to
            # exit this process, so that its supervisor restarts it.  This must be
            # os._exit() and not sys.exit(), because sys.exit() in a real thread
            # only ends that thread.  os._exit() skips our finally clause, so step
            # down first.
            self._attempt_step_down()
            os._exit(1)
        finally:
            self._attempt_step_down()

    def _step(self):
        """Take the next step in the election.

        Returns how long, in seconds, to wait before the next step.  The election
        thread calls this in a loop, and unit tests call it directly, one step at a
        time.
        """
        try:
            if self._lease is not None:
                self._refresh_master_role()
                return self._interval
            if self._master_revision is not None:
                self._wait_for_master_change()
            else:
                self._read_current_master()
            return 0
        except RestartElection:
            # Something failed, and wants us to go back to the beginning.
            if self._lease is not None:
                LOG.info("No longer the master")
            self._lease = None
            self._master_revision = None
            # In case we're repeatedly failing, wait a little before we retry.
            retry_time = 1 + random.random()
            LOG.info("Retrying leader election in %.1f seconds", retry_time)
            return retry_time

    def _read_current_master(self):
        """Read the election key, and try to become the master if it isn't set."""
        try:
            value, mod_revision = etcdv3.get(self._key)
            mod_revision = int(mod_revision)
        except etcdv3.KeyNotFound:
            LOG.debug("Try to become the master - key not found")
            self._become_master()
            return
        except Etcd3Exception as e:
            # Something bad and unexpected. Log and reconnect.
            self._log_exception("read current master", e)
            raise RestartElection()

        LOG.debug("ID of elected master is : %s", value)
        if value:
            # If the previous master was on this host, check whether its process is
            # still alive.  This recovers from the case where the previous master
            # was killed without running its step-down cleanup (e.g. SIGKILL, or
            # the worker thread dying without unwinding) so the stale election
            # key would otherwise have to wait out the lease TTL before any node
            # could win.
            self._check_master_process(value)

        # We know another instance is the master.  Our next steps watch for that to
        # change.
        self._master_revision = mod_revision

    def _wait_for_master_change(self):
        """Wait for the election key to change, and try to become the master if the
        key has gone."""
        # Wait until something changes, giving long enough that it really should do
        # (i.e. we expect this read always to return, never to time out).
        #
        # There are small windows where an etcd compaction can occur in between (a)
        # this code being aware of what it thinks is a current DB revision and (b)
        # this code starting a watch from that revision.  Those windows are (1)
        # between the etcdv3.get in _read_current_master and the following
        # etcdv3.watch_once, and (2) between learning a new mod_revision from a watch
        # event and then calling etcdv3.watch_once again.  If there is a compaction in
        # one of those windows, the next watch request will be invalid, and the effect
        # is that etcdv3.watch_once won't report any events, and will raise
        # WatchTimedOut after self._interval * 2 seconds (which is 20s).  That
        # exception will be handled by the Etcd3Exception case below, which restarts
        # the election, rereading the current revision and so ensuring that the next
        # watch will be good.
        try:
            event = etcdv3.watch_once(
                self._key,
                timeout=self._interval * 2,
                start_revision=self._master_revision + 1,
            )
            LOG.debug("election event: %s", event)
            action = event.get("type", "SET").lower()
            value = event["kv"].get("value")
            self._master_revision = int(event["kv"].get("mod_revision", "0"))
        except etcdv3.KeyNotFound:
            # It should be impossible for somebody to delete the object
            # without us getting the delete action, but safer to handle it.
            LOG.warning("Implausible vanished key - become master")
            self._become_master()
            return
        except Etcd3Exception as e:
            # Something bad and unexpected. Log and reconnect.
            self._log_exception("wait for master change", e)
            raise RestartElection()
        LOG.debug("Election key action: %s; new value %s", action, value)
        if action in ETCD_DELETE_ACTIONS or value is None:
            # Deleted - try and become the master.
            LOG.info(
                "Leader etcd key went away, attempting to become the elected master"
            )
            self._become_master()

    def _check_master_process(self, master_id):
        """If the previous master was on this host, check whether the process is
        still alive; if not, delete the stale election key (with CAS against the
        observed value) and restart the election.

        :param master_id: Value read from the election key.
        """
        # Defensive: only parse the key if it looks like what _become_master
        # writes.  An unparseable value means someone else's election scheme is
        # writing here, or the format has changed -- leave it alone.
        parsed = parse_master_id(master_id)
        if parsed is None:
            LOG.warning("Unable to parse master ID: %r.", master_id)
            return

        host, pid = parsed
        LOG.debug("Parsed key as host = %s, PID = %s", host, pid)
        if host != self._server_id:
            return

        LOG.debug("Previous master was on this server %s", host)
        if os.path.exists("/proc/%s" % pid):
            LOG.debug("Master still running")
            return

        LOG.warning(
            "Master was on this server but cannot find its PID in /proc.  "
            "Removing stale election key."
        )
        try:
            deleted = etcdv3.delete(self._key, existing_value=master_id)
        except Etcd3Exception as e:
            self._log_exception("remove stale key from dead master", e)
            deleted = False
        if not deleted:
            # Either the CAS-delete found a value that no longer matches (so
            # somebody else has already moved the election on), or the etcd
            # call failed.  Either way, restart the election to re-read state.
            raise RestartElection()

    def _become_master(self):
        """Try to become the master.

        On success, our next steps refresh the master role, starting immediately.

        raises: RestartElection if it fails to become master (e.g race
                conditions). In this case, some other process has become
                master.
        """
        ok = False

        try:
            ttl_lease = etcdv3.get_lease(self._ttl)
            ok = etcdv3.put(
                self._key, self.id_string, lease=ttl_lease, mod_revision="0"
            )
        except Exception as e:
            # We could be smarter about what exceptions we allow, but any kind
            # of error means we should give up, and safer to have a broad
            # except here. Log and reconnect.
            self._log_exception("become master", e)

        if not ok:
            LOG.info("Race: someone else beat us to be master")
            raise RestartElection()

        self._lease = ttl_lease
        self._master_revision = None
        LOG.info(
            "Successfully become master - key %s, value %s", self._key, self.id_string
        )

    def _refresh_master_role(self):
        """Refresh our lease and the election key, as the master.

        raises: RestartElection if that fails, in which case we're no longer the
                master.
        """
        try:
            LOG.debug("Refreshing master role")
            # Refresh the lease.
            ttl = self._lease.refresh()
            # Also rewrite the key, so that non-masters see an event on the key.
            if not etcdv3.put(
                self._key,
                self.id_string,
                lease=self._lease,
                existing_value=self.id_string,
            ):
                LOG.warning("Key changed or deleted; restart election")
                raise RestartElection()

            LOG.debug("Refreshed master role, TTL now is %d", ttl)
        except RestartElection:
            raise
        except Exception as e:
            # This is a pretty broad except statement, but anything going wrong
            # means this instance gives up being the master.
            self._log_exception("refresh master role", e)
            raise RestartElection()

    def _log_exception(self, failed_to, exc):
        """Log out an exception we got from a call to etcd.

        :param failed_to: Snippet to include, such as "become master".
        """
        if isinstance(exc, Etcd3Exception):
            # Expected errors (with good messages): timeouts and connection
            # failures.  Don't log stack traces to avoid cluttering the log.
            LOG.warning(
                "Failed to %s - key %s: %r:\n%s",
                failed_to,
                self._key,
                exc,
                exc.detail_text,
            )
        else:
            # Genuinely unexpected errors.
            LOG.exception("Failed to %s - key %s: %r", failed_to, self._key, exc)

    @property
    def id_string(self):
        return "%s:%d" % (self._server_id, os.getpid())

    def _attempt_step_down(self):
        try:
            etcdv3.delete(self._key, existing_value=self.id_string)
        except Exception:
            # Broad except because we're already on an error path.  The key
            # will expire anyway.
            LOG.exception("Failed to step down as master.  Ignoring.")

    def stop(self, timeout=STOP_TIMEOUT_SECS):
        """Stop the election thread and step down, if we're the master.

        The thread can't be killed, so this tells it to stop and waits up to
        ``timeout`` seconds for it to exit.  A master stops promptly, because it waits
        on our stop event between lease refreshes.  A non-master may be blocked in an
        etcd watch for up to ``2 * interval`` seconds, but has nothing to step down
        from.  If the thread is still running after ``timeout``, we step down here
        instead; that only deletes the election key if it still holds our ID.
        """
        self._stopped = True
        self._stop_event.set()
        if self._thread is None or self._thread is threading.current_thread():
            return
        self._thread.join(timeout)
        if self._thread.is_alive():
            LOG.warning(
                "Election thread still running %ss after stop; stepping down here",
                timeout,
            )
            self._attempt_step_down()


class MasterChecker(object):
    """Tells any process on this server whether this server is the elected master.

    The Elector runs in one process, but the work that only the master should do runs
    in others.  Rather than share memory with the Elector's process, which would
    depend on how those processes are started, this reads the answer from etcd.  The
    election key holds "<server_id>:<pid>" for as long as the master holds its lease,
    so we're the master if the key exists and holds our server ID.  That relies on
    each server having a unique server ID, as the Elector already does.

    If the key is still there after the master's process has died, for example
    because it was killed, this still says that we're the master until the key goes
    away: when its lease expires, or when a new Elector on this server sees that the
    old master's process has gone.  No other server can become the master during that
    time either.
    """

    def __init__(self, server_id, election_key):
        self._server_id = server_id
        self._key = election_key
        self._last_is_master = False

    def is_master(self):
        """Read the election key, and return whether this server is the master.

        If etcd can't be read, return the previous answer.  The Elector decides the
        mastership, so a problem in this process reading etcd shouldn't stop or start
        the master's work.  If the problem lasts, the Elector will find it too.
        """
        try:
            value, _ = etcdv3.get(self._key)
        except etcdv3.KeyNotFound:
            is_master = False
        except Etcd3Exception as e:
            LOG.warning(
                "Failed to read election key %s, so assuming that we're %sthe "
                "master, as before: %r",
                self._key,
                "" if self._last_is_master else "not ",
                e,
            )
            return self._last_is_master
        else:
            parsed = parse_master_id(value)
            is_master = parsed is not None and parsed[0] == self._server_id

        if is_master != self._last_is_master:
            LOG.info(
                "This server (%s) is %s the master",
                self._server_id,
                "now" if is_master else "no longer",
            )
        self._last_is_master = is_master
        return is_master
