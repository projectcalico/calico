# -*- coding: utf-8 -*-
# Copyright (c) 2014-2018 Tigera, Inc. All rights reserved.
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
"""
Test election code.
"""
import logging
import threading
import unittest

from etcd3gw import exceptions as e3e

import mock

from networking_calico import etcdv3
from networking_calico.plugins.ml2.drivers.calico import election
from networking_calico.plugins.ml2.drivers.calico.test import stub_etcd


LOG = logging.getLogger(__name__)


class _RetryWait(object):
    """Compares equal to the randomised wait before retrying an election."""

    def __eq__(self, other):
        return 1 <= other < 2

    def __repr__(self):
        return "RETRY"


RETRY = _RetryWait()


class TestElection(unittest.TestCase):
    """Tests of the election logic.

    These call the Elector's _step() directly, one step at a time, as the election
    thread would, against a stub etcd client that returns the results that each test
    sets up.
    """

    def setUp(self):
        super(TestElection, self).setUp()
        self.client = self._new_client()

    def tearDown(self):
        etcdv3._client = None
        super(TestElection, self).tearDown()

    def _new_client(self):
        etcdv3._client = client = stub_etcd.Client()
        return client

    def _elector(self, **kwargs):
        return election.Elector("test_basic", "/bloop", interval=5, ttl=15, **kwargs)

    def _step_until_no_more_results(self, elector, max_steps=20):
        """Step the elector until it has used up the stub client's results.

        Returns the wait that each step asked for.
        """
        waits = []
        for _ in range(max_steps):
            try:
                waits.append(elector._step())
            except stub_etcd.NoMoreResults:
                self.assertIsNone(self.client.failure, msg=self.client.failure)
                return waits
        self.fail("Elector didn't use up the stub client's results")

    def test_invalid(self):
        with self.assertRaises(ValueError):
            election.Elector("test_basic", "/bloop", interval=-1, ttl=15)
        with self.assertRaises(ValueError):
            election.Elector("test_basic", "/bloop", interval=10, ttl=5)

    def test_basic_election(self):
        # Another server is the master, so we watch for that to change.
        self.client.add_read_result(key="/bloop", value="value")
        elector = self._elector()
        self.assertEqual([0], self._step_until_no_more_results(elector))
        self.assertIsNone(elector._lease)
        self.assertEqual(10, elector._master_revision)

    def test_become_master_first_time(self):
        self.client.add_read_exception(etcdv3.KeyNotFound())
        # Write of the election key.
        self.client.add_write_result()
        # Refresh of the lease, and write of the election key.
        self.client.add_write_result()
        self.client.add_write_result()
        elector = self._elector()

        # Become the master.
        self.assertEqual(0, elector._step())
        self.assertIsNotNone(elector._lease)

        # Refresh the master role, then wait for the refresh interval.
        self.assertEqual(5, elector._step())
        self.assertIsNotNone(elector._lease)

        # The next refresh fails, so we're no longer the master.
        self.assertEqual([RETRY], self._step_until_no_more_results(elector))
        self.assertIsNone(elector._lease)

    def test_fail_to_maintain(self):
        self.client.add_read_exception(etcdv3.KeyNotFound())
        self.client.add_write_exception(None)
        self.client.add_write_exception(e3e.ConnectionFailedError())
        elector = self._elector()

        self.assertEqual(0, elector._step())
        self.assertIsNotNone(elector._lease)

        # The lease refresh fails.
        self.assertEqual(RETRY, elector._step())
        self.assertIsNone(elector._lease)

    def test_become_master_multiple_attempts(self):
        for action in ["delete", "expire", "compareAndDelete", "something"]:
            LOG.info("Testing etcd delete event %s", action)
            self.client = self._new_client()
            self.client.add_read_result(key="/bloop", value="value")
            self.client.add_read_result(key="/bloop", value="value")
            self.client.add_read_result(key="/bloop", value=None, action=action)
            self.client.add_write_exception(None)
            self.client.add_write_exception(None)
            elector = self._elector()

            # Read the current master, see a change, then see the key go away and
            # become the master.
            self.assertEqual([0, 0, 0], [elector._step() for _ in range(3)])
            self.assertIsNotNone(elector._lease)

            # The lease refresh uses up the results, and so fails.
            self.assertEqual([RETRY], self._step_until_no_more_results(elector))
            self.assertIsNone(elector._lease)

    def test_become_master_implausible(self):
        # The key vanishes without a delete event.
        self.client.add_read_result(key="/bloop", value="value")
        self.client.add_read_result(key="/bloop", value="value")
        self.client.add_read_exception(etcdv3.KeyNotFound())
        self.client.add_write_result()
        self.client.add_write_result()
        elector = self._elector()

        self.assertEqual([0, 0, 0], [elector._step() for _ in range(3)])
        self.assertIsNotNone(elector._lease)

    def test_initial_read_exceptions(self):
        self.client.add_read_exception(
            e3e.Etcd3Exception(detail_text="Unauthorised user")
        )
        self.client.add_read_exception(e3e.InternalServerError())
        self.client.add_read_exception(e3e.ConnectionFailedError())
        self.client.add_read_exception(e3e.PreconditionFailedError())
        elector = self._elector()
        self.assertEqual([RETRY] * 4, self._step_until_no_more_results(elector))
        self.assertIsNone(elector._lease)

    def test_exception_detail_logging(self):
        exc = e3e.Etcd3Exception(detail_text="Unauthorised user")
        self.client.add_read_exception(exc)
        elector = self._elector()
        with mock.patch.object(election.LOG, "warning") as mock_lw:
            self._step_until_no_more_results(elector)

        # Check that Etcd3Exception detail was logged.
        mock_lw.assert_called_with(
            "Failed to %s - key %s: %r:\n%s",
            "read current master",
            "/bloop",
            exc,
            "Unauthorised user",
        )

    def test_later_exceptions(self):
        # Each failure to watch for a change restarts the election.
        self.client.add_read_result(key="/bloop", value="value")
        self.client.add_read_exception(e3e.Etcd3Exception())
        self.client.add_read_result(key="/bloop", value="value")
        self.client.add_read_exception(e3e.InternalServerError())
        self.client.add_read_result(key="/bloop", value="value")
        self.client.add_read_exception(e3e.ConnectionFailedError())
        self.client.add_read_result(key="/bloop", value="value")
        self.client.add_read_exception(e3e.PreconditionFailedError())
        elector = self._elector()
        self.assertEqual([0, RETRY] * 4, self._step_until_no_more_results(elector))

    def test_master_failure(self):
        self.client.add_read_exception(etcdv3.KeyNotFound())
        # Try to become the master but fail.
        self.client.add_write_exception(e3e.ConnectionFailedError())
        self.client.add_read_result(key="/bloop", value="value")
        self.client.add_read_result(key="/bloop", value=None, action="delete")
        # Try to become the master but fail again.
        self.client.add_write_exception(e3e.InternalServerError())
        # Go back to the beginning again, and this time become the master.
        self.client.add_read_result(key="/bloop", value="value")
        self.client.add_read_result(key="/bloop", value=None, action="delete")
        self.client.add_write_exception(None)
        elector = self._elector()

        self.assertEqual([RETRY, 0, RETRY, 0, 0], [elector._step() for _ in range(5)])
        self.assertIsNotNone(elector._lease)

    def test_step_down(self):
        self.client.add_read_exception(etcdv3.KeyNotFound())
        self.client.add_write_result()
        elector = self._elector()
        elector._step()
        self.assertIsNotNone(elector._lease)

        elector._attempt_step_down()
        self.assertEqual({"/bloop"}, self.client.keys_deleted)


class TestElectionThread(unittest.TestCase):
    """Tests of the election thread, with its steps mocked out."""

    def setUp(self):
        super(TestElectionThread, self).setUp()
        self.elector = election.Elector("test_basic", "/bloop", interval=5, ttl=15)
        self.m_step = self._patch(self.elector, "_step")
        self.m_step_down = self._patch(self.elector, "_attempt_step_down")
        self.m_exit = self._patch(election.os, "_exit")

    def _patch(self, target, attribute):
        patcher = mock.patch.object(target, attribute)
        self.addCleanup(patcher.stop)
        return patcher.start()

    def _join(self):
        self.elector._thread.join(5)
        self.assertFalse(self.elector._thread.is_alive())

    def test_stop_wakes_the_thread(self):
        # The thread waits between steps, but stop() wakes it.
        stepped = threading.Event()

        def step():
            stepped.set()
            return 60

        self.m_step.side_effect = step
        self.elector.start()
        self.assertTrue(stepped.wait(5))
        self.elector.stop(timeout=5)
        self._join()
        self.m_step.assert_called_once_with()
        self.m_step_down.assert_called_once_with()
        self.m_exit.assert_not_called()

    def test_unexpected_exception_exits_process(self):
        # An unexpected exception in the election thread exits the process, so that
        # its supervisor restarts it.
        self.m_step.side_effect = RuntimeError("unexpected")
        self.elector.start()
        self._join()
        self.m_exit.assert_called_once_with(1)
        self.m_step_down.assert_called_with()

    def test_stop_times_out(self):
        # The thread is blocked in an etcd call.  stop() gives up waiting for it, and
        # steps down itself.  When the call later fails, the thread exits quietly.
        blocked = threading.Event()
        release = threading.Event()

        def step():
            blocked.set()
            release.wait(5)
            raise e3e.ConnectionFailedError()

        self.m_step.side_effect = step
        self.elector.start()
        self.assertTrue(blocked.wait(5))
        self.elector.stop(timeout=0.1)
        self.m_step_down.assert_called_once_with()

        release.set()
        self._join()
        self.m_exit.assert_not_called()


class TestCheckMasterProcess(unittest.TestCase):
    """Direct tests for Elector._check_master_process.

    These tests instantiate the Elector but never start the election thread;
    they call _check_master_process synchronously with mocked /proc and
    etcdv3.delete.
    """

    HOST = "this-host"
    OTHER_HOST = "other-host"
    KEY = "/calico/v2/no-region/neutron_election"

    def setUp(self):
        super(TestCheckMasterProcess, self).setUp()
        self.elector = election.Elector(
            self.HOST,
            self.KEY,
            interval=5,
            ttl=15,
        )

    def test_same_host_live_pid_does_nothing(self):
        with mock.patch("os.path.exists", return_value=True) as m_exists, mock.patch(
            "networking_calico.etcdv3.delete"
        ) as m_delete:
            # No RestartElection, no delete call.
            self.elector._check_master_process("%s:12345" % self.HOST)
        m_exists.assert_called_once_with("/proc/12345")
        m_delete.assert_not_called()

    def test_same_host_dead_pid_deletes_then_returns(self):
        # On a successful CAS-delete the method returns normally (the watch in
        # _wait_for_master_change will then see the delete event and we will try to
        # become master through the normal path).
        with mock.patch("os.path.exists", return_value=False), mock.patch(
            "networking_calico.etcdv3.delete", return_value=True
        ) as m_delete:
            self.elector._check_master_process("%s:99999" % self.HOST)
        m_delete.assert_called_once_with(
            self.KEY, existing_value="%s:99999" % self.HOST
        )

    def test_same_host_dead_pid_cas_fail_raises(self):
        # CAS-delete returning False means somebody else has already moved
        # the election on; we restart so the next step sees the new state.
        with mock.patch("os.path.exists", return_value=False), mock.patch(
            "networking_calico.etcdv3.delete", return_value=False
        ):
            with self.assertRaises(election.RestartElection):
                self.elector._check_master_process("%s:99999" % self.HOST)

    def test_same_host_dead_pid_etcd_exception_raises(self):
        # etcd-side error during the cleanup delete: log and restart.
        with mock.patch("os.path.exists", return_value=False), mock.patch(
            "networking_calico.etcdv3.delete",
            side_effect=e3e.ConnectionFailedError(),
        ):
            with self.assertRaises(election.RestartElection):
                self.elector._check_master_process("%s:99999" % self.HOST)

    def test_different_host_does_nothing(self):
        # Previous master was on another node -- not our problem; defer to
        # the lease TTL for cleanup if that node has died.
        with mock.patch("os.path.exists") as m_exists, mock.patch(
            "networking_calico.etcdv3.delete"
        ) as m_delete:
            self.elector._check_master_process("%s:12345" % self.OTHER_HOST)
        m_exists.assert_not_called()
        m_delete.assert_not_called()

    def test_unparseable_value_does_nothing(self):
        # A value that doesn't match "<host>:<pid>" is left alone; warn but
        # do not attempt any cleanup.
        with mock.patch("os.path.exists") as m_exists, mock.patch(
            "networking_calico.etcdv3.delete"
        ) as m_delete, mock.patch.object(election.LOG, "warning") as m_warn:
            self.elector._check_master_process("not-a-valid-id")
        m_exists.assert_not_called()
        m_delete.assert_not_called()
        m_warn.assert_called_once()
        self.assertIn("Unable to parse master ID", m_warn.call_args.args[0])


class TestParseMasterId(unittest.TestCase):
    def test_valid(self):
        self.assertEqual(("host-1", 1234), election.parse_master_id("host-1:1234"))

    def test_invalid(self):
        for value in ["", "host-1", "host-1:", "host-1:pid", "a:b:1234", ":1234"]:
            self.assertIsNone(election.parse_master_id(value), value)


class TestMasterChecker(unittest.TestCase):
    """Tests of MasterChecker, against a stub etcd client."""

    def setUp(self):
        super(TestMasterChecker, self).setUp()
        etcdv3._client = self.client = stub_etcd.Client()
        self.checker = election.MasterChecker("this-host", "/bloop")

    def tearDown(self):
        etcdv3._client = None
        super(TestMasterChecker, self).tearDown()

    def test_our_server_is_master(self):
        # Our server ID, with any process ID.
        self.client.add_read_result(key="/bloop", value="this-host:1234")
        self.assertTrue(self.checker.is_master())

    def test_other_server_is_master(self):
        self.client.add_read_result(key="/bloop", value="other-host:1234")
        self.assertFalse(self.checker.is_master())

    def test_no_master(self):
        self.client.add_read_exception(etcdv3.KeyNotFound())
        self.assertFalse(self.checker.is_master())

    def test_unparseable_value(self):
        self.client.add_read_result(key="/bloop", value="this-host")
        self.assertFalse(self.checker.is_master())

    def test_mastership_changes(self):
        self.client.add_read_result(key="/bloop", value="this-host:1234")
        self.client.add_read_exception(etcdv3.KeyNotFound())
        self.client.add_read_result(key="/bloop", value="other-host:1234")
        self.client.add_read_result(key="/bloop", value="this-host:5678")
        self.assertEqual(
            [True, False, False, True], [self.checker.is_master() for _ in range(4)]
        )

    def test_read_failure_keeps_previous_answer(self):
        self.client.add_read_exception(e3e.ConnectionFailedError())
        self.client.add_read_result(key="/bloop", value="this-host:1234")
        self.client.add_read_exception(e3e.ConnectionFailedError())
        self.client.add_read_exception(etcdv3.KeyNotFound())
        self.client.add_read_exception(e3e.InternalServerError())
        self.assertEqual(
            [False, True, True, False, False],
            [self.checker.is_master() for _ in range(5)],
        )
