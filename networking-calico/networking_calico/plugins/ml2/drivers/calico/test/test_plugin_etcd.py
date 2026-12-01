# -*- coding: utf-8 -*-
# Copyright 2015 Metaswitch Networks
# Copyright (c) 2018-2026 Tigera, Inc. All rights reserved.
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
networking_calico.plugins.ml2.drivers.calico.test.test_plugin_etcd
~~~~~~~~~~~

Unit test for the Calico/OpenStack Plugin using etcd transport.
"""
import copy
import json
import logging
import unittest

from etcd3gw.utils import _decode

import eventlet

import mock

import networking_calico.plugins.ml2.drivers.calico.test.lib as lib
from networking_calico import datamodel_v1
from networking_calico import datamodel_v2
from networking_calico import etcdv3
from networking_calico.common import config as calico_config
from networking_calico.monotonic import monotonic_time
from networking_calico.plugins.ml2.drivers.calico import mech_calico
from networking_calico.plugins.ml2.drivers.calico import policy
from networking_calico.plugins.ml2.drivers.calico import subnets as subnets_mod
from networking_calico.plugins.ml2.drivers.calico.syncer import MAX_CAS_ATTEMPTS
from networking_calico.plugins.ml2.drivers.calico import status
from networking_calico.resync import scope as resync

_log = logging.getLogger(__name__)
logging.getLogger().addHandler(logging.NullHandler())


class _TestEtcdBase(lib.Lib, unittest.TestCase):

    def setUp(self):
        """Setup before each test case."""
        super(_TestEtcdBase, self).setUp()

        # Start with an empty etcd database.
        self.etcd_data = {}

        # Insinuate a mock etcd3gw client.
        etcdv3._client = self.clientv3 = mock.Mock()
        self.clientv3.put.side_effect = self.etcd3gw_client_put
        self.clientv3.transaction.side_effect = self.etcd3gw_client_transaction
        self.clientv3.delete.side_effect = self.etcd3gw_client_delete
        self.clientv3.get.side_effect = self.etcd3gw_client_get
        self.clientv3.get_prefix.side_effect = self.etcd3gw_client_get_prefix
        self.clientv3.delete_prefix.side_effect = self.etcd3gw_client_delete_prefix
        self.clientv3.status.return_value = {
            "header": {"revision": "10", "cluster_id": "1234abcd"},
        }

        # Start with an empty set of recent writes and deletes.
        self.recent_writes = {}
        self.recent_deletes = set()

        # Unlike the two above, records the order of writes and deletes.
        self.etcd_ops = []

        # Reset the counter for when we'll reset the etcd database.
        self.reset_etcd_after = None
        self.assert_etcd_writes_deletes = True

    def tearDown(self):
        etcdv3._client = None
        super(_TestEtcdBase, self).tearDown()

    def maybe_reset_etcd(self):
        if self.reset_etcd_after is not None:
            self.reset_etcd_after -= 1
            if self.reset_etcd_after == 0:
                self.etcd_data = {}
                self.reset_etcd_after = None
                _log.info("etcd reset")
                self.assert_etcd_writes_deletes = False

    def etcd3gw_client_put(self, key, value, **kwargs):
        """etcd3gw_client_put

        Print each etcd write as it occurs, and save into the accumulated etcd
        database.
        """
        self.maybe_reset_etcd()

        # Confirm that, if prevIndex is provided, its value is not None.
        self.assertTrue(kwargs.get("prevIndex", 0) is not None)

        # Check if this key is already in etcd.  If it is, and if it represents
        # a Calico v3 resource, we want to check that its metadata is not
        # changed by the new write.
        existing_v3_metadata = None
        if key in self.etcd_data:
            try:
                existing = json.loads(self.etcd_data[key])
                existing_v3_metadata = existing.get("metadata")
            except ValueError:
                pass

        _log.info("etcd write: %s = %s", key, value)
        self.etcd_data[key] = value
        self.etcd_ops.append(("put", key))
        try:
            self.recent_writes[key] = json.loads(value)
        except ValueError:
            self.recent_writes[key] = value

        if "metadata" in self.recent_writes[key]:
            # If this is an update, check that the metadata, other than labels
            # and annotations, is unchanged.
            if existing_v3_metadata:
                if "labels" in self.recent_writes[key]["metadata"]:
                    existing_v3_metadata["labels"] = self.recent_writes[key][
                        "metadata"
                    ]["labels"]
                if "annotations" in self.recent_writes[key]["metadata"]:
                    existing_v3_metadata["annotations"] = self.recent_writes[key][
                        "metadata"
                    ]["annotations"]
                self.assertEqual(
                    existing_v3_metadata, self.recent_writes[key]["metadata"]
                )
            # Now delete not-easily-predictable metadata fields from the data
            # that test code checks against.
            if "creationTimestamp" in self.recent_writes[key]["metadata"]:
                del self.recent_writes[key]["metadata"]["creationTimestamp"]
            if "uid" in self.recent_writes[key]["metadata"]:
                del self.recent_writes[key]["metadata"]["uid"]

        return True

    def check_etcd_delete(self, key, **kwargs):
        """Print each etcd delete as it occurs."""
        self.maybe_reset_etcd()
        _log.info("etcd delete: %s", key)
        if kwargs.get("recursive", False):
            keylen = len(key) + 1
            for k in self.etcd_data.keys():
                if k == key or k[:keylen] == key + "/":
                    del self.etcd_data[k]
            self.recent_deletes.add(key + "(recursive)")
        else:
            try:
                del self.etcd_data[key]
            except KeyError:
                raise lib.EtcdKeyNotFound()
            self.recent_deletes.add(key)
            self.etcd_ops.append(("delete", key))

    def assertEtcdWrites(self, expected):
        if self.assert_etcd_writes_deletes:
            self.assertEqual(expected, self.recent_writes)
        self.recent_writes = {}

    def assertEtcdDeletes(self, expected):
        if self.assert_etcd_writes_deletes:
            self.assertEqual(expected, self.recent_deletes)
        self.recent_deletes = set()

    def etcd3gw_client_get(
        self,
        key,
        metadata=False,
        range_end=None,
        sort_target=None,
        sort_order=None,
        limit=None,
        revision=None,
    ):
        self.maybe_reset_etcd()

        if range_end is not None:
            # Ranged get...
            decoded_end = _decode(range_end).decode()
            _log.info("Ranged get %s...%s", key, decoded_end)
            assert revision is not None
            keys = list(self.etcd_data.keys())
            keys.sort()
            if sort_order == "descend":
                keys.reverse()
            result = []
            keys_in_range = [k for k in keys if key <= k < decoded_end]
            for k in keys_in_range:
                result.append(
                    (
                        self.etcd_data[k].encode(),
                        {"key": k.encode(), "mod_revision": "10"},
                    )
                )
                if limit is not None and len(result) >= limit:
                    break
            return result

        if key in self.etcd_data:
            value = self.etcd_data[key]

            # Print and return the result.
            _log.info("etcd3 get: %s; value: %s", key, value)
            if metadata:
                item = {"key": key.encode(), "mod_revision": "10"}
                return [(value.encode(), item)]
            else:
                return [value.encode()]
        else:
            return []

    def etcd3gw_client_get_prefix(self, prefix):
        self.maybe_reset_etcd()
        results = []
        for key, value in self.etcd_data.items():
            if key.startswith(prefix):
                result = (value.encode(), {"mod_revision": 0, "key": key.encode()})
                results.append(result)

        # Print and return the result.
        _log.info("etcd3 get_prefix: %s; results: %s", prefix, results)
        return results

    def etcd3gw_client_delete(self, key, **kwargs):
        try:
            self.check_etcd_delete(key, **kwargs)
            return True
        except lib.EtcdKeyNotFound:
            return False

    def etcd3gw_client_delete_prefix(self, prefix):
        _log.info("etcd3 delete prefix: %s", prefix)
        for key, value in list(self.etcd_data.items()):
            if key.startswith(prefix):
                del self.etcd_data[key]
                _log.info("etcd3 deleted %s", key)
                self.recent_deletes.add(key)

    def etcd3gw_client_transaction(self, txn):
        for txc in txn["compare"]:
            _log.info("etcd3 txn compare = %r", txc)
            if txc["target"] == "VERSION" and txc["version"] == 0:
                key = _decode(txc["key"]).decode()
                if txc["result"] == "EQUAL":
                    # Transaction requires that the etcd entry does not already exist.
                    if key in self.etcd_data:
                        _log.error("etcd3 txn MUST_CREATE failed")
                        return {"succeeded": False}
                if txc["result"] == "NOT_EQUAL":
                    # Transaction requires that the etcd entry does already exist.
                    if key not in self.etcd_data:
                        _log.error("etcd3 txn MUST_UPDATE failed")
                        return {"succeeded": False}
            elif txc["target"] == "MOD":
                # CAS against a specific mod_revision.  Reads via ``etcd3gw_client_get``
                # always return ``mod_revision="10"``, so an honest CAS using the
                # read-back value will compare against "10" and pass.  Anything else
                # means the production code passed the wrong revision through.
                #
                # We also check that the key actually exists -- real etcd treats a MOD
                # compare against a missing key as a comparison with mod_revision 0, so
                # ``MOD == 10`` on an absent key would fail there.  The mock used to let
                # it through; mirror real behaviour so a production mis-use of MOD
                # against a key-that-might-not-exist is caught here.
                key = _decode(txc["key"]).decode()
                if key not in self.etcd_data:
                    _log.error(
                        "etcd3 txn CAS-against-mod_revision failed:"
                        " key %r does not exist (effective mod_revision is 0)",
                        key,
                    )
                    return {"succeeded": False}
                expected = txc["mod_revision"]
                if expected != "10":
                    _log.error(
                        "etcd3 txn CAS-against-mod_revision failed:"
                        " expected %r, stored revision is '10'",
                        expected,
                    )
                    return {"succeeded": False}
        if "request_put" in txn["success"][0]:
            put_request = txn["success"][0]["request_put"]
            succeeded = self.etcd3gw_client_put(
                _decode(put_request["key"]).decode(),
                _decode(put_request["value"]).decode(),
            )
        elif "request_delete_range" in txn["success"][0]:
            del_request = txn["success"][0]["request_delete_range"]
            succeeded = self.etcd3gw_client_delete(_decode(del_request["key"]).decode())
        return {"succeeded": succeeded}

    def etcd_read(self, key, wait=False, waitIndex=None, recursive=False, timeout=None):
        """Read from the accumulated etcd database."""
        self.maybe_reset_etcd()

        # Slow down reading from etcd status subtree to allow threads to run
        # more often
        if wait and key == datamodel_v2.felix_status_dir():
            eventlet.sleep(30)
            self.driver.db.create_or_update_agent = mock.Mock()

        self.etcd_data[datamodel_v2.felix_status_dir() + "/vm1/status"] = json.dumps(
            {"time": "2015-08-14T10:37:54"}
        )

        # Prepare a read result object.
        read_result = mock.Mock()
        read_result.modifiedIndex = 123
        read_result.key = key
        read_result.etcd_index = 0

        # Set the object's value - i.e. the value, if any, of exactly the
        # specified key.
        if key in self.etcd_data:
            read_result.value = self.etcd_data[key]
        else:
            read_result.value = None
            if not recursive:
                raise lib.EtcdKeyNotFound()

        # Print and return the result object.
        _log.info("etcd read: %s; value: %s", key, read_result.value)

        if recursive:
            # Also see if this key has any children, and read those.
            read_result.children = []
            read_result.leaves = []
            keylen = len(key) + 1
            for k in self.etcd_data.keys():
                if k[:keylen] == key + "/":
                    child = mock.Mock()
                    child.key = k
                    child.value = self.etcd_data[k]
                    read_result.children.append(child)
                    read_result.leaves.append(child)
            if read_result.value is None and read_result.children == []:
                raise lib.EtcdKeyNotFound(self.etcd_data)
            # Actual direct children of the dir in etcd response.
            # Needed for status_dir, where children are dirs and
            # needs to be iterated.
            read_result._children = []
            list_of_statuses = [{"key": K} for K in self.etcd_data.keys()]
            read_result._children.append({"nodes": list_of_statuses})
        else:
            read_result.children = None

        return read_result


class TestPluginEtcdBase(_TestEtcdBase):

    def setUp_region(self):
        self.region = None
        self.region_string = "no-region"
        self.namespace = "openstack"

    def setUp(self):
        """Setup before each test case."""
        self.setUp_region()
        _log.info("Region %r string %r", self.region, self.region_string)

        # Do common plugin test setup.
        lib.m_oslo_config.cfg.CONF.core_plugin = "ml2"
        super(TestPluginEtcdBase, self).setUp()

        # Mock out the status updating thread.  These tests were originally
        # written before that was added and they do not support the interleaved
        # requests from the status thread.  The status-reporting thread is
        # tested separately.
        self.driver.watch_status_updates = mock.Mock(
            spec=self.driver.watch_status_updates
        )

        # Mock out config.
        lib.m_oslo_config.cfg.CONF.calico.etcd_host = "localhost"
        lib.m_oslo_config.cfg.CONF.calico.etcd_port = 2379
        lib.m_oslo_config.cfg.CONF.calico.etcd_cert_file = None
        lib.m_oslo_config.cfg.CONF.calico.etcd_ca_cert_file = None
        lib.m_oslo_config.cfg.CONF.calico.etcd_key_file = None
        lib.m_oslo_config.cfg.CONF.calico.num_port_status_threads = 4
        lib.m_oslo_config.cfg.CONF.calico.etcd_compaction_period_mins = 0
        lib.m_oslo_config.cfg.CONF.calico.project_name_cache_max = 0
        lib.m_oslo_config.cfg.CONF.calico.openstack_region = self.region
        lib.m_oslo_config.cfg.CONF.calico.max_ingress_connections_per_port = 0
        lib.m_oslo_config.cfg.CONF.calico.max_egress_connections_per_port = 0
        lib.m_oslo_config.cfg.CONF.calico.ingress_burst_bits = 0
        lib.m_oslo_config.cfg.CONF.calico.egress_burst_bits = 0
        lib.m_oslo_config.cfg.CONF.calico.ingress_minburst_bytes = 0
        lib.m_oslo_config.cfg.CONF.calico.egress_minburst_bytes = 0
        lib.m_oslo_config.cfg.CONF.calico.ingress_burst_packets = 0
        lib.m_oslo_config.cfg.CONF.calico.egress_burst_packets = 0
        calico_config._reset_globals()
        datamodel_v2._reset_globals()

        # This value needs to be a string:
        lib.m_oslo_config.cfg.CONF.keystone_authtoken.auth_url = ""

        # _check_mysql_driver() reads this at start of day to validate the
        # SQLAlchemy driver.  Without a concrete value here, the default
        # MagicMock would let the prefix check false-positive on "mysql:".
        lib.m_oslo_config.cfg.CONF.database.connection = None

        self.sg_default_key_v3 = (
            "/calico/resources/v3/projectcalico.org/networkpolicies/"
            + self.namespace
            + "/ossg.default.SGID-default"
        )
        self.sg_default_value_v3 = {
            "apiVersion": "projectcalico.org/v3",
            "kind": "NetworkPolicy",
            "metadata": {
                "namespace": self.namespace,
                "name": "ossg.default.SGID-default",
            },
            "spec": {
                "egress": [
                    {"action": "Allow", "ipVersion": 4},
                    {"action": "Allow", "ipVersion": 6},
                ],
                "ingress": [
                    {
                        "action": "Allow",
                        "ipVersion": 4,
                        "source": {
                            "selector": (
                                "has(sg.projectcalico.org/openstack-SGID-default)"
                            )
                        },
                    },
                    {
                        "action": "Allow",
                        "ipVersion": 6,
                        "source": {
                            "selector": (
                                "has(sg.projectcalico.org/openstack-SGID-default)"
                            )
                        },
                    },
                ],
                "selector": "has(sg.projectcalico.org/openstack-SGID-default)",
            },
        }

        self.initial_etcd3_writes = {
            "/calico/resources/v3/projectcalico.org/"
            + "clusterinformations/default": {
                "apiVersion": "projectcalico.org/v3",
                "kind": "ClusterInformation",
                "metadata": {"name": "default"},
                "spec": {
                    "clusterGUID": "uuid-start-no-ports",
                    "clusterType": "openstack",
                    "datastoreReady": True,
                },
            },
            "/calico/resources/v3/projectcalico.org/"
            + "felixconfigurations/default": {
                "apiVersion": "projectcalico.org/v3",
                "kind": "FelixConfiguration",
                "metadata": {"name": "default"},
                "spec": {"endpointReportingEnabled": True, "interfacePrefix": "tap"},
            },
            self.sg_default_key_v3: self.sg_default_value_v3,
        }

        self.driver._post_fork_init()
        # Tests drive resync themselves, via do_post_fork_actions(); the periodic
        # resync threads are tested separately.
        with mock.patch.object(self.driver, "do_periodic_resync"), mock.patch.object(
            self.driver, "do_resync_monitoring"
        ):
            self.driver._init_start_calico_resource_syncer()
        self.driver._init_start_agent_status_watcher()
        self.driver._init_start_calico_manager()
        self.driver._init_start_endpoint_status_watcher()

    def make_context(self):
        context = mock.MagicMock()
        context._plugin_context.to_dict.return_value = {}
        return context

    def _trigger_resync(self, expect_ok=True, **scope_kwargs):
        """Drive a resync.

        ``scope_kwargs`` accepts ``networks=``, ``subnets=``, ``ports=`` and
        ``security_groups=`` (lists of IDs) plus ``include_security_groups_for_ports``.
        Returns the ResyncResult.

        Asserts ``result.ok`` by default so that a resync that silently flips
        ``ok=False`` (e.g. because an unexpected exception in ``Scope.run`` was
        caught and reported in ``result.error``) doesn't pass a test whose only
        assertions happen to match the no-op output.  Negative tests can opt
        out with ``expect_ok=False``.

        If the driver has been initialised (post post_fork_initialize) we reuse its
        syncers so the same primed project cache is in play.  Otherwise we let the
        runner build fresh syncers against the mocked DB and Keystone.
        """
        result = resync.Scope(
            self.db,
            driver=self.driver if hasattr(self.driver, "endpoint_syncer") else None,
            admin_context=mech_calico.ctx.get_admin_context(),
            **scope_kwargs,
        ).run()
        if expect_ok:
            self.assertTrue(result.ok, "resync failed: %s" % result.error)
        return result

    def test_start_two_ports(self):
        """Startup with two existing ports but no existing etcd data."""
        # Provide two Neutron ports.
        self.osdb_networks = [lib.network1, lib.network2]
        self.osdb_ports = [lib.port1, lib.port2]

        # Drive the one-shot resync.
        self.do_post_fork_actions("uuid-start-two-ports")

        ep_deadbeef_key_v3 = (
            "/calico/resources/v3/projectcalico.org/workloadendpoints/"
            + self.namespace
            + "/felix--host--1-openstack-"
            + "instance--1-DEADBEEF--1234--5678"
        )
        ep_facebeef_key_v3 = (
            "/calico/resources/v3/projectcalico.org/workloadendpoints/"
            + self.namespace
            + "/felix--host--1-openstack-"
            + "instance--2-FACEBEEF--1234--5678"
        )
        ep_deadbeef_value_v3 = {
            "apiVersion": "projectcalico.org/v3",
            "kind": "WorkloadEndpoint",
            "metadata": {
                "annotations": {
                    "openstack.projectcalico.org/network-id": "calico-network-id"
                },
                "name": (
                    "felix--host--1-openstack-instance" + "--1-DEADBEEF--1234--5678"
                ),
                "namespace": self.namespace,
                "labels": {
                    "sg.projectcalico.org/openstack-SGID-default": "My_default_SG",
                    "sg-name.projectcalico.org/openstack-My_default_SG": "SGID-default",
                    "projectcalico.org/namespace": self.namespace,
                    "projectcalico.org/openstack-project-id": "jane3",
                    "projectcalico.org/openstack-project-name": "pname_jane3",
                    "projectcalico.org/openstack-project-parent-id": "gibson",
                    "projectcalico.org/orchestrator": "openstack",
                    "projectcalico.org/openstack-network-name": "calico-network-name",
                },
            },
            "spec": {
                "endpoint": "DEADBEEF-1234-5678",
                "interfaceName": "tapDEADBEEF-12",
                "ipNATs": [{"externalIP": "192.168.0.1", "internalIP": "10.65.0.2"}],
                "ipNetworks": ["10.65.0.2/32", "23.23.23.2/32"],
                "allowedIps": ["23.23.23.2/32"],
                "ipv4Gateway": "10.65.0.1",
                "mac": "00:11:22:33:44:55",
                "node": "felix-host-1",
                "orchestrator": "openstack",
                "workload": "instance-1",
            },
        }
        ep_facebeef_value_v3 = {
            "apiVersion": "projectcalico.org/v3",
            "kind": "WorkloadEndpoint",
            "metadata": {
                "annotations": {
                    "openstack.projectcalico.org/network-id": "calico-network-id"
                },
                "name": (
                    "felix--host--1-openstack-instance" + "--2-FACEBEEF--1234--5678"
                ),
                "namespace": self.namespace,
                "labels": {
                    "sg.projectcalico.org/openstack-SGID-default": "My_default_SG",
                    "sg-name.projectcalico.org/openstack-My_default_SG": "SGID-default",
                    "projectcalico.org/namespace": self.namespace,
                    "projectcalico.org/openstack-project-id": "jane3",
                    "projectcalico.org/openstack-project-name": "pname_jane3",
                    "projectcalico.org/openstack-project-parent-id": "gibson",
                    "projectcalico.org/orchestrator": "openstack",
                    "projectcalico.org/openstack-network-name": "calico-network-name",
                },
            },
            "spec": {
                "endpoint": "FACEBEEF-1234-5678",
                "interfaceName": "tapFACEBEEF-12",
                "ipNetworks": ["10.65.0.3/32"],
                "allowedIps": [],
                "ipv4Gateway": "10.65.0.1",
                "mac": "00:11:22:33:44:66",
                "node": "felix-host-1",
                "orchestrator": "openstack",
                "workload": "instance-2",
            },
        }

        expected_writes = copy.deepcopy(self.initial_etcd3_writes)
        expected_writes[
            "/calico/resources/v3/projectcalico.org/clusterinformations/" + "default"
        ]["spec"]["clusterGUID"] = "uuid-start-two-ports"
        expected_writes.update(
            {
                ep_deadbeef_key_v3: ep_deadbeef_value_v3,
                ep_facebeef_key_v3: ep_facebeef_value_v3,
            }
        )
        self.assertEtcdWrites(expected_writes)

        # Allow it to run again, this time auditing against the etcd data that
        # was written on the first iteration.
        _log.info("Resync with existing etcd data")
        self._trigger_resync()
        self.assertEtcdWrites({})
        self.assertEtcdDeletes(set())

        # Delete lib.port1.  Reflect the deletion in osdb_ports BEFORE the postcommit --
        # matches Neutron's commit-then-postcommit ordering, which is what
        # ``sync_wep``'s DB re-read assumes.
        self.osdb_ports = [lib.port2]
        context = self.make_context()
        context._port = lib.port1
        context._plugin_context.session.query.side_effect = self.db_query
        self.driver.delete_port_postcommit(context)
        self.assertEtcdWrites({})
        self.assertEtcdDeletes(set([ep_deadbeef_key_v3]))

        # Now process an update for the same port and check that it doesn't cause the
        # etcd resource to be recreated.  This simulates an update and delete racing
        # with each other and being handled on different Neutron servers or on different
        # threads of the same server.  The key point is that the update shouldn't
        # accidentally recreate an etcd resource that has just been deleted.
        context.original = lib.port1
        self.driver.update_port_postcommit(context)
        self.assertEtcdWrites({})
        self.assertEtcdDeletes(set())

        # Do another resync - expect no changes to the etcd data.
        _log.info("Resync with existing etcd data")
        self._trigger_resync()
        self.assertEtcdWrites({})
        self.assertEtcdDeletes(set())

        # Add lib.port1 back again.
        self.osdb_ports = [lib.port1, lib.port2]
        self.driver.create_port_postcommit(context)
        self.assertEtcdWrites(
            {
                ep_deadbeef_key_v3: ep_deadbeef_value_v3,
                self.sg_default_key_v3: self.sg_default_value_v3,
            }
        )
        self.assertEtcdDeletes(set())

        # Migrate port1 to a different host.
        context._port = lib.port1.copy()
        context.original = lib.port1.copy()
        context._port["binding:host_id"] = "new-host"
        self.osdb_ports[0]["binding:host_id"] = "new-host"
        self.driver.update_port_postcommit(context)

        self.assertEtcdDeletes(set([ep_deadbeef_key_v3]))
        ep_deadbeef_key_v3 = ep_deadbeef_key_v3.replace("felix--host--1", "new--host")
        ep_deadbeef_value_v3["metadata"]["name"] = ep_deadbeef_value_v3["metadata"][
            "name"
        ].replace("felix--host--1", "new--host")
        ep_deadbeef_value_v3["spec"]["node"] = ep_deadbeef_value_v3["spec"][
            "node"
        ].replace("felix-host-1", "new-host")
        self.assertEtcdWrites(
            {
                ep_deadbeef_key_v3: ep_deadbeef_value_v3,
                self.sg_default_key_v3: self.sg_default_value_v3,
            }
        )

        # Now resync again, moving self.osdb_ports to move port 1 back to the
        # old host felix-host-1.  The effect will be as though we've
        # missed a further update that moved port1 back to felix-host-1; this
        # resync will now discover that.
        _log.info("Resync with existing etcd data")
        self.osdb_ports[0]["binding:host_id"] = "felix-host-1"
        self._trigger_resync()

        self.assertEtcdDeletes(set([ep_deadbeef_key_v3]))
        ep_deadbeef_key_v3 = ep_deadbeef_key_v3.replace("new--host", "felix--host--1")
        ep_deadbeef_value_v3["metadata"]["name"] = ep_deadbeef_value_v3["metadata"][
            "name"
        ].replace("new--host", "felix--host--1")
        ep_deadbeef_value_v3["spec"]["node"] = ep_deadbeef_value_v3["spec"][
            "node"
        ].replace("new-host", "felix-host-1")
        self.assertEtcdWrites(
            {
                ep_deadbeef_key_v3: ep_deadbeef_value_v3,
            }
        )

        # Add another port with an IPv6 address.
        context._port = copy.deepcopy(lib.port3)
        self.osdb_ports.append(context._port)
        self.driver.create_port_postcommit(context)

        ep_hello_key_v3 = (
            "/calico/resources/v3/projectcalico.org/workloadendpoints/"
            + self.namespace
            + "/felix--host--2-openstack-"
            + "instance--3-HELLO--1234--5678"
        )
        ep_hello_value_v3 = {
            "apiVersion": "projectcalico.org/v3",
            "kind": "WorkloadEndpoint",
            "metadata": {
                "annotations": {
                    "openstack.projectcalico.org/network-id": "calico-network-id"
                },
                "name": ("felix--host--2-openstack-instance" + "--3-HELLO--1234--5678"),
                "namespace": self.namespace,
                "labels": {
                    "sg.projectcalico.org/openstack-SGID-default": "My_default_SG",
                    "sg-name.projectcalico.org/openstack-My_default_SG": "SGID-default",
                    "projectcalico.org/namespace": self.namespace,
                    "projectcalico.org/openstack-project-id": "jane3",
                    "projectcalico.org/openstack-project-name": "pname_jane3",
                    "projectcalico.org/openstack-project-parent-id": "gibson",
                    "projectcalico.org/orchestrator": "openstack",
                    "projectcalico.org/openstack-network-name": "calico-network-name",
                },
            },
            "spec": {
                "endpoint": "HELLO-1234-5678",
                "interfaceName": "tapHELLO-1234-",
                "ipNetworks": ["2001:db8:a41:2::12/128"],
                "allowedIps": [],
                "ipv6Gateway": "2001:db8:a41:2::1",
                "mac": "00:11:22:33:44:66",
                "node": "felix-host-2",
                "orchestrator": "openstack",
                "workload": "instance-3",
            },
        }

        expected_writes = {
            ep_hello_key_v3: ep_hello_value_v3,
            self.sg_default_key_v3: self.sg_default_value_v3,
        }
        self.assertEtcdWrites(expected_writes)
        self.assertEtcdDeletes(set())
        self.osdb_ports = [lib.port1, lib.port2, context._port]

        # Create a new security group.
        # Update what the DB's queries should now return.
        self.db.get_security_groups.return_value = [
            {
                "id": "SGID-default",
                "name": "My default SG",
                "security_group_rules": [
                    {
                        "remote_group_id": "SGID-default",
                        "remote_ip_prefix": None,
                        "protocol": -1,
                        "direction": "ingress",
                        "ethertype": "IPv4",
                        "port_range_min": -1,
                    },
                    {
                        "remote_group_id": "SGID-default",
                        "remote_ip_prefix": None,
                        "protocol": -1,
                        "direction": "ingress",
                        "ethertype": "IPv6",
                        "port_range_min": -1,
                    },
                    {
                        "remote_group_id": None,
                        "remote_ip_prefix": None,
                        "protocol": -1,
                        "direction": "egress",
                        "ethertype": "IPv4",
                        "port_range_min": -1,
                    },
                    {
                        "remote_group_id": None,
                        "remote_ip_prefix": None,
                        "protocol": -1,
                        "direction": "egress",
                        "ethertype": "IPv6",
                        "port_range_min": -1,
                    },
                ],
            },
            {
                "id": "SG-1",
                "name": "My first SG",
                "security_group_rules": [
                    {
                        "remote_group_id": "SGID-default",
                        "remote_ip_prefix": None,
                        "protocol": -1,
                        "direction": "ingress",
                        "ethertype": "IPv4",
                        "port_range_min": 5060,
                        "port_range_max": 5061,
                    }
                ],
            },
        ]
        self.db.get_security_group_rules.return_value = [
            {
                "remote_group_id": "SGID-default",
                "remote_ip_prefix": None,
                "protocol": -1,
                "direction": "ingress",
                "ethertype": "IPv4",
                "security_group_id": "SGID-default",
                "port_range_min": -1,
            },
            {
                "remote_group_id": "SGID-default",
                "remote_ip_prefix": None,
                "protocol": -1,
                "direction": "ingress",
                "ethertype": "IPv6",
                "security_group_id": "SGID-default",
                "port_range_min": -1,
            },
            {
                "remote_group_id": None,
                "remote_ip_prefix": None,
                "protocol": -1,
                "direction": "egress",
                "ethertype": "IPv4",
                "security_group_id": "SGID-default",
                "port_range_min": -1,
            },
            {
                "remote_group_id": None,
                "remote_ip_prefix": None,
                "protocol": -1,
                "direction": "egress",
                "security_group_id": "SGID-default",
                "ethertype": "IPv6",
                "port_range_min": -1,
            },
            {
                "remote_group_id": "SGID-default",
                "remote_ip_prefix": None,
                "protocol": -1,
                "direction": "ingress",
                "ethertype": "IPv4",
                "security_group_id": "SG-1",
                "port_range_min": 5060,
                "port_range_max": 5061,
            },
        ]

        # Then, send in an update.
        self.notify_security_group_update(
            "SG-1",
            [
                {
                    "remote_group_id": "SGID-default",
                    "remote_ip_prefix": None,
                    "protocol": -1,
                    "direction": "ingress",
                    "ethertype": "IPv4",
                    "port_range_min": 5060,
                    "port_range_max": 5061,
                }
            ],
            None,
            "rule",
        )

        sg_1_key_v3 = (
            "/calico/resources/v3/projectcalico.org/networkpolicies/"
            + self.namespace
            + "/ossg.default.SG-1"
        )
        sg_1_value_v3 = {
            "apiVersion": "projectcalico.org/v3",
            "kind": "NetworkPolicy",
            "metadata": {"namespace": self.namespace, "name": "ossg.default.SG-1"},
            "spec": {
                "egress": [],
                "ingress": [
                    {
                        "action": "Allow",
                        "destination": {"ports": ["5060:5061"]},
                        "ipVersion": 4,
                        "source": {
                            "selector": (
                                "has(sg.projectcalico.org/openstack-SGID-default)"
                            )
                        },
                    }
                ],
                "selector": "has(sg.projectcalico.org/openstack-SG-1)",
            },
        }

        self.assertEtcdWrites({sg_1_key_v3: sg_1_value_v3})

        # Now change the security group for that port.
        context.original = copy.deepcopy(context._port)
        context.original["security_groups"] = ["SGID-default"]
        context._port["security_groups"] = ["SG-1"]
        self.port_security_group_bindings.pop(2)
        self.port_security_group_bindings.append(
            {"port_id": "HELLO-1234-5678", "security_group_id": "SG-1"}
        )
        self.driver.update_port_postcommit(context)

        del ep_hello_value_v3["metadata"]["labels"][
            "sg.projectcalico.org/openstack-SGID-default"
        ]
        del ep_hello_value_v3["metadata"]["labels"][
            "sg-name.projectcalico.org/openstack-My_default_SG"
        ]
        ep_hello_value_v3["metadata"]["labels"][
            "sg.projectcalico.org/openstack-SG-1"
        ] = "My_first_SG"
        ep_hello_value_v3["metadata"]["labels"][
            "sg-name.projectcalico.org/openstack-My_first_SG"
        ] = "SG-1"
        expected_writes = {
            ep_hello_key_v3: ep_hello_value_v3,
            sg_1_key_v3: sg_1_value_v3,
        }
        self.assertEtcdWrites(expected_writes)

        # Resync with all latest data - expect no etcd writes or deletes.
        _log.info("Resync with existing etcd data")
        self._trigger_resync()
        self.assertEtcdWrites({})
        self.assertEtcdDeletes(set([]))

        # Change SG-1 to allow only port 5060.
        self.db.get_security_groups.return_value[-1] = {
            "id": "SG-1",
            "name": "My first SG",
            "security_group_rules": [
                {
                    "remote_group_id": "SGID-default",
                    "remote_ip_prefix": None,
                    "protocol": -1,
                    "direction": "ingress",
                    "ethertype": "IPv4",
                    "port_range_min": 5060,
                    "port_range_max": 5061,
                }
            ],
        }
        self.db.get_security_group_rules.return_value[-1] = {
            "remote_group_id": "SGID-default",
            "remote_ip_prefix": None,
            "protocol": -1,
            "direction": "ingress",
            "ethertype": "IPv4",
            "security_group_id": "SG-1",
            "port_range_min": 5060,
            "port_range_max": 5060,
        }
        self.notify_security_group_update(
            "SG-1",
            [
                {
                    "remote_group_id": "SGID-default",
                    "remote_ip_prefix": None,
                    "protocol": -1,
                    "direction": "ingress",
                    "ethertype": "IPv4",
                    "port_range_min": 5060,
                    "port_range_max": 5060,
                }
            ],
            None,
            "rule",
        )

        # Expect an etcd write
        sg_1_value_v3["spec"]["ingress"][0]["destination"]["ports"] = [5060]
        self.assertEtcdWrites({sg_1_key_v3: sg_1_value_v3})

        # Resync with only the last port.  Expect the first two ports to be
        # cleaned up.
        self.osdb_ports = [context.original]
        _log.info("Resync with existing etcd data")
        self._trigger_resync()
        self.assertEtcdWrites({})
        self.assertEtcdDeletes(
            set(
                [
                    ep_deadbeef_key_v3,
                    ep_facebeef_key_v3,
                ]
            )
        )

        # Change a small amount of information about the port and the security
        # group. Expect a resync to fix it up.
        self.db.get_security_groups.return_value[-1] = {
            "id": "SG-1",
            "name": "My first SG",
            "security_group_rules": [
                {
                    "remote_group_id": "SGID-default",
                    "remote_ip_prefix": None,
                    "protocol": -1,
                    "direction": "ingress",
                    "ethertype": "IPv4",
                    "port_range_min": 5070,
                    "port_range_max": 5071,
                }
            ],
        }
        self.db.get_security_group_rules.return_value[-1] = {
            "remote_group_id": "SGID-default",
            "remote_ip_prefix": None,
            "protocol": -1,
            "direction": "ingress",
            "ethertype": "IPv4",
            "security_group_id": "SG-1",
            "port_range_min": 5070,
            "port_range_max": 5070,
        }
        old_ips = self.osdb_ports[0]["fixed_ips"]
        self.osdb_ports[0]["fixed_ips"] = [
            {"subnet_id": "subnet-id-10.65.0--24", "ip_address": "10.65.0.188"}
        ]
        _log.info("Resync with edited data")
        self._trigger_resync()

        ep_hello_value_v3["spec"]["ipNetworks"] = ["10.65.0.188/32"]
        ep_hello_value_v3["spec"]["ipv4Gateway"] = "10.65.0.1"
        del ep_hello_value_v3["spec"]["ipv6Gateway"]
        sg_1_value_v3["spec"]["ingress"][0]["destination"]["ports"] = [5070]
        expected_writes = {
            ep_hello_key_v3: ep_hello_value_v3,
            sg_1_key_v3: sg_1_value_v3,
        }
        self.assertEtcdWrites(expected_writes)
        self.assertEtcdDeletes(set())

        # Change network used
        _log.info("Change network used by endpoint HELLO")
        context._port["network_id"] = "calico-other-network-id"
        self.osdb_ports[0]["network_id"] = "calico-other-network-id"
        self.driver.update_port_postcommit(context)

        # Expected changes
        ep_hello_value_v3["metadata"]["labels"][
            "projectcalico.org/openstack-network-name"
        ] = "my-first-network"
        ep_hello_value_v3["metadata"]["annotations"][
            "openstack.projectcalico.org/network-id"
        ] = "calico-other-network-id"
        expected_writes = {
            ep_hello_key_v3: ep_hello_value_v3,
            sg_1_key_v3: sg_1_value_v3,
        }
        self.assertEtcdWrites(expected_writes)
        self.assertEtcdDeletes(set())

        # Add a QoS policy.
        context._port["qos_policy_id"] = "1"
        self.osdb_ports[0]["qos_policy_id"] = "1"
        self.driver.update_port_postcommit(context)

        # Expected changes
        ep_hello_value_v3["spec"]["qosControls"] = {
            "egressBandwidth": 10000000,
            "egressBurst": 4294967296,
        }
        expected_writes = {
            ep_hello_key_v3: ep_hello_value_v3,
            sg_1_key_v3: sg_1_value_v3,
        }
        self.assertEtcdWrites(expected_writes)
        self.assertEtcdDeletes(set())

        # Add configuration for QoS settings that are not represented on the
        # Neutron API.
        lib.m_oslo_config.cfg.CONF.calico.max_ingress_connections_per_port = 10
        lib.m_oslo_config.cfg.CONF.calico.max_egress_connections_per_port = 20
        lib.m_oslo_config.cfg.CONF.calico.ingress_burst_bits = 31000
        lib.m_oslo_config.cfg.CONF.calico.egress_burst_bits = 41000
        lib.m_oslo_config.cfg.CONF.calico.ingress_minburst_bytes = 1651
        lib.m_oslo_config.cfg.CONF.calico.egress_minburst_bytes = 1761
        lib.m_oslo_config.cfg.CONF.calico.ingress_burst_packets = 81
        lib.m_oslo_config.cfg.CONF.calico.egress_burst_packets = 91
        self.driver.update_port_postcommit(context)

        # Expected changes
        ep_hello_value_v3["spec"]["qosControls"] = {
            "egressBandwidth": 10000000,
            "egressBurst": 41000,
            "ingressMaxConnections": 10,
            "egressMaxConnections": 20,
        }
        expected_writes = {
            ep_hello_key_v3: ep_hello_value_v3,
            sg_1_key_v3: sg_1_value_v3,
        }
        self.assertEtcdWrites(expected_writes)
        self.assertEtcdDeletes(set())

        # Change to a QoS policy that will set all possible settings.
        context._port["qos_policy_id"] = "2"
        self.osdb_ports[0]["qos_policy_id"] = "2"
        self.driver.update_port_postcommit(context)

        # Expected changes
        ep_hello_value_v3["spec"]["qosControls"] = {
            "ingressBandwidth": 1000,
            "ingressBurst": 31000,
            "ingressPeakrate": 2000,
            "ingressMinburst": 1651,
            "egressBandwidth": 3000,
            "egressBurst": 41000,
            "egressPeakrate": 4000,
            "egressMinburst": 1761,
            "ingressPacketRate": 5000,
            "egressPacketRate": 6000,
            "ingressMaxConnections": 10,
            "egressMaxConnections": 20,
            "ingressPacketBurst": 81,
            "egressPacketBurst": 91,
        }
        expected_writes = {
            ep_hello_key_v3: ep_hello_value_v3,
            sg_1_key_v3: sg_1_value_v3,
        }
        self.assertEtcdWrites(expected_writes)
        self.assertEtcdDeletes(set())

        # Reset for future tests.
        lib.m_oslo_config.cfg.CONF.calico.max_ingress_connections_per_port = 0
        lib.m_oslo_config.cfg.CONF.calico.max_egress_connections_per_port = 0
        lib.m_oslo_config.cfg.CONF.calico.ingress_burst_bits = 0
        lib.m_oslo_config.cfg.CONF.calico.egress_burst_bits = 0
        lib.m_oslo_config.cfg.CONF.calico.ingress_minburst_bytes = 0
        lib.m_oslo_config.cfg.CONF.calico.egress_minburst_bytes = 0
        lib.m_oslo_config.cfg.CONF.calico.ingress_burst_packets = 0
        lib.m_oslo_config.cfg.CONF.calico.egress_burst_packets = 0

        # Set a QoS policy on the network instead of directly on the port.
        _log.debug("Test getting QoS policy from network object")
        del self.osdb_ports[0]["qos_policy_id"]
        self.osdb_ports[0]["qos_network_policy_id"] = "1"
        self.driver.update_port_postcommit(context)

        # Expected changes
        ep_hello_value_v3["spec"]["qosControls"] = {
            "egressBandwidth": 10000000,
            "egressBurst": 4294967296,
        }
        expected_writes = {
            ep_hello_key_v3: ep_hello_value_v3,
            sg_1_key_v3: sg_1_value_v3,
        }
        self.assertEtcdWrites(expected_writes)
        self.assertEtcdDeletes(set())

        # Remove the QoS policy from the network again.
        _log.debug("Retest after removing all QoS policy")
        del self.osdb_ports[0]["qos_network_policy_id"]
        self.driver.update_port_postcommit(context)

        # Expected changes
        del ep_hello_value_v3["spec"]["qosControls"]
        expected_writes = {
            ep_hello_key_v3: ep_hello_value_v3,
            sg_1_key_v3: sg_1_value_v3,
        }
        self.assertEtcdWrites(expected_writes)
        self.assertEtcdDeletes(set())

        # Reset the state for safety.
        self.osdb_ports[0]["fixed_ips"] = old_ips

        self.db.get_security_groups.return_value[-1] = {
            "id": "SG-1",
            "name": "My first SG",
            "security_group_rules": [
                {
                    "remote_group_id": "SGID-default",
                    "remote_ip_prefix": None,
                    "protocol": -1,
                    "direction": "ingress",
                    "ethertype": "IPv4",
                    "port_range_min": 5060,
                    "port_range_max": 5061,
                }
            ],
        }
        self.db.get_security_group_rules.return_value[-1] = {
            "remote_group_id": "SGID-default",
            "remote_ip_prefix": None,
            "protocol": -1,
            "direction": "ingress",
            "ethertype": "IPv4",
            "security_group_id": "SG-1",
            "port_range_min": 5060,
            "port_range_max": 5060,
        }


class TestPluginEtcd(TestPluginEtcdBase):
    # Tests for the Calico mechanism driver.  This covers the mainline function
    # and the periodic resync thread.

    def test_start_no_ports(self):
        """Startup with no ports or existing etcd data."""
        # Allow the etcd transport's resync thread to run. The last thing it
        # does is write the Felix config, so let it run three reads.

        self.do_post_fork_actions("uuid-start-no-ports")

        self.assertEtcdWrites(self.initial_etcd3_writes)

    def test_etcd_reset(self):
        for n in range(1, 20):
            _log.info("Reset etcd data after %s reads/writes/deletes", n)
            self.reset_etcd_after = n
            self.test_start_two_ports()
            self.etcd_data = {}

    def test_noop_entry_points(self):
        """test_noop_entry_points

        Call the mechanism driver entry points that are currently
        implemented as no-ops (because Calico function does not need
        them).
        """
        self.driver.delete_network_postcommit(None)
        self.driver.create_network_postcommit(None)

    def test_subnet_hooks(self):
        """Test subnet creation, update and deletion hooks."""

        # Simulate some legacy (pre-multi-region) subnet data.
        self.etcd_data = {
            "/calico/dhcp/v1/subnet/subnet-id-10.65.0--24": json.dumps(
                {
                    "network_id": "net-id-1",
                    "cidr": "10.65.0.0/24",
                    "gateway_ip": "10.65.0.1",
                    "host_routes": [
                        {"destination": "11.11.0.0/16", "nexthop": "10.65.0.1"}
                    ],
                }
            ),
        }

        # Allow the etcd transport's resync thread to run.  Expect the usual
        # writes.
        self.do_post_fork_actions("uuid-subnet-hooks")

        expected_writes = copy.deepcopy(self.initial_etcd3_writes)
        expected_writes[
            "/calico/resources/v3/projectcalico.org/clusterinformations/" + "default"
        ]["spec"]["clusterGUID"] = "uuid-subnet-hooks"
        self.assertEtcdWrites(expected_writes)

        # Check that the legacy data has been cleaned up.
        self.assertEtcdDeletes(
            set(
                [
                    "/calico/dhcp/v1/subnet/subnet-id-10.65.0--24",
                ]
            )
        )

        # Define two subnets.
        subnet1 = {
            "network_id": "net-id-1",
            "enable_dhcp": True,
            "id": "subnet-id-10.65.0--24",
            "cidr": "10.65.0.0/24",
            "gateway_ip": "10.65.0.1",
            "host_routes": [{"destination": "11.11.0.0/16", "nexthop": "10.65.0.1"}],
            "dns_nameservers": [],
        }
        subnet2 = {
            "network_id": "net-id-2",
            "enable_dhcp": False,
            "id": "subnet-id-10.28.0--24",
            "cidr": "10.28.0.0/24",
            "gateway_ip": "10.28.0.1",
            "host_routes": [],
            "dns_nameservers": ["172.18.10.55"],
        }
        self.osdb_subnets = [subnet1, subnet2]

        # Notify creation of subnet1, and expect corresponding etcd write.
        context = self.make_context()
        context.current = subnet1
        self.driver.create_subnet_postcommit(context)
        self.assertEtcdWrites(
            {
                "/calico/dhcp/v2/no-region/subnet/subnet-id-10.65.0--24": {
                    "network_id": "net-id-1",
                    "cidr": "10.65.0.0/24",
                    "gateway_ip": "10.65.0.1",
                    "host_routes": [
                        {"destination": "11.11.0.0/16", "nexthop": "10.65.0.1"}
                    ],
                }
            }
        )

        # Notify creation of subnet2, and expect no etcd write as this subnet
        # is not DHCP-enabled.
        context.current = subnet2
        self.driver.create_subnet_postcommit(context)
        self.assertEtcdWrites({})

        # Re-run the resync.  Expect no change in etcd subnet data.
        self._trigger_resync()
        self.assertEtcdWrites({})
        self.assertEtcdDeletes(set())

        # Update subnet1 so as not to be DHCP-enabled.
        subnet1["enable_dhcp"] = False
        context.current = subnet1
        self.driver.update_subnet_postcommit(context)
        self.assertEtcdDeletes(
            set(["/calico/dhcp/v2/no-region/subnet/subnet-id-10.65.0--24"])
        )

        # Update subnet2 to be DHCP-enabled.
        subnet2["enable_dhcp"] = True
        context.current = subnet2
        self.driver.update_subnet_postcommit(context)
        self.assertEtcdWrites(
            {
                "/calico/dhcp/v2/no-region/subnet/subnet-id-10.28.0--24": {
                    "network_id": "net-id-2",
                    "cidr": "10.28.0.0/24",
                    "gateway_ip": "10.28.0.1",
                    "host_routes": [],
                    "dns_servers": ["172.18.10.55"],
                }
            }
        )

        # Do a resync where we simulate the etcd data having been lost.
        with lib.FixedUUID("uuid-subnet-hooks-2"):
            self.etcd_data = {}
            self._trigger_resync()

        expected_writes[
            "/calico/resources/v3/projectcalico.org/clusterinformations/" + "default"
        ]["spec"]["clusterGUID"] = "uuid-subnet-hooks-2"
        expected_writes.update(
            {
                "/calico/dhcp/v2/no-region/subnet/subnet-id-10.28.0--24": {
                    "network_id": "net-id-2",
                    "cidr": "10.28.0.0/24",
                    "gateway_ip": "10.28.0.1",
                    "host_routes": [],
                    "dns_servers": ["172.18.10.55"],
                },
            }
        )
        self.assertEtcdWrites(expected_writes)
        self.assertEtcdDeletes(set())

        # Do a resync where we simulate having missed a dynamic update that
        # changed which subnets where DHCP-enabled.
        subnet1["enable_dhcp"] = True
        subnet2["enable_dhcp"] = False
        self._trigger_resync()
        self.assertEtcdWrites(
            {
                "/calico/dhcp/v2/no-region/subnet/subnet-id-10.65.0--24": {
                    "network_id": "net-id-1",
                    "cidr": "10.65.0.0/24",
                    "gateway_ip": "10.65.0.1",
                    "host_routes": [
                        {"destination": "11.11.0.0/16", "nexthop": "10.65.0.1"}
                    ],
                }
            }
        )
        self.assertEtcdDeletes(
            set(["/calico/dhcp/v2/no-region/subnet/subnet-id-10.28.0--24"])
        )

        # Do a resync where we simulate having missed a dynamic update that
        # changed a Calico-relevant property of a DHCP-enabled subnet.
        subnet1["gateway_ip"] = "10.65.0.2"
        self._trigger_resync()
        self.assertEtcdWrites(
            {
                "/calico/dhcp/v2/no-region/subnet/subnet-id-10.65.0--24": {
                    "network_id": "net-id-1",
                    "cidr": "10.65.0.0/24",
                    "gateway_ip": "10.65.0.2",
                    "host_routes": [
                        {"destination": "11.11.0.0/16", "nexthop": "10.65.0.1"}
                    ],
                }
            }
        )
        self.assertEtcdDeletes(set())

        # Delete subnet2.  No etcd effect because it was already deleted from
        # etcd above.
        context.current = subnet2
        self.osdb_subnets = [subnet1]
        self.driver.delete_subnet_postcommit(context)
        self.assertEtcdDeletes(set())

        # Delete subnet1.
        context.current = subnet1
        self.osdb_subnets = []
        self.driver.delete_subnet_postcommit(context)
        self.assertEtcdDeletes(
            set(["/calico/dhcp/v2/no-region/subnet/subnet-id-10.65.0--24"])
        )

    # CAS retry coverage --------------------------------------------------
    #
    # The mock framework's ``etcd3gw_client_transaction`` validates that production
    # passes the correct mod_revision in its CAS targets, but nothing in the
    # steady-state tests exercises what happens when the CAS itself loses.  The tests
    # below force CAS conflicts so the retry-then-succeed and retry-then-exhaust
    # branches are actually run -- the whole point of the sync-shape work.

    def _inject_cas_conflicts(self, n):
        """Force the next ``n`` clientv3.transaction calls to report CAS-failed;
        subsequent calls fall through to the normal mock.

        Returns a no-arg getter for the number of conflicts still pending (useful for
        asserting that the injected failures were actually consumed).

        Defensive housekeeping: setUp re-creates ``self.clientv3`` from scratch on each
        test, so the closure we install here would already be discarded with the old
        mock at the next test's setUp.  Register an ``addCleanup`` anyway so the
        side_effect is restored even if a future setUp refactor stops rebuilding the
        mock -- the cost is one line and the failure mode would otherwise be a confusing
        cross-test interaction.
        """
        real_txn = self.etcd3gw_client_transaction
        remaining = [n]

        def maybe_fail(txn):
            if remaining[0] > 0:
                remaining[0] -= 1
                _log.info(
                    "Test: injecting CAS conflict (remaining after: %d)",
                    remaining[0],
                )
                return {"succeeded": False}
            return real_txn(txn)

        self.clientv3.transaction.side_effect = maybe_fail
        self.addCleanup(setattr, self.clientv3.transaction, "side_effect", real_txn)
        return lambda: remaining[0]

    def test_subnet_cas_retry_after_conflict(self):
        """First CAS attempt loses, retry re-reads and succeeds.

        Without the retry loop the lost CAS would silently drop our update; the fact
        that the subnet ends up in etcd here proves the retry path runs.
        """
        subnet = {
            "network_id": "net-id-cas",
            "enable_dhcp": True,
            "id": "subnet-id-cas-retry",
            "cidr": "10.99.0.0/24",
            "gateway_ip": "10.99.0.1",
            "host_routes": [],
            "dns_nameservers": [],
        }
        self.osdb_subnets = [subnet]

        remaining = self._inject_cas_conflicts(1)

        context = self.make_context()
        context.current = subnet
        self.driver.create_subnet_postcommit(context)

        # The injected conflict was consumed.
        self.assertEqual(remaining(), 0)
        # Two transactions: the forced failure + the successful retry.
        self.assertEqual(self.clientv3.transaction.call_count, 2)
        # The subnet ended up in etcd despite the first failure.
        self.assertEtcdWrites(
            {
                "/calico/dhcp/v2/no-region/subnet/subnet-id-cas-retry": {
                    "network_id": "net-id-cas",
                    "cidr": "10.99.0.0/24",
                    "gateway_ip": "10.99.0.1",
                    "host_routes": [],
                }
            }
        )

    def test_subnet_cas_exhaustion(self):
        """All ``MAX_CAS_ATTEMPTS`` lose -- bail with WARNING, no write.

        Persistent drift is the expected outcome (repaired by the next resync); the
        contract is that we DO NOT keep retrying forever and DO emit a warning so an
        operator can correlate.
        """
        subnet = {
            "network_id": "net-id-cas",
            "enable_dhcp": True,
            "id": "subnet-id-cas-exhaust",
            "cidr": "10.98.0.0/24",
            "gateway_ip": "10.98.0.1",
            "host_routes": [],
            "dns_nameservers": [],
        }
        self.osdb_subnets = [subnet]

        # Many more conflicts than the retry budget, so we know the bail-out is taken
        # explicitly rather than tripping over a boundary.
        remaining = self._inject_cas_conflicts(MAX_CAS_ATTEMPTS + 3)

        context = self.make_context()
        context.current = subnet
        with mock.patch.object(subnets_mod.LOG, "warning") as warning:
            self.driver.create_subnet_postcommit(context)

        # Exactly MAX_CAS_ATTEMPTS transactions attempted, then bail.
        self.assertEqual(self.clientv3.transaction.call_count, MAX_CAS_ATTEMPTS)

        # The injected failures past the retry budget were not consumed, confirming the
        # loop bailed rather than spinning further.
        self.assertEqual(remaining(), 3)

        # Warning is logged with the subnet ID (part of the etcd key) so operators can
        # correlate.
        warning.assert_called_once()
        self.assertIn(
            "subnet-id-cas-exhaust", " ".join(str(a) for a in warning.call_args.args)
        )

        # Nothing made it into etcd.
        self.assertEtcdWrites({})
        self.assertEtcdDeletes(set())

    def test_check_segment_for_agent(self):
        """Test the mechanism driver's check_segment_for_agent entry point."""
        # Simulate ML2 asking the driver if it can handle a port.
        self.assertTrue(
            self.driver.check_segment_for_agent(
                {mech_calico.api.NETWORK_TYPE: "flat", mech_calico.api.ID: "shiny"},
                mech_calico.constants.AGENT_TYPE_DHCP,
            )
        )

        # Simulate ML2 asking the driver if it can handle a port that
        # it can't handle.
        self.assertFalse(
            self.driver.check_segment_for_agent(
                {mech_calico.api.NETWORK_TYPE: "vlan", mech_calico.api.ID: "not-shiny"},
                mech_calico.constants.AGENT_TYPE_DHCP,
            )
        )

    def test_get_vif_details_derives_tap_mac_from_port_mac(self):
        """tap MAC must match what the VM's ARP cache expects.

        We reproduce older libvirt's implicit derivation (first octet -> 0xfe) so that
        the tap MAC seen after a live migration to a libvirt >= 9.5.0 destination
        matches the one the source's libvirt set.
        """
        context = mock.MagicMock()
        context.current = {"mac_address": "fa:16:3e:aa:bb:cc"}
        details = self.driver.get_vif_details(context, agent=None, segment=None)
        self.assertEqual(details["mac_address"], "fe:16:3e:aa:bb:cc")
        # port_filter (and any other keys the base class populated) still
        # flow through.
        self.assertTrue(details["port_filter"])

    def test_get_vif_details_falls_back_when_port_mac_missing(self):
        context = mock.MagicMock()
        context.current = {}
        details = self.driver.get_vif_details(context, agent=None, segment=None)
        self.assertEqual(details["mac_address"], mech_calico.DEFAULT_TAP_MAC)

    def test_get_vif_details_falls_back_on_malformed_port_mac(self):
        context = mock.MagicMock()
        context.current = {"mac_address": "not-a-mac"}
        details = self.driver.get_vif_details(context, agent=None, segment=None)
        self.assertEqual(details["mac_address"], mech_calico.DEFAULT_TAP_MAC)

    def test_neutron_rule_to_etcd_rule_icmp(self):
        # No type/code specified
        self.assertNeutronToEtcd(
            _neutron_rule_from_dict(
                {
                    "ethertype": "IPv4",
                    "protocol": "icmp",
                }
            ),
            {"action": "Allow", "ipVersion": 4, "protocol": "ICMP"},
        )
        # Type/code wildcarded, same as above.
        self.assertNeutronToEtcd(
            _neutron_rule_from_dict(
                {
                    "ethertype": "IPv4",
                    "protocol": "icmp",
                    "port_range_min": -1,
                    "port_range_max": -1,
                }
            ),
            {"action": "Allow", "ipVersion": 4, "protocol": "ICMP"},
        )
        # Type and code.
        self.assertNeutronToEtcd(
            _neutron_rule_from_dict(
                {
                    "ethertype": "IPv4",
                    "protocol": "icmp",
                    "port_range_min": 123,
                    "port_range_max": 100,
                }
            ),
            {
                "icmp": {"code": 100, "type": 123},
                "protocol": "ICMP",
                "ipVersion": 4,
                "action": "Allow",
            },
        )
        # Numeric type.
        self.assertNeutronToEtcd(
            _neutron_rule_from_dict(
                {
                    "ethertype": "IPv4",
                    "protocol": 123,
                    "direction": "egress",
                    "remote_group_id": "foobar",
                }
            ),
            {
                "ipVersion": 4,
                "protocol": 123,
                "destination": {
                    "selector": "has(sg.projectcalico.org/openstack-foobar)"
                },
                "action": "Allow",
            },
        )
        # Type and code, IPv6.
        self.assertNeutronToEtcd(
            _neutron_rule_from_dict(
                {
                    "ethertype": "IPv6",
                    "protocol": "icmp",
                    "port_range_min": 123,
                    "port_range_max": 100,
                }
            ),
            {
                "ipVersion": 6,
                "protocol": "ICMPv6",
                "icmp": {"type": 123, "code": 100},
                "action": "Allow",
            },
        )

    def test_neutron_rule_to_etcd_rule_protocol_name(self):
        for (
            neutron_protocol_spec,
            calico_protocol_spec,
        ) in lib.m_neutron_lib.constants.IP_PROTOCOL_MAP.items():
            if neutron_protocol_spec in ("icmp", "ipv6-icmp"):
                # _neutron_rule_to_etcd_rule maps these to Calico's ICMP and
                # ICMPv6 names before it consults IP_PROTOCOL_MAP, so they do
                # not follow the name-to-number rule the rest of the map does.
                # Covered by the ICMP tests above.
                continue

            self.assertNeutronToEtcd(
                _neutron_rule_from_dict(
                    {
                        "protocol": neutron_protocol_spec,
                    }
                ),
                {
                    "action": "Allow",
                    "ipVersion": 4,
                    "protocol": calico_protocol_spec,
                },
            )

    def test_neutron_rule_to_etcd_rule_protocol_any(self):
        for protocol_spec in ["any", 0]:
            self.assertNeutronToEtcd(
                _neutron_rule_from_dict(
                    {
                        "protocol": protocol_spec,
                    }
                ),
                {
                    "action": "Allow",
                    "ipVersion": 4,
                },
            )

    # Note on the protocol numbers expected below.  Calico's protocol field
    # takes either a name or an IANA number, and neutron's IP_PROTOCOL_MAP has
    # an entry for "tcp", so _neutron_rule_to_etcd_rule maps it to 6 rather
    # than falling through to its upper-casing default.  These tests used to
    # expect "TCP", which only looked right because the test lib faked
    # IP_PROTOCOL_MAP with three entries that did not include "tcp".
    #
    # "TCP" would read better in the resulting policy, but emitting the number
    # is long-standing behaviour that no one has ever complained about, and
    # changing it would change what we write to etcd.  So we deliberately
    # leave it alone: this is a deliberate expectation, not an oversight.

    def test_sg_rule_ingress_no_remote_ip_prefix(self):
        # SG ingress rule with ports but no remote IP prefix
        self.assertNeutronToEtcd(
            _neutron_rule_from_dict(
                {
                    "protocol": "tcp",
                    "port_range_min": 25,
                    "port_range_max": 34,
                }
            ),
            {
                "action": "Allow",
                "destination": {"ports": ["25:34"]},
                "ipVersion": 4,
                "protocol": 6,
            },
        )

    def test_sg_rule_egress_no_remote_ip_prefix(self):
        # SG egress rule with ports but no remote IP prefix
        self.assertNeutronToEtcd(
            _neutron_rule_from_dict(
                {
                    "direction": "egress",
                    "protocol": "tcp",
                    "port_range_min": 25,
                    "port_range_max": 34,
                }
            ),
            {
                "action": "Allow",
                "destination": {"ports": ["25:34"]},
                "ipVersion": 4,
                "protocol": 6,
            },
        )

    def test_sg_rule_ingress_with_remote_ip_prefix(self):
        # SG ingress rule with ports and remote IP prefix
        self.assertNeutronToEtcd(
            _neutron_rule_from_dict(
                {
                    "protocol": "tcp",
                    "remote_ip_prefix": "1.2.3.0/24",
                    "port_range_min": 25,
                    "port_range_max": 34,
                }
            ),
            {
                "action": "Allow",
                "destination": {"ports": ["25:34"]},
                "ipVersion": 4,
                "protocol": 6,
                "source": {"nets": ["1.2.3.0/24"]},
            },
        )

    def test_sg_rule_egress_with_remote_ip_prefix(self):
        # SG egress rule with ports and remote IP prefix
        self.assertNeutronToEtcd(
            _neutron_rule_from_dict(
                {
                    "direction": "egress",
                    "protocol": "tcp",
                    "remote_ip_prefix": "1.2.3.0/24",
                    "port_range_min": 25,
                    "port_range_max": 34,
                }
            ),
            {
                "action": "Allow",
                "destination": {"nets": ["1.2.3.0/24"], "ports": ["25:34"]},
                "ipVersion": 4,
                "protocol": 6,
            },
        )

    def assertNeutronToEtcd(self, neutron_rule, exp_etcd_rule):
        etcd_rule = policy._neutron_rule_to_etcd_rule(neutron_rule)
        self.assertEqual(exp_etcd_rule, etcd_rule)

    def test_profile_prefixing(self):
        """Startup with existing profile data from another orchestrator."""

        # Check that we don't delete the other orchestrator's profile data.
        selector = "has(sg.projectcalico.org/openstack-SGID-default)"
        self.etcd_data = {
            "/calico/resources/v3/projectcalico.org/networkpolicies/"
            + "mesos/profile-1": json.dumps(
                {
                    "apiVersion": "projectcalico.org/v3",
                    "kind": "NetworkPolicy",
                    "metadata": {"name": "mesos-profile-1"},
                    "spec": {
                        "egress": [
                            {"action": "Allow", "ipVersion": 4},
                            {"action": "Allow", "ipVersion": 6},
                        ],
                        "ingress": [
                            {
                                "action": "Allow",
                                "ipVersion": 4,
                                "source": {"selector": selector},
                            },
                            {
                                "action": "Allow",
                                "ipVersion": 6,
                                "source": {"selector": selector},
                            },
                        ],
                        "selector": "has(sg.projectcalico.org/openstack-SGID-default)",
                    },
                }
            )
        }
        self.do_post_fork_actions("uuid-profile-prefixing")

        expected_writes = copy.deepcopy(self.initial_etcd3_writes)
        expected_writes[
            "/calico/resources/v3/projectcalico.org/clusterinformations/" + "default"
        ]["spec"]["clusterGUID"] = "uuid-profile-prefixing"
        self.assertEtcdWrites(expected_writes)
        self.assertEtcdDeletes(set())

    def test_policy_coexistence(self):
        """Coexistence with other data in the 'openstack' namespace.

        Check that we _do_ clean up old policy data that has our prefix, but
        _don't_ touch policies without our prefix.
        """

        # Start up with two existing policies in the 'openstack'
        # namespace.
        self.etcd_data = {
            "/calico/resources/v3/projectcalico.org/networkpolicies/"
            + "openstack/customer-policy-1": json.dumps(
                {
                    "apiVersion": "projectcalico.org/v3",
                    "kind": "NetworkPolicy",
                    "metadata": {
                        "name": "customer-policy-2",
                        "namespace": "openstack",
                    },
                    "spec": {
                        "selector": "has(sg.projectcalico.org/openstack-SGID-default)"
                    },
                }
            ),
            "/calico/resources/v3/projectcalico.org/networkpolicies/"
            + "openstack/ossg.default.SOME_OLD_SG": json.dumps(
                {
                    "apiVersion": "projectcalico.org/v3",
                    "kind": "NetworkPolicy",
                    "metadata": {
                        "name": "ossg.default.SOME_OLD_SG",
                        "namespace": "openstack",
                    },
                    "spec": {
                        "selector": "has(sg.projectcalico.org/openstack-SOME_OLD_SG)"
                    },
                }
            ),
        }
        self.do_post_fork_actions("uuid-profile-prefixing")

        expected_writes = copy.deepcopy(self.initial_etcd3_writes)
        expected_writes[
            "/calico/resources/v3/projectcalico.org/clusterinformations/" + "default"
        ]["spec"]["clusterGUID"] = "uuid-profile-prefixing"
        self.assertEtcdWrites(expected_writes)

        # We should clean up the old 'ossg.default.' policy, but not the
        # customer one.
        self.assertEtcdDeletes(
            set(
                [
                    "/calico/resources/v3/projectcalico.org/networkpolicies/"
                    + "openstack/ossg.default.SOME_OLD_SG"
                ]
            )
        )

    def test_old_openstack_data(self):
        """Startup with existing but old OpenStack profile data."""

        # Check that we clean up policy data that we created, but not policy
        # data that the user created.
        our_policy_string = json.dumps(
            {
                "apiVersion": "projectcalico.org/v3",
                "kind": "NetworkPolicy",
                "metadata": {"namespace": "openstack", "name": "ossg.default.OLD"},
                "spec": {
                    "egress": [
                        {"action": "Allow", "ipVersion": 4},
                        {"action": "Allow", "ipVersion": 6},
                    ],
                    "ingress": [
                        {
                            "action": "Allow",
                            "ipVersion": 4,
                            "source": {
                                "selector": "has(sg.projectcalico.org/openstack-OLD)"
                            },
                        },
                        {
                            "action": "Allow",
                            "ipVersion": 6,
                            "source": {
                                "selector": "has(sg.projectcalico.org/openstack-OLD)"
                            },
                        },
                    ],
                    "selector": "has(sg.projectcalico.org/openstack-OLD)",
                },
            }
        )
        user_policy_string = our_policy_string.replace("ossg", "user")
        self.etcd_data = {
            "/calico/resources/v3/projectcalico.org/networkpolicies/"
            + "openstack/ossg.default.OLD": our_policy_string,
            "/calico/resources/v3/projectcalico.org/networkpolicies/"
            + "openstack/user.default.OLD": user_policy_string,
        }
        self.do_post_fork_actions("uuid-old-data")

        expected_writes = copy.deepcopy(self.initial_etcd3_writes)
        expected_writes[
            "/calico/resources/v3/projectcalico.org/clusterinformations/" + "default"
        ]["spec"]["clusterGUID"] = "uuid-old-data"
        self.assertEtcdWrites(expected_writes)
        self.assertEtcdDeletes(
            set(
                [
                    "/calico/resources/v3/projectcalico.org/networkpolicies/"
                    + "openstack/ossg.default.OLD",
                ]
            )
        )


class TestNarrowResync(TestPluginEtcdBase):
    """Tests for the narrow-scope resync path (calico-resync --port etc.)."""

    def _do_initial_all_resync(self, uuid="uuid-narrow-init"):
        """Set up a couple of ports and run a full resync to populate etcd."""
        self.osdb_networks = [lib.network1, lib.network2]
        self.osdb_ports = [lib.port1, lib.port2]
        self.do_post_fork_actions(uuid)
        # Clear writes so the per-test assertions see only the narrow resync's effect.
        self.recent_writes = {}
        self.recent_deletes = set()

    def test_port_narrow_resync_no_op_when_correct(self):
        """Narrow resync of a port already correct in etcd writes nothing."""
        self._do_initial_all_resync()
        result = self._trigger_resync(ports=[lib.port1["id"]])
        self.assertTrue(result.ok)
        self.assertEqual(result.phases["endpoints"]["correct"], 1)
        self.assertEqual(result.phases["endpoints"]["updated"], 0)
        self.assertEqual(result.phases["endpoints"]["created"], 0)
        self.assertEqual(self.recent_writes, {})

    def test_port_narrow_resync_recreates_after_etcd_loss(self):
        """If etcd has lost the WEP, a narrow port resync recreates it."""
        self._do_initial_all_resync()
        # Clobber the etcd-side state for port1 only.
        ep_key = next(
            k for k in self.etcd_data if "workloadendpoints" in k and "DEADBEEF" in k
        )
        del self.etcd_data[ep_key]
        result = self._trigger_resync(ports=[lib.port1["id"]])
        self.assertTrue(result.ok)
        self.assertEqual(result.phases["endpoints"]["created"], 1)
        self.assertIn(ep_key, self.recent_writes)

    def test_subnet_narrow_resync_writes_only_when_changed(self):
        """Narrow subnet resync only updates when the subnet has changed."""
        subnet = {
            "network_id": "net-id-1",
            "enable_dhcp": True,
            "id": "subnet-narrow-1",
            "cidr": "10.99.0.0/24",
            "gateway_ip": "10.99.0.1",
            "host_routes": [],
            "dns_nameservers": [],
        }
        self.osdb_subnets = [subnet]
        # First narrow resync: subnet missing in etcd, gets created.
        result = self._trigger_resync(subnets=[subnet["id"]])
        self.assertTrue(result.ok)
        self.assertEqual(result.phases["subnets"]["created"], 1)
        self.recent_writes = {}
        # Second narrow resync, no change: zero writes, marked correct.
        result = self._trigger_resync(subnets=[subnet["id"]])
        self.assertTrue(result.ok)
        self.assertEqual(result.phases["subnets"]["correct"], 1)
        self.assertEqual(result.phases["subnets"]["updated"], 0)
        self.assertEqual(self.recent_writes, {})

    def test_subnet_narrow_resync_deletes_when_gone(self):
        """If a subnet is gone from Neutron, narrow resync deletes from etcd."""
        subnet = {
            "network_id": "net-id-1",
            "enable_dhcp": True,
            "id": "subnet-narrow-2",
            "cidr": "10.98.0.0/24",
            "gateway_ip": "10.98.0.1",
            "host_routes": [],
            "dns_nameservers": [],
        }
        self.osdb_subnets = [subnet]
        # Populate etcd by way of an initial narrow create.
        self._trigger_resync(subnets=[subnet["id"]])
        self.recent_writes = {}
        # Subnet vanishes from Neutron.
        self.osdb_subnets = []
        result = self._trigger_resync(subnets=[subnet["id"]])
        self.assertTrue(result.ok)
        self.assertEqual(result.phases["subnets"]["deleted"], 1)
        # The etcd key for the deleted subnet should be in recent_deletes.
        expected_key = "/calico/dhcp/v2/no-region/subnet/subnet-narrow-2"
        self.assertIn(expected_key, self.recent_deletes)

    def test_security_group_narrow_resync_no_op_when_correct(self):
        """Narrow SG resync is a no-op when the NetworkPolicy is correct."""
        self._do_initial_all_resync()
        result = self._trigger_resync(security_groups=["SGID-default"])
        self.assertTrue(result.ok)
        self.assertEqual(result.phases["policy"]["correct"], 1)
        self.assertEqual(result.phases["policy"]["updated"], 0)
        self.assertEqual(self.recent_writes, {})


class TestLiveMigration(TestPluginEtcdBase):
    """Tests for OpenStack live migration handling."""

    # Port data used by these tests.  Deep-copied from lib.port1 to
    # avoid mutating the shared module-level dict.
    SOURCE_HOST = "felix-host-1"
    DEST_HOST = "dest-host"

    def _do_initial_resync(self):
        """Run initial resync to set up the driver state."""
        self.port = copy.deepcopy(lib.port1)
        self.osdb_networks = [lib.network1]
        self.osdb_ports = [self.port]
        self.do_post_fork_actions("uuid-lm-test")
        # Clear initial writes.
        self.recent_writes = {}
        self.recent_deletes = set()
        # The plugin mock is module-level and so shared between tests; without this,
        # notifications sent by an earlier test are still visible here.
        self.db.nova_notifier.notify_port_active_direct.reset_mock()

    def _ep_key(self, host):
        """Build WEP etcd key for port1 on the given host."""

        def escape_dashes(s):
            return s.replace("-", "--")

        return (
            "/calico/resources/v3/projectcalico.org/workloadendpoints/"
            + self.namespace
            + "/"
            + escape_dashes(host)
            + "-openstack-"
            + escape_dashes(lib.port1["device_id"])
            + "-"
            + escape_dashes(lib.port1["id"])
        )

    def _lm_key(self, host):
        """Build LiveMigration etcd key for port1 migrating to host."""

        def escape_dashes(s):
            return s.replace("-", "--")

        name = (
            escape_dashes(host)
            + "-openstack-"
            + escape_dashes(lib.port1["device_id"])
            + "-"
            + escape_dashes(lib.port1["id"])
        )
        return (
            "/calico/resources/v3/projectcalico.org/livemigrations/"
            + self.namespace
            + "/"
            + name
        )

    def _ep_value(self, host):
        """Build expected WEP value for port1 on the given host."""
        return {
            "apiVersion": "projectcalico.org/v3",
            "kind": "WorkloadEndpoint",
            "metadata": {
                "annotations": {
                    "openstack.projectcalico.org/network-id": "calico-network-id",
                },
                "name": self._ep_name(host),
                "namespace": self.namespace,
                "labels": {
                    "sg.projectcalico.org/openstack-SGID-default": "My_default_SG",
                    "sg-name.projectcalico.org/openstack-My_default_SG": "SGID-default",
                    "projectcalico.org/namespace": self.namespace,
                    "projectcalico.org/openstack-project-id": "jane3",
                    "projectcalico.org/openstack-project-name": "pname_jane3",
                    "projectcalico.org/openstack-project-parent-id": "gibson",
                    "projectcalico.org/orchestrator": "openstack",
                    "projectcalico.org/openstack-network-name": "calico-network-name",
                },
            },
            "spec": {
                "endpoint": lib.port1["id"],
                "interfaceName": "tap" + lib.port1["id"][:11],
                "ipNATs": [
                    {
                        "externalIP": "192.168.0.1",
                        "internalIP": "10.65.0.2",
                    }
                ],
                "ipNetworks": ["10.65.0.2/32", "23.23.23.2/32"],
                "allowedIps": ["23.23.23.2/32"],
                "ipv4Gateway": "10.65.0.1",
                "mac": lib.port1["mac_address"],
                "node": host,
                "orchestrator": "openstack",
                "workload": lib.port1["device_id"],
            },
        }

    def _ep_name(self, host):
        def escape_dashes(s):
            return s.replace("-", "--")

        return (
            escape_dashes(host)
            + "-openstack-"
            + escape_dashes(lib.port1["device_id"])
            + "-"
            + escape_dashes(lib.port1["id"])
        )

    def _lm_value(self, source_host, dest_host):
        """Build expected LiveMigration value."""
        return {
            "apiVersion": "projectcalico.org/v3",
            "kind": "LiveMigration",
            "metadata": {
                "name": self._ep_name(dest_host),
                "namespace": self.namespace,
            },
            "spec": {
                "source": {
                    "workloadEndpoint": {
                        "hostname": source_host,
                        "orchestratorID": "openstack",
                        "workloadID": self.namespace + "/" + lib.port1["device_id"],
                        "endpointID": lib.port1["id"],
                    },
                },
                "target": {
                    "workloadEndpoint": {
                        "hostname": dest_host,
                        "orchestratorID": "openstack",
                        "workloadID": self.namespace + "/" + lib.port1["device_id"],
                        "endpointID": lib.port1["id"],
                    },
                },
            },
        }

    def _make_port_context(self):
        """Create a context with DB query mocking wired up."""
        context = self.make_context()
        context._plugin_context.session.query.side_effect = self.db_query
        return context

    def _lm_uid(self, host):
        return json.loads(self.etcd_data[self._lm_key(host)])["metadata"]["uid"]

    def _assert_lm_logged(self, log_info, fmt, *args):
        self.assertIn(mock.call(fmt, *args), log_info.call_args_list)

    def _pre_migrate(self, dest_host=None):
        """Simulate a pre-live-migration update.

        Sets binding:profile.migrating_to on the port and calls
        update_port_postcommit.
        """
        if dest_host is None:
            dest_host = self.DEST_HOST
        context = self._make_port_context()
        context.original = copy.deepcopy(self.port)
        context._port = copy.deepcopy(self.port)
        context._port["binding:profile"] = {"migrating_to": dest_host}
        # The DB port should also reflect the new binding:profile.
        self.osdb_ports[0]["binding:profile"] = {"migrating_to": dest_host}
        self.driver.update_port_postcommit(context)
        return context

    def test_pre_live_migration(self):
        """Pre-live-migration creates destination WEP and LiveMigration."""
        self._do_initial_resync()

        with mock.patch.object(mech_calico.LOG, "info") as log_info:
            self._pre_migrate()
        self._assert_lm_logged(
            log_info,
            "Live migration %s: pre-migrate port %s from %s to %s",
            self._lm_uid(self.DEST_HOST),
            self.port["id"],
            self.SOURCE_HOST,
            self.DEST_HOST,
        )

        # Destination WEP and LiveMigration should be written.  Security group policy is
        # also rewritten alongside the WEP write.  The source WEP is also rewritten --
        # update_port_postcommit syncs every (port, host) slot that might be affected by
        # the update, and the source slot is in scope.  The rewrite is content-identical
        # in normal cases (migrating_to isn't reflected in source-WEP
        # spec/labels/annotations) but the test mock records it as a write.
        expected_writes = {
            self._ep_key(self.SOURCE_HOST): self._ep_value(self.SOURCE_HOST),
            self._ep_key(self.DEST_HOST): self._ep_value(self.DEST_HOST),
            self._lm_key(self.DEST_HOST): self._lm_value(
                self.SOURCE_HOST, self.DEST_HOST
            ),
            self.sg_default_key_v3: self.sg_default_value_v3,
        }
        self.assertEtcdWrites(expected_writes)
        # Source WEP should NOT be deleted.
        self.assertEtcdDeletes(set())

    def test_pre_live_migration_transient_vif_unbound(self):
        """Source WEP must survive the transient ``vif_type=unbound`` at migration
        start.

        In a real deployment, setting ``binding:profile.migrating_to`` on a port
        triggers Neutron to rebind the port for the destination host.  During that
        rebind ``binding:vif_type`` transiently flips from ``tap`` to ``unbound`` while
        ``binding:host_id`` stays at the source.  The VM is still running there --
        Nova's cutover happens later -- so deleting the source WEP here would tear down
        Felix's programming and drop traffic until the cutover completed.

        ``_wep_desired_present`` keys on ``binding:host_id`` alone, so the source
        survives on its own account; see
        ``test_live_migration_complete_transient_vif_unbound`` for the same rebind at
        the other end of the migration, where ``migrating_to`` has already gone and
        there is nothing else to fall back on.

        This case did not fire in ``test_pre_live_migration`` above because
        ``_pre_migrate`` only sets ``migrating_to`` without touching
        ``binding:vif_type``.
        """
        self._do_initial_resync()

        context = self._make_port_context()

        # Pre-migration state: fully bound at the source.
        context.original = copy.deepcopy(self.port)

        # Post-migration-start state as Neutron actually produces it: host_id
        # stays at the source, vif_type flips to "unbound" during the rebind,
        # migrating_to points at the destination.
        context._port = copy.deepcopy(self.port)
        context._port["binding:profile"] = {"migrating_to": self.DEST_HOST}
        context._port["binding:vif_type"] = "unbound"

        # The DB re-read inside sync_wep must return the same shape.
        self.osdb_ports[0]["binding:profile"] = {"migrating_to": self.DEST_HOST}
        self.osdb_ports[0]["binding:vif_type"] = "unbound"

        self.driver.update_port_postcommit(context)

        # The source WEP must NOT be deleted.  The dest WEP and LiveMigration
        # get written as usual.
        self.assertEtcdDeletes(set())
        self.assertIn(self._ep_key(self.DEST_HOST), self.recent_writes)
        self.assertIn(self._lm_key(self.DEST_HOST), self.recent_writes)

    def test_live_migration_complete_transient_vif_unbound(self):
        """Dest WEP must survive the transient ``vif_type=unbound`` at cutover.

        Nova completes a live migration with a single port update that both moves
        ``binding:host_id`` to the destination and drops ``migrating_to`` from the
        binding profile.  Neutron handles that as a rebind, committing
        ``vif_type = "unbound"`` first and the new binding second, and firing
        ``update_port_postcommit`` in between.

        At that intermediate point ``migrating_to`` has already gone, so a
        ``vif_type``-based test finds neither host bound and deletes both WEPs,
        leaving the port with no WEP anywhere in the middle of a migration that is
        supposed to be seamless.  ``test_live_migration_succeeded`` below does not
        catch this because it models only the settled end state.
        """
        self._do_initial_resync()

        self._pre_migrate()
        self.recent_writes = {}
        self.recent_deletes = set()

        context = self._make_port_context()

        # The original still carries migrating_to, from the start of the migration.
        context.original = copy.deepcopy(self.port)
        context.original["binding:profile"] = {"migrating_to": self.DEST_HOST}

        # Intermediate state as Neutron actually commits it: host already moved to the
        # destination, migrating_to already gone, vif_type transiently unbound.
        context._port = copy.deepcopy(self.port)
        context._port["binding:host_id"] = self.DEST_HOST
        context._port["binding:profile"] = {}
        context._port["binding:vif_type"] = "unbound"

        # The DB re-read inside sync_wep must return the same shape.
        self.osdb_ports[0]["binding:host_id"] = self.DEST_HOST
        self.osdb_ports[0]["binding:profile"] = {}
        self.osdb_ports[0]["binding:vif_type"] = "unbound"

        self.driver.update_port_postcommit(context)

        # The destination WEP must NOT be deleted -- the VM is running there now -- and
        # it is rewritten as the port's steady-state WEP, describing the dest host.
        self.assertNotIn(self._ep_key(self.DEST_HOST), self.recent_deletes)
        self.assertEqual(
            self.recent_writes[self._ep_key(self.DEST_HOST)]["spec"]["node"],
            self.DEST_HOST,
        )

        # The source WEP and the LiveMigration are deleted: the VM has left.
        self.assertIn(self._ep_key(self.SOURCE_HOST), self.recent_deletes)
        self.assertIn(self._lm_key(self.DEST_HOST), self.recent_deletes)

    def test_genuine_unbind_removes_wep(self):
        """A real unbind still removes the WEP.

        Tolerating the transient ``vif_type = "unbound"`` above must not keep a WEP
        alive for a port Neutron has actually detached.  Neutron clears
        ``binding:host_id`` in that case, and that is what ``_wep_desired_present``
        keys on.
        """
        self._do_initial_resync()
        self.recent_writes = {}
        self.recent_deletes = set()

        context = self._make_port_context()
        context.original = copy.deepcopy(self.port)
        context._port = copy.deepcopy(self.port)
        context._port["binding:host_id"] = ""
        context._port["binding:vif_type"] = "unbound"

        self.osdb_ports[0]["binding:host_id"] = ""
        self.osdb_ports[0]["binding:vif_type"] = "unbound"

        self.driver.update_port_postcommit(context)

        self.assertIn(self._ep_key(self.SOURCE_HOST), self.recent_deletes)

    def test_resync_ignores_port_without_host(self):
        """A resync gives a hostless port no WEP either."""
        self._do_initial_resync()

        # The port loses its binding, as it would on detach or for a shelved instance.
        self.osdb_ports[0]["binding:host_id"] = ""
        self.osdb_ports[0]["binding:vif_type"] = "unbound"
        self.recent_writes = {}
        self.recent_deletes = set()

        self._trigger_resync()

        # The WEP at the old host goes, and nothing is written in its place.
        self.assertEtcdWrites({})
        self.assertIn(self._ep_key(self.SOURCE_HOST), self.recent_deletes)

    def test_resync_ignores_port_without_active_binding(self):
        """A port with no ``binding:host_id`` key at all is treated as hostless.

        ML2 only adds the binding attributes when the port has an ACTIVE binding.
        """
        self._do_initial_resync()

        del self.osdb_ports[0]["binding:host_id"]
        self.recent_writes = {}
        self.recent_deletes = set()

        self._trigger_resync()

        self.assertEtcdWrites({})
        self.assertIn(self._ep_key(self.SOURCE_HOST), self.recent_deletes)

    def test_create_unbound_port_writes_nothing(self):
        """The create hook leaves an unbound port to the bind that follows it."""
        self._do_initial_resync()
        self.recent_writes = {}
        self.recent_deletes = set()

        context = self._make_port_context()
        context._port = copy.deepcopy(self.port)
        context._port["binding:vif_type"] = "unbound"
        self.osdb_ports[0]["binding:vif_type"] = "unbound"

        with mock.patch.object(self.driver.endpoint_syncer, "sync_wep") as sync_wep:
            self.driver.create_port_postcommit(context)
        sync_wep.assert_not_called()

    def test_delete_at_cutover_syncs_the_slot_once(self):
        """Deleting a port whose ``migrating_to`` is its binding host syncs it once."""
        self._do_initial_resync()
        context = self._make_port_context()
        context._port = {
            **self.port,
            "binding:profile": {"migrating_to": self.SOURCE_HOST},
        }
        self.osdb_ports = []

        syncer = self.driver.endpoint_syncer
        with mock.patch.object(syncer, "sync_wep", wraps=syncer.sync_wep) as sync_wep:
            self.driver.delete_port_postcommit(context)

        self.assertEqual(
            [mock.call(context._port, self.SOURCE_HOST, mock.ANY)],
            sync_wep.mock_calls,
        )
        self.assertIn(self._ep_key(self.SOURCE_HOST), self.recent_deletes)

    def test_nova_detach_removes_wep(self):
        """Nova's interface detach removes the WEP.

        ``_unbind_ports`` sends ``binding:host_id: None`` together with ``device_id:
        ''`` and ``device_owner: ''`` in a single port update, so the updated port is no
        longer an endpoint port.  The old host still has to be reconciled.
        """
        self._do_initial_resync()
        self.recent_writes = {}
        self.recent_deletes = set()

        context = self._make_port_context()
        context.original = copy.deepcopy(self.port)
        context._port = copy.deepcopy(self.port)
        detached = {"binding:host_id": None, "device_id": "", "device_owner": ""}
        context._port.update(detached)
        self.osdb_ports[0].update(detached)

        self.driver.update_port_postcommit(context)

        self.assertIn(self._ep_key(self.SOURCE_HOST), self.recent_deletes)

    def test_port_that_stops_being_an_endpoint_port_loses_its_wep(self):
        """A port whose ``device_owner`` is no longer a VM's has no WEP.

        ``update_port_postcommit`` still proceeds when only the original port was an
        endpoint port, and the resync doesn't consider non-endpoint ports at all, so
        the two would otherwise disagree about the WEP.
        """
        self._do_initial_resync()
        self.recent_writes = {}
        self.recent_deletes = set()

        context = self._make_port_context()
        context.original = copy.deepcopy(self.port)
        context._port = {**self.port, "device_owner": "network:dhcp"}
        self.osdb_ports[0]["device_owner"] = "network:dhcp"
        self.driver.update_port_postcommit(context)

        wep_writes = [k for k in self.recent_writes if "/workloadendpoints/" in k]
        self.assertEqual(wep_writes, [])
        self.assertEqual(self.recent_deletes, {self._ep_key(self.SOURCE_HOST)})

    def test_nova_detach_then_reattach_on_same_host(self):
        """A reattach that overtakes the detach's sync leaves only the new VM's WEP.

        If the port is reattached to another VM on the same host before the detach's
        ``sync_wep`` re-reads it, the re-read finds the host still set, but with a
        different ``device_id`` from the slot's.  The old VM's slot must still go; the
        reattach's own update writes the new VM's slot.
        """
        self._do_initial_resync()
        self.recent_writes = {}
        self.recent_deletes = set()
        attached = copy.deepcopy(self.port)
        reattached = {**attached, "device_id": "other-vm"}

        # The detach's update, processed after the reattach has already committed.
        self.osdb_ports[0].update(reattached)
        context = self._make_port_context()
        context.original = attached
        context._port = {
            **attached,
            "binding:host_id": None,
            "device_id": "",
            "device_owner": "",
        }
        self.driver.update_port_postcommit(context)

        wep_writes = [k for k in self.recent_writes if "/workloadendpoints/" in k]
        self.assertEqual(wep_writes, [])
        self.assertEqual(self.recent_deletes, {self._ep_key(self.SOURCE_HOST)})

        # The reattach's own update.
        self.recent_deletes = set()
        context.original = context._port
        context._port = reattached
        self.driver.update_port_postcommit(context)

        new_key = self._ep_key(self.SOURCE_HOST).replace(
            "-openstack-instance--1-", "-openstack-other--vm-"
        )
        wep_writes = [k for k in self.recent_writes if "/workloadendpoints/" in k]
        self.assertEqual(wep_writes, [new_key])
        self.assertEqual(self.recent_writes[new_key]["spec"]["workload"], "other-vm")
        self.assertEqual(self.recent_deletes, set())

    def test_cold_migration_breaks_before_making(self):
        """A port moving host is removed from the old one before the new one gets it.

        The two WEPs would have the same IPs on different nodes, with no LiveMigration
        to say which is which.
        """
        self._do_initial_resync()
        old_key = self._ep_key(self.SOURCE_HOST)
        new_key = self._ep_key(self.DEST_HOST)
        self.recent_writes = {}
        self.recent_deletes = set()
        self.etcd_ops = []

        context = self._make_port_context()
        context.original = copy.deepcopy(self.port)
        context._port = {**self.port, "binding:host_id": self.DEST_HOST}
        self.osdb_ports[0]["binding:host_id"] = self.DEST_HOST
        self.driver.update_port_postcommit(context)

        self.assertLess(
            self.etcd_ops.index(("delete", old_key)),
            self.etcd_ops.index(("put", new_key)),
        )

    def test_device_id_change_on_same_host_makes_before_breaking(self):
        """An update that moves a port to another VM on the same host writes first."""
        self._do_initial_resync()
        old_key = self._ep_key(self.SOURCE_HOST)
        new_key = old_key.replace("-openstack-instance--1-", "-openstack-other--vm-")
        self.recent_writes = {}
        self.recent_deletes = set()
        self.etcd_ops = []

        context = self._make_port_context()
        context.original = copy.deepcopy(self.port)
        context._port = {**self.port, "device_id": "other-vm"}
        self.osdb_ports[0]["device_id"] = "other-vm"
        self.driver.update_port_postcommit(context)

        self.assertEqual(self.recent_deletes, {old_key})
        self.assertLess(
            self.etcd_ops.index(("put", new_key)),
            self.etcd_ops.index(("delete", old_key)),
        )

    def test_live_migration_succeeded(self):
        """After migration succeeds, source WEP deleted, dest WEP kept."""
        self._do_initial_resync()

        self._pre_migrate()
        self.recent_writes = {}
        self.recent_deletes = set()

        # Now simulate migration complete: migrating_to removed, host changed.
        context = self._make_port_context()
        context.original = copy.deepcopy(self.port)
        # original retains migrating_to from pre-migration.
        context._port = copy.deepcopy(self.port)
        context._port["binding:host_id"] = self.DEST_HOST
        context._port.pop("binding:profile", None)
        # DB state: port now on dest host, no migrating_to.
        self.osdb_ports[0]["binding:host_id"] = self.DEST_HOST
        self.osdb_ports[0].pop("binding:profile", None)

        uid = self._lm_uid(self.DEST_HOST)
        with mock.patch.object(mech_calico.LOG, "info") as log_info:
            self.driver.update_port_postcommit(context)
        self._assert_lm_logged(
            log_info,
            "Live migration %s: succeeded, port %s migrated from %s to %s",
            uid,
            self.port["id"],
            self.SOURCE_HOST,
            self.DEST_HOST,
        )

        # Source WEP deleted; LiveMigration deleted.
        self.assertEtcdDeletes(
            set(
                [
                    self._ep_key(self.SOURCE_HOST),
                    self._lm_key(self.DEST_HOST),
                ]
            )
        )
        # The destination WEP may be rewritten (harmlessly) as the
        # update falls through to normal port-bound processing.

    def test_live_migration_failed(self):
        """After migration fails, dest WEP deleted, source WEP unchanged."""
        self._do_initial_resync()

        self._pre_migrate()
        self.recent_writes = {}
        self.recent_deletes = set()

        # Simulate migration failed: migrating_to removed, host unchanged.
        context = self._make_port_context()
        context.original = copy.deepcopy(self.port)
        # original retains migrating_to from pre-migration.
        context._port = copy.deepcopy(self.port)
        context._port.pop("binding:profile", None)
        # host stays as source, no binding:profile.
        self.osdb_ports[0].pop("binding:profile", None)

        uid = self._lm_uid(self.DEST_HOST)
        with mock.patch.object(mech_calico.LOG, "info") as log_info:
            self.driver.update_port_postcommit(context)
        self._assert_lm_logged(
            log_info,
            "Live migration %s: failed, port %s remains on %s",
            uid,
            self.port["id"],
            self.SOURCE_HOST,
        )

        # Destination WEP deleted; LiveMigration deleted.
        self.assertEtcdDeletes(
            set(
                [
                    self._ep_key(self.DEST_HOST),
                    self._lm_key(self.DEST_HOST),
                ]
            )
        )
        # The source WEP may be rewritten (harmlessly) as the
        # update falls through to normal port-bound processing.

    def test_live_migration_target_switch_logs_end_and_start(self):
        self._do_initial_resync()
        self._pre_migrate()
        old_uid = self._lm_uid(self.DEST_HOST)

        with mock.patch.object(mech_calico.LOG, "info") as log_info:
            self._pre_migrate(dest_host="other-host")

        self._assert_lm_logged(
            log_info,
            "Live migration %s: failed, port %s remains on %s",
            old_uid,
            self.port["id"],
            self.SOURCE_HOST,
        )
        self._assert_lm_logged(
            log_info,
            "Live migration %s: pre-migrate port %s from %s to %s",
            self._lm_uid("other-host"),
            self.port["id"],
            self.SOURCE_HOST,
            "other-host",
        )

    def test_live_migration_unbound_mid_migration_is_not_success(self):
        self._do_initial_resync()
        self._pre_migrate()
        uid = self._lm_uid(self.DEST_HOST)

        context = self._make_port_context()
        context.original = copy.deepcopy(self.port)
        unbound = {"binding:host_id": "", "binding:vif_type": "unbound"}
        context._port = {**copy.deepcopy(self.port), **unbound}
        context._port.pop("binding:profile", None)
        self.osdb_ports[0].update(unbound)
        self.osdb_ports[0].pop("binding:profile", None)

        with mock.patch.object(mech_calico.LOG, "info") as log_info:
            self.driver.update_port_postcommit(context)

        self._assert_lm_logged(
            log_info,
            "Live migration %s: failed, port %s unbound",
            uid,
            self.port["id"],
        )
        self.assertNotIn(
            "succeeded", " ".join(str(c.args[0]) for c in log_info.call_args_list)
        )

    def test_live_migration_two_step_cutover_logs_success_once(self):
        """The binding host can move to the target before ``migrating_to`` is cleared.

        The LiveMigration remains until ``migrating_to`` is cleared, so that is when
        success is logged, and the source host is no longer known.
        """
        self._do_initial_resync()
        self._pre_migrate()
        uid = self._lm_uid(self.DEST_HOST)

        context = self._make_port_context()
        context.original = copy.deepcopy(self.port)
        context._port = {**copy.deepcopy(self.port), "binding:host_id": self.DEST_HOST}
        self.osdb_ports[0]["binding:host_id"] = self.DEST_HOST
        with mock.patch.object(mech_calico.LOG, "info") as log_info:
            self.driver.update_port_postcommit(context)
        self.assertNotIn(
            "Live migration",
            " ".join(str(c.args[0]) for c in log_info.call_args_list),
        )

        context = self._make_port_context()
        context.original = copy.deepcopy(self.port)
        context._port = copy.deepcopy(self.port)
        context._port.pop("binding:profile")
        self.osdb_ports[0].pop("binding:profile")
        with mock.patch.object(mech_calico.LOG, "info") as log_info:
            self.driver.update_port_postcommit(context)
        self._assert_lm_logged(
            log_info,
            "Live migration %s: succeeded, port %s now on %s",
            uid,
            self.port["id"],
            self.DEST_HOST,
        )

    def test_live_migration_without_device_id_logs_nothing(self):
        """A port with ``migrating_to`` but no ``device_id`` has no LiveMigration.

        So clearing ``migrating_to`` is not the end of a migration, and must neither be
        logged as one nor raise from the UID lookup.
        """
        self._do_initial_resync()
        self.port["binding:profile"] = {"migrating_to": self.DEST_HOST}
        context = self._make_port_context()
        context.original = copy.deepcopy(self.port)
        context._port = {**copy.deepcopy(self.port), "device_id": ""}
        context._port.pop("binding:profile")
        self.osdb_ports[0]["device_id"] = ""
        self.osdb_ports[0].pop("binding:profile")
        context.original["device_id"] = ""

        with mock.patch.object(mech_calico.LOG, "info") as log_info:
            self.driver.update_port_postcommit(context)

        self.assertNotIn(
            "Live migration",
            " ".join(str(c.args[0]) for c in log_info.call_args_list),
        )

    def _lm_logs(self, log_info, fmt):
        return [
            c.args[1:] for c in log_info.call_args_list if c.args and c.args[0] == fmt
        ]

    def test_live_migration_device_id_switch_logs_end_and_start(self):
        """A new VM on the port mid-migration ends the old LiveMigration.

        ``sync_lm`` replaces the LiveMigration named for the old ``device_id`` with one
        for the new, so the logs show the old one failing and the new one starting.
        """
        self._do_initial_resync()
        self._pre_migrate()
        old_uid = self._lm_uid(self.DEST_HOST)

        context = self._make_port_context()
        context.original = copy.deepcopy(self.port)
        context._port = {**copy.deepcopy(self.port), "device_id": "other-vm"}
        self.osdb_ports[0]["device_id"] = "other-vm"
        with mock.patch.object(mech_calico.LOG, "info") as log_info:
            self.driver.update_port_postcommit(context)

        self._assert_lm_logged(
            log_info,
            "Live migration %s: failed, port %s remains on %s",
            old_uid,
            self.port["id"],
            self.SOURCE_HOST,
        )
        starts = self._lm_logs(
            log_info, "Live migration %s: pre-migrate port %s from %s to %s"
        )
        self.assertEqual(len(starts), 1)
        new_uid = starts[0][0]
        self.assertNotIn(new_uid, ("unknown", old_uid))

    def test_live_migration_of_non_endpoint_port_logs_nothing(self):
        """No LiveMigration is written for a non-endpoint port, so none is logged."""
        self._do_initial_resync()
        context = self._make_port_context()
        context.original = copy.deepcopy(self.port)
        context._port = copy.deepcopy(self.port)
        context._port["binding:profile"] = {"migrating_to": self.DEST_HOST}
        context._port["device_owner"] = "network:dhcp"
        self.osdb_ports[0]["binding:profile"] = {"migrating_to": self.DEST_HOST}
        self.osdb_ports[0]["device_owner"] = "network:dhcp"

        with mock.patch.object(mech_calico.LOG, "info") as log_info:
            self.driver.update_port_postcommit(context)

        self.assertNotIn(
            "Live migration",
            " ".join(str(c.args[0]) for c in log_info.call_args_list),
        )

    def test_live_migration_bind_after_unbind_logs_success_without_source(self):
        """An unbind with ``migrating_to`` still set, then a bind to the target.

        The unbind is not a completion, and the bind has no source host to log.
        """
        self._do_initial_resync()
        self._pre_migrate()
        uid = self._lm_uid(self.DEST_HOST)

        context = self._make_port_context()
        context.original = copy.deepcopy(self.port)
        unbind = {"binding:host_id": "", "binding:vif_type": "unbound"}
        context._port = {**copy.deepcopy(self.port), **unbind}
        self.osdb_ports[0].update(unbind)
        with mock.patch.object(mech_calico.LOG, "info") as log_info:
            self.driver.update_port_postcommit(context)
        self.assertNotIn(
            "Live migration",
            " ".join(str(c.args[0]) for c in log_info.call_args_list),
        )

        context = self._make_port_context()
        context.original = copy.deepcopy(self.port)
        bind = {"binding:host_id": self.DEST_HOST, "binding:vif_type": "tap"}
        context._port = {**copy.deepcopy(self.port), **bind}
        context._port.pop("binding:profile")
        self.osdb_ports[0].update(bind)
        self.osdb_ports[0].pop("binding:profile")
        with mock.patch.object(mech_calico.LOG, "info") as log_info:
            self.driver.update_port_postcommit(context)

        self._assert_lm_logged(
            log_info,
            "Live migration %s: succeeded, port %s now on %s",
            uid,
            self.port["id"],
            self.DEST_HOST,
        )

    def test_live_migration_completion_logged_when_sync_raises(self):
        """The next update cannot see this completion, so it is logged regardless."""
        self._do_initial_resync()
        self._pre_migrate()
        uid = self._lm_uid(self.DEST_HOST)

        context = self._make_port_context()
        context.original = copy.deepcopy(self.port)
        context._port = copy.deepcopy(self.port)
        context._port["binding:host_id"] = self.DEST_HOST
        context._port.pop("binding:profile", None)
        self.osdb_ports[0]["binding:host_id"] = self.DEST_HOST
        self.osdb_ports[0].pop("binding:profile", None)

        with mock.patch.object(mech_calico.LOG, "info") as log_info:
            with mock.patch.object(
                self.driver.endpoint_syncer,
                "sync_wep",
                side_effect=etcdv3.Etcd3Exception("etcd down"),
            ):
                self.assertRaises(
                    etcdv3.Etcd3Exception,
                    self.driver.update_port_postcommit,
                    context,
                )

        self._assert_lm_logged(
            log_info,
            "Live migration %s: succeeded, port %s migrated from %s to %s",
            uid,
            self.port["id"],
            self.SOURCE_HOST,
            self.DEST_HOST,
        )

    def test_live_migration_uid_lookup_error_is_unknown(self):
        self._do_initial_resync()
        self._pre_migrate()

        with mock.patch(
            "networking_calico.datamodel_v3.get_uid",
            side_effect=etcdv3.Etcd3Exception("etcd down"),
        ):
            uid = self.driver.endpoint_syncer.live_migration_uid(
                self.port, self.DEST_HOST
            )

        self.assertEqual(uid, "unknown")

    def test_port_delete_during_migration(self):
        """Deleting port during migration cleans up both WEPs and LM."""
        self._do_initial_resync()

        self._pre_migrate()
        self.recent_writes = {}
        self.recent_deletes = set()

        # Delete port while migration is in progress.  Reflect the deletion in
        # osdb_ports BEFORE the postcommit -- matches Neutron's commit-then-postcommit
        # ordering, which is what ``sync_wep`` and ``sync_lm``'s DB re-reads assume.
        context = self.make_context()
        context._port = copy.deepcopy(self.port)
        context._port["binding:profile"] = {
            "migrating_to": self.DEST_HOST,
        }
        context._plugin_context.session.query.side_effect = self.db_query
        self.osdb_ports = [p for p in self.osdb_ports if p["id"] != self.port["id"]]

        uid = self._lm_uid(self.DEST_HOST)
        with mock.patch.object(mech_calico.LOG, "info") as log_info:
            self.driver.delete_port_postcommit(context)
        self._assert_lm_logged(
            log_info,
            "Live migration %s: port %s deleted during migration, cleaning up",
            uid,
            self.port["id"],
        )

        # Both source and destination WEPs deleted, plus LiveMigration.
        self.assertEtcdDeletes(
            set(
                [
                    self._ep_key(self.SOURCE_HOST),
                    self._ep_key(self.DEST_HOST),
                    self._lm_key(self.DEST_HOST),
                ]
            )
        )
        self.assertEtcdWrites({})

    def _call_try_to_update_port_status(self, hostname, port_id):
        """Helper: call _try_to_update_port_status with proper mock setup.

        Follows the same pattern as TestStatusWatcherBase tests.
        """
        self.driver._get_db()
        self.db.update_port_status = mock.Mock()
        context = mock.Mock()
        key = (
            hostname,
            lib.port1["device_id"],
            port_id,
        )
        self.driver._port_status_cache[key] = datamodel_v1.ENDPOINT_STATUS_UP
        with mock.patch("eventlet.spawn_after", autospec=True):
            self.driver._try_to_update_port_status(context, key)

    def test_vif_plug_notification(self):
        """Felix status 'up' on migration dest triggers Nova notification."""
        self._do_initial_resync()

        self._pre_migrate()
        self.recent_writes = {}
        self.recent_deletes = set()

        port_id = self.port["id"]
        mock_db_port = mock.Mock()
        mock_db_port.id = port_id
        with mock.patch(
            "networking_calico.plugins.ml2.drivers.calico.mech_calico.ml2_db"
        ) as mock_ml2_db:
            mock_ml2_db.get_port.return_value = mock_db_port
            self._call_try_to_update_port_status(self.DEST_HOST, port_id)

        # Verify that notify_port_active_direct was called with the
        # db model port returned by ml2_db.get_port().
        self.db.nova_notifier.notify_port_active_direct.assert_called_once_with(
            mock_db_port
        )

    def test_vif_plug_no_notification_for_detached_port(self):
        """Felix 'up' on the dest of a port detached mid-migration is harmless."""
        self._do_initial_resync()
        self._pre_migrate()
        self.osdb_ports[0]["device_id"] = ""

        self._call_try_to_update_port_status(self.DEST_HOST, self.port["id"])

        self.db.nova_notifier.notify_port_active_direct.assert_not_called()

    def test_vif_plug_no_notification_if_dest_goes_down_during_read(self):
        """Nova isn't told the VIF is plugged if it goes down while the port is read."""
        self._do_initial_resync()
        self._pre_migrate()
        key = self._status_key(self.DEST_HOST)
        real_get_port = self.db.get_port

        def get_port_while_dest_goes_down(context, port_id):
            self.driver._port_status_cache[key] = datamodel_v1.ENDPOINT_STATUS_DOWN
            return real_get_port(context, port_id)

        self.driver._get_db()
        self.db.update_port_status = mock.Mock()
        self.driver._port_status_cache[key] = datamodel_v1.ENDPOINT_STATUS_UP
        with mock.patch.object(
            self.db, "get_port", side_effect=get_port_while_dest_goes_down
        ), mock.patch("eventlet.spawn_after", autospec=True):
            self.driver._try_to_update_port_status(mock.Mock(), key)

        self.db.nova_notifier.notify_port_active_direct.assert_not_called()

    def test_vif_plug_no_notification_for_non_migration(self):
        """Felix 'up' on source host does NOT trigger Nova notification."""
        self._do_initial_resync()
        self.recent_writes = {}
        self.recent_deletes = set()

        port_id = self.port["id"]
        self._call_try_to_update_port_status(self.SOURCE_HOST, port_id)

        # Should NOT have called notify_port_active_direct.
        self.db.nova_notifier.notify_port_active_direct.assert_not_called()

    def test_resync_skips_port_that_moved_during_the_pass(self):
        """A port that moves between the compare phase and the write is skipped.

        ``get_from_neutron`` keys each entry on the binding host it read, and the write
        path re-reads the port.  If the port has been unbound or bound elsewhere in
        between, writing anyway would create a WEP keyed on the old host whose spec
        names a different node, and nothing would remove it until the next full resync.

        Not a live-migration case -- it lives here for the resync fixtures -- but it is
        the source-side counterpart of the ``migrating_to`` re-check that
        ``neutron_to_port_etcd_write_data`` already performs for the dest side.
        """
        self._do_initial_resync()
        self.recent_writes = {}
        self.recent_deletes = set()

        # ``get_from_neutron`` reads the port freshly bound to "host-b", and etcd has
        # no WEP for that host, so the resync takes the create branch -- the one that
        # re-reads.  By the time it does, the port has moved on to "host-c".
        self.osdb_ports[0]["binding:host_id"] = "host-b"
        moved_again = copy.deepcopy(self.osdb_ports[0])
        moved_again["binding:host_id"] = "host-c"

        with mock.patch.object(self.db, "get_port", return_value=moved_again):
            self._trigger_resync()

        # No WEP is created at host-b.  Writing one would give it ``spec.node:
        # host-c``, and nothing would remove it until the next full resync.
        self.assertNotIn(self._ep_key("host-b"), self.recent_writes)

    def test_resync_skips_port_attached_elsewhere_during_the_pass(self):
        """A port attached to another VM between compare and write is skipped.

        The entry's name embeds the ``device_id`` that ``get_from_neutron`` read, so
        writing it after the port has moved to another VM would leave a WEP named for a
        VM the port no longer belongs to.
        """
        self._do_initial_resync()
        self.recent_writes = {}
        self.recent_deletes = set()

        self.osdb_ports[0]["device_id"] = "vm-b"
        moved_again = copy.deepcopy(self.osdb_ports[0])
        moved_again["device_id"] = "vm-c"

        with mock.patch.object(self.db, "get_port", return_value=moved_again):
            self._trigger_resync()

        wep_writes = [k for k in self.recent_writes if "/workloadendpoints/" in k]
        self.assertEqual(wep_writes, [])

    def test_resync_deletes_before_creating_on_host_change(self):
        """A port found on a new host is removed from the old one first.

        As for a cold migration on the dynamic path: the two WEPs would have the same
        IPs on different nodes.
        """
        self._do_initial_resync()
        old_key = self._ep_key(self.SOURCE_HOST)
        new_key = self._ep_key(self.DEST_HOST)
        self.osdb_ports[0]["binding:host_id"] = self.DEST_HOST
        self.recent_writes = {}
        self.recent_deletes = set()
        self.etcd_ops = []

        self._trigger_resync()

        self.assertLess(
            self.etcd_ops.index(("delete", old_key)),
            self.etcd_ops.index(("put", new_key)),
        )

    def test_resync_creates_before_deleting_on_device_id_change(self):
        """When a port's ``device_id`` changes, resync makes before it breaks.

        Each WEP and LiveMigration is recreated under its new name before the old name
        is deleted, so that Felix never sees the port's interface without a
        WorkloadEndpoint.
        """
        self._do_initial_resync()
        self.osdb_ports[0]["binding:profile"] = {"migrating_to": self.DEST_HOST}
        self._trigger_resync()
        old_keys = [
            self._ep_key(self.SOURCE_HOST),
            self._ep_key(self.DEST_HOST),
            self._lm_key(self.DEST_HOST),
        ]

        # A device_id that sorts after the old one, so that a resync that simply
        # processed names in order would delete each old name before creating the new
        # one.
        self.osdb_ports[0]["device_id"] = "zzz-vm"
        self.recent_writes = {}
        self.recent_deletes = set()
        self.etcd_ops = []

        self._trigger_resync()

        # Each old name goes straight after its replacement, so that the interface
        # has two WEPs for no longer than one step of the resync.
        for old_key in old_keys:
            new_key = old_key.replace("-openstack-instance--1-", "-openstack-zzz--vm-")
            self.assertIn(new_key, self.recent_writes)
            self.assertIn(old_key, self.recent_deletes)
            self.assertEqual(
                self.etcd_ops.index(("put", new_key)) + 1,
                self.etcd_ops.index(("delete", old_key)),
                new_key,
            )

    def _complete_migration(self):
        """Simulate Nova's cutover: the binding moves to the destination host."""
        self.osdb_ports[0]["binding:host_id"] = self.DEST_HOST
        self.osdb_ports[0]["binding:profile"] = {}

    def _rollback_migration(self):
        """Simulate a failed migration: the binding stays at the source host."""
        self.osdb_ports[0]["binding:profile"] = {}

    def _status_key(self, hostname):
        """The key of Felix's status for port1 at ``hostname``, under its VM."""
        return (hostname, lib.port1["device_id"], lib.port1["id"])

    def _report_status(self, hostname, port_id, status=None):
        """Drive _try_to_update_port_status as the status writer thread would.

        ``status`` is the Calico endpoint status now cached for ``hostname``; None
        models Felix having deleted that host's status key.  Returns the
        update_port_status mock, for the caller to assert on.
        """
        self.driver._get_db()
        key = self._status_key(hostname)
        if status is None:
            self.driver._port_status_cache.pop(key, None)
        else:
            self.driver._port_status_cache[key] = status
        self.db.update_port_status = mock.Mock()
        context = mock.Mock()
        with mock.patch("eventlet.spawn_after", autospec=True):
            self.driver._try_to_update_port_status(context, key)
        return self.db.update_port_status

    def test_dest_up_during_migration_sets_active(self):
        """The destination may report the port up before Nova's cutover."""
        self._do_initial_resync()
        self._pre_migrate()

        m_update = self._report_status(
            self.DEST_HOST, self.port["id"], datamodel_v1.ENDPOINT_STATUS_UP
        )

        m_update.assert_called_once_with(
            mock.ANY,
            self.port["id"],
            mech_calico.constants.PORT_STATUS_ACTIVE,
            host=self.DEST_HOST,
        )

    def test_source_deletion_after_migration_leaves_port_active(self):
        """The source's endpoint deletion must not flip a migrated port to ERROR.

        The destination reports "up" and then the source's status key is deleted.
        With a single Neutron status field, letting the deletion win because it lands
        last would leave a healthy migrated VM's port in ERROR.
        """
        self._do_initial_resync()
        self._pre_migrate()
        self._complete_migration()
        self.driver._port_status_cache[self._status_key(self.DEST_HOST)] = (
            datamodel_v1.ENDPOINT_STATUS_UP
        )

        m_update = self._report_status(self.SOURCE_HOST, self.port["id"])

        m_update.assert_called_once_with(
            mock.ANY,
            self.port["id"],
            mech_calico.constants.PORT_STATUS_ACTIVE,
            host=self.SOURCE_HOST,
        )

    def test_failed_migration_dest_deletion_heals_port(self):
        """A rolled-back migration re-asserts the source's status.

        The VM never left the source, so Felix there has nothing new to report and the
        only event is the destination WEP being cleaned up.  That event has to carry
        the source's status, or a port left DOWN by the rebind would stay there.
        """
        self._do_initial_resync()
        self._pre_migrate()
        self._rollback_migration()
        self.driver._port_status_cache[self._status_key(self.SOURCE_HOST)] = (
            datamodel_v1.ENDPOINT_STATUS_UP
        )

        m_update = self._report_status(self.DEST_HOST, self.port["id"])

        m_update.assert_called_once_with(
            mock.ANY,
            self.port["id"],
            mech_calico.constants.PORT_STATUS_ACTIVE,
            host=self.DEST_HOST,
        )

    def test_source_deletion_during_cutover_rebind_leaves_port_active(self):
        """Status owners are the hosts with a WEP, even mid-rebind.

        At the cutover's intermediate commit ``binding:host_id`` is already the dest,
        ``migrating_to`` has gone, and ``vif_type`` is transiently "unbound".  The dest
        WEP stays in place throughout, so the dest is still an owner, and a source
        deletion landing then re-asserts the dest's status.
        """
        self._do_initial_resync()
        self._pre_migrate()
        self._complete_migration()
        self.osdb_ports[0]["binding:vif_type"] = "unbound"
        self.driver._port_status_cache[self._status_key(self.DEST_HOST)] = (
            datamodel_v1.ENDPOINT_STATUS_UP
        )

        m_update = self._report_status(self.SOURCE_HOST, self.port["id"])

        m_update.assert_called_once_with(
            mock.ANY,
            self.port["id"],
            mech_calico.constants.PORT_STATUS_ACTIVE,
            host=self.SOURCE_HOST,
        )

    def test_owner_status_under_old_workload_does_not_count(self):
        """An owning host's status counts only under the port's current VM.

        Here the destination still has an "up" under a VM the port has since left,
        alongside a "down" under its current VM.
        """
        self._do_initial_resync()
        self._pre_migrate()
        self._complete_migration()
        old_workload_key = (
            self.DEST_HOST,
            "old-vm",
            self.port["id"],
        )
        self.driver._port_status_cache[old_workload_key] = (
            datamodel_v1.ENDPOINT_STATUS_UP
        )
        self.driver._port_status_cache[self._status_key(self.DEST_HOST)] = (
            datamodel_v1.ENDPOINT_STATUS_DOWN
        )

        m_update = self._report_status(self.SOURCE_HOST, self.port["id"])

        m_update.assert_called_once_with(
            mock.ANY,
            self.port["id"],
            mech_calico.constants.PORT_STATUS_DOWN,
            host=self.SOURCE_HOST,
        )

    def test_status_updates_for_one_port_do_not_interleave(self):
        """Of two status updates for one port, the later-computed one is written last.

        The source's deletion is computed as ACTIVE from the destination's "up", and
        its write is held up; meanwhile the destination goes down.  Unless the two
        updates are serialized, the destination's DOWN can be written first and then
        overwritten by the stale ACTIVE.
        """
        self._do_initial_resync()
        self._pre_migrate()
        self._complete_migration()
        self.driver._get_db()
        dest_key = self._status_key(self.DEST_HOST)
        self.driver._port_status_cache[dest_key] = datamodel_v1.ENDPOINT_STATUS_UP

        written = []

        def slow_active_write(context, port_id, status, host=None):
            if status == mech_calico.constants.PORT_STATUS_ACTIVE:
                eventlet.sleep()
            written.append(status)

        self.db.update_port_status = slow_active_write
        with mock.patch("eventlet.spawn_after", autospec=True):
            source_update = self.real_eventlet_spawn(
                self.driver._try_to_update_port_status,
                mock.Mock(),
                self._status_key(self.SOURCE_HOST),
            )
            self.real_eventlet_sleep(0)

            self.driver._port_status_cache[dest_key] = datamodel_v1.ENDPOINT_STATUS_DOWN
            dest_update = self.real_eventlet_spawn(
                self.driver._try_to_update_port_status, mock.Mock(), dest_key
            )
            source_update.wait()
            dest_update.wait()

        self.assertEqual(mech_calico.constants.PORT_STATUS_DOWN, written[-1])

    def test_deletion_at_owning_host_still_reports_error(self):
        """A port still bound here, with no Calico endpoint, is a genuine error."""
        self._do_initial_resync()

        m_update = self._report_status(self.SOURCE_HOST, self.port["id"])

        m_update.assert_called_once_with(
            mock.ANY,
            self.port["id"],
            mech_calico.constants.PORT_STATUS_ERROR,
            host=self.SOURCE_HOST,
        )

    def test_status_from_unrelated_host_is_ignored(self):
        """A host that owns no endpoint for this port cannot move its status."""
        self._do_initial_resync()

        m_update = self._report_status("some-other-host", self.port["id"])

        m_update.assert_not_called()

    def test_resync_at_cutover_with_dest_equal_to_binding_host(self):
        """A port whose ``migrating_to`` is its binding host has one WEP slot there.

        If the resync listed it as both a source-side and a dest-side WEP, the etcd
        entry would match only one of them, and every resync would try, and fail, to
        create the other.
        """
        self._do_initial_resync()
        self.osdb_ports[0]["binding:profile"] = {"migrating_to": self.SOURCE_HOST}
        self._trigger_resync()

        syncer = self.driver.endpoint_syncer
        with mock.patch.object(
            syncer, "create_in_etcd", wraps=syncer.create_in_etcd
        ) as create:
            self._trigger_resync()
        create.assert_not_called()

    def test_resync_creates_missing_live_migration(self):
        """Resync creates LiveMigration and dest WEP for migrating port."""
        self._do_initial_resync()

        # Set up the port as mid-migration in the Neutron DB (migrating_to
        # set), but with no LiveMigration or dest WEP in etcd.
        self.osdb_ports[0]["binding:profile"] = {
            "migrating_to": self.DEST_HOST,
        }
        self.etcd_ops = []

        self._trigger_resync()

        # The resync should have created the LiveMigration and dest WEP, in that order,
        # so that Felix knows the dest WEP is a migration target as soon as it sees it.
        self.assertIn(self._lm_key(self.DEST_HOST), self.recent_writes)
        self.assertIn(self._ep_key(self.DEST_HOST), self.recent_writes)
        self.assertLess(
            self.etcd_ops.index(("put", self._lm_key(self.DEST_HOST))),
            self.etcd_ops.index(("put", self._ep_key(self.DEST_HOST))),
        )

    def test_resync_does_not_delete_dest_wep_mid_migration(self):
        """Resync must not delete the dest WEP of an in-flight migration.

        While a migration is in flight the Neutron port is still bound to the
        source host, so the destination WEP has no direct counterpart in the
        Neutron port map and used to be reaped - then recreated - by the
        periodic resync.  That transient deletion made Felix on the
        destination host tear down the endpoint mid-migration.
        """
        self._do_initial_resync()

        # Start a live migration; this creates the destination WEP and
        # LiveMigration resource in etcd.
        self._pre_migrate()

        self._trigger_resync()

        # The destination WEP must not have been deleted, even transiently.
        self.assertNotIn(self._ep_key(self.DEST_HOST), self.recent_deletes)

        # Neither should anything else have been deleted.
        self.assertEtcdDeletes(set())

    def test_resync_deletes_stale_live_migration(self):
        """Resync deletes orphaned LiveMigration with no migrating port."""
        self._do_initial_resync()

        # Inject a stale LiveMigration into etcd as if a migration was in
        # progress but has since been cleaned up in Neutron (no migrating_to).
        stale_lm_key = (
            "/calico/resources/v3/projectcalico.org/livemigrations/"
            + self.namespace
            + "/stale--lm--name"
        )
        self.etcd_data[stale_lm_key] = json.dumps(
            {
                "apiVersion": "projectcalico.org/v3",
                "kind": "LiveMigration",
                "metadata": {
                    "name": "stale--lm--name",
                    "namespace": self.namespace,
                },
                "spec": {
                    "source": {
                        "workloadEndpoint": {
                            "hostname": "old-host",
                            "orchestratorID": "openstack",
                            "workloadID": self.namespace + "/old-vm",
                            "endpointID": "old-port-id",
                        }
                    },
                    "target": {
                        "workloadEndpoint": {
                            "hostname": "new-host",
                            "orchestratorID": "openstack",
                            "workloadID": self.namespace + "/old-vm",
                            "endpointID": "old-port-id",
                        }
                    },
                },
            }
        )

        self._trigger_resync()

        # The stale LiveMigration should have been deleted.
        self.assertIn(stale_lm_key, self.recent_deletes)

    def test_resync_does_not_delete_live_migration_started_mid_resync(self):
        """Resync must not delete a LiveMigration written after it read Neutron.

        The resync used to read Neutron first and etcd second.  A migration that
        started in between wrote its LiveMigration to etcd in time to show up in the
        etcd read, but too late to show up in the Neutron snapshot, so the resync saw
        a LiveMigration with no migrating port and deleted it.
        """
        self._do_initial_resync()

        # A LiveMigration that really is orphaned, in etcd before the resync starts.
        # It must still be deleted, so that this test fails if the race is ever
        # "fixed" by simply not deleting anything.
        stale_lm_name = "stale--lm--name"
        stale_lm_key = (
            "/calico/resources/v3/projectcalico.org/livemigrations/"
            + self.namespace
            + "/"
            + stale_lm_name
        )
        stale_lm = copy.deepcopy(self._lm_value("old-host", "new-host"))
        stale_lm["metadata"]["name"] = stale_lm_name
        self.etcd_data[stale_lm_key] = json.dumps(stale_lm)

        # No port is migrating as far as Neutron is concerned: the migration starts
        # only once the resync has read the Neutron port list.  Injecting the
        # LiveMigration from the get_ports side effect places that write exactly in
        # the window between the resync's two reads.
        racing_lm_key = self._lm_key(self.DEST_HOST)
        racing_lm = self._lm_value(self.SOURCE_HOST, self.DEST_HOST)

        def get_ports_then_start_migration(context, filters=None):
            ports = self.get_ports(context, filters=filters)
            self.etcd_data[racing_lm_key] = json.dumps(racing_lm)
            return ports

        self.db.get_ports.side_effect = get_ports_then_start_migration

        self.recent_writes = {}
        self.recent_deletes = set()
        self._trigger_resync()

        # The racing LiveMigration must survive the resync...
        self.assertNotIn(racing_lm_key, self.recent_deletes)
        self.assertIn(racing_lm_key, self.etcd_data)

        # ...and the genuinely orphaned one must still be reaped.
        self.assertIn(stale_lm_key, self.recent_deletes)

    def test_narrow_resync_creates_missing_live_migration(self):
        """Narrow port resync writes LM and dest WEP for migrating port."""
        self._do_initial_resync()
        self.osdb_ports[0]["binding:profile"] = {
            "migrating_to": self.DEST_HOST,
        }
        result = self._trigger_resync(ports=[self.port["id"]])
        self.assertTrue(result.ok)
        self.assertIn(self._lm_key(self.DEST_HOST), self.recent_writes)
        self.assertIn(self._ep_key(self.DEST_HOST), self.recent_writes)

    def test_narrow_resync_cleans_stale_wep(self):
        """Narrow port resync deletes a stale WEP at an old binding host:
        the etcd scan finds all WEPs whose trailing port_id matches an
        in-scope port, and the compare loop deletes any that aren't bound
        to the port's current host."""
        self._do_initial_resync()
        stale_host = "old-source-host"
        stale_key = self._ep_key(stale_host)
        self.etcd_data[stale_key] = json.dumps(
            {
                "apiVersion": "projectcalico.org/v3",
                "kind": "WorkloadEndpoint",
                "metadata": {
                    "name": stale_key.rsplit("/", 1)[-1],
                    "namespace": self.namespace,
                },
                "spec": {},
            }
        )
        result = self._trigger_resync(ports=[self.port["id"]])
        self.assertTrue(result.ok)
        self.assertIn(stale_key, self.recent_deletes)
        # The current WEP (correctly bound) is NOT deleted.
        self.assertNotIn(
            self._ep_key(self.port["binding:host_id"]), self.recent_deletes
        )

    def test_narrow_resync_cleans_stale_lm(self):
        """Narrow port resync deletes stale LMs for in-scope ports: the
        etcd scan filters LMs by trailing port_id, and the compare loop
        deletes those whose dest host doesn't match the port's current
        migrating_to state.
        """
        self._do_initial_resync()
        # Inject a stale LM for this port (matching device+port id but under a different
        # host).  The current port has no migrating_to, so any LM matching its
        # device+port id is stale.
        stale_host = "old-dest-host"
        stale_key = self._lm_key(stale_host)
        self.etcd_data[stale_key] = json.dumps(
            {
                "apiVersion": "projectcalico.org/v3",
                "kind": "LiveMigration",
                "metadata": {
                    "name": stale_key.rsplit("/", 1)[-1],
                    "namespace": self.namespace,
                },
                "spec": {},
            }
        )
        result = self._trigger_resync(ports=[self.port["id"]])
        self.assertTrue(result.ok)
        self.assertIn(stale_key, self.recent_deletes)

    def test_narrow_resync_keeps_current_lm(self):
        """The LM for the port's current migrating_to host is kept; only
        stale LMs at other dest hosts are deleted."""
        self._do_initial_resync()
        # Port is migrating to DEST_HOST.
        self.osdb_ports[0]["binding:profile"] = {
            "migrating_to": self.DEST_HOST,
        }
        # And there's a stale LM under a different (older) dest host.
        stale_host = "old-dest-host"
        stale_key = self._lm_key(stale_host)
        self.etcd_data[stale_key] = json.dumps(
            {
                "apiVersion": "projectcalico.org/v3",
                "kind": "LiveMigration",
                "metadata": {
                    "name": stale_key.rsplit("/", 1)[-1],
                    "namespace": self.namespace,
                },
                "spec": {},
            }
        )
        result = self._trigger_resync(ports=[self.port["id"]])
        self.assertTrue(result.ok)
        # The new LM (for DEST_HOST) was written, the stale one deleted.
        self.assertIn(self._lm_key(self.DEST_HOST), self.recent_writes)
        self.assertIn(stale_key, self.recent_deletes)
        # The new LM is NOT in the deletes set.
        self.assertNotIn(self._lm_key(self.DEST_HOST), self.recent_deletes)

    def test_resync_no_op_when_lm_already_correct(self):
        """Full resync no-ops when LM and dest WEP already match Neutron."""
        self._do_initial_resync()
        # Drive the postcommit path to write a correct LM and dest WEP into etcd, then
        # leave Neutron in the migrating state.
        self._pre_migrate()
        self.recent_writes = {}
        self.recent_deletes = set()

        self._trigger_resync()

        # The LM and dest WEP already match Neutron, so the compare loop should leave
        # them alone and not touch the source WEP either.
        self.assertNotIn(self._lm_key(self.DEST_HOST), self.recent_writes)
        self.assertNotIn(self._ep_key(self.DEST_HOST), self.recent_writes)
        self.assertNotIn(self._lm_key(self.DEST_HOST), self.recent_deletes)
        self.assertNotIn(self._ep_key(self.DEST_HOST), self.recent_deletes)

    def test_narrow_resync_no_op_when_lm_already_correct(self):
        """Narrow resync no-ops when LM and dest WEP already match Neutron."""
        self._do_initial_resync()
        self._pre_migrate()
        self.recent_writes = {}
        self.recent_deletes = set()

        result = self._trigger_resync(ports=[self.port["id"]])
        self.assertTrue(result.ok)
        self.assertNotIn(self._lm_key(self.DEST_HOST), self.recent_writes)
        self.assertNotIn(self._ep_key(self.DEST_HOST), self.recent_writes)
        self.assertNotIn(self._lm_key(self.DEST_HOST), self.recent_deletes)
        self.assertNotIn(self._ep_key(self.DEST_HOST), self.recent_deletes)

    def test_slot_kind_host_port(self):
        """Names parse to their kind, host and port, whatever the host is called."""
        from networking_calico.plugins.ml2.drivers.calico.endpoints import (
            _slot_kind_host_port,
        )

        cases = {
            "wep felix--host--1-openstack-vm--id-port--id": (
                "wep",
                "felix-host-1",
                "port-id",
            ),
            "dest-wep openstack--ctrl--1-openstack-vm--id-port--id": (
                "wep",
                "openstack-ctrl-1",
                "port-id",
            ),
            "lm host--openstack-openstack-vm--id-port--id": (
                "lm",
                "host-openstack",
                "port-id",
            ),
            "wep openstack-openstack-vm--id-port--id": ("wep", "openstack", "port-id"),
            # Not in our format.
            "lm stale--lm--name": None,
            "wep host-other-vm-port": None,
        }
        for name, expected in cases.items():
            self.assertEqual(_slot_kind_host_port(name), expected, name)

    def test_endpoint_name_without_host_with_openstack_in_host(self):
        """endpoint_name_without_host strips host even when it contains 'openstack'.

        The function relies on the leading '-openstack-' delimiter being
        unambiguous, which holds because device_id and port id are UUIDs
        (no 'openstack' substring) and any literal hyphens in host_id are
        doubled by escape_dashes before being joined with single hyphens.
        """
        from networking_calico.plugins.ml2.drivers.calico.endpoints import (
            endpoint_name_without_host,
        )

        expected = "openstack-vm--id-port--id"
        cases = [
            # Plain host_id with hyphens (typical case).
            "felix--host--1-openstack-vm--id-port--id",
            # host_id starts with 'openstack', e.g. 'openstack-ctrl-1'.
            "openstack--ctrl--1-openstack-vm--id-port--id",
            # host_id ends with 'openstack', e.g. 'host-openstack'.
            "host--openstack-openstack-vm--id-port--id",
            # host_id is the literal 'openstack'.
            "openstack-openstack-vm--id-port--id",
        ]
        for full_name in cases:
            self.assertEqual(endpoint_name_without_host(full_name), expected, full_name)


class TestPluginEtcdRegion(TestPluginEtcdBase):

    def setUp_region(self):
        self.region = "europe"
        self.region_string = "region-europe"
        self.namespace = "openstack-region-europe"

    def test_legacy_openstack_data(self):
        """Startup with existing data in legacy "openstack" namespace."""

        # Check that we clean up policy data that we created, but not policy
        # data that the user created.
        our_policy_string = json.dumps(
            {
                "apiVersion": "projectcalico.org/v3",
                "kind": "NetworkPolicy",
                "metadata": {"namespace": "openstack", "name": "ossg.default.OLD"},
                "spec": {
                    "egress": [
                        {"action": "Allow", "ipVersion": 4},
                        {"action": "Allow", "ipVersion": 6},
                    ],
                    "ingress": [
                        {
                            "action": "Allow",
                            "ipVersion": 4,
                            "source": {
                                "selector": "has(sg.projectcalico.org/openstack-OLD)"
                            },
                        },
                        {
                            "action": "Allow",
                            "ipVersion": 6,
                            "source": {
                                "selector": "has(sg.projectcalico.org/openstack-OLD)"
                            },
                        },
                    ],
                    "selector": "has(sg.projectcalico.org/openstack-OLD)",
                },
            }
        )
        user_policy_string = our_policy_string.replace("ossg", "user")
        self.etcd_data = {
            "/calico/resources/v3/projectcalico.org/networkpolicies/"
            + "openstack/ossg.default.OLD": our_policy_string,
            "/calico/resources/v3/projectcalico.org/networkpolicies/"
            + "openstack/user.default.OLD": user_policy_string,
        }
        self.do_post_fork_actions("uuid-old-data")

        expected_writes = copy.deepcopy(self.initial_etcd3_writes)
        expected_writes[
            "/calico/resources/v3/projectcalico.org/clusterinformations/" + "default"
        ]["spec"]["clusterGUID"] = "uuid-old-data"
        self.assertEtcdWrites(expected_writes)
        self.assertEtcdDeletes(
            set(
                [
                    "/calico/resources/v3/projectcalico.org/networkpolicies/"
                    + "openstack/ossg.default.OLD"
                ]
            )
        )


class TestDriverStatusReporting(lib.Lib, unittest.TestCase):
    """Tests of the driver's status reporting function."""

    def setUp(self):
        super(TestDriverStatusReporting, self).setUp()

        # Mock out config.
        lib.m_oslo_config.cfg.CONF.calico.etcd_host = "localhost"
        lib.m_oslo_config.cfg.CONF.calico.etcd_port = 4001
        lib.m_oslo_config.cfg.CONF.calico.openstack_region = None
        calico_config._reset_globals()

    def test_felix_agent_state(self):
        self.assertEqual(
            {
                "agent_type": "Calico per-host agent (felix)",
                "binary": "calico-felix",
                "host": "host",
                "start_flag": True,
                "topic": mech_calico.constants.L2_AGENT_TOPIC,
            },
            mech_calico.felix_agent_state("host", True),
        )
        self.assertEqual(
            {
                "agent_type": "Calico per-host agent (felix)",
                "binary": "calico-felix",
                "host": "host2",
                "topic": mech_calico.constants.L2_AGENT_TOPIC,
            },
            mech_calico.felix_agent_state("host2", False),
        )

    @mock.patch(
        "networking_calico.plugins.ml2.drivers.calico.status.AgentStatusWatcher",
        autospec=True,
    )
    def test_agent_status_thread_mainline(self, m_watcher):
        count = [0]
        m_watcher.__name__ = "AgentStatusWatcher"
        self.driver.is_master = mock.Mock()
        self.driver.is_master.return_value = True

        def maybe_end_loop(*args, **kwargs):
            if count[0] == 2:
                # Thread dies, should be restarted.
                self.driver._etcd_watcher_thread = False
            if count[0] == 4:
                # After a few loops, stop being the master...
                self.driver.is_master.return_value = False
            if count[0] > 6:
                # Then terminate the loop after a few more...
                self.driver._stop_worker = True
            count[0] += 1

        with mock.patch("eventlet.spawn") as m_spawn:
            with mock.patch("eventlet.sleep") as m_sleep:
                m_sleep.side_effect = maybe_end_loop
                self.driver.watch_status_updates(m_watcher)

        m_watcher = m_watcher.return_value
        self.assertEqual(
            [
                mock.call(mock.ANY),
                mock.call(mock.ANY),
            ],
            [c for c in m_spawn.mock_calls if c[0] == ""],
        )
        self.assertEqual(2, len(m_watcher.stop.mock_calls))
        self.assertIsNone(self.driver._etcd_watcher)

    @mock.patch(
        "networking_calico.plugins.ml2.drivers.calico.status.StatusWatcher",
        autospec=True,
    )
    def test_endpoint_status_thread_mainline(self, m_watcher):
        count = [0]
        m_watcher.__name__ = "EndpointStatusWatcher"
        self.driver.is_master = mock.Mock()
        self.driver.is_master.return_value = True

        def maybe_end_loop(*args, **kwargs):
            if count[0] == 2:
                # Thread dies, should be restarted.
                self.driver._etcd_watcher_thread = False
            if count[0] == 4:
                # After a few loops, stop being the master...
                self.driver.is_master.return_value = False
            if count[0] > 6:
                # Then terminate the loop after a few more...
                self.driver._stop_worker = True
            count[0] += 1

        with mock.patch("eventlet.spawn") as m_spawn:
            with mock.patch("eventlet.sleep") as m_sleep:
                m_sleep.side_effect = maybe_end_loop
                self.driver.watch_status_updates(m_watcher)

        m_watcher = m_watcher.return_value
        self.assertEqual(
            [
                mock.call(mock.ANY),
                mock.call(mock.ANY),
            ],
            [c for c in m_spawn.mock_calls if c[0] == ""],
        )
        self.assertEqual(2, len(m_watcher.stop.mock_calls))
        self.assertIsNone(self.driver._etcd_watcher)

    def test_on_felix_alive(self):
        self.driver._get_db()
        self.driver._agent_update_context = mock.Mock()
        with mock.patch.object(self.driver, "state_report_rpc") as m_rpc:
            self.driver.on_felix_alive("hostfoo", True)
        self.assertEqual(
            [
                mock.call(
                    self.driver._agent_update_context,
                    {
                        "agent_type": "Calico per-host agent (felix)",
                        "binary": "calico-felix",
                        "host": "hostfoo",
                        "start_flag": True,
                        "topic": mech_calico.constants.L2_AGENT_TOPIC,
                    },
                    use_call=False,
                )
            ],
            m_rpc.report_state.mock_calls,
        )

    @mock.patch("eventlet.spawn")
    def test_on_port_status_changed(self, _m_spawn):
        self.driver._init_start_endpoint_status_watcher()
        self.driver._last_status_queue_log_time = monotonic_time() - 100
        with mock.patch.object(self.driver, "_port_status_queue") as m_queue:
            m_queue.qsize.return_value = 100
            self.driver.on_port_status_changed(
                "host", "port_id", "up", device_id="wl", priority="high"
            )
            self.assertEqual(
                "up", self.driver._port_status_cache[("host", "wl", "port_id")]
            )
            self.assertEqual(
                [mock.call(((0, mock.ANY), ("host", "wl", "port_id")))],
                m_queue.put.mock_calls,
            )
            m_queue.put.reset_mock()
            # Send a duplicate low-priority change.
            self.driver.on_port_status_changed(
                "host", "port_id", "up", device_id="wl", priority="low"
            )
            # Should have no effect on the cache.
            self.assertEqual(
                "up", self.driver._port_status_cache[("host", "wl", "port_id")]
            )
            # And the queue update should be skipped.
            self.assertEqual([], m_queue.put.mock_calls)
            m_queue.put.reset_mock()

            # Send a duplicate high-priority change.
            self.driver.on_port_status_changed(
                "host", "port_id", "up", device_id="wl", priority="high"
            )
            # Should have no effect on the cache.
            self.assertEqual(
                "up", self.driver._port_status_cache[("host", "wl", "port_id")]
            )
            # But the queue update should happen.
            self.assertEqual(
                [mock.call(((0, mock.ANY), ("host", "wl", "port_id")))],
                m_queue.put.mock_calls,
            )
            m_queue.put.reset_mock()

            # Deletion takes a different code path.
            self.driver.on_port_status_changed(
                "host", "port_id", None, device_id="wl", priority="low"
            )
            self.assertEqual({}, self.driver._port_status_cache)
            # Unknown value should be treated as deletion.
            self.driver.on_port_status_changed(
                "host", "port_id", "unknown", device_id="wl", priority="low"
            )
            self.assertEqual({}, self.driver._port_status_cache)
            # One queue put for each deletion.
            self.assertEqual(
                [
                    mock.call(((1, mock.ANY), ("host", "wl", "port_id"))),
                    mock.call(((1, mock.ANY), ("host", "wl", "port_id"))),
                ],
                m_queue.put.mock_calls,
            )

    @mock.patch("eventlet.spawn")
    def test_loop_writing_port_statuses(self, _m_spawn):
        self.driver._init_start_endpoint_status_watcher()
        with mock.patch.object(
            self.driver, "_port_status_queue"
        ) as m_queue, mock.patch.object(
            self.driver, "_try_to_update_port_status"
        ) as m_try_upd, mock.patch.object(
            mech_calico, "_close_session_safely"
        ) as m_close:
            m_queue.get.side_effect = iter([((1, mock.ANY), ("host", "port"))])
            self.assertRaises(
                StopIteration,
                self.driver._loop_writing_port_statuses,
            )
        self.assertEqual(
            [
                mock.call(mock.ANY, ("host", "port")),
            ],
            m_try_upd.mock_calls,
        )

        # The loop must close its session after each iteration AND on loop exit, so two
        # calls here: one from the inner `finally` after _try_to_update_port_status, one
        # from the outer `finally` when StopIteration propagates.
        self.assertEqual(2, m_close.call_count)

    def _status_key_for_db_port(self, host, port_id, device_id="vm-1"):
        """A status key for ``port_id`` at ``host``, with the port in the DB."""
        self.db.get_port = mock.Mock(
            return_value={
                "id": port_id,
                "device_id": device_id,
                "device_owner": "compute:nova",
                "binding:host_id": host,
                "binding:profile": {},
            }
        )
        return (host, device_id, port_id)

    @mock.patch("eventlet.spawn")
    def test_try_to_update_port_status(self, _m_spawn):
        self.driver._get_db()
        self.driver._init_start_endpoint_status_watcher()
        key = self._status_key_for_db_port("host", "p1")

        mock_calls = []

        def m_update_port_status(context, port_id, status, host=None):
            mock_calls.append(mock.call(context, port_id, status, host=host))

        self.db.update_port_status = m_update_port_status
        context = mock.Mock()
        with mock.patch("eventlet.spawn_after", autospec=True) as m_spawn:
            self.driver._try_to_update_port_status(context, key)
        self.assertEqual(
            [
                mock.call(
                    context,
                    "p1",
                    mech_calico.constants.PORT_STATUS_ERROR,
                    host="host",
                )
            ],
            mock_calls,
        )
        self.assertEqual([], m_spawn.mock_calls)  # No retry on success

    @mock.patch("eventlet.spawn")
    def test_try_to_update_port_status_ignores_stale_workload(self, _m_spawn):
        """A status under a VM the port has left is not the port's status.

        When a port moves to another VM on the same host, Felix's status key for the
        old VM is typically deleted after the new one's "up" -- and a snapshot can
        deliver the old VM's "up" late too.  Neither may be written.
        """
        self.driver._get_db()
        self.driver._init_start_endpoint_status_watcher()
        self._status_key_for_db_port("host", "p1", device_id="vm-2")
        old_key = (
            "host",
            "vm-1",
            "p1",
        )
        self.db.update_port_status = mock.Mock()

        for old_status in [None, "up"]:
            if old_status:
                self.driver._port_status_cache[old_key] = old_status
            with mock.patch("eventlet.spawn_after", autospec=True):
                self.driver._try_to_update_port_status(mock.Mock(), old_key)

        self.db.update_port_status.assert_not_called()

    @mock.patch("eventlet.spawn")
    def test_try_to_update_port_status_port_gone(self, _m_spawn):
        self.driver._get_db()
        self.driver._init_start_endpoint_status_watcher()
        key = self._status_key_for_db_port("host", "p1")
        self.db.get_port.side_effect = mech_calico.n_exc.PortNotFound(port_id="p1")
        self.db.update_port_status = mock.Mock()

        with mock.patch("eventlet.spawn_after", autospec=True) as m_spawn:
            self.driver._try_to_update_port_status(mock.Mock(), key)

        self.db.update_port_status.assert_not_called()
        self.assertEqual([], m_spawn.mock_calls)

    @mock.patch("eventlet.spawn")
    def test_try_to_update_port_status_read_fail(self, _m_spawn):
        """A failed port read is retried, not dropped."""
        self.driver._get_db()
        self.driver._init_start_endpoint_status_watcher()
        key = self._status_key_for_db_port("host", "p1")
        self.db.update_port_status = mock.Mock()

        for error in [lib.DBError(), lib.SQLAlchemyError()]:
            self.db.get_port.side_effect = error
            with mock.patch("eventlet.spawn_after", autospec=True) as m_spawn:
                self.driver._try_to_update_port_status(mock.Mock(), key)
            self.assertEqual(
                [mock.call(5, self.driver._retry_port_status_update, key)],
                m_spawn.mock_calls,
            )

        self.db.update_port_status.assert_not_called()

    @mock.patch("eventlet.spawn")
    def test_try_to_update_port_status_fail(self, _m_spawn):
        self.driver._get_db()
        self.driver._init_start_endpoint_status_watcher()
        key = self._status_key_for_db_port("host", "p1")

        mock_calls = []

        def m_update_port_status(context, port_id, status, host=None):
            mock_calls.append(mock.call(context, port_id, status, host=host))
            raise lib.DBError()

        self.db.update_port_status = m_update_port_status
        self.driver._port_status_cache[key] = "up"
        context = mock.Mock()
        with mock.patch("eventlet.spawn_after", autospec=True) as m_spawn:
            self.driver._try_to_update_port_status(context, key)
        self.assertEqual(
            [
                mock.call(
                    context,
                    "p1",
                    mech_calico.constants.PORT_STATUS_ACTIVE,
                    host="host",
                )
            ],
            mock_calls,
        )
        self.assertEqual(
            [mock.call(5, self.driver._retry_port_status_update, key)],
            m_spawn.mock_calls,
        )

    @mock.patch("eventlet.spawn")
    def test_try_to_update_port_status_fail_sqlalchemy(self, _m_spawn):
        # As above, but for the non-DBError arm of the handler.  Worth its own
        # test because that "except sa_exc.SQLAlchemyError" is only evaluated
        # when something other than a DBError reaches it.
        self.driver._get_db()
        self.driver._init_start_endpoint_status_watcher()
        key = self._status_key_for_db_port("host", "p1")

        def m_update_port_status(context, port_id, status, host=None):
            raise lib.SQLAlchemyError()

        self.db.update_port_status = m_update_port_status
        self.driver._port_status_cache[key] = "up"
        context = mock.Mock()
        with mock.patch("eventlet.spawn_after", autospec=True) as m_spawn:
            self.driver._try_to_update_port_status(context, key)
        self.assertEqual(
            [mock.call(5, self.driver._retry_port_status_update, key)],
            m_spawn.mock_calls,
        )

    def _port_status_update(self):
        with mock.patch.object(self.driver, "_port_status_queue") as m_queue:
            self.driver._retry_port_status_update(("host", "port"))
        self.assertEqual([mock.call(("host", "port"))], m_queue.put.mock_calls)


class TestStatusWatcherBase(_TestEtcdBase):

    def setUp_region(self):
        self.region = None
        self.region_string = "no-region"

    def setUp(self):
        self.setUp_region()
        _log.info("Region %r string %r", self.region, self.region_string)

        # Mock out config.
        lib.m_oslo_config.cfg.CONF.calico.etcd_host = "localhost"
        lib.m_oslo_config.cfg.CONF.calico.etcd_port = 4001
        lib.m_oslo_config.cfg.CONF.calico.etcd_key_file = None
        lib.m_oslo_config.cfg.CONF.calico.etcd_cert_file = None
        lib.m_oslo_config.cfg.CONF.calico.etcd_ca_cert_file = None
        lib.m_oslo_config.cfg.CONF.calico.openstack_region = self.region
        calico_config._reset_globals()
        datamodel_v2._reset_globals()

        super(TestStatusWatcherBase, self).setUp()
        self.driver = mock.Mock(spec=mech_calico.CalicoMechanismDriver)
        self.agent_watcher = status.AgentStatusWatcher(self.driver)
        self.endpoint_watcher = status.EndpointStatusWatcher(self.driver)

    def _add_test_endpoint(self):
        # Add a workload to be deleted
        m_port_status_node = mock.Mock()
        m_port_status_node.key = (
            "/calico/felix/v2/%s/host/hostname/workload/"
            + "openstack/openstack%%2fwlid/endpoint/ep1"
        ) % self.region_string
        m_port_status_node.value = '{"status": "up"}'
        self.endpoint_watcher._on_ep_set(m_port_status_node, "hostname", "wlid", "ep1")
        ep_id = datamodel_v2.PortStatusId("hostname", "wlid", "ep1")
        self.assertEqual({ep_id}, self.endpoint_watcher._status_ids)
        return m_port_status_node


class TestStatusWatcher(TestStatusWatcherBase):

    def test_tls(self):
        lib.m_oslo_config.cfg.CONF.calico.etcd_cert_file = "cert-file"
        lib.m_oslo_config.cfg.CONF.calico.etcd_ca_cert_file = "ca-cert-file"
        lib.m_oslo_config.cfg.CONF.calico.etcd_key_file = "key-file"
        _ = status.StatusWatcher(self.driver)

    @mock.patch("eventlet.spawn")
    def test_snapshot_agent(self, _m_spawn):
        felix_status_key = "/calico/felix/v2/no-region/host/hostname/status"
        felix_last_reported_status_key = (
            "/calico/felix/v2/no-region/host/hostname/last_reported_status"
        )

        self.etcd_data = {
            # An agent status key to ignore.
            felix_last_reported_status_key: json.dumps(
                {"uptime": 10, "first_update": True}
            ),
            # An agent status key to take notice of.
            felix_status_key: json.dumps({"uptime": 10, "first_update": True}),
        }

        watch_events = []

        def _iterator():
            for e in watch_events:
                yield e
            _log.info("Stop watcher now")
            self.agent_watcher.stop()
            yield None

        def _cancel():
            pass

        self.clientv3.watch_prefix.return_value = _iterator(), _cancel

        # Start the watcher.  It will do initial snapshot processing, then stop
        # when it tries to watch for further changes.
        self.agent_watcher.start()

        self.driver.on_felix_alive.assert_called_once_with("hostname", new=True)

        # Start the watcher again, with the same etcd data.  We should not see the
        # felix alive gets send again, as we already updated.
        self.driver.on_felix_alive.reset_mock()
        self.clientv3.watch_prefix.return_value = _iterator(), _cancel
        self.agent_watcher.start()
        self.driver.on_felix_alive.assert_not_called()

    @mock.patch("eventlet.spawn")
    def test_snapshot_endpoint(self, _m_spawn):
        # Populate initial status tree data, for initial snapshot testing.

        ep_on_that_host_key = (
            "/calico/felix/v2/no-region/host/hostname/workload/"
            + "openstack/openstack%2fwlid/endpoint/ep1"
        )
        ep_on_unknown_host_key = (
            "/calico/felix/v2/no-region/host/unknown/workload/"
            + "openstack/openstack%2fwlid/endpoint/ep2"
        )

        self.etcd_data = {
            # A port status key to take notice of.
            ep_on_that_host_key: '{"status": "up"}',
            # A port status key to ignore.
            ep_on_unknown_host_key: '{"status": "up"}',
        }

        watch_events = []

        def _iterator():
            for e in watch_events:
                yield e
            _log.info("Stop watcher now")
            self.endpoint_watcher.stop()
            yield None

        def _cancel():
            pass

        self.clientv3.watch_prefix.return_value = _iterator(), _cancel

        # Start the watcher.  It will do initial snapshot processing, then stop
        # when it tries to watch for further changes.
        self.endpoint_watcher.start()

        self.driver.on_port_status_changed.assert_has_calls(
            [
                mock.call("unknown", "ep2", "up", device_id="wlid", priority="low"),
                mock.call("hostname", "ep1", "up", device_id="wlid", priority="low"),
            ],
            any_order=True,
        )

        # Start the watcher again, with the same etcd data.  We should see the
        # same status callbacks.
        self.driver.on_port_status_changed.reset_mock()
        self.clientv3.watch_prefix.return_value = _iterator(), _cancel
        self.endpoint_watcher.start()
        self.driver.on_port_status_changed.assert_has_calls(
            [
                mock.call("unknown", "ep2", "up", device_id="wlid", priority="low"),
                mock.call("hostname", "ep1", "up", device_id="wlid", priority="low"),
            ],
            any_order=True,
        )

        # Resync after deleting the unknown host endpoint.  We should see that
        # endpoint reported with status None.
        del self.etcd_data[ep_on_unknown_host_key]
        self.driver.on_port_status_changed.reset_mock()
        self.clientv3.watch_prefix.return_value = _iterator(), _cancel
        self.endpoint_watcher.start()
        self.driver.on_port_status_changed.assert_has_calls(
            [
                mock.call("unknown", "ep2", None, device_id="wlid", priority="low"),
                mock.call("hostname", "ep1", "up", device_id="wlid", priority="low"),
            ],
            any_order=True,
        )

        # Resync with some follow-on events; checks that the priority goes
        # back to high after the snapshot.
        watch_events = [
            {
                "kv": {
                    "key": (
                        "/calico/felix/v2/no-region/host/hostname/workload/"
                        + "openstack/openstack%2fwlid/endpoint/ep1"
                    ).encode(),
                    "value": '{"status": "up"}'.encode(),
                },
                "type": "SET",
            }
        ]
        self.driver.on_port_status_changed.reset_mock()
        self.clientv3.watch_prefix.return_value = _iterator(), _cancel
        self.endpoint_watcher.start()
        self.driver.on_port_status_changed.assert_has_calls(
            [
                mock.call("hostname", "ep1", "up", device_id="wlid", priority="high"),
            ],
            any_order=True,
        )

    def test_endpoint_status_add_delete(self):
        m_port_status_node = self._add_test_endpoint()
        m_port_status_node.action = "delete"
        self.endpoint_watcher._on_ep_delete(
            m_port_status_node, "hostname", "wlid", "ep1"
        )

        self.assertEqual(
            [
                mock.call("hostname", "ep1", "up", device_id="wlid", priority="high"),
                mock.call("hostname", "ep1", None, device_id="wlid", priority="high"),
            ],
            self.driver.on_port_status_changed.mock_calls,
        )
        self.assertEqual(set(), self.endpoint_watcher._status_ids)

    def test_endpoint_status_add_bad_json(self):
        m_port_status_node = mock.Mock()
        m_port_status_node.key = (
            "/calico/felix/v2/no-region/host/hostname/workload/"
            "openstack/openstack%2fwlid/endpoint/ep1"
        )
        m_port_status_node.value = '{"status": "up"'
        self.endpoint_watcher._on_ep_set(m_port_status_node, "hostname", "wlid", "ep1")

        self.assertEqual(
            [
                mock.call("hostname", "ep1", None, device_id="wlid", priority="high"),
            ],
            self.driver.on_port_status_changed.mock_calls,
        )
        self.assertEqual(set(), self.endpoint_watcher._status_ids)

    def test_endpoint_status_add_json_not_a_dict(self):
        m_port_status_node = mock.Mock()
        m_port_status_node.key = (
            "/calico/felix/v2/no-region/host/hostname/workload/"
            "openstack/openstack%2fwlid/endpoint/ep1"
        )
        m_port_status_node.value = '"up"'
        self.endpoint_watcher._on_ep_set(m_port_status_node, "hostname", "wlid", "ep1")

        self.assertEqual(
            [mock.call("hostname", "ep1", None, device_id="wlid", priority="high")],
            self.driver.on_port_status_changed.mock_calls,
        )

    def test_snapshot_retried_after_failing_partway(self):
        """A status deleted while a snapshot failed and was retried is still signalled.

        A snapshot that fails partway is retried without its post-snapshot hook, so the
        retry has to check against the statuses from before the failed one too.
        """

        def ep_node(endpoint):
            node = mock.Mock()
            node.key = (
                "/calico/felix/v2/no-region/host/hostname/workload/"
                "openstack/openstack%2fwlid/endpoint/"
                + endpoint
            )
            node.value = '{"status": "up"}'
            return node

        watcher = self.endpoint_watcher
        watcher._on_ep_set(ep_node("ep1"), "hostname", "wlid", "ep1")
        watcher._on_ep_set(ep_node("ep2"), "hostname", "wlid", "ep2")

        # A snapshot that loads ep1, then fails.
        watcher._pre_snapshot_hook()
        watcher._on_ep_set(ep_node("ep1"), "hostname", "wlid", "ep1")

        # The retry, during which ep2's status turns out to have been deleted.
        watcher._pre_snapshot_hook()
        watcher._on_ep_set(ep_node("ep1"), "hostname", "wlid", "ep1")
        self.driver.on_port_status_changed.reset_mock()
        watcher._post_snapshot_hook()

        self.assertEqual(
            [mock.call("hostname", "ep2", None, device_id="wlid", priority="low")],
            self.driver.on_port_status_changed.mock_calls,
        )

    def test_endpoint_status_undecodable_workload_is_ignored(self):
        """A key whose workload has no device_id is ignored on set and delete alike."""
        m_port_status_node = mock.Mock()
        m_port_status_node.key = (
            "/calico/felix/v2/no-region/host/hostname/workload/"
            "openstack/wlid/endpoint/ep1"
        )
        m_port_status_node.value = '{"status": "up"}'
        self.endpoint_watcher._on_ep_set(m_port_status_node, "hostname", "wlid", "ep1")
        self.endpoint_watcher._on_ep_delete(
            m_port_status_node, "hostname", "wlid", "ep1"
        )

        self.assertEqual([], self.driver.on_port_status_changed.mock_calls)
        self.assertEqual(set(), self.endpoint_watcher._status_ids)

    def test_endpoint_status_add_bad_id(self):
        m_port_status_node = mock.Mock()
        m_port_status_node.key = (
            "/calico/felix/v2/no-region/host/hostname/workload/"
            "openstack/openstack%2fwlid/endpoint"
        )
        self.endpoint_watcher._on_ep_set(m_port_status_node, "hostname", "wlid", "ep1")
        self.assertEqual([], self.driver.on_port_status_changed.mock_calls)
        self.assertEqual(set(), self.endpoint_watcher._status_ids)

    def test_status_bad_json(self):
        for value in ["{", 10, "foo"]:
            m_response = mock.Mock()
            m_response.key = "/calico/felix/v2/no-region/host/hostname/status"
            m_response.value = value
            self.agent_watcher._on_status_set(m_response, "foo")
        self.assertFalse(self.driver.on_felix_alive.called)

    def test_felix_status_expiry(self):
        # Put an endpoint in the cache to find later...
        m_response = mock.Mock()
        m_response.key = (
            "/calico/felix/v2/no-region/host/hostname/workload/"
            "openstack/openstack%2fwlid/endpoint/epid"
        )
        m_response.value = '{"status": "up"}'
        self.endpoint_watcher._on_ep_set(m_response, "hostname", "wlid", "epid")

        # Then note that felix is down.
        m_response = mock.Mock()
        m_response.key = "/calico/felix/v2/no-region/host/hostname/status"
        self.agent_watcher._on_status_del(m_response, "hostname")

        # Check that nothing happens to the port.  (Previously, we used to mark
        # the port as in ERROR but that behaviour was removed due to its
        # impact at high scale.)
        self.assertEqual(
            [
                mock.call("hostname", "epid", "up", device_id="wlid", priority="high"),
            ],
            self.driver.on_port_status_changed.mock_calls,
        )


class TestMultiRegionStatusWatcher(TestStatusWatcherBase):

    def setUp_region(self):
        self.region = "europe"
        self.region_string = "region-europe"

    def test_endpoint_status_add_delete(self):
        m_port_status_node = self._add_test_endpoint()
        m_port_status_node.action = "delete"
        self.endpoint_watcher._on_ep_delete(
            m_port_status_node, "hostname", "wlid", "ep1"
        )

        self.assertEqual(
            [
                mock.call("hostname", "ep1", "up", device_id="wlid", priority="high"),
                mock.call("hostname", "ep1", None, device_id="wlid", priority="high"),
            ],
            self.driver.on_port_status_changed.mock_calls,
        )
        self.assertEqual(set(), self.endpoint_watcher._status_ids)

    def test_handle_port_this_region(self):
        # Simulate status update for a workload in this region.
        m_port_status_node = mock.Mock()
        m_port_status_node.key = (
            "/calico/felix/v2/"
            + self.region_string
            + "/host/hostname/workload/openstack/openstack%2fwlid/endpoint/ep1"
        )
        m_port_status_node.value = '{"status": "up"}'
        m_port_status_node.action = "set"
        self.endpoint_watcher.dispatcher.handle_event(m_port_status_node)
        self.assertEqual(
            [
                mock.call("hostname", "ep1", "up", device_id="wlid", priority="high"),
            ],
            self.driver.on_port_status_changed.mock_calls,
        )

    def test_ignore_port_other_region(self):
        # Simulate status update for a workload in another region.
        m_port_status_node = mock.Mock()
        m_port_status_node.key = (
            "/calico/felix/v2/region-other/host/hostname/workload/"
            + "openstack/openstack%2fwlid/endpoint/ep1"
        )
        m_port_status_node.value = '{"status": "up"}'
        m_port_status_node.action = "set"
        self.endpoint_watcher.dispatcher.handle_event(m_port_status_node)
        self.assertEqual([], self.driver.on_port_status_changed.mock_calls)

    def test_handle_felix_this_region(self):
        self.driver.on_felix_alive.reset_mock()
        m_response = mock.Mock()
        m_response.action = "set"
        m_response.key = (
            "/calico/felix/v2/" + self.region_string + "/host/hostname/status"
        )
        m_response.value = json.dumps(
            {
                "uptime": 10,
                "first_update": True,
            }
        )
        self.agent_watcher.dispatcher.handle_event(m_response)
        self.assertTrue(self.driver.on_felix_alive.called)

    def test_ignore_felix_other_region(self):
        self.driver.on_felix_alive.reset_mock()
        m_response = mock.Mock()
        m_response.action = "set"
        m_response.key = "/calico/felix/v2/region-other/host/hostname/status"
        m_response.value = json.dumps(
            {
                "uptime": 10,
                "first_update": True,
            }
        )
        self.agent_watcher.dispatcher.handle_event(m_response)
        self.assertFalse(self.driver.on_felix_alive.called)


def _neutron_rule_from_dict(overrides):
    rule = {
        "ethertype": "IPv4",
        "protocol": None,
        "remote_ip_prefix": None,
        "remote_group_id": None,
        "direction": "ingress",
        "port_range_min": None,
        "port_range_max": None,
    }
    rule.update(overrides)
    return rule


class TestCloseSessionSafely(unittest.TestCase):
    """Unit tests for mech_calico._close_session_safely().

    Verifies the helper closes the admin-context session, swallows exceptions from
    close() (so a single bad iteration cannot kill the long-lived port-status loop), and
    is a no-op when the context has no session attribute.
    """

    def test_closes_session(self):
        ctx = mock.MagicMock()
        mech_calico._close_session_safely(ctx)
        ctx.session.close.assert_called_once_with()

    def test_swallows_close_exception(self):
        ctx = mock.MagicMock()
        ctx.session.close.side_effect = RuntimeError("boom")
        mech_calico._close_session_safely(ctx)  # must not raise

    def test_no_session_attr_is_noop(self):
        class _NoSession:
            pass

        # Bare object with no .session attribute -- no raise, no call.
        mech_calico._close_session_safely(_NoSession())
