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
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
"""
Tests for the Neutron options that the Calico core plugin sets.

These run against the options as the installed Neutron registers them, so that they
fail if Neutron renames or removes an option that we set.
"""

import unittest

from neutron.conf import common as common_config
from neutron.conf.plugins.ml2 import config as ml2_config
from oslo_config import cfg

from networking_calico.plugins.calico import plugin


class TestForceMl2Options(unittest.TestCase):

    def setUp(self):
        super(TestForceMl2Options, self).setUp()
        self.conf = cfg.ConfigOpts()
        common_config.register_core_common_config_opts(cfg=self.conf)
        ml2_config.register_ml2_plugin_opts(cfg=self.conf)
        self.conf([])

    def network_types(self):
        # Neutron 2026.1 renamed tenant_network_types to project_network_types.
        try:
            return self.conf.ml2.project_network_types
        except cfg.NoSuchOptError:
            return self.conf.ml2.tenant_network_types

    def test_sets_options(self):
        plugin.force_ml2_options(self.conf)
        self.assertEqual(self.conf.ml2.mechanism_drivers, ["calico"])
        self.assertEqual(self.conf.ml2.type_drivers, ["local", "flat"])
        self.assertEqual(self.network_types(), ["local"])
        self.assertEqual(self.conf.ml2.extension_drivers, ["qos"])
        self.assertEqual(self.conf.service_plugins, ["qos"])

    def test_adds_to_configured_lists(self):
        self.conf.set_override("extension_drivers", ["port_security"], group="ml2")
        self.conf.set_override("service_plugins", ["segments"])
        plugin.force_ml2_options(self.conf)
        self.assertEqual(self.conf.ml2.extension_drivers, ["port_security", "qos"])
        self.assertEqual(self.conf.service_plugins, ["segments", "qos"])

    def test_does_not_add_qos_twice(self):
        self.conf.set_override("extension_drivers", ["qos"], group="ml2")
        self.conf.set_override("service_plugins", ["qos"])
        plugin.force_ml2_options(self.conf)
        self.assertEqual(self.conf.ml2.extension_drivers, ["qos"])
        self.assertEqual(self.conf.service_plugins, ["qos"])
