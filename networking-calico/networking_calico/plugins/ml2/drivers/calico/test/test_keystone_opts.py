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
Tests for the registration of the [keystone_authtoken] options that
make_keystone_client() reads.
"""

import unittest

from oslo_config import cfg

import networking_calico.plugins.ml2.drivers.calico.test.lib  # noqa: F401
from networking_calico.plugins.ml2.drivers.calico import endpoints


class TestRegisterKeystoneAuthtokenOpts(unittest.TestCase):

    def setUp(self):
        super(TestRegisterKeystoneAuthtokenOpts, self).setUp()
        self.conf = cfg.ConfigOpts()
        self.conf([])

    def test_registers_password_plugin_opts(self):
        endpoints.register_keystone_authtoken_opts(self.conf)
        authcfg = self.conf.keystone_authtoken
        for name in [
            "auth_url",
            "username",
            "password",
            "user_domain_name",
            "project_name",
            "project_domain_name",
        ]:
            self.assertIn(name, authcfg)

    def test_reads_values_from_config(self):
        endpoints.register_keystone_authtoken_opts(self.conf)
        self.conf.set_override("username", "neutron", group="keystone_authtoken")
        self.assertEqual(self.conf.keystone_authtoken.username, "neutron")

    def test_registering_twice_is_harmless(self):
        endpoints.register_keystone_authtoken_opts(self.conf)
        endpoints.register_keystone_authtoken_opts(self.conf)
        self.assertIn("username", self.conf.keystone_authtoken)

    def test_tolerates_differently_registered_opt(self):
        # As if keystonemiddleware had already registered "username" from a different
        # auth plugin, with a different definition.
        self.conf.register_opt(
            cfg.StrOpt("username", help="Something else"), group="keystone_authtoken"
        )
        self.conf.set_override("username", "neutron", group="keystone_authtoken")
        endpoints.register_keystone_authtoken_opts(self.conf)
        self.assertEqual(self.conf.keystone_authtoken.username, "neutron")
        self.assertIn("password", self.conf.keystone_authtoken)
