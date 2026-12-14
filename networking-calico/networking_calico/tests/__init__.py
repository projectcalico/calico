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

import atexit
import warnings


# subunit's test runner opens a stream on stdout that it never closes, which Python
# reports with a ResourceWarning at exit.  Python ignores ResourceWarnings by default,
# but neutron-lib's WarningsFixture calls warnings.resetwarnings() at the end of each
# test, which removes that default, along with any PYTHONWARNINGS filters.  So ignore
# that warning again once all the tests have run.
@atexit.register
def _ignore_subunit_stdout_warning():
    warnings.filterwarnings(
        "ignore", message="unclosed file <_io.FileIO name=1", category=ResourceWarning
    )
