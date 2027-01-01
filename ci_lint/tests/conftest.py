"""Hide the surrounding GitHub Actions run from the tests.

The rules read the event, the base branch and the SHA from `GITHUB_*`. Inside a
workflow those describe this repository's own run, not the test's fixture, so
seven tests passed on a workstation and failed on a runner. Tests that need such
a variable set it themselves.
"""

import os

for _name in [name for name in os.environ if name.startswith("GITHUB_")]:
    del os.environ[_name]
