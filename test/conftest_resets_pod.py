"""Per-test resets of process-global pod host sign-in state.

Part of ``test/conftest.py``, which imports and re-binds these names so pytest registers
each fixture as the suite conftest's own; see the import block there. Plain module,
never collected.
"""

from __future__ import annotations

import sys

from conftest_guards import per_test_guard


@per_test_guard
def _reset_pod_host_sign_in_rate_limits():
    """Start and end each test with no pod host sign-in request counted.

    ``dashboard.handlers.pod_host_sign_in`` counts requests per (route, pod)
    process-wide, so one test's requests would spend the next test's budget. Read
    from ``sys.modules`` so a test that never imports the handler pays nothing.
    """
    module = sys.modules.get("kiro_crew.dashboard.handlers.pod_host_sign_in")
    if module is not None:
        module.reset_rate_limits()
    yield
    module = sys.modules.get("kiro_crew.dashboard.handlers.pod_host_sign_in")
    if module is not None:
        module.reset_rate_limits()
