"""Per-test reset of the agents-dir revision hold and the revisions it held.

Part of ``test/conftest.py``, which imports and re-binds this name so pytest registers
the fixture as the suite conftest's own; see the import block there. Plain module,
never collected.
"""

from __future__ import annotations

import sys

from conftest_guards import per_test_guard


@per_test_guard
def _fresh_agents_dir_revision_hold():
    """Start each test with no agents-dir revision hold published and nothing held.

    ``config.loader_snapshots`` publishes ``agent.agents_dir_revision_hold_ms`` on
    every config load, and ``agent_discovery_parts.dir_revision`` keeps the
    revisions it held and the hold it last saw; a hold an earlier test on the same
    worker published would serve this test a held revision without a walk. Reset
    before and after, only when already imported, and read with ``getattr`` so a
    tree without the hold still runs its tests.
    """

    def reset():
        snapshots = sys.modules.get("kiro_crew.config.loader_snapshots")
        forget = getattr(snapshots, "reset_agents_dir_revision_hold_for_tests", None)
        if forget is not None:
            forget()
        dir_revision = sys.modules.get("kiro_crew.agent_discovery_parts.dir_revision")
        held = getattr(dir_revision, "_HELD_REVISIONS", None)
        lock = getattr(dir_revision, "_HELD_REVISIONS_LOCK", None)
        if held is not None and lock is not None:
            with lock:
                held.clear()
                dir_revision._hold_ms_seen = 0

    reset()
    try:
        yield
    finally:
        reset()
