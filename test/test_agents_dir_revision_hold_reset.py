"""The agents-dir revision hold and its held revisions are reset between tests.

``config.loader_snapshots`` publishes the hold on every config load and
``agent_discovery_parts.dir_revision`` keeps the revisions it held; both are
process-global, so a test that publishes a hold outside the ``hold`` fixture
would let the next test on the same worker be served a held revision without a
walk. The per-test floor (``conftest_resets_agents_dir._fresh_agents_dir_revision_hold``)
puts both back. The two tests below run in file order on one worker.
"""

from __future__ import annotations

import pytest

pytestmark = pytest.mark.xdist_group(name="agents_dir_revision_hold_reset")


def test_a_publishes_a_hold_and_holds_a_revision() -> None:
    from kiro_crew.agent_discovery_parts import dir_revision
    from kiro_crew.config import loader_snapshots

    loader_snapshots.publish_agents_dir_revision_hold_ms(500)
    with dir_revision._HELD_REVISIONS_LOCK:
        dir_revision._HELD_REVISIONS["/a/held/dir"] = (0, 0, None)
    assert loader_snapshots.published_agents_dir_revision_hold_ms() == 500


def test_b_starts_with_no_hold_and_nothing_held() -> None:
    from kiro_crew.agent_discovery_parts import dir_revision
    from kiro_crew.config import loader_snapshots

    assert loader_snapshots.published_agents_dir_revision_hold_ms() == 0
    with dir_revision._HELD_REVISIONS_LOCK:
        assert dir_revision._HELD_REVISIONS == {}
    assert dir_revision._hold_ms_seen == 0


def test_the_reset_is_in_the_per_test_floor() -> None:
    import conftest_resets_agents_dir

    import conftest

    assert hasattr(conftest_resets_agents_dir, "_fresh_agents_dir_revision_hold")
    assert getattr(conftest, "_fresh_agents_dir_revision_hold", None) is not None
