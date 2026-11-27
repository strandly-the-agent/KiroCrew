"""A command job's clean exit delivers its stdout to the bell and the job's channel.

The run stores the output as ``last_result``; the scheduler drops the callback's
return value, so a run that only stored it delivered nothing. The output never
goes into the origin chat, where a row would start an agent turn. A failed run is
reported by the failure alert instead.
"""

from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock

import pytest

import kiro_crew.slack.gateway as gw_mod


def _gw(monkeypatch, result):
    from cron_gateway_integration_helpers import _make_gw

    gw = _make_gw()
    gw._alert_cron_failure = AsyncMock()
    gw._deliver_script_result = AsyncMock()
    monkeypatch.setattr(gw_mod, "sel", MagicMock(name="sel"))
    monkeypatch.setattr(gw_mod, "_await_cron_fire_time_gate", AsyncMock(return_value=(None, False)))
    monkeypatch.setattr(gw_mod, "run_in_cron_pool", AsyncMock(return_value=result))
    return gw


@pytest.mark.asyncio
async def test_a_clean_exit_delivers_its_output_to_the_jobs_destination(monkeypatch):
    from cron_gateway_integration_helpers import _make_command_job

    gw = _gw(monkeypatch, {"status": "ok", "exit_code": 0, "output": "disk 41% used\n"})
    job = _make_command_job(channel_type="slack", target_id="C1")

    result = await gw._cron_run_command(job)

    assert job.last_status == "ok"
    assert result == job.last_result
    gw._deliver_script_result.assert_awaited_once()
    args, kwargs = gw._deliver_script_result.await_args
    assert args[0] is job
    assert args[1] == job.last_result
    assert "disk 41% used" in args[1]
    assert kwargs.get("remove", False) is False
    assert kwargs["pin"] == ("slack", "C1")
    assert kwargs["to_session"] is False
    gw._alert_cron_failure.assert_not_awaited()


@pytest.mark.asyncio
@pytest.mark.parametrize("output", ["", "  \n"])
async def test_a_clean_exit_with_no_output_delivers_nothing(monkeypatch, output):
    from cron_gateway_integration_helpers import _make_command_job

    gw = _gw(monkeypatch, {"status": "ok", "exit_code": 0, "output": output})
    job = _make_command_job()

    await gw._cron_run_command(job)

    assert job.last_status == "ok"
    gw._deliver_script_result.assert_not_awaited()


@pytest.mark.asyncio
async def test_a_failed_exit_is_alerted_not_delivered(monkeypatch):
    from cron_gateway_integration_helpers import _make_command_job

    gw = _gw(monkeypatch, {"status": "error", "exit_code": 2, "output": "boom"})
    job = _make_command_job()

    await gw._cron_run_command(job)

    assert job.last_status == "error"
    gw._alert_cron_failure.assert_awaited_once()
    gw._deliver_script_result.assert_not_awaited()


@pytest.mark.asyncio
async def test_a_silent_job_delivers_nothing(monkeypatch):
    from cron_gateway_integration_helpers import _make_command_job

    gw = _gw(monkeypatch, {"status": "ok", "exit_code": 0, "output": "hello"})
    del gw._deliver_script_result  # the real delivery, which owns the silent rule
    gw._deliver_cron_to_channel = AsyncMock()
    job = _make_command_job(silent=True, session_key="dashboard:chat-1")

    await gw._cron_run_command(job)

    assert job.last_status == "ok"
    gw.dashboard_state.notify.assert_not_called()
    gw._deliver_cron_to_channel.assert_not_awaited()


@pytest.mark.asyncio
async def test_an_origin_chat_gets_a_bell_note_and_no_turn(monkeypatch):
    from cron_gateway_integration_helpers import _make_command_job

    gw = _gw(monkeypatch, {"status": "ok", "exit_code": 0, "output": "hello"})
    del gw._deliver_script_result  # the real delivery
    gw._deliver_cron_to_channel = AsyncMock()
    gw.dashboard_state.get_slot = MagicMock(return_value=MagicMock(window_pending=False))
    deliver = AsyncMock()
    monkeypatch.setattr("kiro_crew.dashboard.session_deliver.deliver", deliver)
    job = _make_command_job(session_key="dashboard:chat-1")

    await gw._cron_run_command(job)

    deliver.assert_not_awaited()
    [call] = gw.dashboard_state.notify.call_args_list
    assert call.args[0] == "cron"
    assert "hello" in call.args[2]
    gw._deliver_cron_to_channel.assert_awaited_once()


def _real_delivery(gw):
    del gw._deliver_script_result  # the real delivery, which owns the Slack leg
    gw._deliver_cron_to_channel = AsyncMock(return_value=False)
    gw.slack.post_message = AsyncMock(return_value="111.9")


@pytest.mark.asyncio
async def test_a_clean_exit_posts_its_output_to_the_jobs_slack_channel(monkeypatch):
    from cron_gateway_integration_helpers import _make_command_job

    gw = _gw(monkeypatch, {"status": "ok", "exit_code": 0, "output": "disk-ok\n"})
    _real_delivery(gw)
    job = _make_command_job(channel="C1", thread_ts="111.2")

    await gw._cron_run_command(job)

    assert job.last_status == "ok"
    [call] = gw.slack.post_message.await_args_list
    assert call.args[0] == "C1"
    assert "disk-ok" in call.args[1]
    assert job.name in call.args[1]
    assert call.args[2] == "111.2"
    gw._deliver_cron_to_channel.assert_not_awaited()
    gw.dashboard_state.notify.assert_called_once()


@pytest.mark.asyncio
async def test_a_long_output_continues_in_the_thread_of_its_first_post(monkeypatch):
    from cron_gateway_integration_helpers import _make_command_job

    long_output = "\n".join(f"line {i} " + "x" * 80 for i in range(100))
    gw = _gw(monkeypatch, {"status": "ok", "exit_code": 0, "output": long_output})
    _real_delivery(gw)
    job = _make_command_job(channel="C1")

    await gw._cron_run_command(job)

    calls = gw.slack.post_message.await_args_list
    assert len(calls) > 1
    assert all(c.args[0] == "C1" for c in calls)
    assert [c.args[2] for c in calls[1:]] == ["111.9"] * (len(calls) - 1)


@pytest.mark.asyncio
async def test_a_silent_job_posts_nothing_to_its_slack_channel(monkeypatch):
    from cron_gateway_integration_helpers import _make_command_job

    gw = _gw(monkeypatch, {"status": "ok", "exit_code": 0, "output": "disk-ok"})
    _real_delivery(gw)
    job = _make_command_job(channel="C1", silent=True)

    await gw._cron_run_command(job)

    assert job.last_status == "ok"
    gw.slack.post_message.assert_not_awaited()
    gw.dashboard_state.notify.assert_not_called()


@pytest.mark.asyncio
async def test_a_failed_slack_post_does_not_fail_the_run(monkeypatch):
    from cron_gateway_integration_helpers import _make_command_job

    gw = _gw(monkeypatch, {"status": "ok", "exit_code": 0, "output": "disk-ok"})
    _real_delivery(gw)
    gw.slack.post_message = AsyncMock(side_effect=RuntimeError("channel_not_found"))
    job = _make_command_job(channel="C1")

    result = await gw._cron_run_command(job)

    assert job.last_status == "ok"
    assert result == job.last_result
    gw._alert_cron_failure.assert_not_awaited()


@pytest.mark.asyncio
async def test_a_launch_pin_outranks_the_slack_channel(monkeypatch):
    from cron_gateway_integration_helpers import _make_command_job

    gw = _gw(monkeypatch, {"status": "ok", "exit_code": 0, "output": "disk-ok"})
    _real_delivery(gw)
    job = _make_command_job(channel="C1", channel_type="telegram", target_id="T1")

    await gw._cron_run_command(job)

    gw._deliver_cron_to_channel.assert_awaited_once()
    assert gw._deliver_cron_to_channel.await_args.kwargs["pin"] == ("telegram", "T1")
    gw.slack.post_message.assert_not_awaited()
