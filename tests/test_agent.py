"""Integration tests for the RedAgent public lifecycle."""

import secrets

import pytest

from red_agent.agent import RedAgent
from red_agent.agent import RedAgentError
from red_agent.config.settings import AgentConfig
from red_agent.core.constants import AgentState
from red_agent.core.constants import ClassificationLevel


def make_agent() -> RedAgent:
    return RedAgent(AgentConfig(pre_shared_key=secrets.token_bytes(32)))


def test_missing_pre_shared_key_is_rejected() -> None:
    agent = RedAgent(AgentConfig())

    with pytest.raises(RedAgentError, match="pre_shared_key is required"):
        agent.start()
    with pytest.raises(RedAgentError, match="pre_shared_key is required"):
        agent.generate_recovery_signal()


def test_state_requires_start() -> None:
    agent = make_agent()

    with pytest.raises(RedAgentError, match="has not been started"):
        _ = agent.state


def test_agent_lifecycle_and_authorized_task() -> None:
    agent = make_agent()
    agent.start()
    try:
        assert agent.state is AgentState.IDLE
        with pytest.raises(RedAgentError, match="already running"):
            agent.start()

        recipient = agent.create_recipient("node-01", ClassificationLevel.OPERATIONAL)
        result = agent.execute_task(
            scope={"host": "10.0.0.1", "port": 443},
            executor=lambda scope: f"Port {scope['port']} open on {scope['host']}",
            recipient=recipient,
            need_to_know=["host", "port"],
        )

        assert result.authorized
        assert result.output == "Port 443 open on 10.0.0.1"
        assert agent.state is AgentState.IDLE
    finally:
        teardown = agent.shutdown()

    assert teardown.chain_sealed
    with pytest.raises(RedAgentError, match="has not been started"):
        _ = agent.state


def test_suppressed_task_and_recovery_flow() -> None:
    agent = make_agent()
    agent.start()
    try:
        recipient = agent.create_recipient("node-02", ClassificationLevel.SENSITIVE)
        suppressed = agent.execute_task(
            scope={"message": "objective"},
            executor=lambda scope: scope["message"],
            recipient=recipient,
        )
        assert suppressed.suppressed
        assert suppressed.output is None

        def fail(_scope: dict[str, object]) -> str:
            raise RuntimeError("executor failed")

        faulted = agent.execute_task(
            scope={"host": "10.0.0.2"},
            executor=fail,
            recipient=recipient,
        )
        assert faulted.suppressed
        assert agent.state is AgentState.DEGRADED

        signal = agent.generate_recovery_signal()
        assert agent.apply_recovery_signal(signal)
        assert agent.state is AgentState.IDLE
        assert not agent.apply_recovery_signal(signal)
    finally:
        agent.shutdown()
