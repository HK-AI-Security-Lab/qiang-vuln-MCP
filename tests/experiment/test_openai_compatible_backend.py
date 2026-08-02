from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from harness.contracts import ExecutionBudget

from experiment.openharmony_useriam.openai_backend import (
    OpenAICompatibleBackend,
    OpenAICompatibleConfig,
    OpenAIProviderError,
)


def test_config_requires_openai_compatible_environment_values() -> None:
    config = OpenAICompatibleConfig.from_environment(
        {
            "OPENAI_API_KEY": "test-key",
            "OPENAI_BASE_URL": "https://yunwu.example/v1/",
            "OPENAI_MODEL": "MiniMax-M2.5",
        }
    )

    assert config.api_key == "test-key"
    assert config.chat_completions_url == "https://yunwu.example/v1/chat/completions"
    assert config.model == "MiniMax-M2.5"

    with pytest.raises(OpenAIProviderError, match="OPENAI_API_KEY"):
        OpenAICompatibleConfig.from_environment(
            {
                "OPENAI_BASE_URL": "https://yunwu.example/v1",
                "OPENAI_MODEL": "MiniMax-M2.5",
            }
        )


def test_config_loads_dotenv_without_exposing_or_overwriting_process_values(tmp_path: Path) -> None:
    dotenv = tmp_path / ".env"
    dotenv.write_text(
        "\n".join(
            [
                "OPENAI_API_KEY=dotenv-key",
                "OPENAI_BASE_URL=https://dotenv.example/v1",
                "OPENAI_MODEL=MiniMax-M2.5",
                "OPENAI_MAX_COMPLETION_TOKENS=256",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    config = OpenAICompatibleConfig.from_dotenv(
        dotenv,
        environment={"OPENAI_MODEL": "process-model"},
    )

    assert config.api_key == "dotenv-key"
    assert config.base_url == "https://dotenv.example/v1"
    assert config.model == "process-model"
    assert config.max_completion_tokens == 256


def test_backend_sends_bounded_json_request_and_returns_attested_usage() -> None:
    calls: list[dict[str, Any]] = []

    def requester(
        url: str, headers: dict[str, str], payload: dict[str, Any], timeout_seconds: float
    ) -> dict[str, Any]:
        calls.append(
            {
                "url": url,
                "headers": headers,
                "payload": payload,
                "timeout_seconds": timeout_seconds,
            }
        )
        return {
            "id": "chatcmpl-test",
            "model": "MiniMax-M2.5",
            "choices": [
                {
                    "message": {
                        "content": json.dumps(
                            {"candidate_ids": ["source:knowledge-snapshot:wiki#rule"]}
                        )
                    }
                }
            ],
            "usage": {"completion_tokens": 7},
        }

    backend = OpenAICompatibleBackend(
        OpenAICompatibleConfig(
            api_key="test-key",
            base_url="https://yunwu.example/v1",
            model="MiniMax-M2.5",
            temperature=0.0,
            timeout_seconds=15.0,
        ),
        requester=requester,
    )

    result = backend.generate(
        "triage",
        {
            "task": {"focus": "verify native IPC identity"},
            "stage_evidence_refs": [{"ref": "source:knowledge-snapshot:wiki#rule"}],
        },
        ExecutionBudget(max_tokens=128, time_budget_seconds=9.0),
    )

    assert result.agent_output == {
        "candidate_ids": ["source:knowledge-snapshot:wiki#rule"]
    }
    assert result.usage is not None
    assert result.usage.requested_max_tokens == 128
    assert result.usage.completion_tokens == 7
    assert result.usage.provider_metadata == {
        "adapter": "openai-compatible",
        "model": "MiniMax-M2.5",
    }
    assert len(result.usage.provider_response_hash) == 64
    assert calls == [
        {
            "url": "https://yunwu.example/v1/chat/completions",
            "headers": {
                "Authorization": "Bearer test-key",
                "Content-Type": "application/json",
            },
            "payload": {
                "model": "MiniMax-M2.5",
                "temperature": 0.0,
                "max_tokens": 128,
                "response_format": {"type": "json_object"},
                "messages": [
                    {
                        "role": "system",
                        "content": (
                            "You are the triage stage of a vulnerability-analysis harness. "
                            "Use only the supplied MCP-derived evidence. Return one JSON object "
                            "with exactly this schema: {\"candidate_ids\":[\"evidence-ref\",...]}. "
                            "Do not include markdown or any other keys."
                        ),
                    },
                    {
                        "role": "user",
                        "content": json.dumps(
                            {
                                "stage_evidence_refs": [
                                    {"ref": "source:knowledge-snapshot:wiki#rule"}
                                ],
                                "task": {"focus": "verify native IPC identity"},
                            },
                            ensure_ascii=False,
                            sort_keys=True,
                            separators=(",", ":"),
                        ),
                    },
                ],
            },
            "timeout_seconds": 9.0,
        }
    ]


def test_backend_rejects_provider_responses_without_usage_or_json_object() -> None:
    config = OpenAICompatibleConfig(
        api_key="test-key",
        base_url="https://yunwu.example/v1",
        model="MiniMax-M2.5",
    )
    missing_usage = OpenAICompatibleBackend(
        config,
        requester=lambda *_: {"choices": [{"message": {"content": "{}"}}]},
    )
    invalid_output = OpenAICompatibleBackend(
        config,
        requester=lambda *_: {
            "choices": [{"message": {"content": "not-json"}}],
            "usage": {"completion_tokens": 1},
        },
    )
    execution = ExecutionBudget(max_tokens=128, time_budget_seconds=10.0)

    with pytest.raises(OpenAIProviderError, match="completion token"):
        missing_usage.generate("triage", {}, execution)
    with pytest.raises(OpenAIProviderError, match="JSON object"):
        invalid_output.generate("triage", {}, execution)


def test_backend_recovers_a_final_json_object_after_provider_preamble() -> None:
    backend = OpenAICompatibleBackend(
        OpenAICompatibleConfig(
            api_key="test-key",
            base_url="https://yunwu.example/v1",
            model="claude-sonnet-4-6",
        ),
        requester=lambda *_: {
            "choices": [
                {
                    "message": {
                        "content": (
                            "The MCP evidence supports this candidate.\n\n"
                            '{"candidate_ids":["source:knowledge-snapshot:wiki#rule"]}'
                        )
                    }
                }
            ],
            "usage": {"completion_tokens": 12},
        },
    )

    result = backend.generate("triage", {}, ExecutionBudget(max_tokens=128, time_budget_seconds=10))

    assert result.agent_output == {"candidate_ids": ["source:knowledge-snapshot:wiki#rule"]}


def test_backend_clamps_each_provider_call_to_the_configured_completion_limit() -> None:
    payloads: list[dict[str, Any]] = []
    backend = OpenAICompatibleBackend(
        OpenAICompatibleConfig(
            api_key="test-key",
            base_url="https://yunwu.example/v1",
            model="MiniMax-M2.5",
            max_completion_tokens=64,
        ),
        requester=lambda _, __, payload, ___: (
            payloads.append(payload)
            or {
                "choices": [{"message": {"content": '{"candidate_ids":["source:rule"]}'}}],
                "usage": {"completion_tokens": 5},
            }
        ),
    )

    result = backend.generate("triage", {}, ExecutionBudget(max_tokens=500, time_budget_seconds=10))

    assert payloads[0]["max_tokens"] == 64
    assert result.usage is not None
    assert result.usage.requested_max_tokens == 64
