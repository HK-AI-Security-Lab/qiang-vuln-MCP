"""OpenAI Chat Completions-compatible backend for the UserIAM benchmark."""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
from typing import Any, Callable, Mapping
from urllib.error import HTTPError, URLError
from urllib.parse import urlparse
from urllib.request import Request, urlopen

from harness.contracts import ExecutionBudget, ProviderExecutionResult, ProviderUsage


class OpenAIProviderError(RuntimeError):
    """The configured OpenAI-compatible provider cannot complete a safe request."""


Requester = Callable[[str, dict[str, str], dict[str, Any], float], Mapping[str, Any]]


_STAGE_INSTRUCTIONS = {
    "triage": (
        "You are the triage stage of a vulnerability-analysis harness. "
        "Use only the supplied MCP-derived evidence. Return one JSON object "
        'with exactly this schema: {"candidate_ids":["evidence-ref",...]}. '
        "Do not include markdown or any other keys."
    ),
    "analyze": (
        "You are the analysis stage of a vulnerability-analysis harness. "
        "Use only the supplied MCP-derived evidence. Return one JSON object "
        'with exactly this schema: {"hypothesis":"text","citations":["evidence-ref",...],'
        '"applicability":["condition",...],"evidence_gaps":["gap",...],'
        '"adopted_refs":["evidence-ref",...]}. '
        "Every citation and adopted reference must occur in stage_evidence_refs. "
        "Do not include markdown or any other keys."
    ),
    "verify": (
        "You are the verification stage of a vulnerability-analysis harness. "
        "Use only the supplied MCP-derived evidence. Return one JSON object "
        'with exactly this schema: {"decision":"vulnerable|protected|inconclusive",'
        '"evidence":[{"ref":"evidence-ref","claim":"text"}],"claims":[{"text":"text"}]}. '
        "Every evidence ref must occur in stage_evidence_refs. "
        "Do not include markdown or any other keys."
    ),
}


@dataclass(frozen=True)
class OpenAICompatibleConfig:
    """Non-secret transport and model configuration for a compatible endpoint."""

    api_key: str
    base_url: str
    model: str
    temperature: float = 0.0
    timeout_seconds: float = 60.0
    max_completion_tokens: int = 512

    def __post_init__(self) -> None:
        if not isinstance(self.api_key, str) or not self.api_key.strip():
            raise OpenAIProviderError("OPENAI_API_KEY is required")
        if not isinstance(self.model, str) or not self.model.strip():
            raise OpenAIProviderError("OPENAI_MODEL is required")
        if not isinstance(self.temperature, (int, float)) or not 0.0 <= self.temperature <= 2.0:
            raise OpenAIProviderError("temperature must be between 0 and 2")
        if not isinstance(self.timeout_seconds, (int, float)) or self.timeout_seconds <= 0:
            raise OpenAIProviderError("timeout_seconds must be positive")
        if (
            not isinstance(self.max_completion_tokens, int)
            or isinstance(self.max_completion_tokens, bool)
            or self.max_completion_tokens < 1
        ):
            raise OpenAIProviderError("max_completion_tokens must be a positive integer")
        base_url = self.base_url.rstrip("/")
        parsed = urlparse(base_url)
        if parsed.scheme not in {"http", "https"} or not parsed.netloc or parsed.query or parsed.fragment:
            raise OpenAIProviderError("OPENAI_BASE_URL must be an absolute HTTP(S) URL")
        object.__setattr__(self, "base_url", base_url)

    @property
    def chat_completions_url(self) -> str:
        return "{}/chat/completions".format(self.base_url)

    @classmethod
    def from_environment(cls, environment: Mapping[str, str]) -> "OpenAICompatibleConfig":
        return cls(
            api_key=str(environment.get("OPENAI_API_KEY", "")),
            base_url=str(environment.get("OPENAI_BASE_URL", "")),
            model=str(environment.get("OPENAI_MODEL", "")),
            temperature=float(environment.get("OPENAI_TEMPERATURE", "0")),
            timeout_seconds=float(environment.get("OPENAI_TIMEOUT_SECONDS", "60")),
            max_completion_tokens=int(environment.get("OPENAI_MAX_COMPLETION_TOKENS", "512")),
        )

    @classmethod
    def from_dotenv(
        cls, dotenv_path: str | Path, *, environment: Mapping[str, str] | None = None
    ) -> "OpenAICompatibleConfig":
        """Load conventional ``KEY=value`` entries without logging secret values."""

        values: dict[str, str] = {}
        try:
            lines = Path(dotenv_path).read_text(encoding="utf-8").splitlines()
        except OSError as exc:
            raise OpenAIProviderError("OpenAI-compatible dotenv file is unavailable") from exc
        for raw_line in lines:
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            if line.startswith("export "):
                line = line[len("export ") :].strip()
            if "=" not in line:
                raise OpenAIProviderError("dotenv entries must use KEY=value format")
            key, value = line.split("=", 1)
            key = key.strip()
            if not key:
                raise OpenAIProviderError("dotenv entries require a variable name")
            values[key] = value.strip().strip("\"'")
        values.update(dict(os.environ if environment is None else environment))
        return cls.from_environment(values)


def _http_request(
    url: str, headers: dict[str, str], payload: dict[str, Any], timeout_seconds: float
) -> Mapping[str, Any]:
    request = Request(
        url,
        data=json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8"),
        headers=headers,
        method="POST",
    )
    try:
        with urlopen(request, timeout=timeout_seconds) as response:
            body = response.read()
    except HTTPError as exc:
        raise OpenAIProviderError(
            "OpenAI-compatible provider returned HTTP {}".format(exc.code)
        ) from exc
    except URLError as exc:
        raise OpenAIProviderError("OpenAI-compatible provider request failed") from exc
    except OSError as exc:
        raise OpenAIProviderError("OpenAI-compatible provider transport failed") from exc
    try:
        decoded = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise OpenAIProviderError("OpenAI-compatible provider returned invalid JSON") from exc
    if not isinstance(decoded, Mapping):
        raise OpenAIProviderError("OpenAI-compatible provider returned a non-object response")
    return decoded


class OpenAICompatibleBackend:
    """Translate fixed Harness stage messages into constrained chat completions."""

    def __init__(
        self,
        config: OpenAICompatibleConfig,
        *,
        requester: Requester = _http_request,
    ) -> None:
        self.config = config
        self._requester = requester

    @property
    def prompt_hash(self) -> str:
        return sha256(
            json.dumps(_STAGE_INSTRUCTIONS, ensure_ascii=False, sort_keys=True).encode("utf-8")
        ).hexdigest()

    def generate(
        self, stage: str, message: dict[str, Any], execution: ExecutionBudget
    ) -> ProviderExecutionResult:
        if stage not in _STAGE_INSTRUCTIONS:
            raise OpenAIProviderError("unsupported Harness stage")
        if execution.max_tokens < 1:
            raise OpenAIProviderError("provider token budget is exhausted")
        if execution.time_budget_seconds <= 0:
            raise OpenAIProviderError("provider time budget is exhausted")
        requested_max_tokens = min(execution.max_tokens, self.config.max_completion_tokens)
        user_message = {key: value for key, value in message.items() if key != "stage"}
        payload = {
            "model": self.config.model,
            "temperature": self.config.temperature,
            "max_tokens": requested_max_tokens,
            "response_format": {"type": "json_object"},
            "messages": [
                {"role": "system", "content": _STAGE_INSTRUCTIONS[stage]},
                {
                    "role": "user",
                    "content": json.dumps(
                        user_message,
                        ensure_ascii=False,
                        sort_keys=True,
                        separators=(",", ":"),
                    ),
                },
            ],
        }
        response = self._requester(
            self.config.chat_completions_url,
            {
                "Authorization": "Bearer {}".format(self.config.api_key),
                "Content-Type": "application/json",
            },
            payload,
            min(float(self.config.timeout_seconds), float(execution.time_budget_seconds)),
        )
        output = self._agent_output(response)
        completion_tokens = self._completion_tokens(response)
        response_hash = sha256(
            json.dumps(response, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode(
                "utf-8"
            )
        ).hexdigest()
        return ProviderExecutionResult(
            agent_output=output,
            usage=ProviderUsage(
                requested_max_tokens=requested_max_tokens,
                completion_tokens=completion_tokens,
                provider_response_hash=response_hash,
                provider_metadata={"adapter": "openai-compatible", "model": self.config.model},
            ),
        )

    @staticmethod
    def _agent_output(response: Mapping[str, Any]) -> dict[str, Any]:
        choices = response.get("choices")
        if not isinstance(choices, list) or not choices or not isinstance(choices[0], Mapping):
            raise OpenAIProviderError("OpenAI-compatible provider returned no completion choice")
        message = choices[0].get("message")
        if not isinstance(message, Mapping) or not isinstance(message.get("content"), str):
            raise OpenAIProviderError("OpenAI-compatible provider completion has no text content")
        content = message["content"]
        try:
            output = json.loads(content)
        except json.JSONDecodeError as direct_error:
            # Some compatible providers ignore ``response_format`` and prepend
            # prose despite ending their completion with the requested object.
            # Accept only a final object; worker-level schema/provenance checks
            # still validate its contents before the Harness consumes it.
            output = None
            decoder = json.JSONDecoder()
            for index, character in enumerate(content):
                if character != "{":
                    continue
                try:
                    candidate, end = decoder.raw_decode(content[index:])
                except json.JSONDecodeError:
                    continue
                if content[index + end :].strip():
                    continue
                output = candidate
                break
            if output is None:
                raise OpenAIProviderError(
                    "OpenAI-compatible provider completion must be a JSON object"
                ) from direct_error
        if not isinstance(output, dict):
            raise OpenAIProviderError("OpenAI-compatible provider completion must be a JSON object")
        return output

    @staticmethod
    def _completion_tokens(response: Mapping[str, Any]) -> int:
        usage = response.get("usage")
        value = usage.get("completion_tokens") if isinstance(usage, Mapping) else None
        if not isinstance(value, int) or isinstance(value, bool) or value < 0:
            raise OpenAIProviderError("OpenAI-compatible provider completion token usage is required")
        return value


__all__ = [
    "OpenAICompatibleBackend",
    "OpenAICompatibleConfig",
    "OpenAIProviderError",
]
