from __future__ import annotations

import json
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Any

from agent.knowledge_store import KnowledgeStore

_SUBSYSTEM_KEYWORDS: list[tuple[str, tuple[str, ...]]] = [
    ("ArkUI", ("arkui", "ace engine", "ace", "napi")),
    ("DSoftBus", ("dsoftbus", "软总线", "distributed softbus")),
    ("graphic", ("graphic", "render", "图形", "渲染", "surface", "canvas")),
    ("UserIAM", ("useriam", "user iam", " iam", "认证", "auth", "challenge", "credential")),
]

_MAX_SNIPPET = 400


@dataclass
class ToolCall:
    name: str
    args: dict[str, Any]
    result: Any


@dataclass
class AgentResult:
    question: str
    tools_available: list[str]
    tool_calls: list[ToolCall] = field(default_factory=list)
    answer: str = ""
    citations: list[str] = field(default_factory=list)
    grounded: bool = False
    backend: str = "mock"


def extract_keywords(question: str) -> list[str]:
    lowered = question.lower()
    hits: list[str] = []
    for label, tokens in _SUBSYSTEM_KEYWORDS:
        if any(tok in lowered for tok in tokens):
            hits.append(label)
    return hits


def _truncate(text: Any, limit: int = _MAX_SNIPPET) -> str:
    s = str(text or "").replace("\n", " ").strip()
    return s if len(s) <= limit else s[:limit] + "..."


def _rule_view(rule: dict[str, Any]) -> dict[str, Any]:
    return {
        "rule_id": rule.get("rule_id", ""),
        "title": rule.get("title", ""),
        "requirement": rule.get("requirement", ""),
        "violation_risk": rule.get("violation_risk", ""),
        "description": _truncate(rule.get("description", "")),
    }


def _case_view(case: dict[str, Any]) -> dict[str, Any]:
    return {
        "case_id": case.get("case_id", ""),
        "root_cause": case.get("root_cause", ""),
        "fix": case.get("fix", ""),
        "exclude_conditions": case.get("exclude_conditions", []),
        "source_text": _truncate(case.get("source_text", "")),
    }


def _rag_view(item: dict[str, Any]) -> dict[str, Any]:
    return {
        "vector_id": item.get("vector_id", ""),
        "chunk_id": item.get("chunk_id", ""),
        "section": (item.get("metadata", {}) or {}).get("section", ""),
        "knowledge_type": (item.get("metadata", {}) or {}).get("knowledge_type", ""),
        "score": round(item.get("score", 0.0), 4),
        "chunk_text": _truncate(item.get("chunk_text", "")),
    }


_TOOL_NAMES = ["query_rules", "query_cases", "query_rag"]

_TOOL_SPECS = [
    {
        "type": "function",
        "function": {
            "name": "query_rules",
            "description": "Query the structured rule library. Returns rules (rule_id, title, requirement, violation_risk, description).",
            "parameters": {
                "type": "object",
                "properties": {"keyword": {"type": "string", "description": "Subsystem or vulnerability keyword, e.g. ArkUI / DSoftBus / graphic / UserIAM"}},
                "required": [],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "query_cases",
            "description": "Query the vulnerability case (precedent) library. Returns case cards (case_id, root_cause, fix, exclude_conditions, source_text).",
            "parameters": {
                "type": "object",
                "properties": {"keyword": {"type": "string", "description": "Subsystem or vulnerability keyword"}},
                "required": [],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "query_rag",
            "description": "Semantic search over the RAG vector store. Returns the most relevant knowledge chunks (section, knowledge_type, chunk_text, score).",
            "parameters": {
                "type": "object",
                "properties": {"text": {"type": "string", "description": "Natural language query"}},

                "required": ["text"],
            },
        },
    },
]

_SYSTEM_PROMPT = (
    "You are a security analyst for OpenHarmony subsystems (ArkUI ACE Engine, "
    "Communication DSoftBus, graphic_graphic_2d, useriam_user_auth_framework). "
    "You have tools to query three offline knowledge bases: a structured rule "
    "library, a vulnerability case (precedent) library, and a RAG vector store. "
    "Always call the relevant tools before answering, and ground your answer in "
    "the retrieved rules/cases/chunks. Cite rule_id / case_id / vector_id in your answer."
)


class ToolCallingAgent:
    """A minimal tool-calling agent over the offline knowledge bases.

    backend="mock" (default) is fully deterministic and requires no LLM:
    it explicitly calls all three KB tools and synthesizes a grounded report
    from the results. backend="llm" runs a real OpenAI-compatible tool-calling
    loop (e.g. vllm) and needs base_url + model.
    """

    def __init__(
        self,
        store: KnowledgeStore | None = None,
        *,
        backend: str = "mock",
        base_url: str | None = None,
        model: str | None = None,
        api_key: str | None = None,
        max_iter: int = 4,
        timeout: int = 60,
    ) -> None:
        self.store = store
        self.backend = backend
        self.base_url = base_url
        self.model = model
        self.api_key = api_key
        self.max_iter = max_iter
        self.timeout = timeout

    # -- tool dispatch --------------------------------------------------- #

    def _dispatch(self, name: str, args: dict[str, Any]) -> Any:
        if self.store is None:
            return []
        if name == "query_rules":
            return [_rule_view(r) for r in self.store.query_rules(args.get("keyword"), top_k=5)]
        if name == "query_cases":
            return [_case_view(c) for c in self.store.query_cases(args.get("keyword"), top_k=5)]
        if name == "query_rag":
            return [_rag_view(v) for v in self.store.query_rag(args.get("text", ""), top_k=5)]
        return []

    # -- mock backend ---------------------------------------------------- #

    def _run_mock(self, question: str) -> AgentResult:
        if self.store is None or self.store.is_empty():
            return AgentResult(
                question=question,
                tools_available=[],
                answer=(
                    "No knowledge base is available. I have no tools to query rules, "
                    "cases, or RAG vectors, so I cannot answer OpenHarmony-specific "
                    "security questions with grounded evidence."
                ),
                grounded=False,
                backend="mock",
            )

        keywords = extract_keywords(question)
        keyword = keywords[0] if keywords else None

        rag_results = self.store.query_rag(question, top_k=3)
        rule_results = self.store.query_rules(keyword, top_k=5)
        case_results = self.store.query_cases(keyword, top_k=3)

        tool_calls = [
            ToolCall("query_rag", {"text": question}, [_rag_view(r) for r in rag_results]),
            ToolCall("query_rules", {"keyword": keyword}, [_rule_view(r) for r in rule_results]),
            ToolCall("query_cases", {"keyword": keyword}, [_case_view(c) for c in case_results]),
        ]

        citations: list[str] = []
        for r in rule_results:
            if r.get("rule_id"):
                citations.append(str(r["rule_id"]))
        for c in case_results:
            if c.get("case_id"):
                citations.append(str(c["case_id"]))
        for v in rag_results:
            if v.get("vector_id"):
                citations.append(str(v["vector_id"]))

        answer = self._synthesize(question, rule_results, case_results, rag_results)
        return AgentResult(
            question=question,
            tools_available=list(_TOOL_NAMES),
            tool_calls=tool_calls,
            answer=answer,
            citations=citations,
            grounded=bool(citations),
            backend="mock",
        )

    @staticmethod
    def _synthesize(
        question: str,
        rules: list[dict[str, Any]],
        cases: list[dict[str, Any]],
        rag: list[dict[str, Any]],
    ) -> str:
        lines: list[str] = [f"Question: {question}", "", "Grounded answer (from offline KB):"]

        lines.append("\n[Rules]")
        if rules:
            for r in rules:
                lines.append(
                    f"- [{r.get('rule_id')}] ({r.get('requirement')}, {r.get('violation_risk')}) "
                    f"{r.get('title')}: {_truncate(r.get('description', ''), 200)}"
                )
        else:
            lines.append("- (no rule matched)")

        lines.append("\n[Cases / precedents]")
        if cases:
            for c in cases:
                lines.append(
                    f"- [{c.get('case_id')}] root_cause={c.get('root_cause')} | "
                    f"fix={c.get('fix')} | source: {_truncate(c.get('source_text', ''), 160)}"
                )
        else:
            lines.append("- (no case matched)")

        lines.append("\n[RAG context]")
        if rag:
            for v in rag:
                meta = v.get("metadata", {}) or {}
                lines.append(
                    f"- [{v.get('vector_id')}] ({meta.get('knowledge_type')}/{meta.get('section')}): "
                    f"{_truncate(v.get('chunk_text', ''), 200)}"
                )
        else:
            lines.append("- (no vector matched)")

        lines.append("\nRecommended next step: verify the cited rule/case against the target code, "
                     "then escalate matches with evidence to a VerifierAgent.")
        return "\n".join(lines)

    # -- llm backend (OpenAI-compatible, e.g. vllm) ---------------------- #

    def _run_llm(self, question: str) -> AgentResult:
        if not self.base_url or not self.model:
            raise ValueError("llm backend requires base_url and model")
        if self.store is None or self.store.is_empty():
            return AgentResult(
                question=question,
                tools_available=[],
                answer="No knowledge base is available; LLM has no tools to call.",
                grounded=False,
                backend="llm",
            )

        messages: list[dict[str, Any]] = [
            {"role": "system", "content": _SYSTEM_PROMPT},
            {"role": "user", "content": question},
        ]
        tool_calls_log: list[ToolCall] = []
        final_answer = ""

        for _ in range(self.max_iter):
            payload = {
                "model": self.model,
                "messages": messages,
                "tools": _TOOL_SPECS,
                "tool_choice": "auto",
                "temperature": 0.2,
            }
            resp = self._http_chat(payload)
            msg = (resp.get("choices") or [{}])[0].get("message", {})
            messages.append({k: v for k, v in msg.items() if v is not None})
            raw_calls = msg.get("tool_calls") or []
            if not raw_calls:
                final_answer = msg.get("content", "") or ""
                break
            for tc in raw_calls:
                fn = (tc or {}).get("function", {}) or {}
                name = fn.get("name", "")
                try:
                    args = json.loads(fn.get("arguments", "{}") or "{}")
                except json.JSONDecodeError:
                    args = {}
                result = self._dispatch(name, args)
                tool_calls_log.append(ToolCall(name, args, result))
                messages.append(
                    {
                        "role": "tool",
                        "tool_call_id": tc.get("id", ""),
                        "content": json.dumps(result, ensure_ascii=False),
                    }
                )

        citations: list[str] = []
        for tc in tool_calls_log:
            for item in tc.result or []:
                for key in ("rule_id", "case_id", "vector_id"):
                    if item.get(key):
                        citations.append(str(item[key]))
        return AgentResult(
            question=question,
            tools_available=list(_TOOL_NAMES),
            tool_calls=tool_calls_log,
            answer=final_answer,
            citations=citations,
            grounded=bool(citations),
            backend="llm",
        )

    def _http_chat(self, payload: dict[str, Any]) -> dict[str, Any]:
        url = self.base_url.rstrip("/") + "/chat/completions"
        data = json.dumps(payload).encode("utf-8")
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        req = urllib.request.Request(url, data=data, headers=headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            body = exc.read().decode("utf-8", errors="ignore")
            raise RuntimeError(f"LLM HTTP {exc.code}: {body}") from exc
        except urllib.error.URLError as exc:
            raise RuntimeError(f"LLM request failed: {exc}") from exc

    # -- public ---------------------------------------------------------- #

    def run(self, question: str) -> AgentResult:
        if self.backend == "llm":
            return self._run_llm(question)
        return self._run_mock(question)


__all__ = ["ToolCallingAgent", "AgentResult", "ToolCall", "extract_keywords"]
