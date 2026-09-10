"""Query a prepared document index through the real Document Knowledge service."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from document_knowledge_mcp import DocumentKnowledgeMcpService, DocumentMcpContext
from knowledge.documents import HierarchicalDocumentIndex


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--index", type=Path, required=True)
    parser.add_argument("--query", action="append", required=True)
    parser.add_argument("--top-k", type=int, default=3)
    parser.add_argument("--run-id", default="pdf-document-smoke")
    args = parser.parse_args()
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")

    context = DocumentMcpContext(args.run_id, tool_budget=len(args.query))
    service = DocumentKnowledgeMcpService(
        index=HierarchicalDocumentIndex.read(args.index),
        contexts={context.run_id: context},
    )
    results = []
    for query in args.query:
        response = service.call_tool(
            "search_documents",
            {"query": query, "top_k": args.top_k},
            context,
        )
        if not response["ok"]:
            raise RuntimeError(response["error"])
        results.append(
            {
                "query": query,
                "evidence": [
                    {
                        "evidence_id": item["evidence_id"],
                        "summary": item["summary"],
                        "source": item["locations"][0]["path"],
                        "score": item["data"]["score"],
                        "ranking": item["data"]["ranking"],
                        "preview": item["data"]["preview"],
                    }
                    for item in response["result"]["evidence"]
                ],
            }
        )
    print(json.dumps({"ok": True, "results": results}, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
