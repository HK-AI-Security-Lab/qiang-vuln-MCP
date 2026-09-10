from __future__ import annotations

from knowledge.bm25 import BM25_ALGORITHM, BM25_ALGORITHM_VERSION, tokenize
from knowledge.documents import HierarchicalDocumentIndex, parse_document


def test_bm25_ranks_rare_specific_section_above_common_noise() -> None:
    sections = parse_document(
        """# Runtime notes
## Generic startup
process service startup runtime status process service startup runtime status.
## WHPX failure
WHPX MSI injection failed in the Windows virtualization interrupt layer.
## Other runtime
runtime process service status and generic startup output.
""",
        source_uri="qemu.md",
    )
    index = HierarchicalDocumentIndex(sections)

    rows = index.search("WHPX MSI injection failed", top_k=3)

    assert rows[0]["heading_path"] == ["Runtime notes", "WHPX failure"]
    assert rows[0]["ranking"]["algorithm"] == BM25_ALGORITHM
    assert rows[0]["ranking"]["version"] == BM25_ALGORITHM_VERSION
    assert rows[0]["ranking"]["bm25_score"] > 0


def test_bm25_length_normalization_prefers_concise_relevant_section() -> None:
    sections = parse_document(
        """# Reports
## Concise
AddressSanitizer use-after-poison processdump.
## Long log
AddressSanitizer use-after-poison processdump plus unrelated unrelated unrelated
unrelated unrelated unrelated unrelated unrelated unrelated unrelated unrelated.
""",
        source_uri="asan.md",
    )
    rows = HierarchicalDocumentIndex(sections).search(
        "AddressSanitizer use-after-poison processdump", top_k=2
    )

    assert rows[0]["heading_path"] == ["Reports", "Concise"]


def test_cjk_unigram_and_bigram_tokens_retrieve_rephrased_heading() -> None:
    sections = parse_document(
        """# 设备实验
## HDC 控制面问题
Windows 主机策略拦截文件发送命令时，不要归因到 guest 权限。
## 样本构造
恶意 ELF 保留完整 section table。
""",
        source_uri="experience.md",
    )
    rows = HierarchicalDocumentIndex(sections).search(
        "HDC 文件发送被策略拦截", top_k=2
    )

    assert rows[0]["heading_path"] == ["设备实验", "HDC 控制面问题"]
    assert {"\u6587\u4ef6", "\u53d1\u9001"}.issubset(tokenize("\u6587\u4ef6\u53d1\u9001\u88ab\u7b56\u7565\u62e6\u622a"))


def test_version_hint_remains_a_soft_bonus_not_a_filter() -> None:
    sections = []
    sections.extend(
        parse_document(
            "---\ntitle: Version 6 guide\nversion: 6.0\n---\n# IPC\nValidate interface token before dispatch.\n",
            source_uri="v6.md",
        )
    )
    sections.extend(
        parse_document(
            "---\ntitle: Version 5 guide\nversion: 5.0\n---\n# IPC\nValidate interface token before dispatch.\n",
            source_uri="v5.md",
        )
    )

    rows = HierarchicalDocumentIndex(sections).search(
        "interface token dispatch", version_hint="6.0", top_k=2
    )

    assert len(rows) == 2
    assert rows[0]["metadata"]["versions"] == ["6.0"]
    assert rows[0]["ranking"]["version_bonus"] == 2.0

