# DecisionPoint MVP 冻结说明

本文件冻结当前 `dig` 在 DecisionPoint 抽取与 CVE 评估闭环上的能力边界，作为进入下一阶段（offline broker stub）之前的基线。

## 当前已经支持什么

- 专家文档（`md`）→ 语义切片 → 分类 → DecisionPoint 抽取的主干流水线。
- `DecisionPoint` 数据契约（`src/pipeline/contracts.py`），字段：
  `id / cve_id / source_refs / subsystem / vuln_type / trigger_observation / hypothesis / recommended_actions / evidence_required / deprioritize_when / confidence`。
- keyword-triggered pattern extractor（`src/expert_doc/decision_point_extractor.py`），覆盖 6 类模式：
  - COW race
  - fragment reassembly resource exhaustion
  - integer underflow OOB write（fs_context）
  - argument unescape heap overflow（sudoedit）
  - decoder table heap overflow（libwebp Huffman）
  - path traversal normalization bypass
- `recommended_actions` 使用固定 `ToolAction` 类型集合（`AST_PATTERN / CALL_GRAPH_TRAVERSAL / TAINT_QUERY / DATAFLOW_QUERY / CFG_DOMINATOR_CHECK / STATE_MACHINE_EXTRACTION / LIFECYCLE_ANALYSIS / PATCH_DIFF_ANALYSIS / FUZZ_HARNESS_GENERATION / CODEQL_QUERY / SEMGREP_RULE / CUSTOM_STATIC_ANALYZER`）。
- CVE gold / holdout / negative 三组评估闭环（`src/eval/evaluate_cve_gold.py`）。
- 严格化 evaluator：`source_anchoring_rate` 校验 `source_refs` 能在 `source.md` 中找到且与 trigger/hypothesis/evidence 有术语重叠；`action_executable_rate` 拒绝空泛 goal；negative profile 计算 `over_trigger_rate`。
- 评估数据集：
  - seed：`CVE-2016-5195 / CVE-2018-5391 / CVE-2022-0185`
  - holdout：`CVE-2021-3156 / CVE-2023-4863 / CVE-2021-41773`
  - negative：`normal_memory_management / normal_fragment_reassembly / normal_path_normalization`

## 当前评估结果（冻结基线）

```text
seed:     Passed=True
holdout:  Passed=True
negative: Passed=True, over_trigger_rate=0.0
```

关键指标：

```text
schema_valid_rate:      1.0000
source_anchoring_rate:  1.0000
action_executable_rate: 1.0000
hallucination_rate:     0.0000
```

## 当前不承诺什么

- **不承诺通用泛化能力**。extractor 是 keyword-triggered pattern extractor，不是通用 LLM 抽取器，也不是专家推理轨迹抽取器。
- **不承诺对未覆盖模式的抽取**。6 类模式之外的漏洞类型会被保守跳过。
- **不接 Agent loop**。当前产物不直接驱动多轮 Agent。
- **不做 hard exclude**。`deprioritize_when` 是软提示，不产生硬排除。
- **不做 reranker / embedding / LLM judge / symbolic execution**。
- **不承诺 OH 知识的结构化字段质量**。OpenHarmony 语料的 `condition / trigger / root_cause / fix / clue_cards` 仍是模板，原文只活在 `description / source_text / chunk_text` 里。

## 当前 extractor 的定位

- 适合：smoke test、模式验证、产物契约验证、评估闭环验证。
- 不适合：证明真实泛化能力、直接进入完整 Broker demo、接 Agent loop。

## 下一阶段目标：offline broker stub

在冻结当前 MVP 的基础上，下一阶段只做一件事：

```text
observation -> matched DecisionPoint -> recommended_actions -> evidence_required
```

约束：

- 纯离线、确定性、可测试。
- 输入：`observation / subsystem / vuln_type / code_facts`。
- 读取：`data/output/eval_cve_gold/decision_points.jsonl` + `data/output/eval_cve_holdout/decision_points.jsonl`。
- 匹配：observation token overlap + code_facts overlap + vuln_type overlap。
- 输出：`matched_decision_points / recommended_actions / evidence_required / warnings`。
- 不接向量库、不接 LLM judge、不接 Agent runtime、不做 reranker、不做 hard exclude。

详见 `src/broker/offline_broker.py` 与 `src/eval/evaluate_offline_broker.py`。
