# Security Code Intelligence MCP — 当前进度

更新时间：2026-08-03  
分支：`feature/knowledge-mcp-harness`  
远程：`origin` → https://github.com/HK-AI-Security-Lab/qiang-vuln-kb-pipeline.git

## 结论

方案已对齐并确认，**实现尚未真正开始**（停在任务 1 入口）。  
中断原因：子代理实现启动时被打断，随后触发 API 用量限制，未产生新代码落地。

## 已确认方向

从「普通知识库 / RAG / 规则 / 判例」转向 **Security Code Intelligence MCP**：

1. **首个里程碑**：UserIAM C/C++ + Joern 主链  
   `repo → CPG → 调用/控制流/数据流 → 受控 MCP → Agent 证据结论`
2. **旧功能处理**：先并行，Joern 主链验收后再整体删除旧 RAG/规则/判例/broker
3. **验收标准**：固定 vulnerable/protected 源码对端到端跑通  
   - 先单文件真实样本（case-001 / case-002）  
   - 再上游完整仓库双提交  
     - before：`664eec570e797e20ebed78deb5543c2851a05492`  
     - after：`f599649d62ae7dfc99863c4a48df7023a00ce0fe`
4. **运行环境**：固定 digest 的 Joern Docker 镜像（linux/amd64）
5. **Agent 形态**：模型驱动的受限工具循环（不是固定工具序列）
6. **测试策略**：完整 TDD
7. **真实模型冒烟**：确定性/Docker 通过后，两份真实样本各跑一次（执行前再确认费用）

## 任务清单

| # | 任务 | 状态 |
|---|------|------|
| 0 | 方案讨论与计划确认 | ✅ 完成 |
| 1 | 代码智能证据契约 / Provider 接口 | ⬜ 未开始 |
| 2 | Docker Joern 索引与受控查询 | ⬜ 未开始 |
| 3 | Security Code MCP + 显式 evidence_id | ⬜ 未开始 |
| 4 | 模型驱动受限工具循环 | ⬜ 未开始 |
| 5 | UserIAM 单文件 + 完整仓库验收 | ⬜ 未开始 |
| 6 | 真实模型冒烟（需再确认费用） | ⬜ 未开始 |
| 7 | 旧 RAG/规则/判例链路退役 | ⬜ 未开始 |

## 仓库现状（推送时）

本地已有大量尚未纳入旧 main 语义的新代码，主要包括：

- `src/knowledge*` / `src/code_knowledge*` / `src/harness*` / `src/knowledge_mcp*`
- `src/experiment/framework*` / `src/experiment/openharmony_useriam*`
- 对应 `tests/**`
- UserIAM 评测数据与设计文档

本次推送会带上这些项目相关改动与本进度文档。

**刻意不推送：**

- `.env`（密钥）
- `OpenAnt/`、`buttercup/`、`oss-crs/`（大体积外部参考仓）
- `.cursor/` 本地 IDE 状态

## 下一步

从任务 1 开始，按 TDD 落地：

1. `src/code_knowledge/security_contracts.py`
2. `src/code_knowledge/provider.py`
3. `tests/code_knowledge/test_security_contracts.py`

然后再做 Joern Docker Provider → Security MCP → 工具循环 → UserIAM 验收。
