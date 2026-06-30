# RAG 是否需要数据库 + 本地落地 + 大规模扩展

## 1) 先回答你的问题

要做真实 RAG，**建议必须有向量数据库**。  
现在这套 pipeline 用 `jsonl` 能跑通流程，但它更像离线产物，不适合高并发检索、过滤查询、增量更新和大规模扩展。

## 2) 我已经在你本地装好并跑通了

本地已安装：

- `qdrant-client`（本地持久化模式）

本地已验证：

1. 把 `data/output/demo_web/kb/rag_vectors.jsonl` 写入本地 Qdrant。
2. 用自然语言查询返回 top-k。
3. 做了 500 轮延迟压测。

压测结果（本机，当前 demo 数据规模 8 vectors）：

- `avg_ms = 0.151`
- `p95_ms = 0.308`
- `max_ms = 1.032`

## 3) 你现在就能用的命令

### 3.1 本地建索引

```bash
python scripts/qdrant_local_demo.py \
  --action index \
  --db-path data/qdrant_local \
  --collection vuln_knowledge_demo \
  --rag-path data/output/demo_web/kb/rag_vectors.jsonl \
  --classified-path data/output/demo_web/doc/classified_chunks.jsonl
```

### 3.2 本地查询

```bash
python scripts/qdrant_local_demo.py \
  --action query \
  --db-path data/qdrant_local \
  --collection vuln_knowledge_demo \
  --query "prepared statements and input validation" \
  --top-k 5
```

### 3.3 本地压测

```bash
python scripts/qdrant_local_demo.py \
  --action bench \
  --db-path data/qdrant_local \
  --collection vuln_knowledge_demo \
  --rounds 500 \
  --top-k 5
```

## 4) 无缝切大规模：脚本已经支持

`scripts/qdrant_local_demo.py` 已经支持两种连接方式：

- 本地：`--db-path ...`
- 远程集群：`--url http://<host>:6333 --api-key <key>`

也就是说，后续从本地切到远程 Qdrant 基本只改参数，不改索引/查询逻辑。

## 5) 贴近真实大规模场景的建议配置

## 5.1 单机高性能（你本地可先这么打）

- CPU：16 核以上
- 内存：64GB 起步（推荐 128GB）
- 磁盘：NVMe SSD（1TB+）
- 向量维度：建议 384/768（先别上 1536，成本更高）
- 索引策略：HNSW + 按需量化（压内存）

## 5.2 数据规模粗估（float32）

- 100万条 x 768维：原始向量约 3GB，含索引通常 6~10GB
- 1000万条 x 768维：原始向量约 30GB，含索引通常 60GB+

结论：百万级可以单机高配扛住；千万级建议分片/多节点。

## 5.3 生产级架构（推荐）

1. **离线构建层**
   - 继续用你现在的 pipeline 产出 `rules/cases/vectors`。
2. **向量服务层**
   - Qdrant 集群（副本 + 分片）承载语义检索。
3. **元数据过滤层**
   - 利用 payload 过滤（`knowledge_type/doc_id/section`）先缩小候选集再向量检索。
4. **查询编排层**
   - 检索召回 + 规则命中 + 判例匹配三路融合。
5. **缓存与观测**
   - 热 query 缓存、召回质量日志、p95/p99 延迟指标。

## 6) 下一步我建议你直接做的两件事

1. 把 embedding 从当前 demo hash 向量替换为真实模型向量（如 bge/e5）。
2. 增加“增量索引”任务：
   - 新增文档只做增量切片、增量向量化、增量 upsert 到 Qdrant。

这样你就从“能跑 demo”进到“可持续规模化运行”的状态了。
