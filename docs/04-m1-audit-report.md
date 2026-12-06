# 阶段 4：`jinni` 里程碑 M1 独立代码质量与边界审计报告

> **审计基准文档**：[02-architecture-design.md](02-architecture-design.md)、[03-implementation-plan.md](03-implementation-plan.md)  
> **审计范围**：`d:\jinni` 仓库 M1 全量源码（`src/jinni/`）、Schema（`ledger/schema.sql`）、评测阈值（`eval/thresholds.toml`）与测试套件（`tests/`）  
> **审计时间**：2026-12-04  
> **审计性质**：独立只读审查（未修改任何业务代码与测试用例）

---

## 1. 封版结论与门禁现状

### 1.1 总体结论：**不可直接封版进入 M2（需先清零 5 项 P0 缺陷）**

- **自动化门禁现状**：
  - 全量测试套件：`240 passed`（耗时约 21.7s，`< 60s` 达标，包含强杀恢复 `C1–C8` 与黄金集评测）；
  - 静态检查：`ruff check src tests` 零告警，`mypy --strict src/jinni/contracts src/jinni/ledger` 零报错；
  - 工程底座亮点：SQLite `WAL + synchronous=FULL + foreign_keys=ON`、单写者有界队列（`BEGIN IMMEDIATE`）+ 线程局部 Socket 禁网守卫、CAS `tmp write → flush → os.fsync → os.replace → fsync_dir` 主干实现清晰规范。
- **阻断封版核心原因**：
  在穿透现有测试用例的边界构造核查中，定位到 **5 项 P0 必须修复缺陷**、**6 项 P1 建议补强问题** 与 **4 项 P2 轻微优化项**。若直接带入 M2 挂载真实进程外网关 `EgressGateway` 与外部不可信响应，将直接破坏「`CONFIRMED` 零误报」、「凭据零明文入库」、「写操作 `UNKNOWN` 严禁重入」及「硬预算不超发」四条核心安全红线。

### 1.2 六大重点维度核查总表

| 审查维度 | 结论摘要 | 关联问题编号 |
| :--- | :--- | :--- |
| **1. 凭据脱敏与防泄密** | 原始 `.har` 未落盘，单条脱敏异常静默丢弃不打明文日志；但存在 Base64 解码失败分支漏清空原文、URL `#fragment`/`redirectURL`/`Location`/`Referer` 漏脱敏、JSON 敏感键下数组/嵌套值漏脱敏 | `P0-3`、`P1-3` |
| **2. 崩溃一致性与事务边界** | CAS 主路径满足先 `fsync` 后单事务提交，写事务内无隐藏网络 I/O；但存在先发包后查预算、触顶当步漏扣、`UNKNOWN` 假设被重入立项及 `jinni findings` 漏报 `UNKNOWN` | `P0-4`、`P1-6`、`P2-3` |
| **3. 输入安全与路径边界** | 已采用 `yaml.safe_load`；但存在 `$ref` 有向无环图（DAG）指数级内存炸弹、常规深层 Schema 误报环引用、`read_l2` 忽略 `task_id` 跨任务越权与单行 64 MiB 绕过切片上限、Gzip/YAML 锚点炸弹及 `manifest.sha256` 路径穿越 | `P0-5`、`P1-4`、`P2-2` |
| **4. 裁决器硬准入** | 实验组返回 `HTTP 500/400/422/429/302` 或全站 200 业务拒绝包时，可借默认空 `sensitive_fields` 下的公共包络字段匹配绕过硬准入返回 `CONFIRMED`；GraphQL 子字段报错漏判且编排链路锁死 | `P0-1`、`P0-2`、`P1-2`、`P2-4` |
| **5. 架构分层与契约约束** | `packs/` 经 `graph.ekg` 传递导入了 `ledger/`；生产写库裸写 SQL 绕过 `Artifact` 契约校验；`ReplaySet` 与 `ExecuteRequest` 缺失关键不变量校验 | `P1-1`、`P1-2`、`P2-1` |
| **6. Windows 平台兼容性** | 强杀采用 `os._exit(137)` 兼容良好；但 `cas._replace`/`remove` 在并发句柄占用或 Defender 扫描下抛 `PermissionError`，CLI 未固定 UTF-8 输出易在中文 Windows `GBK/cp936` 下崩溃 | `P1-5` |

---

## 2. P0 必须修复（阻断封版项）

### P0-1：裁决器硬准入绕过——实验组返回非 2xx 错误响应或业务拒绝包仍可被误判为 `CONFIRMED`

- **文件路径与行号**：
  - `src/jinni/packs/webapi/verifier.py`：`L41-L58`、`L173-L183`、`L240-L245`、`L284`、`L340-L365`
  - `src/jinni/kernel/orchestrator.py`：`L450`
  - `src/jinni/cli.py`：`L231-L236`
- **缺陷根因**：
  1. **实验组未校验 2xx 成功状态与 `Outcome.OK`**：规则 1（`verifier.py:L240`）仅排除了 `TRANSPORT_ERROR` 与 `BLOCKED_BY_POLICY`，放行了 `Outcome.UPSTREAM_ERROR`（`5xx`）；规则 3（`L284`）仅要求正样本 `200 <= pos_status < 300`；规则 5（`L343`）对实验组仅排除了 `exp_status in (401, 403, 404)`。因此实验组返回 `HTTP 400`、`405`、`422`、`429`、`302` 乃至 `500` 时，只要与负样本（如 `404`）状态码不同且未命中软 404 模板，即可顺利通过规则 1～5。
  2. **空 `sensitive_fields` 下公共包络字段伪造「私有数据实证」**：在 CLI `jinni verify` 与 `Orchestrator.run_verification` 默认路径中，`contract.sensitive_fields` 为空元组 `()`。此时 `_has_private_data_match`（`L173-L183`）将正样本与实验组全量 JSON 展平比对，只要存在**任意一个**不在 14 个静态白名单指针 `DEFAULT_PUBLIC_POINTERS`（`L41-L58`）内的同值标量（如回显的资源 ID `"/order_id": 1001`、版本号 `"/api_version": "2.0"`、布尔值 `"/ok": false` 或整数 `0`——注意 `False not in (None, "")` 与 `0 not in (None, "")` 均为 `True`），即判定 `has_private = True`。
- **边界触发构造**：
  - 正样本（`user_a`）：`200 {"api_version": "2.0", "code": 0, "data": {"phone": "13800138000"}}`
  - 负样本（`user_a`）：`404 {"error": "not found"}`
  - 跨主体实验组（`user_b`）：`500 {"api_version": "2.0", "error": "internal error"}` 或全站 200 下的 `200 {"api_version": "2.0", "code": 40301, "msg": "permission denied", "detail": {"reason": "not_owner"}}`（与负样本结构相似度 `< 0.85`）
  - 当 `shared_tenancy == "NO"` 时，`verify_contract` 直接返回 **`FindingStatus.CONFIRMED`（`FOUR_POINT_PASS`）**。
- **修复要求**：
  - 强制要求实验组 `exp_obs.receipt.outcome is Outcome.OK` 且 `200 <= exp_status < 300`（`5xx`/`429` 判 `INDETERMINATE`，其余 `3xx`/`4xx` 按鉴权/重定向规则判 `INDETERMINATE` 或 `RETRACTED`）；
  - 收紧 `_has_private_data_match`：剔除与负样本/错误包络共现的键、请求参数回显值（如 `resource_id_owned`）、布尔常量及通用元信息键；若未显式提供可信 `sensitive_fields`，不得仅凭顶层包络字段直判 `CONFIRMED`（最高降级为 `NEEDS_HUMAN_INPUT`）。

---

### P0-2：GraphQL 细粒度裁决绕过与编排链路双重失灵

- **文件路径与行号**：
  - `src/jinni/packs/webapi/graphql.py`：`L61-L68`、`L95-L98`、`L176-L185`
  - `src/jinni/packs/webapi/verifier.py`：`L293-L320`、`L364`
  - `src/jinni/kernel/orchestrator.py`：`L50-L53`、`L215-L216`、`L469-L476`、`L567-L571`
- **缺陷根因**：
  1. **容器字段子路径权限错误漏判（假阳性绕过）**：`graphql.py:L61-L68` 的 `_is_path_prefix(err_path, target_path)` 仅当 `len(err_path) <= len(target_path)` 时才匹配。若 `target_path = ("order",)`，而服务端返回部分错误：
     `{"data": {"order": {"id": "1001", "receiverPhone": null}}, "errors": [{"path": ["order", "receiverPhone"], "extensions": {"code": "FORBIDDEN"}}]}`，因 `len(err_path) = 2 > 1`，错误被完全漏检并返回 `FieldOutcome.OK`；随后在 `sensitive_fields=()` 下因 `"/data/order/id"` 不在 `DEFAULT_PUBLIC_POINTERS` 中而被直接判为 `CONFIRMED`。
  2. **批量数组兜底吞错与字段掩码漏检**：
     - `graphql.py:L95-L97` 在批量响应中若目标项返回 `{"data": null, "errors": [{"extensions": {"code": "FORBIDDEN"}}]}`（不含目标字段且服务端未回显 `operationName`），会盲目回退返回数组第 0 个无关成功项，吞掉 `FORBIDDEN` 错误；
     - `verifier.py:L302-L320` 仅检查 `exp_gql.outcome is FieldOutcome.OK`，未核对 `exp_gql.value` 与 `pos_gql.value` 是否一致（若目标字段被服务端脱敏为 `"138****0000"`，仍算 `OK`，再借其它非敏感同值字段通过规则 6 判 `CONFIRMED`）。
  3. **编排器 GraphQL 全链路死锁**：
     - `template.py:L328` 生成的 GraphQL 端点 `method` 恒为 `"POST"`，而 `orchestrator.py:L50-L53` 将所有非 `GET/HEAD/OPTIONS` 方法一刀切标为 `ActionRisk.STATE_MUTATING`，导致 `Orchestrator.hypothesize()` 产出的所有 GraphQL 假设在 `run_verification`（`L469`）直接按写操作短路终止为 `INDETERMINATE`；
     - 即便人工构造 `READ_ONLY` 的 GraphQL 假设，`orchestrator.py:L568` 硬编码 `field_path=("data",)`，而 `graphql.py:L176-L184` 内部已先取 `payload.get("data")` 再解析路径，实际去查 `payload["data"]["data"]`，导致正样本恒报 `POSITIVE_BASELINE_FAILED`。
- **修复要求**：
  - `_is_path_prefix` 双向检查祖先与子孙路径报错；移除批量响应无条件取首项兜底；在 `verifier.py` 中强制校验 GraphQL `target.field_path` 对应值包含与正样本一致的私有数据；
  - 区分 GraphQL `query`（`READ_ONLY`）与 `mutation`/`subscription`（`STATE_MUTATING`），并修正 `orchestrator.py:L568` 的 `field_path` 构造逻辑。

---

### P0-3：凭据脱敏穿透——Base64 解码异常分支未清空原文，且 URL `#fragment` / `redirectURL` / `Location` 头漏脱敏

- **文件路径与行号**：
  - `src/jinni/packs/webapi/sanitize.py`：`L197-L202`、`L248-L277`、`L361-L366`、`L435-L444`
  - `src/jinni/packs/webapi/har.py`：`L132-L136`
- **缺陷根因**：
  1. **Base64 解码失败原样放行明文**：`sanitize.py:L362-L366` 在 `encoding == "base64"` 且 `base64.b64decode(text_str, validate=True)` 抛 `(binascii.Error, ValueError)` 时（例如符合 MIME 规范带 `\r\n` 折行/空格的 Base64，或 HAR 误标 `encoding: "base64"` 的明文报文），**遗漏了 `out["text"] = ""`**（对比 `L369`、`L385`、`L397` 均置空了 `out["text"]`），直接将未脱敏原文返回；紧接着 `har.py:L135-L136` 捕获同一异常后执行 `raw_bytes = text_str.encode("utf-8", errors="replace")`，导致未脱敏凭据直接进入 `ObservedExchange`（经 `ReplayEgress` 更会标记 `sanitized=1` 落盘 CAS）。
  2. **OAuth2 / SSO 重定向高危位点漏脱敏**：
     - `sanitize.py:L277` 原样保留 `parts.fragment`，OAuth2 Implicit/Hybrid Flow 与 SPA 路由常见的 `#access_token=...&id_token=...` 完全未脱敏；
     - `sanitize.py:L435-L444` 未处理 HAR 标准字段 `response["redirectURL"]`；
     - `sanitize.py:L197-L202` 对 `Location`、`Content-Location`、`Referer` 头仅调用 `_redact_inline_patterns`（仅扫 Bearer/JWT/AWS Key），未调用 `_sanitize_url`，导致重定向/来源 URL 查询串中的 `?token=opaque_secret&api_key=...` 明文残留，并经 `gateway/replay.py:L163` 写入 `ExecuteReceipt.redirect_location` 与 CAS。
- **修复要求**：
  - Base64 解码前先去除空白字符后解码脱敏；一旦解码仍失败，必须置 `out["text"] = ""` 或抛出异常交由外层整条丢弃（`dropped_entries=1`）；
  - 对 `parts.fragment`、`response["redirectURL"]` 以及 `Location`/`Content-Location`/`Referer` 头统一执行 URL 参数与内联模式双重脱敏。

---

### P0-4：`UNKNOWN` 写操作熔断旁路与分级硬预算先发后查、触顶漏扣

- **文件路径与行号**：
  - `src/jinni/graph/ptg.py`：`L76-L90`
  - `src/jinni/kernel/orchestrator.py`：`L348-L361`、`L428-L437`、`L462-L548`
  - `src/jinni/ledger/recovery.py`：`L96-L118`
  - `src/jinni/ledger/budget.py`：`L187-L194`
  - `src/jinni/ledger/intents.py`：`L187-L209`
  - `src/jinni/cli.py`：`L241-L253`
- **缺陷根因**：
  1. **`UNKNOWN` 熔断存在三处旁路/漏报**：
     - **重复立项绕过**：`ptg.py:L86` 的 `has_active_or_retracted` 仅过滤 `('PROPOSED','INVESTIGATING','PENDING_VERIFICATION','RETRACTED','CONFIRMED')`，遗漏了 `'UNKNOWN'`（及 `'NEEDS_HUMAN_INPUT'`）。当假设因写操作崩溃被 `recovery.run()` 置为 `UNKNOWN` 后，再次运行 `jinni hypothesize` 会对同一 `(endpoint, vuln_class)` 重新立项生成 `PROPOSED` 假设；
     - **先发包后报错**：`orchestrator.py:L495-L548` 未校验 `cur_status` 是否已处于 `UNKNOWN` 或其他终态，会先连续调用 3 次 `_execute_slot` 向外发包并提交回执，直到 `L603` 状态机转移时才抛 `IllegalTransition`；
     - **`findings` 漏报退出码 `4`**：`recovery.py:L102-L116` 将假设熔断为 `UNKNOWN` 时未同步写入或更新 `findings` 表，导致 `jinni findings <task_id>`（`cli.py:L241-L253`）查询为空并返回退出码 `0`（违背实施计划 M1-20 发现 `UNKNOWN` 必须返回退出码 `4` 的契约）。
  2. **预算先发包后检查 + 触顶当步漏扣**：
     - `orchestrator.py:L348-L360` 在调用 `egress.execute(req)` 前未做 `budget.check()`，即使 `max_http_requests = 0` 或预算早已 `exhausted = 1`，仍会先持久化 `SENT` 并向网关发出请求；
     - 当回执提交触发超限时，`budget.py:L187-L194` 仅置 `exhausted = 1`，**不递增 `used_*` 且不写 `budget_ledger`**，但 `intents.py:L187-L208` 仍将该次请求的 `step_receipts` 正常提交为 `COMMITTED`，导致账本中已提交的发包回执数超过 `max_http_requests` 且 `used_http_requests` 漏记。
- **修复要求**：
  - 在 `intents.begin`/`mark_sent` 前同事务校验预算未耗尽且当前扣减不会超额；若请求已实际发出，必须如实记入 `budget_ledger` 与 `used_*`；
  - `has_active_or_retracted` 纳入 `'UNKNOWN'` 与 `'NEEDS_HUMAN_INPUT'`；`run_verification` 入口拦截非 `PROPOSED`/`INVESTIGATING` 状态及存在 `UNKNOWN` 意图的任务；确保 `jinni findings` 对存在 `UNKNOWN` 假设/意图的任务输出对应记录并返回退出码 `4`。

---

### P0-5：OpenAPI `$ref` 有向无环图（DAG）指数级内存炸弹 + 常规深层 Schema 误报环引用

- **文件路径与行号**：
  - `src/jinni/packs/webapi/openapi.py`：`L62-L104`、`L191`
- **缺陷根因**：
  1. **`$ref` DAG 指数级膨胀（OOM DoS）**：`_resolve_refs` 仅用 `stack: frozenset[str]` 检测单条路径上的环，无全局展开节点预算。构造一个无环金字塔形 `$ref` DAG（例如 7 层 Schema，每层 16 个字段 `$ref` 指向下一层，`depth <= 16`、原始文件仅数 KB），将克隆实例化 $16^7 > 2.68 \times 10^8$ 个字典，直接触发内存耗尽（M2 接入远程不可信 Swagger 时构成高危 DoS）。
  2. **常规嵌套深度误判为 `$ref` 循环**：`L96` 与 `L101` 在遍历普通 `dict`/`list` 时也递增 `depth + 1`，且 `L191` 对整个 `paths`（包含根本不参与参数提取的 `responses` 复杂响应体 Schema）全量递归，导致**不含任何 `$ref`** 但正常 JSON 层级超过 16 层的标准 OpenAPI 3.x 文档被误抛 `CircularRefError`。
- **修复要求**：
  - 分离 `ref_depth`（仅在解引用 `$ref` 时 `+1`，上限 16）与普通容器嵌套深度（如上限 64），增加全局展开节点计数器（如 `max_expanded_nodes = 50_000`），并仅按需解析 `parameters` 节点而非全量展开 `responses`。

---

## 3. P1 建议补强（进入 M2 网关与模型集成前应收敛）

### P1-1：架构分层违规——`packs/` 经 `graph.ekg` 传递依赖 `ledger/`
- **位置**：`src/jinni/packs/base.py:L8`、`src/jinni/packs/webapi/openapi.py:L25`、`src/jinni/packs/webapi/template.py:L16` → `src/jinni/graph/ekg.py:L15-L16`；以及 `src/jinni/gateway/replay.py:L22-L24`
- **说明**：违反 [03-implementation-plan.md](03-implementation-plan.md) §1.2「`packs` 不得 import `ledger`」约束。导入 `openapi.py` 或 `template.py` 会加载 `graph.ekg`，进而加载 `ledger.writer`、`ledger.db` 与 `ledger.faults`。此外 L1 层的 `gateway/replay.py` 直接导入了 L2 的 `packs.webapi.har` 与 `packs.webapi.sanitize`。
- **建议**：将纯数据模型 `EkgNodeSpec`、`EkgEdgeSpec`、`EkgIngestBatch` 下沉至 `contracts/`；将 HTTP 报文脱敏协议抽象解耦。

### P1-2：冻结契约校验缺口与生产写库绕过 `contracts/` 模型
- **位置**：
  - `src/jinni/contracts/verification.py:L48-L53`、`src/jinni/packs/webapi/verifier.py:L231-L253`
  - `src/jinni/contracts/egress.py:L41-L52`、`src/jinni/gateway/replay.py:L110-L120`
  - `src/jinni/kernel/orchestrator.py:L371-L410`、`src/jinni/cli.py:L114-L157`
- **说明**：
  1. `ReplaySet` 未校验各槽位 `receipt_id` 互异，`verify_contract` 也未校验 `obs.principal` 与合同主体一致（若 `positive == cross` 复用 `user_a` 回执即可直接判 `CONFIRMED`）；
  2. `ExecuteRequest` 与 `ReplayEgress` 未拦截「REST `POST/PUT/PATCH/DELETE` 却标记为 `ActionRisk.READ_ONLY`」的不一致请求（违反 §3.5 双向复核要求）；
  3. `orchestrator.py:L378-L395` 裸写 SQL 插入 `artifacts`，绕过 `contracts.artifact.Artifact` 校验器；且 `L401` 事务外查重与 `L398` 事务内跳过插入存在 TOCTOU 竞态，并发同哈希写入时会因新 `art_id` 未落库导致 `step_receipts` 外键违例崩溃；
  4. `cli.py` 的 `import har` 与 `import openapi`（含 GraphQL SDL 识别场景）未将制品登记入 `artifacts` 表，`snapshots.source_artifact_id` 恒为空。

### P1-3：JSON 敏感键下数组/嵌套结构、截断 JSON/NDJSON 漏脱敏，及 `render.py` 大小写漏检
- **位置**：`src/jinni/packs/webapi/sanitize.py:L288-L298`、`L318-L326`；`src/jinni/report/render.py:L12-L18`
- **说明**：
  - `_sanitize_json_obj` 命中敏感键名（如 `"tokens": ["opaque_tok"]` 或 `"secret": {"value": "plain"}`）但值为 `list`/`dict` 时，递归丢失了敏感键上下文，非 JWT/Bearer 格式凭据未被脱敏；
  - 截断的半截 JSON 或多行 NDJSON 因 `json.loads` 失败退回 `_redact_inline_patterns`，缺少针对敏感键名文本对的正则兜底；
  - `report/render.py` 中 `_CREDENTIAL_LEAK_RE` 未加 `re.IGNORECASE`，漏检小写 `bearer <token>` 与 `Basic <base64>`。

### P1-4：输入安全与单库多任务隔离缺口
- **位置**：`src/jinni/cli.py:L200-L204`、`src/jinni/materials/read_l2.py:L27-L94`、`src/jinni/packs/webapi/sanitize.py:L375`、`src/jinni/packs/webapi/har.py:L140`、`L306`、`src/jinni/eval/harness.py:L59-L74`
- **说明**：
  1. `jinni read <task_id> <locator>` 完全忽略 `args.task_id`，`read_l2` 查询未限定 `task_id`（且对 `ev_*` 用 `summary_json LIKE` 全表模糊匹配），可跨任务越权读取；
  2. `SpanRef(unit="line", start=1, end=1)` 未受 `MAX_SPAN_BYTES (64 KiB)` 约束，读取单行无换行的压缩 JSON/JS（CAS 上限 64 MiB）会一次性返回 64 MiB，且每次切片均将整包全量读入内存并多次序列化；
  3. `sanitize.py:L375` 与 `har.py:L140` 的 `gzip.decompress` 无解压体积上限（Gzip Bomb），`har.py:L306` 无文件体积上限，`yaml.safe_load` 无 YAML 别名展开上限（Anchor Bomb）；
  4. `eval/harness.py:L68` 的 `verify_manifest` 未校验 `target.resolve().is_relative_to(golden_dir.resolve())`，恶意 `manifest.sha256` 可路径穿越探测宿主机任意文件并回显其 SHA256。

### P1-5：Windows 平台并发文件替换锁竞争与控制台编码崩溃
- **位置**：`src/jinni/ledger/cas.py:L103-L115`、`L160-L177`；`src/jinni/cli.py:L370-L386`
- **说明**：
  1. Windows 下多线程并发首次写同一哈希（`final` 尚未就绪故 `ready=False`）或 Windows Defender 实时扫描短暂锁住 `tmp`/`final` 时，`os.replace` 抛 `PermissionError (WinError 5 / 32)` 直接失败（建议增加 3～5 次微退避重试）；`cas.remove()` 与 `cleanup_tmp()` 未捕获 Windows 删除被并发打开文件时的 `PermissionError`；
  2. 脱敏占位符 `«REDACTED:...»` 与 Markdown 报告含非 ASCII 字符，而 `cli.py:main()` 未对 `sys.stdout`/`sys.stderr` 执行 `reconfigure(encoding="utf-8", errors="replace")`。在中文 Windows 默认 `cp936/gbk` 管道重定向下抛出的 `UnicodeEncodeError`（`ValueError` 子类）会被 `cli.py:L383` 误捕获成退出码 `2`。

### P1-6：崩溃恢复与账本细节缺口
- **位置**：`src/jinni/ledger/intents.py:L154-L171`、`src/jinni/ledger/cas.py:L83-L86`、`src/jinni/ledger/recovery.py:L17`、`L101-L116`、`src/jinni/kernel/orchestrator.py:L428-L430`、`L620`
- **说明**：
  - `IntentStore.commit()` 在 `receipt.evidence_artifact_id` 非空时仍允许省略 `evidence_sha256` 从而跳过 CAS 校验；
  - `Cas.put()` 仅凭 `st_size == len(data)` 短路返回，若磁盘存在同字节数损坏文件则无法覆盖自愈；
  - `recovery.py` 绕过 `ptg.check_transition` 直接裸改 `ptg_nodes` 状态，可能将 `ptg.py` 中定义为终态的节点改写为 `UNKNOWN`；
  - `orchestrator.py` 对失败回执仍传 `BudgetCharge(reason="OK")`，且 `CostMetrics.http_requests_sent` 固定写死为 `3`（预算中断写 `0`），未从账本真实读取。

---

## 4. P2 轻微优化

- **P2-1：`contracts/` 与 `common/` 双向导入及 `ContractModel` 内部 `dict` 浅冻结隐患**
  - **位置**：`src/jinni/contracts/artifact.py:L10`、`src/jinni/contracts/ids.py:L10` ↔ `src/jinni/common/idgen.py:L9`；`src/jinni/contracts/_base.py:L8-L9`、`src/jinni/contracts/egress.py:L32`
  - **说明**：建议将契约校验异常下沉至 `contracts/` 消除反向依赖；Pydantic `frozen=True` 不阻止原地修改模型内的 `dict` 字段（如 `req.headers["Authorization"] = ...`）。
- **P2-2：正则行尾 `$` 允许尾随换行符 `\n`，及 Swagger 2.0 IPv6 `host` 解析截断**
  - **位置**：`src/jinni/ledger/cas.py:L22`、`src/jinni/contracts/artifact.py:L18-L25`、`src/jinni/contracts/ids.py:L15`、`src/jinni/packs/webapi/openapi.py:L118-L120`
  - **说明**：Python `re` 中 `$` 会匹配末尾 `\n` 前的位置，建议统一改为 `\Z` 或 `fullmatch`；`openapi.py` 中 `str(raw_host).split(":", 1)[0]` 解析 `"[::1]:8080"` 会截断为 `"["`，建议改用 `urlsplit(f"//{raw_host}").hostname`。
- **P2-3：`writer.py` 事务禁网守卫未覆盖无连接 UDP，且 `stop()` 超时静默返回**
  - **位置**：`src/jinni/ledger/writer.py:L48-L76`、`L115-L123`
  - **说明**：可补充钩住 `socket.socket.sendto`/`sendmsg`；`Writer.stop()` 在 `join(timeout)` 超时后若线程仍存活应记录告警，避免 Windows 下残留文件锁。
- **P2-4：`Orchestrator.hypothesize` 未优先消费 EKG `OWNS` 归属边，`ownership_evidence` 恒为空**
  - **位置**：`src/jinni/kernel/orchestrator.py:L275-L295`、`L577-L583`
  - **说明**：当前仅取 `OBSERVED_AS` 首个非匿名主体作为 `owner_principal`，建议优先关联 `template.py` 已提取的 `OWNS` 边并填充 `ResourceBinding.ownership_evidence`。

---

## 5. 封版修复验收清单（Exit Checklist for M1 Freeze）

- [ ] **清零 P0-1**：实验组强制 `Outcome.OK` + `2xx`；空 `sensitive_fields` 禁止仅凭公共包络/回显 ID/布尔值直判 `CONFIRMED`；新增 `500/400/200+40301` 负向黄金用例。
- [ ] **清零 P0-2**：修复 GraphQL 子字段报错前缀匹配、批量项选择与值相等校验；打通 `Orchestrator` 对 GraphQL `query` 的只读风险识别与正确 `field_path` 端到端测试。
- [ ] **清零 P0-3**：修复 `sanitize.py` Base64 解码失败分支清空原文，补齐 URL `#fragment`、`response.redirectURL`、`Location`/`Referer` 脱敏与金丝雀属性测试。
- [ ] **清零 P0-4**：补齐发包前预算预检与触顶实扣；`has_active_or_retracted` 与 `run_verification` 拦截 `UNKNOWN`；确保 `jinni findings` 对 `UNKNOWN` 返回退出码 `4`。
- [ ] **清零 P0-5**：分离 OpenAPI `$ref` 深度与普通容器深度，增加全局展开节点上限，补充无环金字塔 `$ref` 炸弹与正常深层响应 Schema 用例。
- [ ] **收敛核心 P1**：将 `EkgIngestBatch` 等规格模型下沉至 `contracts/` 消除 `packs -> ledger` 间接依赖；加固 `read_l2` 的 `task_id` 隔离与单次字节上限、Gzip 限流解压、`manifest.sha256` 路径校验及 Windows CAS 重试与 CLI UTF-8 输出。
