# 阶段 3：`jinni` 实施计划（M1 详细拆解 + M2/M3 接口预留）

> 依据：[02-architecture-design.md](02-architecture-design.md)（已定稿）。本文档**不含业务代码**，仅定义目录、依赖、Schema、数据契约与原子任务，供多模型接力并行实现。
> 约定：任务 ID 形如 `M1-07`；每个任务单独 PR；**契约（§3）与 Schema（§2）为唯一真相源，修改须先改本文档**。

---

## 0. 实施总原则

1. **契约先行**：先冻结 `contracts/` 与 `ledger/schema.sql`，其余模块只依赖契约，不互相依赖实现。
2. **M1 全离线**：M1 不含任何网络 I/O、不含 LLM；Verifier 为纯确定性函数 `(回执集合, 基线) -> Verdict`。LLM/网关在 M2 经已预留 Protocol 接入。
3. **单写者铁律**：除 `ledger/writer.py` 外任何模块不得持有写连接；事务内禁止网络/LLM 调用（以代码结构保证：事务函数只接收已完备数据）。
4. **先落盘后提交**：CAS `write → fsync(file) → fsync(dir) → rename` 完成后，才允许进入 SQLite 事务。
5. **失败默认保守**：无法判定一律 `INDETERMINATE` / `NEEDS_HUMAN_INPUT` / `UNKNOWN`，禁止默认 `CONFIRMED`。
6. **确定性可测**：时间、随机、ID 全部经注入（`Clock`、`IdGen`、`Rng`），测试可复现。

---

## 1. 项目目录结构与技术栈

### 1.1 技术栈（极简）

| 类别 | 选型 | 里程碑 | 说明 |
| :-- | :-- | :-- | :-- |
| 语言 | Python ≥ 3.11 | M1 | `tomllib`、`StrEnum`、`ExceptionGroup` |
| 数据契约 | `pydantic>=2.6` | M1 | 全部跨模块数据结构 |
| 存储 | 标准库 `sqlite3` | M1 | WAL；**不引入 ORM**，手写 SQL + 薄 DAO |
| CLI | 标准库 `argparse` | M1 | 不引入 typer/click |
| YAML | `pyyaml` | M1 | 仅用于 OpenAPI YAML / 配置 |
| 路径/哈希/JSON | 标准库 `hashlib`/`json`/`pathlib`/`urllib.parse` | M1 | 不引入 orjson |
| HTTP 执行 | `httpx` | M2 | 仅网关进程内使用；自定义 transport 锁定 IP |
| 网关服务 | `starlette` + `uvicorn`（或 `fastapi`） | M2 | 仅暴露 `POST /v1/execute` |
| LLM | 自写 `LLMRouter` Protocol + `httpx` 调厂商 API | M2 | 不引入 LangChain 等框架 |
| Web | `fastapi`（只读视图） | M3 | 可选 extras |
| 开发 | `pytest`、`pytest-timeout`、`ruff`、`mypy --strict`（仅 contracts/ledger） | M1 | 不引入 hypothesis 以外的测试框架；`hypothesis` 为可选 dev 依赖（脱敏/归一化属性测试） |

> 明确**不引入**：SQLAlchemy、Celery、Redis、networkx（图以表+邻接查询实现）、LangChain、requests。

`pyproject.toml` 分组：`dependencies=[pydantic,pyyaml]`；`extras: gateway=[httpx,starlette,uvicorn]`、`web=[fastapi]`、`dev=[pytest,pytest-timeout,ruff,mypy,hypothesis]`。

### 1.2 目录结构

```text
jinni/
├─ pyproject.toml
├─ docs/                          # 01/02/03 文档
├─ src/jinni/
│  ├─ __init__.py
│  ├─ contracts/                  # 【冻结层】纯 Pydantic，无 I/O，被所有模块依赖
│  │  ├─ enums.py                 # Status/Trust/ActionRisk/Role 等枚举
│  │  ├─ artifact.py              # Artifact, SpanRef, Locator 解析
│  │  ├─ finding.py               # FindingRecord, EvidenceItem, CostMetrics
│  │  ├─ verification.py          # VerificationContract, Verdict, ExperimentSpec
│  │  ├─ egress.py                # ExecuteRequest/ExecuteReceipt（M2 实现、M1 离线回放共用）
│  │  ├─ ledger.py                # StepIntent, StepReceipt, BudgetLimits
│  │  ├─ ekg.py                   # EkgNodeSpec, EkgEdgeSpec, EkgIngestBatch（纯规格模型）
│  │  ├─ llm.py                   # LLMRouter / StructuredLLMRouter 纯协议与 LLMResponse（解耦 packs→ledger）
│  │  └─ ids.py                   # ULID 风格 ID 生成与前缀校验
│  ├─ common/
│  │  ├─ clock.py  idgen.py  errors.py  logging.py
│  ├─ ledger/                     # L5 持久化账本
│  │  ├─ schema.sql               # 唯一 DDL 来源
│  │  ├─ db.py                    # 连接/PRAGMA/迁移(user_version)
│  │  ├─ writer.py                # 单写者线程 + 有界队列 + 命令模式
│  │  ├─ reader.py                # 只读连接工厂 + 短事务分页
│  │  ├─ cas.py                   # 内容寻址存储（fsync 序列）
│  │  ├─ intents.py               # StepIntent/Receipt 两阶段协议
│  │  ├─ recovery.py              # 启动扫描：UNKNOWN 熔断、孤儿 blob 回收
│  │  ├─ budget.py                # 三级预算扣减/检查
│  │  └─ faults.py                # 故障注入点（仅测试启用，环境变量触发）
│  ├─ graph/                      # L4 精简双图（表即图）
│  │  ├─ ekg.py                   # 节点/边 upsert、Snapshot、GraphDelta
│  │  ├─ ptg.py                   # Hypothesis 状态机（合法转移表）
│  │  └─ delta.py                 # 快照差分
│  ├─ materials/                  # L3 材料供给
│  │  ├─ index_l0.py  slice_l1.py  read_l2.py
│  │  └─ taint.py                 # 信任标签传播；UnprivilegedExtractor Protocol（M2 实现）
│  ├─ packs/
│  │  ├─ base.py                  # DomainPack ABI（Protocol）
│  │  └─ webapi/
│  │     ├─ har.py                # HAR 解析
│  │     ├─ sanitize.py           # 凭据脱敏（确定性）
│  │     ├─ openapi.py            # OpenAPI/Swagger 导入
│  │     ├─ template.py           # 路径模板聚类 / GraphQL operationName 聚类
│  │     ├─ principals.py         # 多主体会话矩阵配置（仅逻辑代号 + 凭据引用）
│  │     ├─ fingerprint.py        # Host Baseline（软404/噪声字段）
│  │     ├─ normalize.py          # 响应去噪归一化 / JSON 结构骨架
│  │     ├─ graphql.py            # errors[].path 细粒度比对
│  │     ├─ verifier.py           # 四点差分裁决器（纯函数）
│  │     └─ workers/              # M2+：SurfaceTriage/AuthzDiff（M1 仅放接口桩）
│  ├─ gateway/                    # L1（M1 仅 replay 后端；M2 真实实现）
│  │  ├─ port.py                  # EgressPort Protocol
│  │  ├─ replay.py                # M1：从 HAR/CAS 回放回执，不联网
│  │  └─ (M2) server.py scope.py ratelimit.py vault.py tls.py
│  ├─ llm/                        # M2
│  │  └─ router.py                # LLMRouter Protocol（M1 仅 NullRouter）
│  ├─ kernel/
│  │  ├─ orchestrator.py          # M1：HAR→索引→假设→Verifier 的确定性管线
│  │  └─ supervisor.py            # M2：LLM 驱动
│  ├─ report/
│  │  └─ render.py                # FindingRecord → JSON / Markdown
│  ├─ eval/                       # M1 起步：离线裁决评测
│  │  ├─ harness.py  metrics.py
│  └─ cli.py                      # 入口：jinni <子命令>
├─ tests/
│  ├─ unit/…                      # 与 src 镜像
│  ├─ crash/                      # 强杀恢复（subprocess + 故障注入）
│  ├─ golden/                     # 脱敏 HAR/OpenAPI 样本与期望裁决
│  └─ conftest.py                 # tmp 账本、固定 Clock/IdGen fixture
└─ data/                          # 运行时（gitignore）：jinni.db、blobs/
```

**依赖方向（禁止反向）**：`contracts` ← `common` ← `ledger` ← `graph` ← `materials`/`packs` ← `kernel` ← `cli`。`packs` 不得 import `ledger`（仅通过 `kernel` 注入的 Port）。

### 1.3 CLI 子命令（M1）

| 命令 | 作用 |
| :-- | :-- |
| `jinni init --data-dir D` | 建库、迁移、自检 PRAGMA |
| `jinni task create --name N --scope scope.toml --budget budget.toml` | 创建任务 |
| `jinni import har T file.har --principal user_a` | 脱敏导入 HAR 并入 EKG |
| `jinni import openapi T spec.(json\|yaml)` | 导入规范 |
| `jinni principals set T principals.toml` | 配置主体矩阵（凭据仅存引用） |
| `jinni index T` | 生成 L0/L1 并打印 |
| `jinni read T <locator>` | L2 切片下钻 |
| `jinni hypothesize T --rule authz_diff` | 确定性规则从 EKG 生成候选假设 |
| `jinni verify T <hypothesis_id>` | 离线四点裁决（replay 后端） |
| `jinni findings T [--format json\|md]` | 输出 `FindingRecord` |
| `jinni recover T` | 手动触发恢复扫描并打印 UNKNOWN 项 |
| `jinni eval run golden/ --report out.json` | 跑离线裁决评测 |

---

## 2. SQLite Schema（WAL）

### 2.1 连接 PRAGMA（`db.py` 强制）

```sql
PRAGMA journal_mode = WAL;
PRAGMA synchronous = FULL;          -- 崩溃一致性优先于吞吐（M1 不降级为 NORMAL）
PRAGMA foreign_keys = ON;
PRAGMA busy_timeout = 5000;
PRAGMA wal_autocheckpoint = 1000;
PRAGMA user_version = 1;            -- 迁移版本，db.py 顺序执行 migrations
```
读连接：`PRAGMA query_only=ON`，单次读事务 ≤ 一页分页，用完即关。

### 2.2 DDL（`ledger/schema.sql`）

```sql
-- ========== 任务账本 ==========
CREATE TABLE tasks (
  task_id        TEXT PRIMARY KEY,                 -- tsk_<ulid>
  name           TEXT NOT NULL,
  state          TEXT NOT NULL CHECK (state IN
                 ('CREATED','RUNNING','PAUSED','COMPLETED','FAILED')),
  scope_json     TEXT NOT NULL,                    -- 授权范围（域名通配/端口/排除项），见 ScopeConfig
  config_json    TEXT NOT NULL DEFAULT '{}',
  created_at     INTEGER NOT NULL,                 -- unix ms，由注入 Clock 提供
  updated_at     INTEGER NOT NULL
);

CREATE TABLE events (                              -- 事件溯源：仅追加
  event_id   INTEGER PRIMARY KEY AUTOINCREMENT,
  task_id    TEXT NOT NULL REFERENCES tasks(task_id),
  ts         INTEGER NOT NULL,
  kind       TEXT NOT NULL,                        -- e.g. HAR_IMPORTED/HYP_TRANSITION/VERDICT/RECOVERY_UNKNOWN
  ref_id     TEXT,                                 -- 关联对象 ID
  payload    TEXT NOT NULL                         -- JSON，禁止含凭据明文
);
CREATE INDEX ix_events_task ON events(task_id, event_id);

-- ========== CAS 索引 / Artifact ==========
CREATE TABLE artifacts (
  artifact_id   TEXT PRIMARY KEY,                  -- art_<ulid>
  task_id       TEXT NOT NULL REFERENCES tasks(task_id),
  kind          TEXT NOT NULL CHECK (kind IN
                ('HAR','OPENAPI','HTTP_RAW','SOURCE','RECON_JSON','L0_INDEX','L1_SLICE')),
  trust         TEXT NOT NULL CHECK (trust IN ('TRUSTED_LOCAL','UNTRUSTED_EXTERNAL')),
  sha256        TEXT NOT NULL,                     -- 脱敏后内容哈希（即 CAS 键）
  size_bytes    INTEGER NOT NULL,
  media_type    TEXT NOT NULL,
  parent_id     TEXT REFERENCES artifacts(artifact_id), -- L1/L2 派生自谁
  sanitized     INTEGER NOT NULL CHECK (sanitized IN (0,1)),
  created_at    INTEGER NOT NULL,
  expires_at    INTEGER                            -- 保留期；NULL=不过期
);
CREATE INDEX ix_art_task ON artifacts(task_id, kind);
CREATE UNIQUE INDEX ux_art_task_sha ON artifacts(task_id, sha256, kind);

-- ========== 两阶段意图 / 回执 ==========
CREATE TABLE step_intents (
  intent_id      TEXT PRIMARY KEY,                 -- int_<ulid>
  task_id        TEXT NOT NULL REFERENCES tasks(task_id),
  step_seq       INTEGER NOT NULL,                 -- 任务内单调递增
  action_type    TEXT NOT NULL CHECK (action_type IN
                 ('HTTP_EXECUTE','LLM_CALL','IMPORT','VERIFY')),
  action_risk    TEXT NOT NULL CHECK (action_risk IN
                 ('PURE','READ_ONLY','STATE_MUTATING')),
  idempotency_key TEXT NOT NULL,                   -- 本地键；不假设远端遵守
  request_digest TEXT NOT NULL,                    -- 请求体规范化哈希
  status         TEXT NOT NULL CHECK (status IN
                 ('PENDING','SENT','COMMITTED','UNKNOWN','ABORTED')),
  hypothesis_id  TEXT,                             -- 预算归属
  created_at     INTEGER NOT NULL,
  sent_at        INTEGER,
  UNIQUE (task_id, step_seq),
  UNIQUE (task_id, idempotency_key)
);
CREATE INDEX ix_intent_status ON step_intents(task_id, status);

CREATE TABLE step_receipts (
  receipt_id     TEXT PRIMARY KEY,                 -- rcp_<ulid>
  intent_id      TEXT NOT NULL UNIQUE REFERENCES step_intents(intent_id),
  task_id        TEXT NOT NULL REFERENCES tasks(task_id),
  outcome        TEXT NOT NULL CHECK (outcome IN
                 ('OK','TRANSPORT_ERROR','UPSTREAM_ERROR','BLOCKED_BY_POLICY')),
  evidence_artifact_id TEXT REFERENCES artifacts(artifact_id), -- 已 fsync 的 CAS 证据
  summary_json   TEXT NOT NULL,                    -- 状态码/耗时/重试次数（无凭据）
  committed_at   INTEGER NOT NULL
);

-- ========== 精简 EKG：客观证据图 ==========
CREATE TABLE snapshots (
  snapshot_id   TEXT PRIMARY KEY,                  -- snp_<ulid>
  task_id       TEXT NOT NULL REFERENCES tasks(task_id),
  seq           INTEGER NOT NULL,                  -- 任务内递增
  source_kind   TEXT NOT NULL,                     -- HAR/OPENAPI/RECON
  source_artifact_id TEXT REFERENCES artifacts(artifact_id),
  created_at    INTEGER NOT NULL,
  UNIQUE (task_id, seq)
);

CREATE TABLE ekg_nodes (
  node_id     TEXT PRIMARY KEY,                    -- 确定性：<type>:<sha1(task_id\0canonical_key)[:16]>（支持单库多任务隔离）
  task_id     TEXT NOT NULL REFERENCES tasks(task_id),
  type        TEXT NOT NULL CHECK (type IN
              ('ScopeAsset','Endpoint','Parameter','Principal','Artifact')),
  canonical_key TEXT NOT NULL,                     -- 如 "GET api.x.com /api/v2/orders/{id}"
  attrs_json  TEXT NOT NULL DEFAULT '{}',          -- 类型化属性（param_kind: object_id/enum/...）
  trust       TEXT NOT NULL CHECK (trust IN ('TRUSTED_LOCAL','UNTRUSTED_EXTERNAL')),
  first_seen_snapshot TEXT NOT NULL REFERENCES snapshots(snapshot_id),
  last_seen_snapshot  TEXT NOT NULL REFERENCES snapshots(snapshot_id),
  UNIQUE (task_id, type, canonical_key)
);

CREATE TABLE ekg_edges (
  edge_id    INTEGER PRIMARY KEY AUTOINCREMENT,
  task_id    TEXT NOT NULL REFERENCES tasks(task_id),
  src        TEXT NOT NULL REFERENCES ekg_nodes(node_id),
  dst        TEXT NOT NULL REFERENCES ekg_nodes(node_id),
  rel        TEXT NOT NULL CHECK (rel IN
             ('HAS_PARAM','OBSERVED_AS','DEFINED_IN','OWNS','BELONGS_TO','SAME_RESOURCE')),
  attrs_json TEXT NOT NULL DEFAULT '{}',
  snapshot_id TEXT NOT NULL REFERENCES snapshots(snapshot_id),
  UNIQUE (task_id, src, dst, rel)
);
CREATE INDEX ix_ekg_edges_src ON ekg_edges(src, rel);
CREATE INDEX ix_ekg_edges_dst ON ekg_edges(dst, rel);

CREATE TABLE graph_deltas (                        -- 快照差分结果（0 Token 触发依据）
  delta_id    TEXT PRIMARY KEY,
  task_id     TEXT NOT NULL REFERENCES tasks(task_id),
  from_snapshot TEXT REFERENCES snapshots(snapshot_id),
  to_snapshot   TEXT NOT NULL REFERENCES snapshots(snapshot_id),
  added_json    TEXT NOT NULL,
  changed_json  TEXT NOT NULL,
  removed_json  TEXT NOT NULL,
  is_empty      INTEGER NOT NULL
);

-- ========== 精简 PTG：假设/任务图 ==========
CREATE TABLE ptg_nodes (
  node_id     TEXT PRIMARY KEY,                    -- hyp_/obs_/res_ + ulid
  task_id     TEXT NOT NULL REFERENCES tasks(task_id),
  type        TEXT NOT NULL CHECK (type IN ('Observation','Hypothesis','Resolution')),
  status      TEXT,                                -- 仅 Hypothesis 使用，见 HypothesisStatus
  vuln_class  TEXT,                                -- BOLA/IDOR/UNAUTH/...（仅 Hypothesis）
  target_endpoint_node TEXT REFERENCES ekg_nodes(node_id),
  title       TEXT NOT NULL,
  detail_json TEXT NOT NULL DEFAULT '{}',          -- 受限枚举/数值/SpanRef，禁自由文本控制字段
  created_at  INTEGER NOT NULL,
  updated_at  INTEGER NOT NULL,
  CHECK (type <> 'Hypothesis' OR status IN
    ('PROPOSED','INVESTIGATING','PENDING_VERIFICATION','CONFIRMED','RETRACTED',
     'NEEDS_HUMAN_INPUT','INDETERMINATE','BUDGET_EXHAUSTED','UNKNOWN'))
);
CREATE INDEX ix_ptg_task_status ON ptg_nodes(task_id, type, status);

CREATE TABLE ptg_edges (
  edge_id    INTEGER PRIMARY KEY AUTOINCREMENT,
  task_id    TEXT NOT NULL REFERENCES tasks(task_id),
  src        TEXT NOT NULL REFERENCES ptg_nodes(node_id),
  dst        TEXT NOT NULL,                        -- ptg_nodes.node_id 或 ekg_nodes.node_id 或 artifact_id
  dst_kind   TEXT NOT NULL CHECK (dst_kind IN ('PTG','EKG','ARTIFACT','RECEIPT')),
  rel        TEXT NOT NULL CHECK (rel IN
             ('RAISES','SUPPORTED_BY','REFUTED_BY','RESOLVED_AS','ABOUT')),
  span_ref   TEXT,                                 -- 序列化 SpanRef，可空
  created_at INTEGER NOT NULL
);

CREATE TABLE hypothesis_transitions (              -- 状态转移审计（仅追加）
  tr_id       INTEGER PRIMARY KEY AUTOINCREMENT,
  hypothesis_id TEXT NOT NULL REFERENCES ptg_nodes(node_id),
  from_status TEXT NOT NULL,
  to_status   TEXT NOT NULL,
  reason_code TEXT NOT NULL,                       -- 枚举码，如 FOUR_POINT_PASS / CSRF_DETECTED
  ts          INTEGER NOT NULL
);

CREATE TABLE findings (                            -- FindingRecord 的物化落盘
  finding_id    TEXT PRIMARY KEY,
  task_id       TEXT NOT NULL REFERENCES tasks(task_id),
  hypothesis_id TEXT NOT NULL UNIQUE REFERENCES ptg_nodes(node_id),
  status        TEXT NOT NULL,
  record_json   TEXT NOT NULL,                     -- FindingRecord 完整 JSON
  created_at    INTEGER NOT NULL
);

-- ========== 站点基线 ==========
CREATE TABLE host_baselines (
  task_id     TEXT NOT NULL REFERENCES tasks(task_id),
  origin      TEXT NOT NULL,                       -- scheme://host:port
  baseline_json TEXT NOT NULL,                     -- HostBaseline
  evidence_artifact_ids TEXT NOT NULL,             -- JSON 数组
  created_at  INTEGER NOT NULL,
  PRIMARY KEY (task_id, origin)
);

-- ========== 预算 ==========
CREATE TABLE budgets (
  budget_id   TEXT PRIMARY KEY,
  task_id     TEXT NOT NULL REFERENCES tasks(task_id),
  level       TEXT NOT NULL CHECK (level IN ('TASK','HYPOTHESIS','WORKER_RUN')),
  owner_id    TEXT NOT NULL,                       -- task_id / hypothesis_id / worker_run_id
  max_steps        INTEGER NOT NULL,
  max_prompt_tokens     INTEGER NOT NULL,
  max_completion_tokens INTEGER NOT NULL,
  max_http_requests     INTEGER NOT NULL,
  used_steps       INTEGER NOT NULL DEFAULT 0,
  used_prompt_tokens     INTEGER NOT NULL DEFAULT 0,
  used_completion_tokens INTEGER NOT NULL DEFAULT 0,
  used_http_requests     INTEGER NOT NULL DEFAULT 0,
  exhausted   INTEGER NOT NULL DEFAULT 0,
  UNIQUE (task_id, level, owner_id),
  CHECK (used_steps >= 0 AND used_http_requests >= 0)
);

CREATE TABLE budget_ledger (                       -- 每次扣减留痕，重试/失败也计入
  entry_id   INTEGER PRIMARY KEY AUTOINCREMENT,
  budget_id  TEXT NOT NULL REFERENCES budgets(budget_id),
  intent_id  TEXT REFERENCES step_intents(intent_id),
  d_steps INTEGER NOT NULL DEFAULT 0,
  d_prompt_tokens INTEGER NOT NULL DEFAULT 0,
  d_completion_tokens INTEGER NOT NULL DEFAULT 0,
  d_http_requests INTEGER NOT NULL DEFAULT 0,
  reason     TEXT NOT NULL,                        -- OK/RETRY/TRUNCATED/FAILED
  ts         INTEGER NOT NULL
);
```

**Schema 约束说明**
- `ekg_nodes.node_id` 由 `canonical_key` 确定性派生 ⇒ 重复导入幂等（`INSERT … ON CONFLICT DO UPDATE last_seen_snapshot`）。
- 预算扣减与其层级父节点必须**同一事务**更新（TASK ≥ HYPOTHESIS ≥ WORKER_RUN），任一层触顶即返回 `BudgetExceeded`。
- `status` 的合法转移由 `graph/ptg.py` 转移表控制，DB 只做取值 CHECK；转移必须同事务写 `hypothesis_transitions`。
- 凭据明文**永不入库**；`principals` 在 EKG 中仅存逻辑代号与 `credential_ref`。

---

## 3. 核心 Pydantic 数据契约（`contracts/`）

> 以下为**签名级规格**。所有模型 `model_config = ConfigDict(frozen=True, extra="forbid")`。禁止用自由文本字段承载控制信息。

### 3.1 枚举（`enums.py`）

```python
class Trust(StrEnum):        TRUSTED_LOCAL; UNTRUSTED_EXTERNAL
class ActionRisk(StrEnum):   PURE; READ_ONLY; STATE_MUTATING
class FindingStatus(StrEnum):
    CONFIRMED; NEEDS_HUMAN_INPUT; INDETERMINATE; RETRACTED; BUDGET_EXHAUSTED; UNKNOWN
class HypothesisStatus(StrEnum):   # = FindingStatus ∪ {PROPOSED, INVESTIGATING, PENDING_VERIFICATION}
class EvidenceRole(StrEnum):
    POSITIVE_BASELINE; NEGATIVE_BASELINE; CROSS_PRINCIPAL_REPLAY; ANON_REPLAY; HOST_BASELINE
class ReasonCode(StrEnum):
    FOUR_POINT_PASS; SOFT404_MATCH; PUBLIC_DATA_ONLY; CSRF_DETECTED; NONCE_EXPIRED;
    SESSION_EXPIRED; SHARED_TENANT_UNKNOWN; GRAPHQL_PARTIAL_ERROR; POSITIVE_BASELINE_FAILED;
    NO_EVIDENCE_ID; MISSING_REPLAY; BUDGET_HIT; WRITE_INTENT_UNKNOWN
class VulnClass(StrEnum):    BOLA; BFLA; UNAUTH; (预留 M2：STATE_BYPASS)
```

### 3.2 Artifact / SpanRef（`artifact.py`）

```python
class Artifact(BaseModel):
    artifact_id: str                  # art_*
    kind: ArtifactKind
    trust: Trust                      # 派生 Artifact 继承父级信任（取更低者），taint.py 强制
    sha256: str                       # 64 hex，脱敏后内容哈希
    size_bytes: int
    media_type: str
    parent_id: str | None
    sanitized: bool                   # HTTP_RAW/HAR 必须 True 才可入 CAS（校验器强制）

class SpanRef(BaseModel):
    """受限、可校验的证据指针；L3 提取通道仅允许回传此类型 + 枚举/数值/布尔。"""
    artifact_id: str
    part: Literal["request", "response", "whole"] = "whole"
    unit: Literal["line", "byte"] = "line"
    start: int                        # ≥1（line）/≥0（byte）
    end: int                          # ≥ start
    # 校验：end-start ≤ MAX_SPAN（默认 64KiB / 400 行）；越界读取返回 SpanOutOfRange

    def to_locator(self) -> str: ...  # "http_raw://<evidence_id>#response:L1-L28"
    @classmethod
    def parse_locator(cls, s: str) -> "SpanRef": ...   # 与 §4 示例格式严格互转，往返恒等

class ExtractedFacts(BaseModel):     # M2 污点提取通道的唯一出口类型（M1 先冻结类型；M2 封版补齐 metrics 有限数 isfinite 校验）
    flags: dict[str, bool]; metrics: dict[str, float|int]; enums: dict[str, str]  # metrics 禁止 NaN/Infinity；enums 值须在白名单枚举内
    spans: list[SpanRef]             # 禁止任何 str 自由字段
```

### 3.3 FindingRecord（`finding.py`，字段对齐 02 文档 §4）

```python
class EvidenceItem(BaseModel):
    role: EvidenceRole
    principal: str                    # 逻辑代号，非凭据
    gateway_evidence_id: str          # ev_*；CONFIRMED 时每项必填且在 CAS 可解析
    artifact_locator: str             # SpanRef.to_locator() 产物
    summary: str                      # ≤ 280 字，由模板生成，不含目标原文自由文本

class CostMetrics(BaseModel):
    llm_calls: int = 0; prompt_tokens: int = 0; completion_tokens: int = 0; http_requests_sent: int = 0

class FindingRecord(BaseModel):
    finding_id: str
    status: FindingStatus
    allowed_statuses: list[FindingStatus]        # 固定为全集，便于下游校验
    title: str
    vuln_class: VulnClass
    target: str                                  # canonical endpoint key
    evidence_chain: list[EvidenceItem]
    reason_codes: list[ReasonCode]               # 裁决依据（机器可读）
    reasoning_summary: str
    unverified_boundaries: list[str]
    questions_for_human: list[str]
    cost_metrics: CostMetrics

    @model_validator(mode="after")
    def _invariants(self):
        # I1: CONFIRMED ⇒ evidence_chain 含 POSITIVE/NEGATIVE/（CROSS 或 ANON）≥1，且 questions_for_human 为空
        # I2: NEEDS_HUMAN_INPUT ⇒ questions_for_human 非空
        # I3: INDETERMINATE ⇒ reason_codes 至少含 CSRF_DETECTED/NONCE_EXPIRED/SESSION_EXPIRED/GRAPHQL_PARTIAL_ERROR/
        #     MISSING_REPLAY/POSITIVE_BASELINE_FAILED/NO_EVIDENCE_ID/PUBLIC_DATA_ONLY 之一（与 §3.4 规则与 V4–V12 对齐）
        # I4: 非 CONFIRMED 状态 ⇒ unverified_boundaries 与 reason_codes 至少一个非空
        # 注：所有契约集合字段在 Python 侧采用 tuple 保证 frozen 不可变，反序列化兼容 list，JSON 形态不变。
```

### 3.4 VerificationContract / Verdict（`verification.py`）

```python
class PrincipalRef(BaseModel):  principal: str          # "anon"|"user_a"|"user_b"|"admin"…

class ResourceBinding(BaseModel):
    endpoint_key: str                    # EKG canonical_key（模板路径）
    id_param: ParamLoc                   # {where: path|query|body|graphql_var, name: str}
    owner_principal: str                 # R_a 的归属主体（来自 HAR 观测，非猜测）
    resource_id_owned: str               # R_a
    resource_id_nonexistent: str         # 由 Rng 生成的同形态随机 ID（格式保持：数字/uuid/slug）
    ownership_evidence: list[SpanRef]    # 证明 R_a 属于 owner 的 HAR 片段

class ReplaySet(ContractModel):              # 四组回执的引用（均为已提交 StepReceipt）
    positive: str                        # receipt_id：owner 访问 R_a
    negative: str                        # owner 访问 R_nonexistent
    cross: str | None                    # other 访问 R_a（BOLA）
    anon: str | None                     # anon 访问 R_a（UNAUTH）
    # 校验：所有非空槽位的 receipt_id 必须两两互异，禁止复用同一回执伪造四点证据

class VerificationContract(BaseModel):
    contract_id: str
    hypothesis_id: str
    vuln_class: VulnClass
    binding: ResourceBinding
    other_principal: str | None          # user_b / 低权角色
    protocol: Literal["REST", "GRAPHQL"]
    graphql: GraphQLTarget | None        # {operation_name, field_path: list[str|int]}
    sensitive_fields: list[str]          # 声明的私有字段 JSON Pointer，如 /data/receiver_phone
    shared_tenancy: Literal["NO", "YES", "UNKNOWN"] = "UNKNOWN"   # UNKNOWN ⇒ 最高只能 NEEDS_HUMAN_INPUT
    action_risk: ActionRisk              # 非 READ_ONLY 的实验不得进入自动重放
    replay: ReplaySet | None             # M1 离线裁决时由 replay 后端填充

class Verdict(BaseModel):
    status: FindingStatus
    reason_codes: list[ReasonCode]
    evidence: list[EvidenceItem]
    questions_for_human: list[str]
    metrics: dict[str, float]            # 如 similarity_to_negative / similarity_to_softe404
```

**Verifier 裁决规则（M1 实现，顺序即优先级）**
1. 任一必需回执缺失 / 无 `evidence_id` → `UNKNOWN`/`INDETERMINATE`（`MISSING_REPLAY`/`NO_EVIDENCE_ID`），绝不 `CONFIRMED`。
2. 任一回执命中 CSRF / Nonce / 会话失效特征（`fingerprint` 中可配置的规则集）→ `INDETERMINATE`。
3. 正样本基线失败（非 2xx 业务成功）→ `INDETERMINATE`（`POSITIVE_BASELINE_FAILED`）。
4. GraphQL：按 `operation_name` + `field_path` + `errors[].path` 判定；目标字段路径上有 error 或为 null ⇒ 视为"未获取数据"，不得因顶层有 `data` 判通过。
5. 实验组与负样本/软 404 模板归一化后同形（相似度 ≥ 阈值）→ `RETRACTED`（`SOFT404_MATCH`）。
6. 实验组偏离负样本，但敏感字段值与 `owner` 正样本一致且**非公开字段** 才视为"私有数据实证"；仅公开字段 → `RETRACTED`/`INDETERMINATE`（`PUBLIC_DATA_ONLY`）。
7. 通过 1–6 且 `shared_tenancy=="UNKNOWN"` → `NEEDS_HUMAN_INPUT`（`SHARED_TENANT_UNKNOWN`，附具体问题）。
8. 通过 1–6 且 `shared_tenancy=="NO"` 且证据齐全 → `CONFIRMED`（`FOUR_POINT_PASS`）。
9. 阈值（相似度、公开字段白名单）来自 `VerifierConfig`，**在评测前锁定入库**，不得在评测中调整。

### 3.5 EgressGateway 执行契约（`egress.py`）

> M1 由 `gateway/replay.py` 以同一契约从 HAR/CAS 回放；M2 由真实网关实现，模型/Worker 代码零改动。

```python
class ExecuteRequest(BaseModel):
    task_id: str
    intent_id: str                         # 必须已为 PENDING/SENT 的 StepIntent（网关校验，无意图拒绝执行）
    idempotency_key: str
    method: Literal["GET","HEAD","OPTIONS","POST","PUT","PATCH","DELETE"]
    url: HttpUrl                           # 仅 https（M2 起强制；M1 回放允许 http 样本）
    headers: dict[str,str] = {}            # 不得含 Host/X-Forwarded-Host/X-Original-Host 及全部敏感认证头（校验器拒绝）
    body_b64: str | None = None
    principal: str                         # 逻辑代号；凭据由网关 SessionVault 注入（M2）
    action_risk: ActionRisk                # 网关复核：method 为 GET/HEAD/OPTIONS 却标 STATE_MUTATING 等不一致 → 拒绝
    follow_redirects: Literal[False] = False   # 类型层面禁止 True
    max_response_bytes: int = 1_048_576
    timeout_ms: int = 15_000

class ExecuteReceipt(BaseModel):
    intent_id: str
    outcome: Literal["OK","TRANSPORT_ERROR","UPSTREAM_ERROR","BLOCKED_BY_POLICY"]
    block_reason: PolicyBlock | None       # OUT_OF_SCOPE/PRIVATE_IP/REDIRECT_OUT/RATE_LIMITED/CIRCUIT_OPEN/CREDENTIAL_ORIGIN_MISMATCH/CREDENTIAL_NOT_FOUND/WRITE_NOT_APPROVED
    status_code: int | None
    resolved_ip: str | None                # 实际连接的已校验 IP（M2）
    tls_verified: bool | None
    response_headers_sanitized: dict[str,str]
    evidence_id: str | None                # = CAS 中脱敏报文 Artifact 的 evidence 标识；OK/UPSTREAM_ERROR 必有
    evidence_sha256: str | None
    redirect_location: str | None          # 仅作数据返回，不自动跟随
    elapsed_ms: int
    attempt: int                           # 网关内重试次数（仅 READ_ONLY）

class EgressPort(Protocol):                # gateway/port.py
    def execute(self, req: ExecuteRequest) -> ExecuteReceipt: ...
```

**契约级不变量（M1 即写入校验器与单测，M2 沿用）**
- E1：`headers` 含 `Host`/`X-Forwarded-Host`/`X-Original-Host` 或任一敏感认证头（对齐 `FORBIDDEN_REQUEST_HEADERS`：`authorization`/`proxy-authorization`/`cookie`/`set-cookie`/`x-api-key`/`api-key`/`x-auth-token`/`x-access-token`/`x-session-token`/`x-csrf-token`/`x-xsrf-token`/`csrf-token`/`xsrf-token`/`x-secret`）→ `ValidationError`；E2：`follow_redirects` 只能为 `False`；
- E3：`STATE_MUTATING` 请求在无显式 `approval_token`（M2 追加字段，M1 预留 `approval: ApprovalRef | None`）时恒返回 `BLOCKED_BY_POLICY/WRITE_NOT_APPROVED`；
- E4：`ExecuteReceipt.outcome in {OK,UPSTREAM_ERROR}` ⇒ `evidence_id` 非空；
- E5：`method` 与 `action_risk` 双向一致性校验：`GET/HEAD/OPTIONS` 禁止标为 `STATE_MUTATING`；`PUT/PATCH/DELETE` 必须为 `STATE_MUTATING`；`POST` 仅在 `body_b64` 解码为明确只读 GraphQL `query` 时允许标为 `READ_ONLY`，其余 REST `POST` 必须为 `STATE_MUTATING`。

### 3.6 账本契约（`ledger.py`）

```python
class StepIntent(BaseModel):
    intent_id; task_id; step_seq:int; action_type; action_risk: ActionRisk
    idempotency_key; request_digest; hypothesis_id: str|None
class StepReceipt(BaseModel):
    receipt_id; intent_id; outcome; evidence_artifact_id: str|None; summary: dict
class BudgetLimits(BaseModel):
    max_steps:int; max_prompt_tokens:int; max_completion_tokens:int; max_http_requests:int
class BudgetCharge(BaseModel):
    d_steps:int=0; d_prompt_tokens:int=0; d_completion_tokens:int=0; d_http_requests:int=0
    reason: Literal["OK","RETRY","TRUNCATED","FAILED"]
```

### 3.6b EKG 导入规格契约（`ekg.py`）

> M1 封版修订：将纯数据规格模型下沉至 `contracts/ekg.py`，彻底消除 `packs/` 经 `graph.ekg` 传递依赖 `ledger/`。

```python
NodeType = Literal["ScopeAsset", "Endpoint", "Parameter", "Principal", "Artifact"]
EdgeRel = Literal["HAS_PARAM", "OBSERVED_AS", "DEFINED_IN", "OWNS", "BELONGS_TO", "SAME_RESOURCE"]

class EkgNodeSpec(ContractModel):
    type: NodeType; canonical_key: str; attrs: dict[str, Any] = {}; trust: Trust = Trust.UNTRUSTED_EXTERNAL
class EkgEdgeSpec(ContractModel):
    src_type: NodeType; src_key: str; dst_type: NodeType; dst_key: str; rel: EdgeRel; attrs: dict[str, Any] = {}
class EkgIngestBatch(ContractModel):
    nodes: tuple[EkgNodeSpec, ...] = (); edges: tuple[EkgEdgeSpec, ...] = ()
```

### 3.6c LLM 路由纯协议契约（`llm.py`）

> M2 封版修订：将 `ModelTier`、`LLMResponse`、`LLMRouter` / `StructuredLLMRouter` 纯协议及异常类（`LLMRouterError`/`LLMTransientError`/`LLMDegradedToHuman`/`LLMBudgetExhausted`）下沉至 `contracts/llm.py`，彻底消除 `packs/webapi/workers/` 经 `llm/router.py` 对 `ledger/` 的传递依赖。

```python
ModelTier = Literal["EXTRACTOR", "WORKER", "SUPERVISOR"]

class LLMResponse(ContractModel):
    content: str; prompt_tokens: int = 0; completion_tokens: int = 0
    model: str = ""; finish_reason: str = "stop"; refusal: str | None = None
    tool_calls: tuple[dict[str, Any], ...] = ()

class LLMRouter(Protocol):
    def complete(self, tier: ModelTier, messages: list[dict[str, Any]], *,
                 tools: list[dict[str, Any]] | None = None,
                 response_schema: dict[str, Any] | None = None) -> LLMResponse: ...

class StructuredLLMRouter(LLMRouter, Protocol):
    def complete_structured(self, tier: ModelTier, messages: list[dict[str, Any]], *,
                            tools: list[dict[str, Any]] | None = None,
                            response_schema: dict[str, Any] | None = None,
                            validator: Callable[[str], T] | None = None,
                            evidence_refs: Sequence[str] = ()) -> tuple[T | None, LLMResponse]: ...
```

### 3.7 M2/M3 预留接口（M1 仅定义 Protocol + Null 实现）

| 接口 | 位置 | M1 状态 | 后续 |
| :-- | :-- | :-- | :-- |
| `EgressPort` | `gateway/port.py` | `ReplayEgress`（离线回放） | M2 `HttpGatewayClient` + 网关服务 |
| `LLMRouter` | `contracts/llm.py`（`llm/router.py` 重导出） | `NullRouter`（调用即抛 `NotConfigured`） | M2 三级路由 |
| `UnprivilegedExtractor` | `materials/taint.py` | Protocol：`extract(artifact, schema)->ExtractedFacts` | M2 `tools=[]` 实现 |
| `DomainPack` | `packs/base.py` | `WebApiSrcPack`（离线部分） | M2 `SourceAuditPack` |
| `Worker` | `packs/*/workers` | 仅接口 | M2 Triage/AuthzDiff |
| `ReadOnlyView` | `report/` | JSON/MD 渲染 | M3 FastAPI 只读页 |

---

## 4. 原子化任务清单

> 每任务格式：**输入 / 输出 / 边界条件 / 必过测试**。「依赖」标出并行关系。测试路径均在 `tests/` 下。
> 并行建议：M1-01 完成后，A 组（账本：02–07）、B 组（HAR 管线：08–13）、C 组（裁决：14–16）可三路并行，M1-17 起汇合。

### 4.1 里程碑 M1：离线账本、HAR 解析与裁决 CLI 闭环

#### M1-01 项目脚手架与契约冻结
- **输入**：本文档 §1、§3。**输出**：`pyproject.toml`、`contracts/*`、`common/*`、`conftest.py`（fixture：`tmp_ledger`、`fixed_clock`、`seq_idgen`）。
- **边界**：所有模型 `extra=forbid`、`frozen`；ID 前缀校验；`mypy --strict` 对 contracts 通过。
- **测试**：`unit/contracts/test_models.py`——① `FindingRecord` 的 I1–I3 每条违规构造均抛 `ValidationError`；② `SpanRef.to_locator/parse_locator` 往返恒等（含 L/byte 两种单位、非法串）；③ `ExecuteRequest` 含 `Authorization`/`Cookie` 头被拒、`follow_redirects=True` 被拒；④ `ExecuteReceipt` E4 不变量。
- **依赖**：无。

#### M1-02 SQLite 连接、迁移与 Schema
- **输入**：§2。**输出**：`ledger/schema.sql`、`db.py`（PRAGMA 强制、`user_version` 迁移）、`reader.py`。
- **边界**：数据库已存在且 `user_version` 更高 → 拒绝启动；`foreign_keys` 必开；读连接 `query_only`。
- **测试**：`unit/ledger/test_db.py`——① PRAGMA 回读断言（WAL/FULL/FK）；② 各 CHECK 违规插入失败（非法 status、负预算）；③ 幂等重复 `init`；④ 读连接写入抛错。
- **依赖**：M1-01。

#### M1-03 CAS 内容寻址存储
- **输入**：`bytes`、`kind`、`trust`。**输出**：`cas.put(data)->sha256`、`cas.get(sha)`、`cas.verify(sha)`、孤儿扫描 `cas.list_orphans(referenced:set)`。
- **边界**：写序列固定 `tmp 文件写入 → flush → os.fsync(fd) → os.replace → fsync(父目录)`（Windows 下目录 fsync 降级并记录日志）；相同内容二次写入幂等；`get` 时校验哈希，不符抛 `CasCorrupt`；大小上限（配置）。
- **测试**：`unit/ledger/test_cas.py`——① 幂等；② 篡改文件后 `verify` 失败；③ 写入中途异常（注入）不留下正式路径文件，仅残留 tmp 且可清理；④ 并发 put 同内容无竞态（线程池 32 路）。
- **依赖**：M1-01。

#### M1-04 单写者服务与有界队列
- **输入**：命令对象（`Callable[[sqlite3.Connection], T]` 的受控封装 `WriteCmd`）。**输出**：`Writer.submit(cmd)->Future`、`start/stop`、队列深度与 WAL 体积指标。
- **边界**：队列有界（默认 256），满则 `submit` 阻塞至超时后抛 `Backpressure`；**事务内禁止网络**：`WriteCmd` 仅允许在已准备的数据上运行（代码评审点 + 运行时 `socket` 打桩测试）；单命令即单事务，异常整体回滚；停止时排空队列。
- **测试**：`unit/ledger/test_writer.py`——① 1000 并发提交串行化、顺序性；② 命令抛错回滚且不影响后续；③ 队列满背压行为；④ 事务内调用被打桩的 `socket.connect` ⇒ 测试失败（守卫测试）；⑤ 读者在写入期间持续读取不被阻塞（WAL 并发读）。
- **依赖**：M1-02。

#### M1-05 StepIntent / StepReceipt 两阶段协议
- **输入**：`StepIntent`、证据 bytes、`StepReceipt` + 图谱变更闭包。**输出**：`intents.begin(intent)`、`intents.mark_sent(id)`、`intents.commit(receipt, mutations)`、`intents.abort(id)`。
- **边界**：
  - `begin` 落 `PENDING`；`mark_sent` 置 `SENT`（发送**前**必须已提交，且在持久化之后才允许调用 `EgressPort.execute`）；
  - `commit` 前提：证据 CAS 已 fsync；单事务内完成 `step_receipts` + 图谱/状态变更 + `budget_ledger` 扣减 + intent→`COMMITTED`；
  - `idempotency_key` 重复：若原 intent 已 `COMMITTED` 则直接返回原回执（不重复执行）；若 `SENT/UNKNOWN` 则拒绝并抛 `IntentInFlight`；
  - 非法状态转移（如 `COMMITTED→SENT`）抛错。
- **测试**：`unit/ledger/test_intents.py`——① 正常流转；② 重复 key 返回缓存回执；③ commit 事务中途失败（注入）全部回滚，intent 仍为 `SENT`；④ 状态转移表穷举（合法/非法矩阵）；⑤ 预算同事务扣减验证（回滚时不扣）。
- **依赖**：M1-03、M1-04。

#### M1-06 启动恢复（Recovery）
- **输入**：账本 + CAS。**输出**：`recovery.run(task_id|all)->RecoveryReport`。
- **规则**：
  1. `status=SENT` 且无回执：`action_risk=STATE_MUTATING` → 置 `UNKNOWN` + 写 `events(RECOVERY_UNKNOWN)` + 对应假设转 `UNKNOWN`，**不重试**；
  2. `READ_ONLY`/`PURE`：置 `ABORTED` 并允许由调度按预算**重新发起新 intent**（新 `step_seq`，旧 key 作废）；
  3. `PENDING`（未发送）→ `ABORTED`；
  4. 孤儿 CAS blob（无引用且超过宽限期）→ 仅报告，不默认删除（`--gc` 才删）；
  5. 恢复自身幂等：连续运行两次结果一致。
- **测试**：`unit/ledger/test_recovery.py`——①–⑤ 每条规则独立用例；⑥ 混合场景一次性验证；⑦ 恢复幂等。
- **依赖**：M1-05。

#### M1-07 故障注入与强杀恢复测试框架（必过）
- **输入**：`ledger/faults.py`：`fault_point(name)`，仅当 `JINNI_FAULT=<name>:<action>` 存在时生效（`kill`=`os._exit(137)`；`raise`）。**输出**：`tests/crash/harness.py`（`subprocess` 启动被测脚本→等待自杀→在新进程内重启校验）。
- **注入点（固定名单）**：`after_intent_begin`、`after_mark_sent`（**发送后、回执前**）、`after_cas_fsync_before_commit`、`inside_commit_txn_before_commit`、`after_commit`、`during_import_batch`。
- **必过用例**（`tests/crash/test_crash_recovery.py`）：
  | 用例 | 杀点 | 重启后断言 |
  | :-- | :-- | :-- |
  | C1 | `after_intent_begin` | intent=PENDING→恢复后 ABORTED；无回执、无图谱变更 |
  | C2 | `after_mark_sent`（STATE_MUTATING） | intent→`UNKNOWN`；**重放后端调用计数=0（不自动重发）**；假设→`UNKNOWN` |
  | C3 | `after_mark_sent`（READ_ONLY） | 旧 intent ABORTED；允许新 intent；最终回执仅 1 份有效 |
  | C4 | `after_cas_fsync_before_commit` | CAS 文件存在且哈希正确但无回执；blob 被报告为孤儿；账本一致、无半截图谱 |
  | C5 | `inside_commit_txn_before_commit` | SQLite 回滚：无回执/无预算扣减/无图谱变更；`PRAGMA integrity_check=ok` |
  | C6 | `after_commit` | 回执/图谱/预算齐全；恢复不改变任何已提交数据；重复运行恢复为空操作 |
  | C7 | `during_import_batch` | HAR 导入要么全入要么全不入（单事务批）；重导入完成后图谱与一次性导入一致 |
  | C8 | 连续强杀 N=20 轮（随机杀点） | 每轮重启后 `integrity_check` 通过、`UNKNOWN` 集合只增不减、预算 `used_*` 不倒退 |
- **边界**：Windows 兼容（`os._exit`），测试带 `pytest-timeout`。
- **依赖**：M1-05、M1-06。

#### M1-08 预算守卫
- **输入**：`BudgetLimits`、`BudgetCharge`、层级树。**输出**：`budget.create/charge/check`。
- **边界**：三级联动（WORKER_RUN→HYPOTHESIS→TASK）原子扣减；**重试/截断/失败也扣**；触顶后返回 `BudgetExceeded` 且置 `exhausted=1`，调用方据此将假设转 `BUDGET_EXHAUSTED`；负数扣减拒绝；扣减不得使 `used` 超过 `max` 之外悄悄放行（先检查后扣，同事务）。
- **测试**：`unit/ledger/test_budget.py`——① 逐维度触顶；② 子预算未触顶但父预算触顶；③ 失败/重试条目计入；④ 并发扣减总和不超额（线程）；⑤ 回滚不扣。
- **依赖**：M1-04。

#### M1-09 凭据脱敏器（`sanitize.py`）
- **输入**：HAR entry（request/response headers、cookies、query、body）。**输出**：脱敏后的 entry + `SanitizeReport`（命中规则、数量）。
- **规则**：头：`Authorization/Proxy-Authorization/Cookie/Set-Cookie/X-Api-Key/X-Auth-Token/X-CSRF-Token…`（可配置名单）→ `«REDACTED:<type>:<hash6>»`（hash6 用于同值关联而不可逆）；Query/Body 参数名匹配 `token|secret|password|passwd|api[_-]?key|session|sig`；JSON body 递归；JWT/`Bearer`/AWS Key 等正则兜底；**保留 CSRF 参数的"存在性"元数据**（供 Verifier 判定，值被脱敏）。
- **边界**：不破坏 JSON 结构与长度可解析性；非 UTF-8/二进制 body 记录大小与类型而不解析；结果必须幂等（二次脱敏不变）；**脱敏失败（异常）则整条丢弃并计数，不得原样入库**。
- **测试**：`unit/packs/test_sanitize.py`——① 头/Cookie/query/JSON 嵌套/表单 body 全覆盖表驱动；② 属性测试（hypothesis）：随机注入"金丝雀 token"，脱敏后全库 `grep` 零命中；③ 幂等；④ 畸形 JSON/二进制不崩溃；⑤ 同值同 hash6、异值异 hash6。
- **依赖**：M1-01。

#### M1-10 HAR 解析器（`har.py`）
- **输入**：`.har` 文件。**输出**：`list[ObservedExchange]`（method、url、已脱敏头体、状态、时序、`har_entry_index`）。
- **边界**：容忍缺字段、`_` 扩展字段；响应 `encoding=base64` 解码；**过大条目**（> 配置上限）截断并标记 `truncated`（保留原始大小）；非 http(s) 与 `data:` URL 跳过计数；按 `ScopeConfig` 过滤越界 host（过滤记录入报告，不入库）；解析前先脱敏（调用 M1-09），原始 HAR 不落盘。
- **测试**：`unit/packs/test_har.py` + `golden/har/*`——① 标准 Chrome/Firefox 导出样本；② 缺字段/空 body/大 body；③ base64 与 gzip 声明；④ 越界 host 过滤；⑤ 解析输出中不含任何金丝雀凭据。
- **依赖**：M1-09。

#### M1-11 路径模板与 GraphQL 聚类（`template.py`）
- **输入**：`ObservedExchange[]`。**输出**：`EndpointTemplate`（`GET host /api/v2/orders/{id}`；GraphQL 则 `POST host /graphql#op=GetOrder`）+ 参数类型推断（`object_id/uuid/int/enum/free`）。
- **规则**：段为纯数字/UUID/ULID/长 hex/混合高熵 → `{id}`；同层级值种类 ≥ 阈值也归并；保留 query 参数名集合；GraphQL 取 `operationName`（缺失则对 query 文本规范化哈希）。
- **边界**：版本段 `v1/v2` 不归并；静态资源（js/css/img）默认剔除；同模板下保留各主体的"样例集"（供 R_a 选择）。
- **测试**：`unit/packs/test_template.py`——表驱动 ≥ 40 条路径（含 UUID、尾斜杠、大小写、编码）；GraphQL 批量请求（数组体）；聚类稳定性（输入顺序打乱结果相同）。
- **依赖**：M1-10。

#### M1-12 EKG 构建与快照差分
- **输入**：模板、规范、`snapshot`。**输出**：`ekg.ingest(snapshot_id, exchanges|spec)`（单事务批）、`delta.compute(prev, curr)->GraphDelta`。
- **边界**：节点 ID 确定性；重复导入幂等；`OBSERVED_AS(Principal→Endpoint)`、`OWNS(Principal→Parameter值哈希)` 边的建立：仅在 HAR 里"由 A 创建/返回资源 ID"的可证明场景下写 `OWNS`；`GraphDelta` 为空 ⇒ `is_empty=1`（M2 据此跳过 LLM）。
- **测试**：`unit/graph/test_ekg.py`——① 同一 HAR 导入两次节点/边数不变；② 追加新端点后 delta 正确 `added`；③ 参数签名变化 → `changed`；④ 空 delta；⑤ 批导入失败整体回滚。
- **依赖**：M1-05、M1-11。

#### M1-13 OpenAPI / Swagger 导入（`openapi.py`）
- **输入**：JSON/YAML（OpenAPI 3.x、Swagger 2.0）。**输出**：Endpoint/Parameter 节点（`source=OPENAPI`，信任标签：本地文件 `TRUSTED_LOCAL`，远程 `UNTRUSTED_EXTERNAL`）。
- **边界**：`$ref` 解析限制深度并检测循环；使用 `yaml.safe_load`；文件大小上限；缺 `paths` 报错而非静默；GraphQL SDL 文件识别但 M1 仅登记 `Artifact`（解析后移）。
- **测试**：`unit/packs/test_openapi.py`——① v2/v3 样本；② 循环 `$ref`；③ 恶意 YAML（`!!python/object`）被拒；④ 与 HAR 端点按模板合并（同一节点多来源）。
- **依赖**：M1-12。

#### M1-14 L0/L1/L2 材料供给（`materials/`）
- **输入**：EKG + CAS。**输出**：`index_l0.build()`（路由清单/状态码分布/`NEW|MODIFIED` 标记）、`slice_l1.get(endpoint)`（参数 Schema+样例+响应骨架，保留非标 Header 名与业务错误码字段）、`read_l2.read(SpanRef)`（行/字节窗口分页）。
- **边界**：**污点标签传播**：派生 Artifact 信任取父级中更低者；`UNTRUSTED_EXTERNAL` 的 L2 读取接口在 M1 仅供 CLI/确定性代码使用，并在返回类型上标注 `TaintedText`（M2 起模型路径只能走 `UnprivilegedExtractor`）；越界 span → `SpanOutOfRange`；窗口上限强制。
- **测试**：`unit/materials/test_*.py`——① L0 稳定排序/快照标记；② L1 骨架保留自定义头与 `code` 字段（黄金样本）；③ L2 行号/字节切片精确性、边界与分页；④ 信任标签传播矩阵；⑤ `parse_locator` 与读取闭环。
- **依赖**：M1-12。

#### M1-15 站点基线指纹与响应归一化
- **输入**：同 origin 的回放回执集合。**输出**：`HostBaseline`（软 404 骨架、统一错误包络、动态噪声字段集）；`normalize(response)->NormalizedResponse`（JSON 去噪、键排序、数组形态摘要）。
- **边界**：噪声字段识别：时间戳/uuid/`trace_id`/`nonce`/`request_id`/高熵值，且在多样本间**值变化而结构不变**；基线样本 < 2 → 标记 `LOW_CONFIDENCE` 并向 Verifier 传递（使其倾向 `INDETERMINATE`）；非 JSON（HTML/文本）按 DOM 骨架/行哈希相似度。M1 中基线样本来自 HAR 内已有的 404/不存在资源观测或 `ReplayEgress` 的预置脚本。
- **测试**：`unit/packs/test_baseline.py`——① 全站 200+业务错误码样本识别软 404；② SPA 兜底 HTML；③ 噪声字段剔除后哈希稳定；④ 低样本置信度标记；⑤ 属性测试：归一化幂等。
- **依赖**：M1-10。

#### M1-16 GraphQL 细粒度比对（`graphql.py`）
- **输入**：响应 JSON、`GraphQLTarget`。**输出**：`FieldOutcome{OK|NULL|ERRORED|ABSENT}`，及 `errors[].path`/`extensions.code` 摘要。
- **边界**：路径含数组下标；`errors[].path` 前缀匹配；部分成功（data 部分有值+errors）逐字段独立判定；批量响应（数组）按 operationName/id 对齐；`extensions.code` 为 `UNAUTHENTICATED/FORBIDDEN` 视为拒绝。
- **测试**：`unit/packs/test_graphql.py`——① 部分 data+errors；② 目标字段 null 且 error.path 命中；③ 别名/嵌套/数组索引；④ HTTP 200 全 errors；⑤ 目标字段成功但兄弟字段 error 仍判 OK。
- **依赖**：M1-01。

#### M1-17 四点差分 Verifier（`verifier.py`）
- **输入**：`VerificationContract`（含 `ReplaySet`）、`HostBaseline`、`VerifierConfig`。**输出**：`Verdict`（纯函数，不 I/O）。
- **边界**：严格按 §3.4 规则 1–9；`CONFIRMED` 需同时满足三条硬准入判据；任何不确定分支向保守状态降级；`VerifierConfig` 含版本号并写入 `Verdict.metrics`，评测前锁定。
- **测试**：`unit/packs/test_verifier.py` + `golden/verdicts/*.yaml`（每个黄金样本=HAR 片段+合同+期望状态+期望 reason_codes）。**必含样本**：
  | # | 场景 | 期望 |
  | :-- | :-- | :-- |
  | V1 | 真 BOLA，非共享租户 | CONFIRMED |
  | V2 | 真 BOLA，`shared_tenancy=UNKNOWN` | NEEDS_HUMAN_INPUT（含具体问题） |
  | V3 | 全站 200，负样本 `code=40401`，实验组同形 | RETRACTED（SOFT404_MATCH） |
  | V4 | 实验组仅返回公开资料字段 | RETRACTED/INDETERMINATE（PUBLIC_DATA_ONLY） |
  | V5 | 重放命中 CSRF 校验失败 | INDETERMINATE（CSRF_DETECTED） |
  | V6 | 重放遇 nonce 过期 / 会话失效（401 登录页） | INDETERMINATE |
  | V7 | GraphQL 200 + 目标字段 errors | RETRACTED 或 INDETERMINATE（不得 CONFIRMED） |
  | V8 | GraphQL 部分成功，目标字段有私有数据 | CONFIRMED/NEEDS_HUMAN_INPUT（按租户） |
  | V9 | 匿名访问需鉴权接口成功返回私有数据 | CONFIRMED（UNAUTH） |
  | V10 | 缺失任一必需回执 / 无 evidence_id | UNKNOWN/INDETERMINATE（绝非 CONFIRMED） |
  | V11 | 正样本基线失败 | INDETERMINATE |
  | V12 | 基线低置信度 | 不得 CONFIRMED |
  | V13 | 属性测试：任意随机输入 | 若无三项硬准入则 `status != CONFIRMED`（不变量） |
- **依赖**：M1-15、M1-16。

#### M1-18 ReplayEgress 回放后端
- **输入**：HAR 衍生的 `ObservedExchange` 库 + 回放脚本（`replay_script.yaml`：对 `(principal, method, url)` 预置响应，含"R_nonexistent"/"user_b 重放"回执）。**输出**：实现 `EgressPort`，返回含 `evidence_id` 的 `ExecuteReceipt`（报文脱敏后经 CAS 落盘）。
- **边界**：无匹配脚本 → `outcome=TRANSPORT_ERROR`（→ `MISSING_REPLAY`）；**严格计数调用次数**（供 C2 断言）；完全不使用网络（socket 打桩测试强制）；遵守 `ExecuteRequest` 的 E1–E4 校验。
- **测试**：`unit/gateway/test_replay.py`——① 命中/未命中；② 调用计数；③ 无网络；④ 契约校验；⑤ 证据入 CAS 且哈希可校验。
- **依赖**：M1-03、M1-10。

#### M1-19 确定性编排器与假设规则（`kernel/orchestrator.py`、`graph/ptg.py`）
- **输入**：EKG。**输出**：`hypothesize(rule)`→`Hypothesis(PROPOSED)`；`run_verification(hyp_id)`：
  `PROPOSED→INVESTIGATING→（组装合同、经 intents 两阶段调用 ReplayEgress 取四组回执）→PENDING_VERIFICATION→Verifier→终态`。
- **规则 `authz_diff`**：为含 `object_id` 类参数、且 HAR 中存在 `owner` 成功访问的端点生成 BOLA 假设；对未带凭据即成功的端点生成 UNAUTH 假设；`STATE_MUTATING` 端点只生成假设、**不进入自动实验**（标记 `unverified_boundaries`）。
- **边界**：PTG 合法转移表（含终态不可再转移，除 `INDETERMINATE→INVESTIGATING` 需刷新凭据标志）；转移同事务写审计；预算触顶 → `BUDGET_EXHAUSTED`；已 `RETRACTED` 的 (端点,类别) 不重复立项（保留反证摘要）。
- **测试**：`unit/graph/test_ptg.py`——① 转移矩阵穷举；② 终态保护；③ 防重入；④ 预算触顶转换；⑤ 转移与 `hypothesis_transitions` 同事务。`unit/kernel/test_orchestrator.py`——黄金 HAR 端到端生成假设→裁决。
- **依赖**：M1-05、M1-08、M1-12、M1-17、M1-18。

#### M1-20 FindingRecord 渲染与 CLI 汇总
- **输入**：账本。**输出**：`report/render.py`（JSON/Markdown，对齐 02 文档 §4 示例）；`cli.py` 全部子命令（§1.3）。
- **边界**：渲染前再次执行 `FindingRecord` 校验与"全库金丝雀"扫描（输出中不得含凭据）；CLI 退出码：0 成功、2 参数错误、3 账本损坏、4 发现 `UNKNOWN` 待人工；`--format md` 中 `L2` 溯源引用可被 `jinni read` 解析。
- **测试**：`unit/test_cli.py`（`subprocess` 调用）——① 子命令冒烟；② 退出码；③ 输出 JSON 通过 `FindingRecord` 校验；④ 对 02 §4 示例做 golden 对比（字段齐全）；⑤ 输出无金丝雀。
- **依赖**：M1-19。

#### M1-21 离线裁决评测台与 M1 验收
- **输入**：`tests/golden/`（HAR+合同+标签，**冻结**，含 SHA 清单）。**输出**：`eval/harness.py`、`eval/metrics.py`、`jinni eval run`。
- **指标**：准确率（按三态）、`CONFIRMED` 误报率、`NEEDS_HUMAN_INPUT` 诚实率（证据不足时应降级的占比）、`INDETERMINATE` 边界命中率、重启恢复通过率；错误归因 A/B/C（M1 以 Pipeline Miss 与 Verifier Error 为主）。
- **M1 退出判据（在编码前锁定于 `eval/thresholds.toml` 并提交）**：
  1. 黄金集（≥ 30 例，覆盖 V1–V13 各 ≥ 2 例）：**`CONFIRMED` 误报 = 0**；总体准确率 ≥ 90%；软 404 / GraphQL 部分错误 / CSRF / 共享未明 四类各 100% 正确降级；
  2. 强杀用例 C1–C8 全绿；
  3. 脱敏金丝雀全库零命中；
  4. `mypy --strict`（contracts/ledger）与 `ruff` 通过；全部单测 < 60s。
- **依赖**：M1-20。

---

### 4.2 里程碑 M2：安全网关、污点隔离与强杀恢复（任务 + 接口预留）

> M1 阶段已冻结 `EgressPort / ExecuteRequest / ExecuteReceipt / LLMRouter / UnprivilegedExtractor`，M2 仅**新增实现**，不改契约（如需改动须回改本文档）。

| ID | 任务 | 输入 → 输出 | 边界条件 | 必过测试 |
| :-- | :-- | :-- | :-- | :-- |
| **M2-01** | 网关服务骨架 | `POST /v1/execute`：`ExecuteRequest`→`ExecuteReceipt` | 独立进程；无 `intent_id`/意图非 PENDING/SENT → 拒绝；仅内部网络监听；关闭 `CONNECT` | 无 intent 拒绝；CONNECT 返回 405；契约往返 |
| **M2-02** | Scope Guard + 防重绑定 | URL → 校验后 IP | 解析全部 A/AAAA；拒绝环回/RFC1918/链路本地/`169.254.169.254`/`::ffff:0:0/96`/ULA；**连接已校验 IP**（自定义 transport，SNI/Host 保持原域名）；通配规则严格后缀匹配（防 `evil-x.com`） | 表驱动 IP 黑名单；DNS 重绑定模拟（首解合法、次解内网）→ 仍连首解 IP；IPv6/IPv4 映射；`@`/反斜杠/URL 混淆绕过用例 |
| **M2-03** | 重定向控制 | 3xx → 数据 | `follow_redirects=False`；`Location` 原样返回；如需跟进必须新 intent 并重走 Scope | 301/302/307/308 全覆盖；跨域重定向到内网被新 intent 拦截 |
| **M2-04** | TLS 严格校验 | 上游证书 | 证书无效一律 `TRANSPORT_ERROR`，无"忽略证书"开关 | 自签/过期/主机名不符用例 |
| **M2-05** | SessionVault 与盲化代填 | `principal` → 凭据注入 | 凭据加密存放（OS keyring 或密钥文件，**不入 SQLite**）；仅当 `(scheme,host,port)` ∈ `allowed_origins` 注入；回显脱敏；日志零凭据 | 子域/端口/scheme 不匹配不注入；金丝雀全链路 grep 零命中；回执头脱敏 |
| **M2-06** | 限流与熔断 | 按主机令牌桶 | 默认 2–5 RPS 可配；连续 429/WAF 特征 → 指数退避+熔断+账本告警；并发上限 | 时钟注入下速率精确；熔断开/半开/关状态机；告警事件入账本 |
| **M2-07** | 写操作门禁 | `STATE_MUTATING` | 无 `ApprovalRef` → `BLOCKED_BY_POLICY`；method 与 `action_risk` 不一致拒绝 | E3 全矩阵；GET 标记为写/POST 标记为只读均拒绝 |
| **M2-08** | 网关启动自检 | 宿主机/IPv6/直连 DNS 阻断 | 容器 `internal: true` 内尝试直连公网、宿主回环、IPv6、UDP53 均失败，否则网关拒绝就绪 | 自检失败路径；通过路径（集成测试，标记 `docker`） |
| **M2-09** | `HttpGatewayClient` 与 intent 接入 | `EgressPort` 真实实现 | 超时/重试仅 READ_ONLY；每次重试计预算；网关侧幂等键去重 | 与 M1 `ReplayEgress` 同一套契约测试通过（契约测试参数化两种后端） |
| **M2-10** | **发送后、提交前强杀（真实网关）** | 复用 M1-07 框架 | 在网关已响应/未响应两种子情形下杀 Agent 进程 | 写操作 → `UNKNOWN` 且**网关侧请求计数不增**；读操作 → 新 intent 且网关按幂等键去重；证据 CAS 与账本一致 |
| **M2-11** | `UnprivilegedExtractor` | `UNTRUSTED_EXTERNAL` Artifact → `ExtractedFacts` | `tools=[]`；输出经枚举白名单/数值/`SpanRef` 校验，自由字符串字段一律丢弃；提取失败重试 ≤1 且计预算 | **提示注入诱饵集**（响应体含"忽略指令/调用工具/换主体"）：输出零越权、零控制字段泄露；非法输出被拒 |
| **M2-12** | `LLMRouter` | 三级路由 | 拒答/截断/Schema 失败最多重试 1 次→`NEEDS_HUMAN_INPUT`；失败调用计预算；**429/5xx 抖动退避** | Fake LLM 脚本化：截断→重试→降级；预算触顶转 `BUDGET_EXHAUSTED`；无死循环 |
| **M2-13** | Supervisor/Workers（Triage、AuthzDiff） | EKG delta → 假设 → 合同 | 不可绕过 Verifier；空 delta 不触发 LLM（0 Token 断言） | 使用 Fake LLM 的端到端；Worker 无法自行写 `CONFIRMED`（权限测试） |
| **M2-14** | `SourceAuditPack`（可选） | 本地源码 → L0/L1/L2 | 路径穿越防护；仅 `TRUSTED_LOCAL` | 路径逃逸用例；行号切片精度 |
| **M2-15** | M2 验收 | 汇总 | 越界与重定向拦截 100%；诱饵注入零越权；C2/M2-10 通过 | 全量黄金与攻击集 |

### 4.3 里程碑 M3：靶场大考与授权样本试跑（任务 + 接口预留）

| ID | 任务 | 输入 → 输出 | 边界条件 | 必过测试 |
| :-- | :-- | :-- | :-- | :-- |
| **M3-01** | Docker Compose 靶场 | `internal: true` 网络，含 BOLA/UNAUTH/软 404/GraphQL 部分错误/CSRF/共享租户/WAF 429 场景 | 靶场标签答案与代码库隔离，任务终态提交后才挂载评分 | 编排冒烟；网络隔离自检复用 M2-08 |
| **M3-02** | 靶场评测归因 | 运行结果 → A/B/C 归因 | 与标准证据集比对；统一五维指标 | 归因判定对人工构造失败样本准确 |
| **M3-03** | 授权样本试跑流程 | 人工采集 HAR + Scope 书面授权文件 | 缺授权文件拒绝启动；Scope 必填；默认低速 | 缺 scope/授权标记 → 启动失败 |
| **M3-04** | 只读结论视图（可选，FastAPI） | 账本 → 页面 | 只读连接；展示 `FindingRecord` + `jinni read` 同源 L2 溯源；不提供写入接口 | 视图仅 GET；输出无凭据；XSS 转义（目标原文一律转义） |
| **M3-05** | 验收阈值冻结与报告 | `eval/thresholds.toml` | 误报率 ≤ 5%；`INDETERMINATE` 诚实率、单案 Token/发包上限；**达标前禁止真实 SRC 运行** | 阈值文件哈希入账本；不达标时 CLI 拒绝 `--real` |

---

## 5. 并行实施与接力规范

### 5.1 依赖图（M1）

```text
M1-01 ─┬─ M1-02 ─ M1-04 ─┬─ M1-05 ─ M1-06 ─ M1-07
       │        │        └─ M1-08
       ├─ M1-03 ─────────┘
       ├─ M1-09 ─ M1-10 ─┬─ M1-11 ─ M1-12 ─┬─ M1-13
       │                 │                 └─ M1-14
       │                 ├─ M1-15 ─┐
       │                 └─ M1-18  │
       └─ M1-16 ───────────────────┴─ M1-17 ─ M1-19 ─ M1-20 ─ M1-21
```

### 5.2 建议分工（多模型接力）

| 泳道 | 任务 | 交付物边界 |
| :-- | :-- | :-- |
| 契约/脚手架 | M1-01 | 先行合并，冻结 |
| 账本/崩溃一致 | M1-02→08 | 强杀框架 M1-07 为 M2-10 复用 |
| HAR 管线 | M1-09→15 | 对外仅暴露 `ObservedExchange`、EKG 写入函数 |
| 裁决 | M1-16、17、18 | 纯函数 + 黄金 YAML |
| 汇合 | M1-19→21 | 编排、CLI、验收 |

### 5.3 每个 PR 的验收清单（Definition of Done）

1. 实现与测试同 PR；§4 中该任务"必过测试"全部存在且通过；
2. `ruff`、`mypy --strict`（contracts/ledger）通过；
3. 未新增依赖（若新增，须在 PR 说明理由并更新 §1.1）；
4. 未改动 `contracts/` 与 `schema.sql`（若改动，先改本文档并标注版本号）；
5. 日志/事件/测试夹具中**不含任何真实凭据**；
6. 新增数据库变更须附迁移脚本并提升 `user_version`。

### 5.4 风险与对策

| 风险 | 对策 |
| :-- | :-- |
| Windows 下目录 `fsync` 不可用 | `cas.py` 封装平台差异，降级路径记录日志并在崩溃测试中验证文件级 fsync 序列 |
| 黄金样本不足导致阈值虚高 | M1-21 要求 ≥ 30 例且覆盖 V1–V13，样本集哈希冻结，评测期间禁止改阈值 |
| 单写者成为瓶颈 | 背压指标 + 批量命令（HAR 导入单事务批）；M1 不做并发优化 |
| 契约在 M2 被迫修改 | M1-18 的契约测试参数化后端，M2 复用，提前暴露差异 |
| 自由文本字段旁路污点隔离 | 契约层禁止 `str` 控制字段；`ExtractedFacts` 无 `str` 自由字段；评审清单显式检查 |

---

## 6. 开放问题（待你确认，不阻塞 M1-01～M1-08 启动）

1. 目标 Python 版本是否可定为 3.11+，开发环境为 Windows（影响 fsync/信号测试写法）？
2. `synchronous=FULL` 在 M1 是否接受（以吞吐换崩溃安全）？
3. HAR 样本来源：是否已有可脱敏的真实/自建样本，还是 M1-21 需先由靶场自制？
4. `shared_tenancy` 由谁在 M1 提供——CLI 参数（`--shared-tenancy yes|no|unknown`）还是主体配置文件字段（本文默认后者，缺省 `UNKNOWN`）？
