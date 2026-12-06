-- jinni ledger schema（唯一 DDL 来源，对应计划文档 §2.2）。
-- PRAGMA（含 user_version）由 db.py 负责，本文件仅含 DDL。

-- ========== 任务账本 ==========
CREATE TABLE tasks (
  task_id        TEXT PRIMARY KEY,
  name           TEXT NOT NULL,
  state          TEXT NOT NULL CHECK (state IN
                 ('CREATED','RUNNING','PAUSED','COMPLETED','FAILED')),
  scope_json     TEXT NOT NULL,
  config_json    TEXT NOT NULL DEFAULT '{}',
  created_at     INTEGER NOT NULL,
  updated_at     INTEGER NOT NULL
);

CREATE TABLE events (
  event_id   INTEGER PRIMARY KEY AUTOINCREMENT,
  task_id    TEXT NOT NULL REFERENCES tasks(task_id),
  ts         INTEGER NOT NULL,
  kind       TEXT NOT NULL,
  ref_id     TEXT,
  payload    TEXT NOT NULL
);
CREATE INDEX ix_events_task ON events(task_id, event_id);

-- ========== CAS 索引 / Artifact ==========
CREATE TABLE artifacts (
  artifact_id   TEXT PRIMARY KEY,
  task_id       TEXT NOT NULL REFERENCES tasks(task_id),
  kind          TEXT NOT NULL CHECK (kind IN
                ('HAR','OPENAPI','HTTP_RAW','SOURCE','RECON_JSON','L0_INDEX','L1_SLICE')),
  trust         TEXT NOT NULL CHECK (trust IN ('TRUSTED_LOCAL','UNTRUSTED_EXTERNAL')),
  sha256        TEXT NOT NULL,
  size_bytes    INTEGER NOT NULL,
  media_type    TEXT NOT NULL,
  parent_id     TEXT REFERENCES artifacts(artifact_id),
  sanitized     INTEGER NOT NULL CHECK (sanitized IN (0,1)),
  created_at    INTEGER NOT NULL,
  expires_at    INTEGER
);
CREATE INDEX ix_art_task ON artifacts(task_id, kind);
CREATE UNIQUE INDEX ux_art_task_sha ON artifacts(task_id, sha256, kind);

-- ========== 两阶段意图 / 回执 ==========
CREATE TABLE step_intents (
  intent_id      TEXT PRIMARY KEY,
  task_id        TEXT NOT NULL REFERENCES tasks(task_id),
  step_seq       INTEGER NOT NULL,
  action_type    TEXT NOT NULL CHECK (action_type IN
                 ('HTTP_EXECUTE','LLM_CALL','IMPORT','VERIFY')),
  action_risk    TEXT NOT NULL CHECK (action_risk IN
                 ('PURE','READ_ONLY','STATE_MUTATING')),
  idempotency_key TEXT NOT NULL,
  request_digest TEXT NOT NULL,
  status         TEXT NOT NULL CHECK (status IN
                 ('PENDING','SENT','COMMITTED','UNKNOWN','ABORTED')),
  hypothesis_id  TEXT,
  created_at     INTEGER NOT NULL,
  sent_at        INTEGER,
  UNIQUE (task_id, step_seq),
  UNIQUE (task_id, idempotency_key)
);
CREATE INDEX ix_intent_status ON step_intents(task_id, status);

CREATE TABLE step_receipts (
  receipt_id     TEXT PRIMARY KEY,
  intent_id      TEXT NOT NULL UNIQUE REFERENCES step_intents(intent_id),
  task_id        TEXT NOT NULL REFERENCES tasks(task_id),
  outcome        TEXT NOT NULL CHECK (outcome IN
                 ('OK','TRANSPORT_ERROR','UPSTREAM_ERROR','BLOCKED_BY_POLICY')),
  evidence_artifact_id TEXT REFERENCES artifacts(artifact_id),
  summary_json   TEXT NOT NULL,
  committed_at   INTEGER NOT NULL
);

-- ========== 精简 EKG：客观证据图 ==========
CREATE TABLE snapshots (
  snapshot_id   TEXT PRIMARY KEY,
  task_id       TEXT NOT NULL REFERENCES tasks(task_id),
  seq           INTEGER NOT NULL,
  source_kind   TEXT NOT NULL,
  source_artifact_id TEXT REFERENCES artifacts(artifact_id),
  created_at    INTEGER NOT NULL,
  UNIQUE (task_id, seq)
);

CREATE TABLE ekg_nodes (
  node_id     TEXT PRIMARY KEY,
  task_id     TEXT NOT NULL REFERENCES tasks(task_id),
  type        TEXT NOT NULL CHECK (type IN
              ('ScopeAsset','Endpoint','Parameter','Principal','Artifact')),
  canonical_key TEXT NOT NULL,
  attrs_json  TEXT NOT NULL DEFAULT '{}',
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

CREATE TABLE graph_deltas (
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
  node_id     TEXT PRIMARY KEY,
  task_id     TEXT NOT NULL REFERENCES tasks(task_id),
  type        TEXT NOT NULL CHECK (type IN ('Observation','Hypothesis','Resolution')),
  status      TEXT,
  vuln_class  TEXT,
  target_endpoint_node TEXT REFERENCES ekg_nodes(node_id),
  title       TEXT NOT NULL,
  detail_json TEXT NOT NULL DEFAULT '{}',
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
  dst        TEXT NOT NULL,
  dst_kind   TEXT NOT NULL CHECK (dst_kind IN ('PTG','EKG','ARTIFACT','RECEIPT')),
  rel        TEXT NOT NULL CHECK (rel IN
             ('RAISES','SUPPORTED_BY','REFUTED_BY','RESOLVED_AS','ABOUT')),
  span_ref   TEXT,
  created_at INTEGER NOT NULL
);

CREATE TABLE hypothesis_transitions (
  tr_id       INTEGER PRIMARY KEY AUTOINCREMENT,
  hypothesis_id TEXT NOT NULL REFERENCES ptg_nodes(node_id),
  from_status TEXT NOT NULL,
  to_status   TEXT NOT NULL,
  reason_code TEXT NOT NULL,
  ts          INTEGER NOT NULL
);

CREATE TABLE findings (
  finding_id    TEXT PRIMARY KEY,
  task_id       TEXT NOT NULL REFERENCES tasks(task_id),
  hypothesis_id TEXT NOT NULL UNIQUE REFERENCES ptg_nodes(node_id),
  status        TEXT NOT NULL,
  record_json   TEXT NOT NULL,
  created_at    INTEGER NOT NULL
);

-- ========== 站点基线 ==========
CREATE TABLE host_baselines (
  task_id     TEXT NOT NULL REFERENCES tasks(task_id),
  origin      TEXT NOT NULL,
  baseline_json TEXT NOT NULL,
  evidence_artifact_ids TEXT NOT NULL,
  created_at  INTEGER NOT NULL,
  PRIMARY KEY (task_id, origin)
);

-- ========== 预算 ==========
CREATE TABLE budgets (
  budget_id   TEXT PRIMARY KEY,
  task_id     TEXT NOT NULL REFERENCES tasks(task_id),
  level       TEXT NOT NULL CHECK (level IN ('TASK','HYPOTHESIS','WORKER_RUN')),
  owner_id    TEXT NOT NULL,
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

CREATE TABLE budget_ledger (
  entry_id   INTEGER PRIMARY KEY AUTOINCREMENT,
  budget_id  TEXT NOT NULL REFERENCES budgets(budget_id),
  intent_id  TEXT REFERENCES step_intents(intent_id),
  d_steps INTEGER NOT NULL DEFAULT 0,
  d_prompt_tokens INTEGER NOT NULL DEFAULT 0,
  d_completion_tokens INTEGER NOT NULL DEFAULT 0,
  d_http_requests INTEGER NOT NULL DEFAULT 0,
  reason     TEXT NOT NULL,
  ts         INTEGER NOT NULL
);
