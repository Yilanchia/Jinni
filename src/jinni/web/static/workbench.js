"use strict";
const $ = (id) => document.getElementById(id);
const SHORT_STATUS = {
  CONFIRMED: "已确认", NEEDS_HUMAN_INPUT: "待补充", INDETERMINATE: "待核实",
  RETRACTED: "已撤回", BUDGET_EXHAUSTED: "预算用尽", UNKNOWN: "结果不明",
};
const STATES = Object.keys(SHORT_STATUS);
let selectedStatus = "";
let searchQuery = "";
let selectedFindingKey = "";
let activeView = "chat";
let records = [];
let previousFocus = null;
let sliceRequest = 0;
let runtimeStatus = { mode: "isolated", llm_ready: false, vault_enabled: false, vault_principals: [] };
let chatTurns = [];
let jobsPollTimer = null;
let taskNames = new Map();
let historyRequest = 0;
let activeSessionId = null;
let sessions = [];
let sessionVersion = 0;
let editingSessions = false;
let historyLoading = false;
const drafts = new Map();
const pendingTurns = new Map();
const timelines = new Map();
const taskProgress = new Map();

function el(tag, text, cls) {
  const node = document.createElement(tag);
  if (text !== undefined && text !== null) node.textContent = String(text);
  if (cls) node.className = cls;
  return node;
}

const reducedMotion = matchMedia("(prefers-reduced-motion: reduce)");
let toastTimer;
function notice(message, error = false) {
  const node = $("report-dialog").open ? $("report-toast") : $("notice");
  $("notice").classList.remove("visible");
  $("report-toast").classList.remove("visible");
  clearTimeout(toastTimer);
  node.className = error ? "error" : "";
  node.textContent = message;
  requestAnimationFrame(() => node.classList.add("visible"));
  toastTimer = setTimeout(() => node.classList.remove("visible"), error ? 6500 : 3500);
}

async function api(path, method = "GET", body) {
  const headers =
    method === "GET"
      ? {}
      : { "X-Jinni-Action": "local-workbench", "Content-Type": "application/json" };
  let response;
  try {
    response = await fetch(path, { method, body, headers });
    if (response.ok) return await response.json();
  } catch {
    throw new Error("无法读取本地服务响应。请检查服务是否运行，刷新确认结果后再试。");
  }
  const tips = {
    400: "请检查填写内容、文件格式和授权范围后再试。",
    403: "操作未获许可。请从本地工作台打开并核对权限。",
    404: "记录已不可用。请刷新列表并重新选择。",
    409: "当前状态不允许此操作。请刷新并检查任务就绪状态。",
    422: "请检查必填项及输入格式。",
  };
  const error = new Error(tips[response.status] || "服务暂时无法完成操作。请先刷新核对进度，若仍失败请检查本地服务日志。");
  error.status = response.status;
  throw error;
}

function metric(label, value) {
  const node = el("div", null, "metric");
  node.append(el("small", label), el("strong", value));
  return node;
}

const LABELS = {
  CONFIRMED: "已实证确认（可复现越权/漏洞）",
  INDETERMINATE: "疑点待人工核实（未满足自动实证条件）",
  NEEDS_HUMAN_INPUT: "需要你配合处理（如补充登录态/人工裁决）",
  FALSIFIED: "已证伪/排除误报", RETRACTED: "已证伪/排除误报",
  BUDGET_EXHAUSTED: "预算达到上限后安全停止", UNKNOWN: "结果不明，需人工核查",
  CREATED: "已创建", QUEUED: "排队中", RUNNING: "进行中", COMPLETED: "已完成",
  DEGRADED: "已降级", BLOCKED: "已阻塞",
  FAILED: "执行失败", CANCELLED: "已取消", PAUSED: "已暂停",
  BOLA: "对象访问越权", BFLA: "功能权限越界", UNAUTH: "未登录访问",
  TASK: "任务预算", HYPOTHESIS: "单条疑点预算", WORKER_RUN: "单次执行预算",
  POSITIVE_BASELINE: "正常访问对照", NEGATIVE_BASELINE: "无权限对照",
  CROSS_PRINCIPAL_REPLAY: "跨账号回放", ANON_REPLAY: "匿名回放", HOST_BASELINE: "站点对照",
  mission_source_audit: "源码审计", mission_webapi_src: "网站与接口审计",
  mission_greybox_autonomous: "联合审计", webapi_trial: "托管试跑", webapi_autonomous: "接口分析",
  MISSION_TRIAGE_SUMMARY: "初步检查汇总", AUTONOMOUS_AGENT_SUMMARY: "自主分析汇总",
  AGENT_STEP: "分析记录", COVERAGE_NOTE: "检查范围更新", HUMAN_RESOLUTION: "人工裁决",
  TRIAL_JOB_SUMMARY: "托管试跑汇总", JOB_QUEUED: "作业排队", JOB_STARTED: "作业开始", JOB_SUBMITTED: "作业已提交", JOB_COMPLETED: "作业完成",
  JOB_DEGRADED: "作业降级", JOB_BLOCKED: "作业阻塞", JOB_HINT: "实时提示",
  JOB_CANCELLED: "作业已取消", JOB_FAILED: "作业失败", CHAT_TURN: "对话记录",
  TASK_CREATED: "新建任务", FINDING_CREATED: "新增结论", ASSET_IMPORTED: "导入资产",
  observed: "已记录观察结果", lead: "发现线索", verified: "已验证", none: "暂无发现",
  skip: "已跳过", blocked: "检查受阻", error: "检查出错",
};
const REASONS = {
  FOUR_POINT_PASS: "四项验证均已通过。请核对证据并整理报告。",
  SOFT404_MATCH: "响应与站点的默认错误页相似。请核对返回内容。",
  PUBLIC_DATA_ONLY: "目前只看到公开数据。请确认数据的公开范围。",
  CSRF_DETECTED: "请求受到防伪校验保护。请核对会话有效性。",
  CSRF_OR_STATE_BLOCKED: "缺少一次性校验令牌或状态字段。请核对登录流程和授权记录。",
  NONCE_EXPIRED: "一次性校验值已过期。请检查记录时间。",
  SESSION_EXPIRED: "测试账号会话过期。请在本地凭据管理中更新登录态。",
  SHARED_TENANT_UNKNOWN: "账号之间的共享关系不明。请向管理员确认权限边界。",
  GRAPHQL_PARTIAL_ERROR: "接口只返回了部分结果。请核对出错的字段。",
  POSITIVE_BASELINE_FAILED: "正常访问对照未通过。请核对账号权限与服务状态。",
  NO_EVIDENCE_ID: "缺少证据编号。请核查原始记录是否完整。",
  MISSING_REPLAY: "缺动态实证回放。请核对已有证据，暂缓确认。",
  BUDGET_HIT: "预算已用完。请查看任务用量并评估剩余工作。",
  WRITE_INTENT_UNKNOWN: "可能涉及写入或删除，按安全红线等待人工审批。请先核对影响范围。",
};

function label(key, fallback = "待核对") {
  return Object.hasOwn(LABELS, key) ? LABELS[key] : fallback;
}

function reason(code) {
  return Object.hasOwn(REASONS, code) ? REASONS[code] : "原因尚未归类。请查看技术详情并人工核对。";
}

function readable(text) {
  return String(text ?? "").replace(/\b[A-Z][A-Z_]+\b/g, (word) =>
    Object.hasOwn(REASONS, word) ? reason(word) : label(word, word === "STATE_MUTATING" ? "会修改数据" : word)
  );
}

function shortId(id) {
  return id?.length > 14 ? `${id.slice(0, 4)}…${id.slice(-6)}` : id;
}

function technical(data) {
  const details = el("details", null, "technical");
  details.append(el("summary", "查看底层技术详情 / 原始 JSON"), el("pre", JSON.stringify(data, null, 2)));
  return details;
}

function riskTag(record) {
  const levels = { CRITICAL: "严重风险", HIGH: "高风险", MEDIUM: "中风险", LOW: "低风险", INFO: "提示" };
  const level = String(record.severity || record.risk_level || "").toUpperCase();
  return Object.hasOwn(levels, level) ? el("span", levels[level], "risk " + level) : el("span", "风险未评级", "risk");
}

function findingProgress(parent, record) {
  const steps = ["记录疑点", "收集证据", "得出结论"];
  const resolved = ["CONFIRMED", "FALSIFIED", "RETRACTED"].includes(record.status);
  const count = resolved ? 3 : record.evidence_chain?.length ? 2 : 1;
  budgetBar(parent, "核查阶段 · " + steps[count - 1], count, steps.length, false);
}

function badge(status) {
  return el("span", label(status), "badge " + status);
}

function empty(target, message) {
  target.replaceChildren(el("div", message, "empty"));
}

function budgetBar(parent, label, used, max, checkBudget = true) {
  const ratio = max > 0 ? used / max : 0;
  const cls = !checkBudget ? "" : used >= max ? "danger" : ratio >= 0.75 ? "warning" : "";
  const line = el("div", null, cls);
  const title = el("div", null, "budget-line");
  title.append(el("span", label), el("span", `${used} / ${max}`));
  const bar = el("progress");
  bar.max = Math.max(max, 1);
  bar.value = max === 0 ? 1 : used;
  bar.setAttribute("aria-label", `${label}: ${used} / ${max}`);
  line.append(title, bar);
  parent.append(line);
}

// Shared-layout navigation pill. Keep one surface per strip, including when tabs wrap.
function movePill(strip) {
  const active = strip.querySelector("button.active");
  if (!active?.offsetWidth) return;
  let pill = strip.querySelector(".layout-pill");
  if (!pill) {
    pill = el("span", null, "layout-pill");
    pill.setAttribute("aria-hidden", "true");
    strip.prepend(pill);
  }
  pill.style.transform = `translate3d(${active.offsetLeft}px, ${active.offsetTop}px, 0)`;
  pill.style.width = active.offsetWidth + "px";
  pill.style.height = active.offsetHeight + "px";
}

const navigation = document.querySelector("nav");
const pillObserver = new ResizeObserver(() => {
  movePill(navigation);
  movePill($("filters"));
});
pillObserver.observe(navigation);
pillObserver.observe($("filters"));

function stagger(node, index) {
  if (index >= 8) return;
  node.classList.add("stagger");
  node.style.animationDelay = index * 16 + "ms";
}

function switchView(viewId) {
  if (!$(viewId)?.classList.contains("view")) return;
  const changed = activeView !== viewId;
  activeView = viewId;
  document.querySelectorAll(".view").forEach((view) => {
    view.hidden = view.id !== viewId;
  });
  let titleText = "";
  document.querySelectorAll("[data-view]").forEach((btn) => {
    const isTarget = btn.dataset.view === viewId;
    btn.classList.toggle("active", isTarget);
    btn.setAttribute("aria-current", String(isTarget));
    if (isTarget) {
      const labelSpan = btn.querySelector("span");
      titleText = (labelSpan ? labelSpan.textContent : btn.textContent).trim();
    }
  });
  if (titleText) $("view-title").textContent = titleText;
  if (changed) document.querySelector("main").scrollTop = 0;
  movePill(navigation);
  navigation.querySelector(".active")?.scrollIntoView({ block: "nearest", inline: "nearest" });
  if (viewId === "findings") movePill($("filters"));
  if (viewId === "chat") {
    if (changed) measureReplies();
    updateLatestButton();
  }
}

const welcome = document.querySelector(".chat-welcome");
const messages = $("chat-messages");

function renderWelcome(tasks, total) {
  welcome.querySelector("#welcome-date").textContent = new Intl.DateTimeFormat("zh-CN", {
    month: "long", day: "numeric", weekday: "long",
  }).format(new Date());
  welcome.querySelector("#welcome-tasks").textContent = tasks.length;
  welcome.querySelector("#welcome-findings").textContent = records.length;
  updateWelcomePending(total);
  const recent = welcome.querySelector("#recent-work");
  recent.replaceChildren();
  if (!tasks.length) {
    const guide = el("button", "打开项目引导  →", "guide-link");
    guide.addEventListener("click", () => switchView("wizard"));
    recent.append(guide);
    return;
  }
  const latest = [...tasks].sort((a, b) => b.updated_at - a.updated_at).slice(0, 2);
  recent.append(el("h3", "最近更新"));
  for (const task of latest) {
    const row = el("button", null, "recent-task");
    row.append(el("span", task.name), taskBadge(task), el("small", "查看账本 ↗"));
    row.addEventListener("click", () => {
      switchView("overview");
      locateCard(taskProgress.get(task.task_id)?.parentElement);
    });
    recent.append(row);
  }
}

for (const link of welcome.querySelectorAll("[data-jump]")) {
  link.addEventListener("click", () => {
    if (link.dataset.jump === "findings") {
      $("finding-task").value = $("finding-search").value = searchQuery = selectedStatus = "";
      renderFindings();
    }
    if (link.dataset.jump === "inbox") {
      $("review-search").value = "";
      filterReviews();
    }
    switchView(link.dataset.jump);
  });
}

function updateCounts(overviewData, inboxTotal, evalData) {
  $("count-overview").textContent = String(overviewData.tasks.length);
  $("count-findings").textContent = String(records.length);
  renderWelcome(overviewData.tasks, inboxTotal);
  if (evalData && evalData.report) {
    const m = evalData.report.metrics;
    $("count-evaluation").textContent = `${m.passed_cases}/${m.total_cases}`;
  }
}

// Overview events are newest first. A discovery count describes one run, so never sum runs.
const latestJobs = new Map();

function fallbackText(result) {
  const data = result?.summary ?? result;
  if (!data) return "";
  const degraded = data.audit_mode === "offline_fallback" || data.used_fallback || data.degraded
    || data.outcome === "DEGRADED_LLM" || data.outcome === "DEGRADED_EGRESS"
    || data.outcome_source === "fallback" || data.outcome_source === "degraded";
  if (!data.fallback_reason && !data.degraded_reason && !degraded) return "";
  return "模型或网络异常降级，未完整完成取证 · " + (data.degraded_reason || data.fallback_reason || data.outcome || "offline_fallback");
}

function jobWarning(job) {
  return fallbackText(job?.result ?? job?.summary);
}

function delivery(value) {
  const data = value?.outcome || value?.headline ? value : value?.summary;
  if (!data?.outcome && !data?.headline) return null;
  const h = data.headline || {};
  const count = h.verified_count ?? data.confirmed_count ?? data.findings?.length;
  const blocked = data.outcome === "BLOCKED_NEEDS_INPUT" || h.blocked || data.next_state === "PAUSED";
  const found = data.outcome === "ISSUES_FOUND" || (!data.outcome && h.has_findings);
  const title = blocked ? "已阻塞，等待补充" : found ? "已验证发现 " + (count ?? "—") + " 项"
    : data.outcome === "NO_ISSUES_EXHAUSTED" ? "穷尽未见异常" : "结局待核对";
  const cause = [data.blocker?.code, data.blocker?.detail].filter(Boolean).join(" · ")
    || h.blocker_text || data.fallback_reason;
  return { data, title, tone: blocked ? "blocked" : found ? "found" : "neutral",
    lines: [
      blocked && count != null ? title + " · 已验证 " + count + " 项" : title,
      [cause || (blocked ? "阻塞原因未记录" : "无阻塞"), data.outcome_source && "来源 " + data.outcome_source].filter(Boolean).join(" · "),
      h.next_step || "暂无建议",
    ] };
}

function jobDelivery(job) {
  return delivery(job?.result ?? job?.summary);
}

function outcomeBadge(info) {
  return el("span", info.title, "delivery-tag " + info.tone);
}

function deliveryCard(info) {
  const card = el("section", null, "delivery " + info.tone);
  const labels = ["取证结局", "阻塞与来源", "下一步"];
  info.lines.forEach((line, index) => {
    const row = el("div");
    row.append(el("small", labels[index]), el(index ? "span" : "strong", line));
    card.append(row);
  });
  const c = info.data.coverage;
  if (c) {
    const stats = el("footer");
    for (const [key, name] of [["requests_used", "请求"], ["unique_endpoints", "独立端点"], ["baseline_equivalent", "基线等价"]]) {
      stats.append(el("span", name + " " + (c[key] ?? "—")));
    }
    card.append(stats);
  }
  return card;
}

function reportText(value) {
  return typeof value === "object" && value ? JSON.stringify(value, null, 2) : String(value ?? "—");
}

function fullExchangeDetails(taskId, evidence) {
  const details = el("details", null, "full-exchange");
  const body = el("div", null, "full-exchange-body");
  details.append(el("summary", "一发一屏 · 查看完整脱敏请求与响应"), body);
  let loaded = false;
  details.addEventListener("toggle", async () => {
    if (!details.open || loaded) return;
    loaded = true;
    body.textContent = "正在从 CAS 账本读取完整脱敏响应…";
    try {
      const data = await api(
        `/api/tasks/${encodeURIComponent(taskId)}/artifacts/${encodeURIComponent(evidence.artifact_id)}`
      );
      body.replaceChildren();
      const reqPane = el("section", null, "exchange-pane");
      reqPane.append(
        el("h5", "请求与元信息"),
        el("pre", [
          `方法与地址: ${evidence.method || "GET"} ${evidence.url || ""}`,
          `状态码: ${evidence.status ?? "—"}`,
          `证据编号: ${evidence.evidence_id || "—"}`,
          `制品编号: ${data.artifact_id || evidence.artifact_id || "—"}`,
          `响应大小: ${data.byte_size ?? 0} bytes${data.truncated ? "（显示前 200,000 字符）" : ""}`,
        ].join("\n"))
      );
      const respPane = el("section", null, "exchange-pane");
      respPane.append(
        el("h5", "完整脱敏响应正文"),
        el("pre", data.content || "（空响应体）")
      );
      body.append(reqPane, respPane);
    } catch {
      loaded = false;
      body.textContent = "完整响应读取失败，请收起后重试。";
    }
  });
  return details;
}

function renderDeliveryReport(body, report, taskId) {
  const info = delivery(report);
  body.replaceChildren();
  if (info) body.append(deliveryCard(info));
  body.append(el("small", "运行档位 · " + (report.policy_profile || "未记录")));
  if (report.summary) body.append(el("p", reportText(report.summary)));
  const bins = Object.entries(report.coverage?.status_histogram || {});
  const peak = Math.max(1, ...bins.map(([, count]) => Number(count)));
  body.append(el("h4", "响应状态分布"));
  if (!bins.length) body.append(el("small", "暂无响应记录"));
  for (const [status, count] of bins) {
    const row = el("div", null, "status-bin");
    const bar = el("meter");
    bar.max = peak;
    bar.value = Number(count);
    bar.setAttribute("aria-label", "状态 " + status + " 共 " + count + " 次");
    row.append(el("span", status), bar, el("span", count));
    body.append(row);
  }
  body.append(el("h4", "已验证发现 · " + (report.findings?.length || 0)));
  for (const finding of report.findings || []) {
    const item = el("section", null, "ledger-finding");
    item.append(el("strong", finding.title), riskTag({ severity: finding.severity_model }),
      el("small", [finding.finding_id, finding.category].filter(Boolean).join(" · ")),
      el("p", reportText(finding.claim)), el("p", "验证记录 · " + reportText(finding.verification)));
    for (const e of finding.evidence || []) {
      const evidence = el("div", null, "ledger-evidence");
      evidence.append(el("code", [e.status, e.method, e.url].join(" ")),
        el("small", [e.evidence_id, e.artifact_id, e.quote_verified === true ? "引文已核对" : "引文未核对"].filter(Boolean).join(" · ")),
        el("blockquote", e.quote || "无引文"));
      if (taskId && e.artifact_id) evidence.append(fullExchangeDetails(taskId, e));
      item.append(evidence);
    }
    body.append(item);
  }
  if (report.next_actions?.length) {
    body.append(el("h4", "下一步建议 · " + report.next_actions.length));
    for (const step of report.next_actions) {
      const box = el("div", null, "next-action-item");
      const meta = el("div");
      meta.append(
        el("strong", step.action || "继续验证"),
        step.reason ? el("small", step.reason) : el("small", step.actor || "下一步")
      );
      const replayBtn = el("button", "带入对话继续", "btn btn-sm");
      replayBtn.type = "button";
      replayBtn.addEventListener("click", () => {
        const input = $("chat-input");
        if (input) {
          input.value = `请继续核查任务 ${taskId || ""}：${step.action || ""}${step.reason ? "（原因：" + step.reason + "）" : ""}`;
          switchView("chat");
          input.focus();
        }
      });
      box.append(meta, replayBtn);
      body.append(box);
    }
  }
  if (report.coverage?.not_tested?.length) {
    body.append(el("h4", "未覆盖范围"), el("pre", reportText(report.coverage.not_tested)));
  }
  const leads = report.unverified_leads || [];
  body.append(el("h4", "未验证线索 · " + leads.length));
  for (const lead of leads) body.append(el("pre", reportText(lead)));
  const budget = el("details");
  budget.append(el("summary", "预算使用明细"), el("pre", reportText(report.budget)));
  body.append(budget);
}

function deliveryDetails(taskId) {
  const details = el("details", null, "delivery-details");
  const body = el("div");
  body.setAttribute("aria-live", "polite");
  details.append(el("summary", "查看交付单与账本证据"), body);
  let loading = false;
  details.addEventListener("toggle", async () => {
    if (!details.open || loading) return;
    loading = true;
    body.textContent = "正在读取交付单…";
    try {
      const { report } = await api("/api/tasks/" + encodeURIComponent(taskId) + "/free-report");
      if (report) renderDeliveryReport(body, report, taskId);
      else body.textContent = "此任务暂无全自主交付单。";
    } catch {
      body.textContent = "交付单读取失败，请收起后重试。";
    } finally {
      loading = false;
    }
  });
  return details;
}

function taskEventsDetails(taskId) {
  const details = el("details", null, "delivery-details task-events-details");
  const body = el("div");
  body.setAttribute("aria-live", "polite");
  details.append(el("summary", "事件流与诊断包"), body);
  let loading = false;

  async function loadEvents() {
    if (loading) return;
    loading = true;
    body.textContent = "正在加载事件流…";
    try {
      const data = await api(`/api/tasks/${encodeURIComponent(taskId)}/events?limit=80`);
      body.replaceChildren();
      const tools = el("div", null, "event-stream-tools");
      const refreshBtn = el("button", "刷新事件流", "btn btn-sm");
      refreshBtn.type = "button";
      refreshBtn.addEventListener("click", () => loadEvents());
      const exportBtn = el("button", "导出脱敏诊断包 (.json)", "btn btn-sm");
      exportBtn.type = "button";
      exportBtn.addEventListener("click", () =>
        action(
          exportBtn,
          () => api(`/api/tasks/${encodeURIComponent(taskId)}/diagnostic-bundle`),
          (bundle) => {
            saveReport(
              {
                content: JSON.stringify(bundle, null, 2),
                filename: `jinni-diag-${taskId}.json`,
              },
              "json"
            );
          }
        )
      );
      tools.append(refreshBtn, exportBtn, el("small", `最近 ${data.count || 0} 条事件`));
      body.append(tools);
      const events = data.events || [];
      if (!events.length) {
        body.append(el("small", "暂无任务事件记录。"));
        return;
      }
      for (const ev of events) {
        const item = el("div", null, "event-stream-item");
        const head = el("div", null, "event-stream-head");
        const tsText = ev.ts ? new Date(ev.ts).toLocaleString("zh-CN") : "—";
        head.append(
          el("strong", label(ev.kind, ev.kind)),
          el("small", [ev.ref_id ? shortId(ev.ref_id) : "", tsText].filter(Boolean).join(" · "))
        );
        const raw = el("details");
        raw.append(el("summary", "查看事件明细"), el("pre", reportText(ev.payload)));
        item.append(head, raw);
        body.append(item);
      }
    } catch {
      body.textContent = "事件流加载失败，请收起后重试。";
    } finally {
      loading = false;
    }
  }

  details.addEventListener("toggle", () => {
    if (details.open) loadEvents();
  });
  return details;
}

function taskBadge(task) {
  const info = jobDelivery(latestJobs.get(task.task_id));
  if (info) return outcomeBadge(info);
  const warning = jobWarning(latestJobs.get(task.task_id));
  return warning ? el("span", warning, "fallback-alert") : badge(task.state);
}

const taskStats = new Map();
function collectTaskStats(overview, jobs) {
  latestJobs.clear();
  for (const job of jobs) {
    if (!latestJobs.has(job.task_id)) latestJobs.set(job.task_id, job);
  }
  for (const event of overview.events) {
    if (!latestJobs.has(event.task_id) && ["MISSION_TRIAGE_SUMMARY", "AUTONOMOUS_AGENT_SUMMARY",
      "FREE_AGENT_REPORT", "TRIAL_JOB_SUMMARY", "JOB_COMPLETED", "JOB_DEGRADED", "JOB_BLOCKED"].includes(event.kind)) {
      latestJobs.set(event.task_id, { result: eventPayload(event.payload) });
    }
  }
  taskStats.clear();
  for (const id of taskNames.keys()) {
    taskStats.set(id, { confirmed: 0, review: 0, withdrawn: 0, total: 0, discovered: null });
  }
  for (const record of records) {
    const stats = taskStats.get(record.task_id);
    stats.total++;
    if (record.status === "CONFIRMED") stats.confirmed++;
    if (["NEEDS_HUMAN_INPUT", "INDETERMINATE", "UNKNOWN"].includes(record.status)) stats.review++;
    if (matchesStatus(record, "RETRACTED")) stats.withdrawn++;
  }
  function discovery(id, data) {
    const stats = taskStats.get(id);
    const count = (data?.summary ?? data)?.recon_endpoints_discovered;
    if (stats && stats.discovered === null && Number.isInteger(count) && count >= 0) stats.discovered = count;
  }
  for (const event of overview.events) {
    if (["MISSION_TRIAGE_SUMMARY", "JOB_COMPLETED", "JOB_DEGRADED", "JOB_BLOCKED"].includes(event.kind)) {
      discovery(event.task_id, eventPayload(event.payload));
    }
  }
  for (const job of jobs) discovery(job.task_id, job.result || job.summary);
}

function taskReportButton(taskId) {
  const button = el("button", "导出任务 SRC 报告", "btn task-export");
  button.type = "button";
  button.setAttribute("aria-haspopup", "dialog");
  button.title = "预览、复制或下载「" + taskNames.get(taskId) + "」的报告";
  button.addEventListener("click", () => openReport(taskId));
  return button;
}

function taskReportSummary(taskId) {
  const stats = taskStats.get(taskId);
  const block = el("section", null, "task-report");
  const counts = el("dl");
  const fields = [
    ["已确认", stats.confirmed, "confirmed"],
    ["待人审", stats.review, "review"],
    ["已撤回", stats.withdrawn, "withdrawn"],
  ];
  if (stats.discovered !== null) fields.unshift(["最近发现端点", stats.discovered, "discovered"]);
  for (const [title, value, kind] of fields) {
    const cell = el("div", null, kind);
    cell.append(el("dt", title), el("dd", value));
    counts.append(cell);
  }
  const actions = el("div", null, "task-report-actions");
  actions.append(el("span", `共 ${stats.total} 条结论`), taskReportButton(taskId));
  block.append(counts, actions);
  return block;
}

function renderOverview(data) {
  $("summary").replaceChildren(
    metric("任务总数", data.tasks.length),
    metric("结论记录", records.length),
    metric("已实证确认", records.filter((r) => r.status === "CONFIRMED").length),
    metric("待人工补充", records.filter((r) => r.status === "NEEDS_HUMAN_INPUT").length)
  );

  taskProgress.clear();
  $("tasks").replaceChildren();
  if (data.tasks.length >= 2) {
    const compareWrap = el("section", null, "panel-card compare-bar");
    const controls = el("div", null, "compare-controls");
    const leftSel = document.createElement("select");
    const rightSel = document.createElement("select");
    for (const t of data.tasks) {
      const lOpt = el("option", `${t.name} (${shortId(t.task_id)})`);
      lOpt.value = t.task_id;
      const rOpt = el("option", `${t.name} (${shortId(t.task_id)})`);
      rOpt.value = t.task_id;
      leftSel.append(lOpt);
      rightSel.append(rOpt);
    }
    leftSel.value = data.tasks[1].task_id;
    rightSel.value = data.tasks[0].task_id;
    const cmpBtn = el("button", "对比两次运行", "btn btn-sm");
    cmpBtn.type = "button";
    const cmpOut = el("div", null, "compare-result");
    cmpBtn.addEventListener("click", () =>
      action(
        cmpBtn,
        () =>
          api(
            `/api/tasks/compare?left=${encodeURIComponent(leftSel.value)}&right=${encodeURIComponent(rightSel.value)}`
          ),
        (res) => {
          cmpOut.replaceChildren();
          const summaryLines = [
            `状态变化: ${label(res.status_change.from, res.status_change.from)} -> ${label(res.status_change.to, res.status_change.to)}`,
            `新增端点 (${res.added_endpoints.length}): ${res.added_endpoints.join(", ") || "无"}`,
            `减少端点 (${res.removed_endpoints.length}): ${res.removed_endpoints.join(", ") || "无"}`,
            `新增结论 (${res.added_findings.length}): ${res.added_findings.map((f) => f.title || f.finding_id).join(", ") || "无"}`,
            `减少结论 (${res.removed_findings.length}): ${res.removed_findings.map((f) => f.title || f.finding_id).join(", ") || "无"}`,
          ];
          cmpOut.append(el("pre", summaryLines.join("\n")));
        }
      )
    );
    controls.append(el("strong", "运行对比"), leftSel, el("span", "vs"), rightSel, cmpBtn);
    compareWrap.append(controls, cmpOut);
    $("tasks").append(compareWrap);
  }
  const taskSelect = $("import-task-select");
  const prevSelected = taskSelect ? taskSelect.value : "";
  if (taskSelect) taskSelect.replaceChildren();
  for (const task of data.tasks) {
    if (taskSelect) {
      const opt = el("option", `${task.name} (${shortId(task.task_id)})`);
      opt.value = task.task_id;
      taskSelect.append(opt);
    }
    const card = el("article", null, "panel-card");
    const top = el("div", null, "card-top");
    top.append(el("h3", task.name, "card-title"), riskTag(task), taskBadge(task));
    const latest = latestJobs.get(task.task_id);
    const info = jobDelivery(latest);
    const reason = info ? info.lines[1] : jobWarning(latest) ? "取证中断"
      : latest?.error || latest?.message || task.state_reason || label(task.state);
    const created = new Date(task.created_at).toLocaleString("zh-CN");
    card.append(top, el("small", `创建于 ${created} · 状态说明：${reason}`));
    if (info) card.append(deliveryCard(info));
    card.append(deliveryDetails(task.task_id), taskEventsDetails(task.task_id));
    card.append(el("span", shortId(task.task_id), "mono-id"), taskReportSummary(task.task_id));

    const progress = el("div");
    taskProgress.set(task.task_id, progress);
    card.tabIndex = -1;
    card.append(progress);
    const taskActions = el("div", null, "actions");
    const checkBtn = el("button", "检查就绪状态", "btn btn-sm");
    checkBtn.type = "button";
    checkBtn.addEventListener("click", () =>
      action(
        checkBtn,
        () => api(`/api/tasks/${encodeURIComponent(task.task_id)}/readiness`),
        (r) => {
          const msg = r.ready
            ? `${task.name} 已就绪（${r.endpoint_count} 个接口 · 每秒最多 ${r.max_rps} 次请求）`
            : `尚未就绪：${(r.missing_items || []).join("；")}`;
          notice(msg, !r.ready);
        }
      )
    );
    const trialBtn = el("button", "启动托管试跑", "btn btn-sm");
    trialBtn.type = "button";
    trialBtn.addEventListener("click", () =>
      action(
        trialBtn,
        () => api(`/api/tasks/${encodeURIComponent(task.task_id)}/run-trial`, "POST", "{}"),
        (res) => {
          notice("托管试跑已排队。");
          switchView("overview");
        }
      )
    );
    const autoBtn = el("button", "自主规划挖掘", "btn btn-sm");
    autoBtn.type = "button";
    autoBtn.addEventListener("click", () =>
      action(
        autoBtn,
        () => api(`/api/tasks/${encodeURIComponent(task.task_id)}/run-autonomous`, "POST", "{}"),
        (res) => {
          notice("自主分析已排队。");
          switchView("overview");
        }
      )
    );
    const delBtn = el("button", "删除任务", "btn btn-sm btn-danger");
    delBtn.type = "button";
    delBtn.addEventListener("click", () => {
      if (!window.confirm(`确认删除任务「${task.name}」及其全部账本证据与授权文件？此操作不可恢复。`)) return;
      action(
        delBtn,
        () => api(`/api/tasks/${encodeURIComponent(task.task_id)}/delete`, "POST", "{}"),
        () => {
          notice(`已删除任务「${task.name}」`);
          refresh();
        }
      );
    });
    taskActions.append(checkBtn, trialBtn, autoBtn, delBtn);
    card.append(taskActions);

    for (const b of data.budgets.filter((item) => item.task_id === task.task_id)) {
      const block = el("div", null, "budget-block");
      block.append(el("div", `${label(b.level, "预算")} · ${shortId(b.owner_id)}`, "budget-owner"));
      const grid = el("div", null, "budget-grid");
      budgetBar(grid, "执行步骤", b.used_steps, b.max_steps);
      budgetBar(grid, "模型输入量", b.used_prompt_tokens, b.max_prompt_tokens);
      budgetBar(grid, "模型输出量", b.used_completion_tokens, b.max_completion_tokens);
      budgetBar(grid, "网络请求", b.used_http_requests, b.max_http_requests);
      block.append(grid);
      card.append(block);
    }
    card.append(technical(task));
    $("tasks").append(card);
  }
  if (taskSelect) {
    if (prevSelected && data.tasks.some((t) => t.task_id === prevSelected)) {
      taskSelect.value = prevSelected;
    } else if (!data.tasks.length) {
      const opt = el("option", "请先新建或加载任务");
      opt.value = "";
      taskSelect.append(opt);
    }
  }
  if (!data.tasks.length) {
    empty($("tasks"), "暂无任务，可前往「靶场与评测」运行 7 场景本地靶场或加载演示数据。");
  }

  $("events").replaceChildren();
  for (const event of data.events) {
    const row = el("div", null, "event-row");
    const payload = eventPayload(event.payload);
    const task = data.tasks.find((t) => t.task_id === event.task_id);
    const body = el("div");
    body.append(el("div", eventSummary(event.kind, payload)), technical({ ...event, payload }));
    row.append(
      el("span", new Date(event.ts).toLocaleString("zh-CN"), "event-time"),
      el("span", label(event.kind, "任务记录"), "event-kind"),
      el("span", task?.name || "工作台", "event-task"),
      body
    );
    $("events").append(row);
  }
  if (!data.events.length) {
    empty($("events"), "暂无审计事件流水");
  }
}

function appendBulletSection(parent, title, items) {
  if (!items || !items.length) return;
  const block = el("div", null, "detail-block");
  block.append(el("div", title, "detail-label"));
  const list = el("ul");
  for (const item of items) {
    list.append(el("li", readable(item)));
  }
  block.append(list);
  parent.append(block);
}

function findingKey(record) {
  return `${record.task_id}:${record.finding_id}`;
}

function matchesStatus(record, status) {
  return !status || record.status === status || (status === "RETRACTED" && record.status === "FALSIFIED");
}

function isDemo(record) {
  const name = taskNames.get(record.task_id) || "";
  const demoHost = /(?:^|[\s/])(?:demo\.invalid|localhost|127\.0\.0\.1|\[::1\])(?=[:/?#\s]|$)/i;
  return /离线演示|本机演示|本地演示/.test(name) || demoHost.test(name) || demoHost.test(record.target || "");
}

function matchesTask(record) {
  if ($("hide-demo").checked && isDemo(record)) return false;
  return !$("finding-task").value || record.task_id === $("finding-task").value;
}

function taskOption(name, id) {
  const option = el("option", name);
  option.value = id;
  return option;
}

function syncTaskFilter() {
  const select = $("finding-task");
  const previous = select.value;
  select.replaceChildren(taskOption("全部任务", ""));
  for (const [id, name] of taskNames) select.append(taskOption(name, id));
  if (taskNames.has(previous)) select.value = previous;
}

function visibleFindings() {
  const q = searchQuery.trim().toLowerCase();
  const groups = new Map();
  for (const r of records) {
    if (matchesFinding(r, q)) {
      if (!groups.has(r.task_id)) groups.set(r.task_id, []);
      groups.get(r.task_id).push(r);
    }
  }
  return Array.from(groups.values()).flat();
}

function matchesFinding(r, q) {
  if (!matchesTask(r) || !matchesStatus(r, selectedStatus)) return false;
  if (!q) return true;
  return [
    r.title, r.target, r.finding_id, r.vuln_class, r.reasoning_summary,
    label(r.status), label(r.vuln_class), ...(r.reason_codes || []).map(reason),
    ...(r.reason_codes || []),
  ].join(" ").toLowerCase().includes(q);
}

function renderFindingDetail(record) {
  const container = $("finding-detail");
  if (!record) {
    empty(container, "在左侧选择一条结论，查看推理依据、原因与原始证据。");
    return;
  }

  const head = el("div", null, "card-top");
  if (isDemo(record)) head.append(el("strong", "[演示]"));
  head.append(badge(record.status), el("span", `${label(record.vuln_class)} · ${shortId(record.finding_id)}`, "mono-meta"));

  const title = el("h2", readable(record.title), "detail-title");
  const target = el("p", `${record.target} · ${shortId(record.task_id)}`, "mono-id");

  const summaryBlock = el("div", null, "detail-block");
  summaryBlock.append(el("div", "推理摘要与裁决依据", "detail-label"), el("p", readable(record.reasoning_summary)));
  if (record.reason_codes && record.reason_codes.length) {
    const reasons = el("div", null, "reason-row");
    for (const code of record.reason_codes) {
      reasons.append(el("span", reason(code), "code-chip"));
    }
    summaryBlock.append(reasons);
  }

  container.replaceChildren(head, title, target, summaryBlock);

  appendBulletSection(container, "待人工回答问题", record.questions_for_human);
  appendBulletSection(container, "未验证边界", record.unverified_boundaries);

  const evBlock = el("div", null, "detail-block");
  evBlock.append(el("div", `证据链（点击查看原文 · ${record.evidence_chain.length} 项）`, "detail-label"));
  if (!record.evidence_chain.length) {
    evBlock.append(el("p", "暂无网关证据链记录。", "mono-meta"));
  } else {
    for (const ev of record.evidence_chain || []) {
      const btn = el("button", null, "evidence-btn");
      btn.type = "button";
      btn.append(
        el("span", `${label(ev.role, "证据")} · 账号 ${ev.principal}`, "evidence-role"),
        el("span", "查看原文", "evidence-loc"),
        el("span", readable(ev.summary), "evidence-sum")
      );
      btn.addEventListener("click", () => openSlice(record.task_id, ev.artifact_locator));
      evBlock.append(btn);
    }
  }
  container.append(evBlock);

  const c = record.cost_metrics;
  const costBlock = el("div", null, "detail-block");
  costBlock.append(
    el(
      "div",
      `模型调用 ${c.llm_calls} 次 · 输入 ${c.prompt_tokens} · 输出 ${c.completion_tokens} · 网络请求 ${c.http_requests_sent} 次`,
      "mono-meta"
    )
  );
  container.append(costBlock);

  const exportBlock = el("div", null, "export-bar");
  const preview = el("button", "预览单条 SRC 报告", "btn task-export");
  preview.type = "button";
  preview.setAttribute("aria-haspopup", "dialog");
  preview.addEventListener("click", () => openReport(record.task_id, record.finding_id));
  exportBlock.append(preview);
  for (const fmt of [
    { id: "md", label: "下载 .md" },
    { id: "json", label: "下载 .json" },
  ]) {
    const btn = el("button", fmt.label, "btn btn-sm");
    btn.type = "button";
    btn.addEventListener("click", () => downloadFindingExport(btn, record.task_id, record.finding_id, fmt.id));
    exportBlock.append(btn);
  }
  title.after(exportBlock);
  container.append(technical(record));
}

const reportDialog = $("report-dialog");
const reportActions = [$("report-copy"), $("report-md"), $("report-json")];
let currentReport = null;

async function fetchReport({ taskId, findingId, confirmed }, format) {
  const task = `/api/tasks/${encodeURIComponent(taskId)}`;
  const path = findingId
    ? `${task}/findings/${encodeURIComponent(findingId)}/export?format=${format}`
    : `${task}/export?format=${format}&only_confirmed=${confirmed}`;
  let result;
  try {
    result = await api(path);
  } catch (error) {
    if (error.status === 500) {
      throw new Error("报告未导出，可能触发了凭据保护。请检查原始记录中的令牌、密码或 Cookie，完成脱敏后重试。");
    }
    throw error;
  }
  if (result.count === 0) {
    throw new Error(confirmed ? "此任务尚无已确认结论。取消勾选可查看全部结论。" : "此任务暂无结论，暂时没有可导出的内容。");
  }
  if (typeof result.content !== "string" || !result.content.trim()) {
    throw new Error("未收到完整报告，请刷新任务后重试。");
  }
  return result;
}

function saveReport(result, format) {
  const mime = format === "md" ? "text/markdown;charset=utf-8" : "application/json;charset=utf-8";
  const url = URL.createObjectURL(new Blob([result.content], { type: mime }));
  const link = el("a");
  link.href = url;
  link.download = result.filename || `jinni-report.${format}`;
  document.body.append(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
  notice(`已开始下载 ${link.download}`);
}

async function downloadFindingExport(button, taskId, findingId, format) {
  button.disabled = true;
  try {
    saveReport(await fetchReport({ taskId, findingId }, format), format);
  } catch (error) {
    notice(error.message, true);
  } finally {
    button.disabled = false;
  }
}

function reportMode(raw) {
  $("report-read").setAttribute("aria-pressed", String(!raw));
  $("report-raw").setAttribute("aria-pressed", String(raw));
  $("report-preview").hidden = raw;
  $("report-source").hidden = !raw;
  $("report-index").hidden = raw || !$("report-index").childElementCount;
  $("report-scroll").scrollTop = 0;
}

function renderReport(result, single) {
  const body = $("report-preview");
  const index = $("report-index");
  markdownBody(body, result.content, true);
  const headings = body.querySelectorAll(single ? "h3" : "h2");
  if (headings.length > 1) {
    index.append(el("h3", single ? "章节目录" : "结论目录"));
    for (const [i, heading] of headings.entries()) {
      const text = !single && i === 0 ? "任务总览" : heading.textContent;
      const jump = el("button");
      if (heading.dataset.status) {
        jump.append(el("small", `${i} · ${SHORT_STATUS[heading.dataset.status]}`, "index-status"));
      }
      jump.append(el("span", heading.dataset.title || text));
      heading.dataset.section = i;
      jump.type = "button";
      jump.title = heading.dataset.title || text;
      jump.addEventListener("click", () => {
        const scroll = $("report-scroll");
        const offset = heading.getBoundingClientRect().top - scroll.getBoundingClientRect().top;
        scroll.scrollBy({ top: offset - 24, behavior: reducedMotion.matches ? "instant" : "smooth" });
      });
      index.append(jump);
    }
    index.scrollTop = 0;
    index.querySelector("button").setAttribute("aria-current", "true");
  }
  $("report-source").textContent = result.content;
  reportMode($("report-raw").getAttribute("aria-pressed") === "true");
}

$("report-scroll").addEventListener("scroll", () => {
  const index = $("report-index");
  if (index.hidden) return;
  const scroll = $("report-scroll");
  const headings = $("report-preview").querySelectorAll("[data-section]");
  const limit = scroll.getBoundingClientRect().top + 44;
  let position = 0;
  if (scroll.scrollHeight - scroll.clientHeight - scroll.scrollTop <= 1) {
    position = headings.length - 1;
  } else {
    while (position + 1 < headings.length && headings[position + 1].getBoundingClientRect().top <= limit) position++;
  }
  const next = index.querySelectorAll("button")[position];
  if (!next || next.hasAttribute("aria-current")) return;
  index.querySelector("[aria-current]")?.removeAttribute("aria-current");
  next.setAttribute("aria-current", "true");
  next.scrollIntoView({ block: "nearest" });
}, { passive: true });

function clearReport() {
  currentReport = null;
  for (const id of ["report-preview", "report-source", "report-index", "report-count", "report-status"]) {
    $(id).replaceChildren();
  }
  $("report-index").hidden = true;
  $("report-toast").classList.remove("visible");
  for (const button of reportActions) button.disabled = true;
}

function reportFailure(error) {
  clearReport();
  $("report-status").append(el("p", error.message));
  const retry = el("button", "重新加载", "btn");
  retry.type = "button";
  retry.addEventListener("click", loadReport);
  $("report-status").append(retry);
}

async function loadReport() {
  clearReport();
  const scope = {
    taskId: reportDialog.dataset.task,
    findingId: reportDialog.dataset.finding,
    confirmed: $("only-confirmed").checked,
  };
  currentReport = scope;
  $("report-status").textContent = "正在生成脱敏报告…";
  try {
    const result = await fetchReport(scope, "md");
    if (currentReport !== scope) return;
    scope.markdown = result;
    $("report-status").replaceChildren();
    $("report-count").textContent = scope.findingId ? "单条结论" :
      `${scope.confirmed ? "仅已确认" : "全部状态"} · ${result.count} 条结论`;
    renderReport(result, Boolean(scope.findingId));
    for (const button of reportActions) button.disabled = false;
  } catch (error) {
    if (currentReport === scope) reportFailure(error);
  }
}

function openReport(taskId, findingId = "") {
  reportDialog.dataset.task = taskId;
  reportDialog.dataset.finding = findingId;
  $("report-heading").textContent = findingId ? "单条 SRC 报告" : "导出任务 SRC 报告";
  $("report-name").textContent = taskNames.get(taskId) || shortId(taskId);
  $("report-scope").hidden = Boolean(findingId);
  $("only-confirmed").checked = false;
  reportMode(false);
  reportDialog.showModal();
  loadReport();
}

$("report-close").addEventListener("click", () => reportDialog.close());
reportDialog.addEventListener("close", clearReport);
$("only-confirmed").addEventListener("change", loadReport);
$("report-read").addEventListener("click", () => reportMode(false));
$("report-raw").addEventListener("click", () => reportMode(true));
$("report-md").addEventListener("click", () => saveReport(currentReport.markdown, "md"));
$("report-json").addEventListener("click", async () => {
  const scope = currentReport;
  $("report-json").disabled = true;
  try {
    const result = await fetchReport(scope, "json");
    if (scope === currentReport) saveReport(result, "json");
  } catch (error) {
    if (scope === currentReport) reportFailure(error);
  } finally {
    if (scope === currentReport) $("report-json").disabled = false;
  }
});
$("report-copy").addEventListener("click", async () => {
  const scope = currentReport;
  try {
    await navigator.clipboard.writeText(scope.markdown.content);
    if (scope === currentReport) notice("已复制 Markdown 全文");
  } catch {
    if (scope !== currentReport) return;
    reportMode(true);
    const range = document.createRange();
    range.selectNodeContents($("report-source"));
    const selection = window.getSelection();
    selection.removeAllRanges();
    selection.addRange(range);
    notice("浏览器未允许自动复制。已选中全文，请按 Ctrl+C 或 ⌘C 复制。", true);
  }
});

function renderFindings(animate = true) {
  const visible = visibleFindings();
  if (!visible.length) {
    selectedFindingKey = "";
  } else if (!visible.some((r) => findingKey(r) === selectedFindingKey)) {
    selectedFindingKey = findingKey(visible[0]);
  }

  const listEl = $("finding-cards");
  listEl.replaceChildren();
  let previousTask;
  for (const [index, r] of visible.entries()) {
    if (previousTask !== r.task_id) {
      previousTask = r.task_id;
      const header = el("div", null, "finding-group");
      const name = el("div");
      const stats = taskStats.get(r.task_id);
      name.append(el("strong", taskNames.get(r.task_id)),
        el("small", `全任务 ${stats.total} 条 · 已确认 ${stats.confirmed} 条`));
      header.append(name, taskReportButton(r.task_id));
      listEl.append(header);
    }
    const key = findingKey(r);
    const isSelected = key === selectedFindingKey;
    const item = el("button", null, isSelected ? "finding-item selected" : "finding-item");
    item.type = "button";
    if (animate) stagger(item, index);
    item.setAttribute("aria-pressed", String(isSelected));

    const top = el("div", null, "finding-item-top");
    top.append(badge(r.status), riskTag(r), el("span", label(r.vuln_class), "mono-meta"));
    if (isDemo(r)) top.prepend(el("strong", "[演示]"));
    item.append(top, el("div", readable(r.title), "finding-item-title"), el("div", r.target, "finding-item-target"));

    item.append(el("span", shortId(r.finding_id), "mono-meta"));
    findingProgress(item, r);
    item.addEventListener("click", () => {
      selectedFindingKey = key;
      renderFindings(false);
      listEl.querySelector(".selected")?.focus({ preventScroll: true });
    });
    listEl.append(item);
  }
  if (!visible.length) {
    empty(listEl, "当前筛选条件无匹配结论");
  }

  const current = visible.find((r) => findingKey(r) === selectedFindingKey) || null;
  renderFindingDetail(current);

  const filters = $("filters");
  for (const [index, status] of ["", ...STATES].entries()) {
    const count = records.filter((r) => matchesTask(r) && matchesStatus(r, status)).length;
    let button = filters.querySelectorAll("button")[index];
    if (!button) {
      button = el("button");
      button.type = "button";
      button.append(el("span"));
      button.addEventListener("click", () => {
        selectedStatus = status;
        renderFindings();
      });
      filters.append(button);
    }
    button.firstChild.textContent = `${SHORT_STATUS[status] || "全部"} ${count}`;
    button.title = status ? label(status) : "全部结论";
    button.classList.toggle("active", status === selectedStatus);
    button.setAttribute("aria-pressed", String(status === selectedStatus));
  }
  movePill(filters);
}

$("finding-task").addEventListener("change", () => renderFindings());

function resolutionControls(card, taskId, findingId, allowConfirm) {
  const box = el("div", null, "detail-block");
  const note = el("textarea");
  note.placeholder = "人工核查备注（必填，请勿输入凭据）";
  note.maxLength = 4000;
  note.setAttribute("aria-label", "人工核查备注");
  box.append(note);
  const choices = allowConfirm ? ["CONFIRMED", "RETRACTED"] : ["RETRACTED"];
  for (const decision of choices) {
    const button = el("button", decision === "CONFIRMED"
      ? "确认有效" : "排除误报");
    button.type = "button";
    button.addEventListener("click", () => action(button, () => {
      if (!note.value.trim()) throw new Error("请填写人工核查备注");
      return api(`/api/tasks/${encodeURIComponent(taskId)}/findings/${encodeURIComponent(findingId)}/resolve`,
        "POST", JSON.stringify({ decision, note: note.value }));
    }));
    box.append(button);
  }
  card.append(box);
}

const reviewTargets = new Map();
const openGroups = new Set();

function needsWriteReview(record) {
  return record.unverified_boundaries?.some((text) => text.includes("STATE_MUTATING")) ||
    record.reason_codes?.includes("WRITE_INTENT_UNKNOWN");
}

function setGroupOpen(header, open, animate = true) {
  const panel = header.nextElementSibling;
  const id = header.dataset.task;
  if (open) openGroups.add(id);
  else openGroups.delete(id);
  header.setAttribute("aria-expanded", String(open));
  header.lastElementChild.textContent = open ? "收起 ↑" : "去处理 ↓";
  const from = panel.offsetHeight;
  for (const anim of panel.getAnimations()) anim.cancel();
  panel.hidden = false;
  panel.inert = !open;
  if (!animate || reducedMotion.matches) {
    panel.hidden = !open;
    return;
  }
  const motion = panel.animate([
    { maxHeight: from + "px", opacity: from ? 1 : 0 },
    { maxHeight: open ? panel.scrollHeight + "px" : "0px", opacity: open ? 1 : 0 },
  ], { duration: 250, easing: "cubic-bezier(0.22, 1, 0.36, 1)" });
  motion.onfinish = () => { panel.hidden = !open; };
}

function syncReviewToggle() {
  const visible = $("inbox-items").querySelectorAll(".review-group:not([hidden]) .review-heading");
  $("review-toggle").disabled = !visible.length;
  $("review-toggle").textContent = Array.from(visible).some((header) => !openGroups.has(header.dataset.task))
    ? "全部展开" : "全部收起";
}

function updateWelcomePending(total) {
  const count = welcome.querySelector("#welcome-inbox");
  count.textContent = String(total);
  count.classList.toggle("pending", total > 0);
  welcome.querySelector("#welcome-note").textContent = total
    ? "当前范围有 " + total + " 项记录待核对。"
    : taskNames.size ? "当前筛选范围暂无待审事项。" : "从一段对话开始，或打开引导了解工作流程。";
}

function filterReviews() {
  const term = $("review-search").value.trim().toLowerCase();
  const groups = $("inbox-items").querySelectorAll(".review-group");
  const id = $("review-task").value;
  const hide = $("review-hide-demo").checked;
  let hits = 0;
  let total = 0;
  for (const group of groups) {
    group.hidden = (hide && group.dataset.demo === "true") ||
      (!!id && group.dataset.task !== id) || !group.dataset.search.includes(term);
    if (!group.hidden) {
      hits++;
      total += Number(group.dataset.pending);
    }
  }
  $("review-summary").textContent = hits + " 个任务 · " + total + " 项待处理";
  $("count-inbox").textContent = String(total);
  updateWelcomePending(total);
  $("review-empty").hidden = !groups.length || hits > 0;
  syncReviewToggle();
  return total;
}

function syncReviewOptions(selected) {
  const select = $("review-task");
  select.replaceChildren(taskOption("全部任务", ""));
  for (const [id, name] of taskNames) {
    const demo = demoReviews.has(id);
    if (demo && $("review-hide-demo").checked) continue;
    select.append(taskOption((demo ? "[演示] " : "") + name + " · " + shortId(id), id));
  }
  select.value = selected;
  if (!select.value) select.value = "";
}

const demoReviews = new Set();
$("review-task").addEventListener("change", filterReviews);
$("review-hide-demo").addEventListener("change", () => {
  syncReviewOptions($("review-task").value);
  filterReviews();
});
$("review-search").addEventListener("input", filterReviews);
$("review-toggle").addEventListener("click", () => {
  const headers = $("inbox-items").querySelectorAll(".review-group:not([hidden]) .review-heading");
  const open = Array.from(headers).some((header) => !openGroups.has(header.dataset.task));
  for (const header of headers) {
    if (open !== openGroups.has(header.dataset.task)) setGroupOpen(header, open, headers.length < 5);
  }
  syncReviewToggle();
});

function renderInbox(data) {
  const container = $("inbox-items");
  const drafts = new Map();
  for (const card of container.querySelectorAll("[data-review]")) {
    drafts.set(card.dataset.review, Array.from(card.querySelectorAll("input,textarea"), (input) => input.value));
  }
  container.replaceChildren();
  reviewTargets.clear();
  demoReviews.clear();
  for (const [id] of taskNames) if (isDemo({ task_id: id })) demoReviews.add(id);
  for (const group of data.task_groups) {
    if ((group.target_hosts || []).some(target => isDemo({ task_id: group.task_id, target })) ||
        [...(group.findings || []), ...(group.indeterminate_findings || [])].some(isDemo)) {
      demoReviews.add(group.task_id);
    }
  }
  syncReviewOptions($("review-task").value);
  for (const [index, group] of data.task_groups.entries()) {
    const section = el("section", null, "review-group");
    section.dataset.task = group.task_id;
    section.dataset.pending = group.pending_count;
    section.dataset.demo = String(demoReviews.has(group.task_id));
    stagger(section, index);
    const header = el("button", null, "review-heading");
    header.type = "button";
    header.dataset.task = group.task_id;
    const panel = el("div", null, "review-panel");
    panel.id = "review-panel-" + index;
    header.setAttribute("aria-controls", panel.id);
    const info = el("span", null, "review-info");
    info.append(el("strong", (demoReviews.has(group.task_id) ? "[演示] " : "") + group.task_name),
      taskBadge({ task_id: group.task_id, state: group.task_state }));
    for (const host of group.target_hosts || []) info.append(el("span", host, "host-chip"));
    const urgent = group.findings || [];
    const uncertain = group.indeterminate_findings || [];
    const writes = [...urgent, ...uncertain].filter(needsWriteReview).length;
    header.append(info, el("span", `待处理 ${group.pending_count}`),
      el("span", `写操作待审批 ${writes}`, writes ? "write-count" : ""), el("span"));
    section.append(header, panel);
    header.addEventListener("click", () => {
      setGroupOpen(header, !openGroups.has(group.task_id));
      syncReviewToggle();
    });
    function partition(title, findings, hypotheses = [], intents = [], resumable = []) {
      const size = findings.length + hypotheses.length + intents.length + resumable.length;
      if (!size) return;
      const list = el("div", null, "review-list");
      panel.append(el("h3", `${title} · ${size}`), list);
      renderReviewItems(list, { findings, unknown_hypotheses: hypotheses, unknown_intents: intents,
        resumable_hypotheses: resumable });
      for (const card of list.children) {
        const key = card.dataset.review;
        if (!key) continue;
        for (const [i, field] of card.querySelectorAll("input,textarea").entries()) {
          field.value = drafts.get(key)?.[i] || "";
        }
        reviewTargets.set(key, { card, header, task: group.task_name, title: card.querySelector("h3").textContent });
      }
    }
    partition("急需你补充 / 裁决", urgent, group.unknown_hypotheses, group.unknown_intents);
    partition("疑点待确认 / 写审批", uncertain, [], [], group.resumable_hypotheses);
    section.dataset.search = [group.task_name, group.task_id, ...(group.target_hosts || []),
      ...Array.from(panel.querySelectorAll("article"), (card) => card.dataset.review + " " + card.querySelector("h3").textContent),
    ].join(" ").toLowerCase();
    setGroupOpen(header, openGroups.has(group.task_id), false);
    container.append(section);
  }
  if (!container.children.length) empty(container, "所有任务已核对完毕，暂无待处理事项。");
  return filterReviews();
}

function renderReviewItems(container, data) {
  for (const record of data.findings) {
    const card = el("article", null, "panel-card");
    const top = el("div", null, "card-top");
    card.dataset.review = findingKey(record);
    card.tabIndex = -1;
    if (isDemo(record)) top.append(el("strong", "[演示]"));
    top.append(badge(record.status), el("span", `${label(record.vuln_class)} · ${shortId(record.finding_id)}`, "mono-meta"));
    card.append(top, el("h3", readable(record.title), "detail-title"), el("p", record.target, "mono-id"));
    top.append(riskTag(record));
    appendBulletSection(card, "原因与建议", (record.reason_codes || []).map(reason));
    appendBulletSection(card, "待答问题", record.questions_for_human);
    appendBulletSection(card, "未验证边界", record.unverified_boundaries);
    for (const ev of record.evidence_chain || []) {
      const btn = el("button", null, "evidence-btn");
      btn.type = "button";
      btn.append(
        el("span", `${label(ev.role, "证据")} · 账号 ${ev.principal}`, "evidence-role"),
        el("span", "查看原文", "evidence-loc"),
        el("span", readable(ev.summary), "evidence-sum")
      );
      btn.addEventListener("click", () => openSlice(record.task_id, ev.artifact_locator));
      card.append(btn);
    }
    if (record.hypothesis_id && needsWriteReview(record)) {
      const box = el("section", null, "approval-preview");
      const why = (record.reason_codes || []).map(reason).join(" ") || "此验证需要发出可能改变服务端状态的请求，按安全规则等待你放行。";
      box.append(
        el("strong", `需要人工批准写操作 · ${record.target || "目标接口"}`),
        el("p", why)
      );
      const by = el("input");
      by.placeholder = "审批人";
      by.value = "local-operator";
      const reasonInput = el("input");
      reasonInput.placeholder = "审批理由";
      reasonInput.value = "授权范围内人工确认放行";
      const actRow = el("div", null, "approval-actions");
      const approve = el("button", "批准发送", "btn btn-sm");
      approve.type = "button";
      approve.addEventListener("click", () => action(approve, () => {
        if (!by.value.trim() || !reasonInput.value.trim()) throw new Error("请填写审批人与理由");
        return api(`/api/tasks/${encodeURIComponent(record.task_id)}/hypotheses/${encodeURIComponent(record.hypothesis_id)}/approve`,
          "POST", JSON.stringify({approved_by: by.value, reason: reasonInput.value}));
      }));
      const skipBtn = el("button", "跳过（暂不发送）", "btn btn-sm");
      skipBtn.type = "button";
      skipBtn.addEventListener("click", () => {
        card.hidden = true;
        notice("已跳过该写操作待审批项，可随时刷新页面恢复查看。");
      });
      actRow.append(approve, skipBtn);
      box.append(by, reasonInput, actRow);
      card.append(box);
    }
    card.append(technical(record));
    if (record.status === "INDETERMINATE") {
      card.append(el("p", "证据尚不充分，暂不能直接确认或排除。请先核对上方原因与待补材料。", "review-tip"));
    } else {
      resolutionControls(card, record.task_id, record.finding_id, record.status === "NEEDS_HUMAN_INPUT");
    }
    container.append(card);
  }

  for (const item of data.resumable_hypotheses || []) {
    const card = el("article", null, "panel-card");
    const top = el("div", null, "card-top");
    top.append(badge("INDETERMINATE"), el("span", `${label(item.vuln_class)} · ${shortId(item.task_id)}`, "mono-meta"));
    card.append(
      top,
      el("h3", item.title, "detail-title"),
      el("p", reason(item.reason_code)), technical(item)
    );
    const resumeBtn = el("button", "凭据已刷新 · 续跑复测", "btn btn-sm");
    resumeBtn.type = "button";
    resumeBtn.addEventListener("click", () =>
      action(
        resumeBtn,
        () =>
          api(
            `/api/tasks/${encodeURIComponent(item.task_id)}/resume`,
            "POST",
            JSON.stringify({ hypothesis_id: item.hypothesis_id })
          ),
        (res) => {
          if (res.status === "cli_required") {
            notice(`隔离模式下请运行: ${res.command}`);
          } else {
            notice(`假设 ${item.hypothesis_id} 续跑完成`);
          }
        }
      )
    );
    card.dataset.review = `${item.task_id}:resume:${item.hypothesis_id}`;
    card.tabIndex = -1;
    card.append(resumeBtn);
    container.append(card);
  }

  for (const item of [...data.unknown_hypotheses, ...data.unknown_intents]) {
    const card = el("article", null, "panel-card");
    const top = el("div", null, "card-top");
    top.append(badge("UNKNOWN"), el("span", shortId(item.task_id), "mono-meta"));
    card.append(
      top,
      el("h3", item.title || "执行结果不明，请先人工核对", "detail-title"),
      technical(item)
    );
    card.dataset.review = `${item.task_id}:${item.node_id || item.intent_id}`;
    card.tabIndex = -1;
    resolutionControls(card, item.task_id, item.node_id || item.intent_id, false);
    container.append(card);
  }


}

function renderEval(data) {
  if (!data || !data.report) return;
  const m = data.report.metrics;
  const target = $("eval-results");

  const strip = el("div", null, "kpi-strip");
  strip.append(
    metric("黄金用例总数", `${m.passed_cases} / ${m.total_cases}`),
    metric("总体准确率", `${(m.overall_accuracy * 100).toFixed(1)}%`),
    metric("CONFIRMED 误报数", m.confirmed_false_positives),
    metric("CONFIRMED 误报率", `${(m.confirmed_false_positive_rate * 100).toFixed(1)}%`)
  );

  const panel = el("div", null, "eval-panel");
  const head = el("div", null, "card-top");
  head.append(
    el("h2", data.report.thresholds_passed ? "黄金集门禁校验通过" : "黄金集门禁未通过", "card-title"),
    badge(data.report.thresholds_passed ? "COMPLETED" : "FAILED")
  );
  panel.append(head);

  const labels = {
    soft404_downgrade_rate: "软 404 降级率",
    graphql_error_downgrade_rate: "GraphQL 错误降级率",
    csrf_downgrade_rate: "CSRF 降级率",
    shared_unknown_downgrade_rate: "共享租户未明降级率",
    needs_human_input_honesty_rate: "人工补充诚实率",
    indeterminate_boundary_hit_rate: "不可判定边界命中率",
  };
  const rates = el("div", null, "eval-rates");
  for (const [key, label] of Object.entries(labels)) {
    budgetBar(rates, label, Math.round(m[key] * 100), 100, false);
  }
  panel.append(rates);

  const attrHead = el("div", "A / B / C 错误归因统计", "detail-label");
  const attrStrip = el("div", null, "kpi-strip");
  for (const name of ["A_PIPELINE_MISS", "B_NAVIGATION_MISS", "C_VERIFIER_ERROR"]) {
    attrStrip.append(metric(name, m.attribution_counts[name] || 0));
  }
  panel.append(attrHead, attrStrip);
  appendBulletSection(panel, "门禁失败项", data.report.failures);

  target.replaceChildren(strip, panel);
}

async function refresh() {
  const [overview, findings, inbox, evaluation, status, jobsData] = await Promise.all([
    api("/api/overview"),
    api("/api/findings"),
    api("/api/review/by-task"),
    api("/api/eval"),
    api("/api/status").catch(() => ({
      mode: "isolated",
      llm_ready: false,
      vault_enabled: false,
      vault_principals: [],
    })),
    api("/api/jobs").catch(() => ({ jobs: [] })),
  ]);
  runtimeStatus = status;
  records = findings.findings;
  taskNames = new Map(overview.tasks.map((t) => [t.task_id, t.name]));
  for (const [id, name] of Object.entries(findings.task_names || {})) taskNames.set(id, name);
  for (const r of records) if (!taskNames.has(r.task_id)) taskNames.set(r.task_id, shortId(r.task_id));
  collectTaskStats(overview, jobsData.jobs || []);
  syncTaskFilter();
  renderOverview(overview);
  renderJobsPanel(jobsData.jobs || []);
  renderFindings();
  const pending = renderInbox(inbox);
  renderEval(evaluation);
  updateCounts(overview, pending, evaluation);
  movePill(navigation);
  renderRuntimeAndSelectors(overview);
  await refreshSessions();
}

function eventPayload(value) {
  if (typeof value !== "string") return value;
  try { return JSON.parse(value); } catch { return value; }
}

function stepText(step) {
  const thought = String(step.thought || "").trim();
  const summary = thought && !/^[{[]/.test(thought) ? readable(thought).slice(0, 200) : "已记录本轮分析结果";
  return `第 ${step.turn ?? "?"} 轮思考：${summary}`;
}

function eventSummary(kind, payload) {
  const data = payload && typeof payload === "object" ? payload : {};
  if (kind === "AGENT_STEP") return stepText(data);
  if (kind === "COVERAGE_NOTE") return [data.asset_key, label(data.result, "已记录检查范围")].filter(Boolean).join(" · ");
  if (kind === "HUMAN_RESOLUTION") return label(data.decision, "已记录核查意见");
  if (kind === "CHAT_TURN") return "已保存一轮对话";
  return delivery(data)?.title || fallbackText(data) || formatJobResultSummary(data) || label(data.status, "已保存记录");
}

function formatJobResultSummary(result) {
  const summary = result?.summary ?? result;
  if (!summary) return "";
  const fields = {
    recon_endpoints_discovered: "自动发现接口", endpoints_indexed: "收录接口",
    routes_extracted: "识别路由", candidates_analyzed: "已分析候选项",
    agent_turns: "分析轮数", hypotheses_proposed: "新增疑点",
    verifications_run: "独立验证", findings_created: "生成线索", confirmed_count: "实证确认",
    tool_calls: "工具调用", probes_sent: "只读检查", http_requests: "网络请求", llm_calls: "模型调用",
  };
  const parts = Object.entries(fields)
    .filter(([key]) => Number.isFinite(summary[key]))
    .map(([key, name]) => `${name} ${summary[key]}`);
  if (fallbackText(summary)) return parts.join(" · ");
  if (summary.next_state) parts.push("任务" + label(summary.next_state));
  if (summary.trial_status) parts.push("试跑" + label(summary.trial_status, "结果已记录"));
  return parts.join(" · ");
}

const STAGES = {
  queued: "等待执行", running: "正在准备任务", verify_setup: "正在核对授权范围",
  triage: "正在整理资产清单", auto_recon: "正在自动发现站点结构…",
  webapi_chain: "正在分析接口并核对证据", trial_precheck: "正在检查试跑条件",
  trial_execute: "正在试跑", webapi_init: "正在整理接口与账号信息",
  done: "正在保存结果", completed: "作业已完成", cancelled: "作业已取消",
  degraded: "已降级（未完整完成）", blocked: "已阻塞（待处理）",
  failed: "作业未完成，请核对任务就绪状态与本地服务日志",
};

function stageText(job) {
  const info = jobDelivery(job);
  if (info) return info.title;
  if (jobWarning(job)) return "取证中断";
  const key = isActive(job) ? job.stage : job.status.toLowerCase();
  return Object.hasOwn(STAGES, key) ? STAGES[key] : label(job.status);
}

function isActive(job) {
  return job.status === "QUEUED" || job.status === "RUNNING";
}

function scheduleJobsAutoRefresh(jobs) {
  window.clearTimeout(jobsPollTimer);
  if (!jobs.some(isActive)) return;
  jobsPollTimer = window.setTimeout(async () => {
    try {
      const next = (await api("/api/jobs")).jobs || [];
      renderJobsPanel(next);
      if (!next.some(isActive)) await refresh();
    } catch {
      scheduleJobsAutoRefresh(jobs);
    }
  }, 2200);
}

function smoothProgress(bar, from, to, output) {
  const start = performance.now();
  function frame(now) {
    const t = reducedMotion.matches ? 1 : Math.min(1, Math.max(0, (now - start) / 400));
    bar.value = Math.round(from + (to - from) * (1 - (1 - t) ** 3));
    output.textContent = bar.value + "%";
    if (t < 1 && bar.isConnected) requestAnimationFrame(frame);
  }
  if (from === to || reducedMotion.matches) frame(start + 400);
  else requestAnimationFrame(frame);
}

const activeHintDrafts = new Map();

function renderJobsPanel(jobs) {
  scheduleJobsAutoRefresh(jobs);
  for (const [taskId, block] of taskProgress) {
    const job = jobs.find((item) => item.task_id === taskId);
    block.replaceChildren();
    if (job) budgetBar(block, "最近作业 · " + stageText(job), job.progress ?? 0, 100, false);
  }
  const panel = $("jobs-panel");
  if (!panel) return;
  const previous = new Map(Array.from(panel.querySelectorAll("article"), (card) => [card.querySelector("details").dataset.job, card.querySelector("progress").value]));
  const expanded = new Set(Array.from(panel.querySelectorAll("details[open]"), (node) => node.dataset.job));
  panel.replaceChildren();
  if (!jobs.length) {
    empty(panel, "暂无后台托管作业；可通过智能体对话或任务卡片启动。");
    return;
  }
  for (const job of jobs) {
    const card = el("article", null, "panel-card job-card");
    card.classList.toggle("working", isActive(job));
    const top = el("div", null, "card-top");
    const info = jobDelivery(job);
    top.append(
      el("strong", `${label(job.kind, "后台作业")} · ${taskNames.get(job.task_id) || shortId(job.task_id)}`),
      info ? outcomeBadge(info) : jobWarning(job) ? el("span", jobWarning(job), "fallback-alert") : badge(job.status)
    );
    const bar = el("progress");
    bar.className = "job-progress";
    bar.max = 100;
    bar.value = job.progress || 0;
    bar.setAttribute("aria-label", "作业进度");
    const percent = el("span", null, "job-percent");
    smoothProgress(bar, previous.get(job.job_id) ?? bar.value, bar.value, percent);
    const msg = [stageText(job), formatJobResultSummary(job.result || job.summary)].filter(Boolean).join("\n");
    const msgNode = el("p", null, "chat-text");
    msgNode.append(percent, " · ", msg);
    const row = el("div", null, "actions");
    if (job.status === "QUEUED" || job.status === "RUNNING") {
      const cancelBtn = el("button", "停止并保留证据", "btn btn-sm");
      cancelBtn.type = "button";
      cancelBtn.addEventListener("click", () =>
        action(
          cancelBtn,
          () => api(`/api/jobs/${encodeURIComponent(job.job_id)}/cancel`, "POST", "{}"),
          () => notice("已停止运行，已采集证据将保留在账本中。")
        )
      );
      row.append(cancelBtn);
    }
    const findingsBtn = el("button", "查看发现结论", "btn btn-sm");
    findingsBtn.type = "button";
    findingsBtn.addEventListener("click", () => switchView("findings"));
    row.append(findingsBtn);
    if (String(job.kind || "").includes("autonomous") || String(job.kind || "").includes("source")) {
      const traceBtn = el("button", "查看思考轨迹", "btn btn-sm");
      traceBtn.type = "button";
      traceBtn.addEventListener("click", () => openAgentTrace(traceBtn, job.task_id));
      row.append(traceBtn);
    }
    const details = technical(job);
    details.dataset.job = job.job_id;
    details.open = expanded.has(job.job_id);
    card.append(top, bar);
    if (info) card.append(deliveryCard(info));
    else card.append(msgNode);
    if (isActive(job)) {
      const hintRow = el("div", null, "hint-row");
      const hintInput = document.createElement("input");
      hintInput.type = "text";
      hintInput.className = "hint-input";
      hintInput.maxLength = 500;
      hintInput.placeholder = "中途追加提示（下一轮注入，例如：重点检查 /.git）";
      hintInput.value = activeHintDrafts.get(job.job_id) || "";
      hintInput.addEventListener("input", () => activeHintDrafts.set(job.job_id, hintInput.value));
      const hintBtn = el("button", "发送提示", "btn btn-sm");
      hintBtn.type = "button";
      hintBtn.addEventListener("click", () => {
        const txt = hintInput.value.trim();
        if (!txt) return notice("请输入要追加的提示内容。");
        action(
          hintBtn,
          () => api(`/api/jobs/${encodeURIComponent(job.job_id)}/hint`, "POST", JSON.stringify({ hint: txt })),
          () => {
            activeHintDrafts.delete(job.job_id);
            hintInput.value = "";
            notice("已注入实时提示，将在下一轮生效。");
          }
        );
      });
      hintRow.append(hintInput, hintBtn);
      card.append(hintRow);
    }
    card.append(row, details);
    panel.append(card);
  }
}

function renderRuntimeAndSelectors(overview) {
  const badgeNode = $("runtime-badge");
  const modePill = $("chat-mode-pill");
  if (runtimeStatus.mode === "local_live") {
    if (badgeNode) badgeNode.textContent = `127.0.0.1 · ${runtimeStatus.llm_model || "在线模型"}`;
    if (modePill) modePill.textContent = `在线智能体 (${runtimeStatus.llm_model || "LLM"})`;
  } else if (runtimeStatus.mode === "local_offline") {
    if (badgeNode) badgeNode.textContent = "127.0.0.1 · 离线副驾驶";
    if (modePill) modePill.textContent = "离线副驾驶 (0 额度)";
  } else {
    if (badgeNode) badgeNode.textContent = "127.0.0.1 · 隔离账本";
    if (modePill) modePill.textContent = "隔离模式 · 离线副驾驶";
  }

  const vaultState = $("wiz-vault-state");
  const vaultHint = $("wiz-vault-hint");
  const vaultPrincipals = $("wiz-vault-principals");
  const vaultBtn = $("wiz-save-vault");
  if (vaultState && vaultHint && vaultPrincipals && vaultBtn) {
    if (runtimeStatus.vault_enabled) {
      vaultState.textContent = "本地 Vault 已就绪";
      vaultBtn.disabled = false;
      const list = runtimeStatus.vault_principals || [];
      vaultPrincipals.textContent = "已登记主体：" + (list.length ? list.join(", ") : "暂无");
    } else {
      vaultState.textContent = "隔离模式只读";
      vaultBtn.disabled = true;
      vaultHint.textContent =
        "当前以隔离/只读容器模式运行，工作台不挂载 Vault；请使用本地 `jinni start` 或命令行 `jinni vault set` 配置凭据。";
      vaultPrincipals.textContent = "已登记主体：隔离模式不可见";
    }
  }

  const syncTaskSelect = (selectEl) => {
    if (!selectEl) return;
    const prev = selectEl.value;
    selectEl.replaceChildren();
    if (selectEl.id === "chat-task-select") {
      const option = el("option", "不关联任务");
      option.value = "";
      selectEl.append(option);
      for (const task of overview.tasks) {
        const opt = el("option", task.name);
        opt.value = task.task_id;
        selectEl.append(opt);
      }
      selectEl.value = taskNames.has(prev) ? prev : "";
      return;
    }
    if (!overview.tasks.length) {
      const opt = el("option", "暂无任务");
      opt.value = "";
      selectEl.append(opt);
      return;
    }
    for (const t of overview.tasks) {
      const opt = el("option", `${t.name} (${shortId(t.task_id)})`);
      opt.value = t.task_id;
      selectEl.append(opt);
    }
    if (prev && overview.tasks.some((t) => t.task_id === prev)) {
      selectEl.value = prev;
    } else {
      selectEl.value = overview.tasks[0].task_id;
    }
  };
  syncTaskSelect($("chat-task-select"));
  syncTaskSelect($("wiz-task-select"));

  syncFindingSelect();
}

function syncFindingSelect() {
  const fSelect = $("chat-finding-select");
  if (fSelect) {
    const prevF = fSelect.value;
    const activeTid = $("chat-task-select") ? $("chat-task-select").value : "";
    fSelect.replaceChildren();
    const noneOpt = el("option", "全部结论");
    noneOpt.value = "";
    fSelect.append(noneOpt);
    const filtered = activeTid ? records.filter((r) => r.task_id === activeTid) : records;
    for (const r of filtered) {
      const opt = el("option", `[${label(r.status).split("（")[0]}] ${r.title}`);
      opt.value = r.finding_id;
      fSelect.append(opt);
    }
    if (prevF && filtered.some((r) => r.finding_id === prevF)) {
      fSelect.value = prevF;
    }
  }
}

function sessionControls() {
  $("chat-send").disabled = !activeSessionId || historyLoading || editingSessions || pendingTurns.has(activeSessionId);
  $("new-session").disabled = editingSessions;
  $("chat-quick-chips").hidden = chatTurns.length > 0 || historyLoading;
  for (const btn of $("chat-quick-chips").querySelectorAll("button")) btn.disabled = $("chat-send").disabled;
}

function filterSessions() {
  const term = $("session-search").value.trim().toLowerCase();
  const list = $("session-list");
  for (const [i, row] of list.querySelectorAll(".session").entries()) {
    const session = sessions[i];
    row.hidden = ![session.title, session.preview].join(" ").toLowerCase().includes(term);
  }
  list.querySelector(".empty")?.remove();
  if (term && !list.querySelector(".session:not([hidden])")) list.append(el("div", "没有匹配的对话", "empty"));
}

$("session-search").addEventListener("input", filterSessions);
document.addEventListener("pointerdown", (event) => {
  if (!$("session-panel").contains(event.target)) $("session-toggle").setAttribute("aria-expanded", "false");
});

function renderSessions() {
  const list = $("session-list");
  list.replaceChildren();
  for (const session of sessions) {
    const id = session.session_id;
    const current = id === activeSessionId;
    const row = el("div", null, current ? "session current" : "session");
    const open = el("button", null, "session-open");
    open.type = "button";
    open.title = session.title;
    open.disabled = editingSessions;
    open.setAttribute("aria-current", String(current));
    const count = pendingTurns.has(id) ? "正在回复…" : `${session.turn_count || 0} 轮对话`;
    const date = session.updated_at ? new Date(session.updated_at).toLocaleDateString("zh-CN", { month: "short", day: "numeric" }) : "";
    open.append(el("strong", session.title || "新对话"), el("small", [count, date].filter(Boolean).join(" · ")));
    open.addEventListener("click", () => {
      switchView("chat");
      selectSession(id);
    });
    const remove = el("button", "删除", "session-delete");
    remove.type = "button";
    remove.setAttribute("aria-label", "删除对话 " + session.title);
    remove.disabled = editingSessions || pendingTurns.has(id);
    remove.addEventListener("click", () => {
      if (window.confirm(`删除「${session.title}」的对话记录？关联任务将保留。`)) editSession(id);
    });
    row.append(open, remove);
    list.append(row);
  }
  filterSessions();
  sessionControls();
}

async function refreshSessions() {
  if (editingSessions) return;
  const version = ++sessionVersion;
  const data = await api("/api/chat/sessions");
  if (version !== sessionVersion) return;
  sessions = data.sessions;
  if (!sessions.some((s) => s.session_id === activeSessionId)) {
    await selectSession(data.active_session_id || sessions[0]?.session_id);
  } else {
    renderSessions();
  }
}

async function editSession(deleteId) {
  if (editingSessions) return;
  editingSessions = true;
  ++sessionVersion;
  renderSessions();
  try {
    if (deleteId) {
      const data = await api(`/api/chat/sessions/${encodeURIComponent(deleteId)}`, "DELETE");
      sessions = data.sessions;
      drafts.delete(deleteId);
      for (const [key, item] of timelines) {
        if (item.origin === deleteId) timelines.delete(key);
      }
      if (!sessions.some((s) => s.session_id === activeSessionId)) {
        activeSessionId = null;
        await selectSession(data.active_session_id || sessions[0]?.session_id);
      }
    } else {
      const data = await api("/api/chat/sessions", "POST", "{}");
      $("session-search").value = "";
      sessions.unshift(data.session);
      await selectSession(data.session.session_id, true);
      $("session-list").scrollTop = 0;
      $("chat-input").focus();
    }
  } catch (error) {
    notice(error.message, true);
  } finally {
    editingSessions = false;
    renderSessions();
  }
}

async function selectSession(id, fresh = false) {
  const input = $("chat-input");
  const task = $("chat-task-select");
  const finding = $("chat-finding-select");
  if (activeSessionId) drafts.set(activeSessionId, { text: input.value, task: task.value, finding: finding.value });
  const draft = drafts.get(id);
  const session = sessions.find((s) => s.session_id === id);
  const request = ++historyRequest;
  activeSessionId = id;
  chatTurns = [];
  historyLoading = !fresh && Boolean(id);
  $("session-toggle").setAttribute("aria-expanded", "false");
  if (fresh || activeView === "chat") switchView("chat");
  input.value = draft?.text || "";
  task.value = draft?.task ?? session?.task_id ?? "";
  if (task.selectedIndex < 0) task.value = "";
  syncFindingSelect();
  if (draft?.finding && records.some((r) => r.finding_id === draft.finding)) finding.value = draft.finding;
  renderSessions();
  if (!historyLoading) {
    renderChatMessages();
    return;
  }
  const pending = pendingTurns.get(id);
  if (pending) {
    chatTurns = pending;
    historyLoading = false;
    renderChatMessages();
    return;
  }
  empty($("chat-messages"), "正在读取对话…");
  try {
    const data = await api(`/api/chat/history?session_id=${encodeURIComponent(id)}`);
    if (request !== historyRequest) return;
    chatTurns = data.turns || [];
    historyLoading = false;
    renderChatMessages();
  } catch (error) {
    if (request !== historyRequest) return;
    const retry = el("button", "重新加载对话", "btn");
    retry.addEventListener("click", () => selectSession(id));
    $("chat-messages").replaceChildren(el("p", error.message), retry);
  }
}

$("new-session").addEventListener("click", () => editSession());
$("session-toggle").addEventListener("click", (event) => {
  const button = event.currentTarget;
  button.setAttribute("aria-expanded", String(button.getAttribute("aria-expanded") !== "true"));
});

function executeChatAction(btn, act) {
  const params = act.params || {};
  if (act.type === "switch_view" && params.view) {
    switchView(params.view);
    return;
  }
  if (act.type === "run_range") {
    action(btn, () => api("/api/range-run", "POST"), (res) => {
      switchView("findings");
      notice(`本地 7 场景靶场完成 (${shortId(res.task_id)})`);
    });
    return;
  }
  if (act.type === "run_eval") {
    action(btn, async () => renderEval(await api("/api/eval", "POST")), () => {
      switchView("evaluation");
      notice("黄金集门禁评测完成");
    });
    return;
  }
  if (act.type === "resume_task" && params.task_id) {
    action(
      btn,
      () => api(`/api/tasks/${encodeURIComponent(params.task_id)}/resume`, "POST", "{}"),
      (res) => {
        if (res.status === "cli_required") {
          notice(`隔离模式下请运行: ${res.command}`);
        } else {
          notice(`任务 ${shortId(params.task_id)} 续跑完成`);
        }
      }
    );
    return;
  }
  if (act.type === "export_finding" && params.task_id && params.finding_id) {
    downloadFindingExport(btn, params.task_id, params.finding_id, params.format || "md");
    return;
  }
  if (act.type === "create_task" && params.name && Array.isArray(params.allowed_hosts)) {
    action(
      btn,
      () =>
        api(
          "/api/tasks",
          "POST",
          JSON.stringify({ name: params.name, allowed_hosts: params.allowed_hosts })
        ),
      (res) => {
        notice(`已创建授权任务 ${res.name} (${shortId(res.task_id)})`);
      }
    );
    return;
  }
  if (act.type === "launch_mission") {
    launchManagedMission(btn, params);
    return;
  }
  if (act.type === "run_trial" && params.task_id) {
    runManagedTrialFromChat(btn, params);
    return;
  }
  if (act.type === "run_autonomous" && params.task_id) {
    runAutonomousFromChat(btn, params);
  }
}

async function trackJobInChat(container, job, taskId, params, origin, index) {
  if (!sessions.some((session) => session.session_id === origin)) return;
  if (!job?.job_id) {
    notice("已提交，请到「任务与账本」核对作业状态。");
    return;
  }

  const card = el("article", null, "chat-row job-card");
  timelines.set(job.job_id, { card, origin, taskId, index });
  const top = el("div", null, "card-top");
  const statusBadge = badge(job.status);
  top.append(el("strong", "实时任务推进 · " + label(job.kind, "托管作业")), statusBadge);
  const context = el("div", [
    params.scheme?.toUpperCase(), params.focus_hint && "重点 · " + params.focus_hint, shortId(taskId),
  ].filter(Boolean).join("　"), "job-context");
  const msgNode = el("p", null, "chat-text");
  const bar = el("progress");
  bar.className = "job-progress";
  bar.max = 100;
  bar.setAttribute("aria-label", "托管进度");
  const timeline = el("ol", null, "timeline");
  const earlier = el("details", null, "earlier");
  const older = el("ol", null, "timeline");
  const heading = el("summary");
  earlier.append(heading, older);
  const results = el("div", null, "chat-text");
  const details = technical(job);
  const stages = new Map();
  let steps = [];
  function paint(cur, warning = "") {
    const info = jobDelivery(cur);
    statusBadge.textContent = info?.title || jobWarning(cur) || label(cur.status);
    statusBadge.className = info ? "delivery-tag " + info.tone : jobWarning(cur) ? "fallback-alert" : "badge " + cur.status;
    card.classList.toggle("working", isActive(cur));
    const percent = el("span", null, "job-percent");
    smoothProgress(bar, bar.value, cur.progress ?? 0, percent);
    if (isActive(cur) && cur.stage && !["queued", "running"].includes(cur.stage)) {
      stages.set(cur.stage, stageText(cur));
    }
    msgNode.replaceChildren(percent, ` · ${stageText(cur)} ${warning}`);
    const lines = Array.from(stages, ([key, name], i) => {
      const active = isActive(cur) && key === cur.stage;
      return `第 ${i + 1} 步：${active ? name : name.replace(/^正在|…$/g, "")}`;
    });
    lines.push(...steps.map(stepText));
    if (!isActive(cur)) lines.push(stageText(cur));
    const split = Math.max(0, lines.length - 3);
    earlier.hidden = !split;
    heading.textContent = `早期步骤（${split}）`;
    older.replaceChildren(...lines.slice(0, split).map((text) => el("li", text)));
    timeline.replaceChildren(...lines.slice(split).map((text) => el("li", text)));
    if (info) results.replaceChildren(deliveryCard(info));
    else results.textContent = formatJobResultSummary(cur.result || cur.summary);
    details.querySelector("pre").textContent = JSON.stringify({ job: cur, steps }, null, 2);
  }

  const actionsRow = el("div", null, "chat-actions");
  const cancelBtn = el("button", "取消作业", "btn btn-sm");
  cancelBtn.type = "button";
  cancelBtn.addEventListener("click", async () => {
    cancelBtn.disabled = true;
    try {
      await api(`/api/jobs/${encodeURIComponent(job.job_id)}/cancel`, "POST", "{}");
    } catch (err) {
      cancelBtn.disabled = false;
      notice(err.message, true);
    }
  });
  const viewBtn = el("button", "查看任务与账本", "btn btn-sm");
  viewBtn.type = "button";
  viewBtn.addEventListener("click", () => switchView("overview"));
  const findingsBtn = el("button", "查看发现结论", "btn btn-sm");
  findingsBtn.type = "button";
  findingsBtn.addEventListener("click", () => switchView("findings"));
  actionsRow.append(cancelBtn, viewBtn, findingsBtn);

  card.append(top, context, bar, msgNode, earlier, timeline, results, actionsRow, details);
  paint(job);
  if (origin === activeSessionId) {
    container.append(card);
    if ($("latest-message").hidden) container.scrollTop = container.scrollHeight;
    updateLatestButton();
  }
  notice("已提交，可在对话中查看进度。");

  const jobPath = `/api/jobs/${encodeURIComponent(job.job_id)}`;
  const tracePath = `/api/tasks/${encodeURIComponent(taskId)}/agent-trace`;
  while (timelines.has(job.job_id)) {
    const [state, trace] = await Promise.allSettled([api(jobPath), api(tracePath)]);
    if (trace.status === "fulfilled") {
      steps = (trace.value.steps || []).filter((s) => !job.created_at || s.ts >= job.created_at);
    }
    if (state.status === "rejected") {
      if ([403, 404].includes(state.reason.status)) {
        msgNode.textContent = state.reason.message;
        card.classList.remove("working");
        statusBadge.textContent = "跟踪已停止";
        cancelBtn.hidden = true;
        return;
      }
      msgNode.textContent = "进度暂时不可用，正在重连。也可刷新任务账本核对。";
      await new Promise((resolve) => setTimeout(resolve, 5000));
      continue;
    }
    const cur = state.value;
    paint(cur, trace.status === "rejected" ? "分析记录暂不可用" : "");
    if (!isActive(cur)) {
      cancelBtn.hidden = true;
      await refresh().catch((e) => notice(e.message, true));
      return;
    }
    await new Promise((resolve) => setTimeout(resolve, 1600));
  }
}

async function launchManagedMission(btn, params) {
  const container = $("chat-messages");
  const origin = activeSessionId;
  const index = chatTurns.length;
  btn.disabled = true;
  notice("正在自动建项并提交后台托管作业…");
  try {
    const res = await api("/api/missions/launch", "POST", JSON.stringify(params));
    await trackJobInChat(container, res.job, res.task_id, params, origin, index);
  } catch (e) {
    notice(e.message, true);
    btn.disabled = false;
  }
}

async function runManagedTrialFromChat(btn, params) {
  const container = $("chat-messages");
  const origin = activeSessionId;
  const index = chatTurns.length;
  btn.disabled = true;
  notice("正在自检授权与网关并入队 Web/API 托管试跑…");
  try {
    const res = await api(
      `/api/tasks/${encodeURIComponent(params.task_id)}/run-trial`,
      "POST",
      JSON.stringify({ scheme: params.scheme || "https" })
    );
    await trackJobInChat(container, res.job, res.task_id, params, origin, index);
  } catch (e) {
    notice(e.message, true);
    btn.disabled = false;
  }
}

async function runAutonomousFromChat(btn, params) {
  const container = $("chat-messages");
  const origin = activeSessionId;
  const index = chatTurns.length;
  btn.disabled = true;
  notice("正在提交自主分析作业…");
  try {
    const res = await api(
      `/api/tasks/${encodeURIComponent(params.task_id)}/run-autonomous`,
      "POST",
      JSON.stringify({ scheme: params.scheme || "https" })
    );
    await trackJobInChat(container, res.job, res.task_id, params, origin, index);
  } catch (e) {
    notice(e.message, true);
    btn.disabled = false;
  }
}

function inlineText(parent, source, format = readable) {
  for (const part of source.split(/(`[^`]+`|\*\*[^*]+\*\*)/g)) {
    if (part.length > 2 && part.startsWith("`") && part.endsWith("`")) {
      parent.append(el("code", part.slice(1, -1)));
    } else if (part.length > 4 && part.startsWith("**") && part.endsWith("**")) {
      parent.append(el("strong", format(part.slice(2, -2))));
    } else {
      parent.append(format(part));
    }
  }
}

// Only parse the text constructs emitted by the local report renderer.
function markdownBody(body, text, report = false) {
  const format = report ? (value) => value : readable;
  let list = null;
  let block = null;
  let items = 0;
  const lines = text.trim().split(/\r?\n/);
  for (const line of lines) {
    if (line.trim().startsWith("```")) {
      list = null;
      block = block ? null : el("pre");
      if (block) body.append(block);
      continue;
    }
    if (block) {
      block.append(line + "\n");
      items++;
      continue;
    }
    if (report && (line === "---" || /^<!-- Finding #\d+ -->$/.test(line))) {
      list = null;
      continue;
    }
    const bullet = line.match(/^\s*([-*+]|\d+[.)、])\s+(.+)/);
    if (bullet) {
      const tag = /^\d/.test(bullet[1]) ? "ol" : "ul";
      if (list?.localName !== tag) {
        list = el(tag);
        body.append(list);
      }
      const item = el("li");
      const field = report && bullet[2].match(/^\*\*([^*]+)\*\*[:：]\s*(.*)$/);
      if (field) {
        item.className = "report-field";
        const value = el("span");
        inlineText(value, field[2], format);
        const title = field[1].replace(/（(?:CONFIRMED|REVIEW\/INDETERMINATE)）$/, "");
        item.append(el("strong", title), value);
      } else {
        inlineText(item, bullet[2], format);
      }
      list.append(item);
      items++;
      continue;
    }
    list = null;
    if (!line.trim()) continue;
    const heading = line.match(/^#{1,6}\s+(.+)/);
    const row = el(heading ? (report && line.startsWith("# ") ? "h2" : "h3") : "p");
    const status = report && heading && heading[1].match(/^\[([A-Z_]+)\]\s*(.*)$/);
    if (status && SHORT_STATUS[status[1]]) {
      row.dataset.status = status[1];
      row.dataset.title = status[2];
      row.append(el("span", SHORT_STATUS[status[1]], "report-state badge " + status[1]));
      inlineText(row, status[2], format);
    } else {
      inlineText(row, heading ? heading[1] : line, format);
    }
    body.append(row);
  }
  return lines.length > 12 || items >= 7;
}

function replyDocument(text) {
  const article = el("div", null, "reply-document");
  const body = el("div", null, "reply-body");
  const long = markdownBody(body, text);
  const toggle = el("button", "展开全文", "expand-reply");
  toggle.type = "button";
  toggle.setAttribute("aria-expanded", "false");
  toggle.addEventListener("click", () => {
    const open = article.classList.toggle("expanded");
    toggle.textContent = open ? "收起全文" : "展开全文";
    toggle.setAttribute("aria-expanded", String(open));
    if (!open) article.scrollIntoView({ block: "nearest" });
  });
  article.classList.toggle("long", long);
  article.append(body, toggle);
  return article;
}

function measureReplies() {
  for (const doc of $("chat-messages").querySelectorAll(".reply-document")) {
    const body = doc.firstElementChild;
    const height = parseFloat(getComputedStyle(body).lineHeight);
    doc.classList.toggle("wrapped", body.scrollHeight > 12 * height + 1);
  }
}

new ResizeObserver(measureReplies).observe($("chat-messages"));

function updateLatestButton() {
  $("latest-message").hidden = !chatTurns.length || messages.scrollHeight - messages.scrollTop - messages.clientHeight < 72;
}

messages.addEventListener("scroll", updateLatestButton, { passive: true });
new ResizeObserver(updateLatestButton).observe(messages);
$("latest-message").addEventListener("click", () => {
  messages.scrollTo({ top: messages.scrollHeight, behavior: reducedMotion.matches ? "instant" : "smooth" });
  $("chat-input").focus({ preventScroll: true });
});

function renderChatMessages(keepPosition = false) {
  const container = $("chat-messages");
  if (!container) return;
  const previousTop = container.scrollTop;
  const reading = keepPosition && container.scrollHeight - previousTop - container.clientHeight > 72;
  const expanded = new Set();
  if (keepPosition) {
    for (const doc of container.querySelectorAll(".reply-document.expanded")) expanded.add(doc.dataset.turn);
  }
  container.replaceChildren();
  if (!chatTurns.length) {
    container.append(welcome);
  }
  sessionControls();
  function appendTimelines(index) {
    for (const item of timelines.values()) {
      if (item.origin !== activeSessionId) continue;
      if (index === Math.min(item.index, chatTurns.length)) container.append(item.card);
    }
  }
  appendTimelines(0);
  for (const [index, turn] of chatTurns.entries()) {
    if (turn.user_message) {
      const u = el("div", null, "chat-row user");
      u.append(el("div", "你", "chat-role"), el("p", turn.user_message, "chat-text"));
      container.append(u);
    }
    if (turn.reply) {
      const a = el("div", null, "chat-row assistant");
      if (turn.mode === "pending") a.classList.add("thinking");
      const modeTag = turn.mode === "pending" ? "正在整理思路" :
        turn.mode === "live"
          ? "在线智能体"
          : turn.mode === "offline_fallback"
            ? "离线降级"
            : "离线副驾驶";
      const doc = replyDocument(turn.reply);
      doc.dataset.turn = String(index);
      if (expanded.has(doc.dataset.turn)) doc.querySelector(".expand-reply").click();
      a.append(el("div", `Jinni · ${modeTag}`, "chat-role"), doc);
      const actionsList = turn.suggested_actions || [];
      if (actionsList.length) {
        const bar = el("div", null, "chat-actions");
        for (const act of actionsList) {
          const btn = el("button", act.label, "btn btn-sm");
          btn.type = "button";
          btn.addEventListener("click", () => executeChatAction(btn, act));
          bar.append(btn);
        }
        a.append(bar);
      }
      container.append(a);
    }
    appendTimelines(index + 1);
  }
  measureReplies();
  container.scrollTop = reading ? previousTop : chatTurns.length ? container.scrollHeight : 0;
  updateLatestButton();
}

async function sendChatMessage(rawText) {
  const input = $("chat-input");
  const sendBtn = $("chat-send");
  const text = (rawText !== undefined ? rawText : input.value || "").trim();
  if (!text || sendBtn.disabled) return;
  const id = activeSessionId;
  const tid = $("chat-task-select") ? $("chat-task-select").value || null : null;
  const fid = $("chat-finding-select") ? $("chat-finding-select").value || null : null;

  sendBtn.disabled = true;
  if (rawText === undefined) input.value = "";
  chatTurns.push({ user_message: text, reply: "正在思考，生成计划…", suggested_actions: [], mode: "pending" });
  const turns = chatTurns;
  pendingTurns.set(id, turns);
  renderSessions();
  renderChatMessages();
  try {
    const res = await api(
      "/api/chat",
      "POST",
      JSON.stringify({ session_id: id, message: text, task_id: tid, finding_id: fid })
    );
    if (res.session_id && res.session_id !== id) throw new Error("对话已切换，请重新加载记录。");
    turns[turns.length - 1] = {
      user_message: text,
      reply: res.reply,
      suggested_actions: res.suggested_actions || [],
      mode: res.mode || "offline",
    };
  } catch (e) {
    turns.pop();
    if (rawText === undefined) {
      if (id === activeSessionId && !input.value) input.value = text;
      const draft = drafts.get(id);
      if (id !== activeSessionId && draft && !draft.text) draft.text = text;
    }
    notice(e.message, true);
  } finally {
    pendingTurns.delete(id);
    if (id === activeSessionId) renderChatMessages(true);
    renderSessions();
    refreshSessions().catch((error) => notice(error.message, true));
  }
}

async function openAgentTrace(button, taskId) {
  const request = ++sliceRequest;
  showDrawer();
  $("slice-locator").textContent = `分析记录 · ${taskNames.get(taskId) || shortId(taskId)}`;
  $("slice-meta").textContent = "加载中…";
  $("slice-text").textContent = "正在读取自主规划推理流水…";
  if (button) button.disabled = true;
  try {
    const res = await api(`/api/tasks/${encodeURIComponent(taskId)}/agent-trace`);
    if (request !== sliceRequest) return;
    const steps = res.steps || [];
    $("slice-meta").textContent = `共 ${steps.length} 步自主规划记录（已按脱敏规则过滤）`;
    $("slice-text").replaceChildren();
    if (!steps.length) {
      $("slice-text").append(el("span", "该任务暂无分析记录。"));
      return;
    }
    for (const s of steps) {
      $("slice-text").append(el("div", stepText(s)), technical(s));
    }
  } catch (e) {
    if (request === sliceRequest) {
      $("slice-meta").textContent = e.message;
      $("slice-text").textContent = "思考轨迹暂不可用";
    }
  } finally {
    if (button) button.disabled = false;
  }
}

async function openSlice(taskId, locator) {
  const request = ++sliceRequest;
  showDrawer();
  $("slice-locator").textContent = locator;
  $("slice-text").textContent = "加载中…";
  $("slice-meta").textContent = "";
  try {
    const result = await api(
      `/api/tasks/${encodeURIComponent(taskId)}/slice?locator=${encodeURIComponent(locator)}`
    );
    if (request !== sliceRequest) return;
    $("slice-meta").textContent =
      `${result.trust} · ${result.span.part} · ${result.span.unit} ${result.span.start}–${result.span.end} · 共 ${result.total_units} 单位` +
      (result.has_more ? " · 后续仍有内容" : "");
    const context = result.context;
    $("slice-text").replaceChildren();
    if (context) {
      const text = context.text ?? context.tainted?.text ?? "";
      text.split("\n").forEach((line, index) => {
        const number = context.span.start + index;
        const tag = number >= result.span.start && number <= result.span.end ? "mark" : "span";
        $("slice-text").append(el(tag, `${String(number).padStart(3)}  ${line}\n`));
      });
    } else {
      $("slice-text").append(el("mark", result.text ?? result.tainted?.text ?? "空切片"));
    }
  } catch (e) {
    if (request === sliceRequest) $("slice-text").textContent = e.message;
  }
}

// Native modal focus management keeps the workspace inert while inspecting evidence.
const drawer = $("drawer");
function showDrawer() {
  previousFocus = document.activeElement;
  drawer.classList.remove("leaving");
  drawer.showModal();
  drawer.scrollTop = 0;
  $("close-drawer").focus();
}

async function closeDrawer() {
  if (!drawer.open || drawer.classList.contains("leaving")) return;
  ++sliceRequest;
  drawer.classList.add("leaving");
  await Promise.allSettled(drawer.getAnimations().map((animation) => animation.finished));
  drawer.close();
  drawer.classList.remove("leaving");
  previousFocus?.focus({ preventScroll: true });
}

drawer.addEventListener("cancel", (event) => {
  event.preventDefault();
  closeDrawer();
});

const palette = $("command-palette");
const query = $("command-query");
const commandList = $("command-list");
let matches = [];
let commandIndex = 0;

function locateCard(card) {
  if (!card?.isConnected) return notice("列表已更新，请重新搜索。", true);
  card.focus({ preventScroll: true });
  card.scrollIntoView({ block: "center", behavior: reducedMotion.matches ? "instant" : "smooth" });
}

function commands() {
  const actions = [
    { title: "新建对话", kind: "操作", run: () => $("new-session").click() },
    ...Array.from(navigation.querySelectorAll("button"), (button) => ({
      title: button.firstElementChild.textContent, kind: "视图", run: () => button.click(),
    })),
    { title: "运行 7 场景本地靶场", kind: "本地", run: () => {
      switchView("evaluation");
      $("run-range").click();
    } },
  ];
  for (const [id] of taskProgress) {
    actions.push({ title: taskNames.get(id), kind: "任务", keywords: id, run: () => {
      switchView("overview");
      locateCard(taskProgress.get(id)?.parentElement);
    } });
  }
  for (const session of sessions) {
    actions.push({ title: session.title, kind: "对话", keywords: session.preview, run: () => {
      $("session-search").value = "";
      switchView("chat");
      selectSession(session.session_id);
    } });
  }
  for (const [key, item] of reviewTargets) {
    if (item.header.closest(".review-group").hidden) continue;
    actions.push({ title: item.title, kind: "待审", subtitle: item.task, keywords: key, run: () => {
      const target = reviewTargets.get(key);
      if (!target) return notice("该记录已不在待审列表。");
      switchView("inbox");
      $("review-search").value = "";
      setGroupOpen(target.header, true, false);
      filterReviews();
      locateCard(target.card);
    } });
  }
  return actions;
}

function selectCommand(index) {
  if (!matches.length) return;
  const options = commandList.children;
  options[commandIndex]?.setAttribute("aria-selected", "false");
  commandIndex = (index + matches.length) % matches.length;
  const selected = options[commandIndex];
  selected.setAttribute("aria-selected", "true");
  query.setAttribute("aria-activedescendant", selected.id);
  selected.scrollIntoView({ block: "nearest" });
}

function renderCommands() {
  const terms = query.value.trim().toLowerCase().split(/\s+/);
  matches = commands().filter((item) => {
    const words = [item.kind, item.title, item.subtitle, item.keywords].join(" ").toLowerCase();
    return terms.every((word) => words.includes(word));
  });
  commandList.replaceChildren();
  query.removeAttribute("aria-activedescendant");
  if (!matches.length) return empty(commandList, "未找到匹配项，试试任务名或结论编号。");
  for (const [i, item] of matches.entries()) {
    const row = el("div", null, "command-option");
    row.id = "command-" + i;
    row.setAttribute("role", "option");
    const text = el("span", item.title);
    if (item.subtitle) text.append(el("small", item.subtitle));
    row.append(el("small", item.kind), text, el("kbd", "↵"));
    row.addEventListener("click", () => executeCommand(i));
    commandList.append(row);
  }
  selectCommand(0);
}

function executeCommand(index) {
  const item = matches[index];
  if (!item) return;
  palette.close();
  item.run();
}

function togglePalette() {
  if (palette.open) return palette.close();
  query.value = "";
  palette.showModal();
  renderCommands();
  query.focus();
}

if (/Mac|iPhone|iPad/.test(navigator.platform)) $("command-key").textContent = "⌘ K";
$("open-command").addEventListener("click", togglePalette);
query.addEventListener("input", renderCommands);
for (const modal of [drawer, palette, reportDialog]) {
  modal.addEventListener("click", (event) => {
    if (event.target !== modal) return;
    const box = modal.getBoundingClientRect();
    if (event.clientX >= box.left && event.clientX <= box.right &&
        event.clientY >= box.top && event.clientY <= box.bottom) return;
    if (modal === drawer) closeDrawer();
    else modal.close();
  });
}

function stepFindingSelection(delta) {
  const visible = visibleFindings();
  if (!visible.length) return;
  const idx = visible.findIndex((r) => findingKey(r) === selectedFindingKey);
  const nextIdx = idx < 0 ? 0 : Math.max(0, Math.min(visible.length - 1, idx + delta));
  selectedFindingKey = findingKey(visible[nextIdx]);
  renderFindings(false);
  const activeItem = $("finding-cards").querySelector(".finding-item.selected");
  if (activeItem && typeof activeItem.scrollIntoView === "function") {
    activeItem.scrollIntoView({ block: "nearest" });
  }
}

$("close-drawer").addEventListener("click", closeDrawer);

document.addEventListener("keydown", (e) => {
  if (e.isComposing || drawer.open || $("report-dialog").open) return;
  if (e.key === "Escape" && !palette.open && $("session-toggle").getAttribute("aria-expanded") === "true") {
    $("session-toggle").setAttribute("aria-expanded", "false");
    $("session-toggle").focus();
    return;
  }
  if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
    e.preventDefault();
    if (!e.repeat) togglePalette();
    return;
  }
  if (palette.open) {
    if (["ArrowDown", "ArrowUp", "Enter"].includes(e.key)) {
      e.preventDefault();
      if (e.key === "Enter") executeCommand(commandIndex);
      else selectCommand(commandIndex + (e.key === "ArrowDown" ? 1 : -1));
    }
    return;
  }
  const tag = document.activeElement ? document.activeElement.tagName : "";
  if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT") return;
  if (activeView === "findings") {
    if (e.key === "j" || e.key === "ArrowDown") {
      e.preventDefault();
      stepFindingSelection(1);
    } else if (e.key === "k" || e.key === "ArrowUp") {
      e.preventDefault();
      stepFindingSelection(-1);
    }
  }
});

document.querySelectorAll("[data-view]").forEach((button) => {
  button.addEventListener("click", () => switchView(button.dataset.view));
});

$("hide-demo").addEventListener("change", () => renderFindings(false));
$("finding-search").addEventListener("input", (e) => {
  searchQuery = e.target.value || "";
  renderFindings();
});

async function action(button, job, onDone) {
  button.disabled = true;
  notice("正在本地执行…");
  try {
    const res = await job();
    await refresh();
    if (onDone) onDone(res);
    else notice("操作完成，账本已刷新。");
  } catch (e) {
    notice(e.message, true);
  } finally {
    button.disabled = false;
  }
}

$("refresh").addEventListener("click", () => action($("refresh"), () => Promise.resolve()));
$("run-eval").addEventListener("click", () =>
  action($("run-eval"), async () => renderEval(await api("/api/eval", "POST")))
);
$("load-demo").addEventListener("click", () =>
  action($("load-demo"), () => api("/api/demo", "POST"), (res) => {
    notice(`已加载演示任务 ${shortId(res.task_id)}`);
  })
);
$("run-range").addEventListener("click", () =>
  action(
    $("run-range"),
    () => api("/api/range-run", "POST"),
    (res) => {
      switchView("findings");
      notice(
        `本地 7 场景靶场完成 (${shortId(res.task_id)}) · LLM=${res.llm_calls} · HTTP=${res.http_requests}`
      );
    }
  )
);
$("har-file").addEventListener("change", async () => {
  const file = $("har-file").files[0];
  if (!file) return;
  await action($("har-file"), async () => {
    if (!file.name.toLowerCase().endsWith(".har")) throw new Error("请选择 .har 文件");
    if (file.size > 8 * 1024 * 1024) throw new Error("HAR 超过 8 MiB 上限");
    await api(
      `/api/import-har?filename=${encodeURIComponent(file.name)}`,
      "POST",
      await file.arrayBuffer()
    );
  });
  $("har-file").value = "";
});

$("create-task-btn").addEventListener("click", () =>
  action(
    $("create-task-btn"),
    async () => {
      const name = ($("new-task-name").value || "").trim();
      const hosts = ($("new-task-hosts").value || "")
        .split(",")
        .map((h) => h.trim())
        .filter(Boolean);
      if (!name) throw new Error("请填写任务名称");
      if (!hosts.length) throw new Error("请至少填写一个授权域名");
      const created = await api(
        "/api/tasks",
        "POST",
        JSON.stringify({ name, allowed_hosts: hosts })
      );
      $("new-task-name").value = "";
      $("new-task-hosts").value = "";
      return created;
    },
    (res) => {
      if ($("import-task-select")) $("import-task-select").value = res.task_id;
      notice(`已创建授权任务 ${res.name} (${shortId(res.task_id)})`);
    }
  )
);

$("asset-file").addEventListener("change", async () => {
  const file = $("asset-file").files[0];
  if (!file) return;
  await action(
    $("asset-file"),
    async () => {
      const tid = ($("import-task-select").value || "").trim();
      const kind = $("import-kind-select").value;
      const origin = ($("import-origin-input").value || "").trim();
      if (!tid) throw new Error("请先选择或创建目标任务");
      if (file.size > 8 * 1024 * 1024) throw new Error("文件超过 8 MiB 上限");
      if (kind === "js" && !origin) throw new Error("JS 导入必须填写源站 Origin");
      let path = `/api/tasks/${encodeURIComponent(tid)}/import?kind=${encodeURIComponent(kind)}`;
      if (origin) path += `&origin=${encodeURIComponent(origin)}`;
      return api(path, "POST", await file.arrayBuffer());
    },
    (res) => {
      notice(
        `已导入至 ${shortId(res.task_id)} · ${res.delta_empty ? "无增量变化" : `新增 ${res.added} / 变更 ${res.changed}`}`
      );
    }
  );
  $("asset-file").value = "";
});

if ($("chat-send")) {
  $("chat-send").addEventListener("click", () => sendChatMessage());
}
if ($("chat-input")) {
  $("chat-input").addEventListener("keydown", (e) => {
    if (e.key === "Enter" && !e.shiftKey && !e.isComposing && e.keyCode !== 229) {
      e.preventDefault();
      sendChatMessage();
    }
  });
}
if ($("chat-quick-chips")) {
  $("chat-quick-chips").querySelectorAll("button[data-prompt]").forEach((btn) => {
    btn.addEventListener("click", () => sendChatMessage(btn.dataset.prompt || ""));
  });
}
if ($("chat-task-select")) {
  $("chat-task-select").addEventListener("change", () => {
    syncFindingSelect();
    syncReviewOptions($("chat-task-select").value);
    $("review-search").value = "";
    filterReviews();
  });
}

if ($("wiz-create-task")) {
  $("wiz-create-task").addEventListener("click", () =>
    action(
      $("wiz-create-task"),
      async () => {
        const name = ($("wiz-task-name").value || "").trim();
        const hosts = ($("wiz-task-hosts").value || "")
          .split(",")
          .map((h) => h.trim())
          .filter(Boolean);
        if (!name || !hosts.length) throw new Error("请填写任务名称和至少一个授权域名");
        return api("/api/tasks", "POST", JSON.stringify({ name, allowed_hosts: hosts }));
      },
      (res) => {
        if ($("wiz-task-select")) $("wiz-task-select").value = res.task_id;
        if ($("chat-task-select")) $("chat-task-select").value = res.task_id;
        if ($("import-task-select")) $("import-task-select").value = res.task_id;
        notice(`已创建授权任务 ${res.name} (${shortId(res.task_id)})`);
      }
    )
  );
}
if ($("wiz-save-principals")) {
  $("wiz-save-principals").addEventListener("click", () =>
    action(
      $("wiz-save-principals"),
      async () => {
        const tid = ($("wiz-task-select").value || "").trim();
        const shared = $("wiz-shared-tenancy").value;
        const list = ($("wiz-principals").value || "")
          .split(",")
          .map((p) => p.trim())
          .filter(Boolean)
          .map((principal) => ({ principal, role: "member" }));
        if (!tid) throw new Error("请先选择或创建任务");
        if (!list.length) throw new Error("请至少填写一个测试主体");
        return api(
          `/api/tasks/${encodeURIComponent(tid)}/principals`,
          "POST",
          JSON.stringify({ shared_tenancy: shared, principals: list })
        );
      },
      (res) => notice(`已保存角色矩阵: ${res.principals.join(", ")} (shared=${res.shared_tenancy})`)
    )
  );
}
if ($("wiz-save-auth")) {
  $("wiz-save-auth").addEventListener("click", () =>
    action(
      $("wiz-save-auth"),
      async () => {
        const tid = ($("wiz-task-select").value || "").trim();
        const programName = ($("wiz-auth-program").value || "").trim();
        const authorizedBy = ($("wiz-auth-by").value || "").trim();
        const validDays = Number($("wiz-auth-days").value || 7);
        const maxRps = Number($("wiz-auth-rps").value || 3.0);
        if (!tid) throw new Error("请先选择或创建任务");
        if (!programName || !authorizedBy) throw new Error("请填写 SRC 项目名与授权人");
        return api(
          `/api/tasks/${encodeURIComponent(tid)}/authorize`,
          "POST",
          JSON.stringify({
            program_name: programName,
            authorized_by: authorizedBy,
            valid_days: validDays,
            max_rps: maxRps,
          })
        );
      },
      (res) => notice(`已生成授权凭据档 (有效期至 ${res.valid_until}, max_rps=${res.max_rps})`)
    )
  );
}
if ($("wiz-save-vault")) {
  $("wiz-save-vault").addEventListener("click", async () => {
    const valEl = $("wiz-vault-value");
    await action(
      $("wiz-save-vault"),
      async () => {
        const principal = ($("wiz-vault-principal").value || "").trim();
        const origin = ($("wiz-vault-origin").value || "").trim();
        const headerName = ($("wiz-vault-header").value || "").trim();
        const headerValue = valEl ? valEl.value : "";
        if (!principal || !origin || !headerName || !headerValue.trim()) {
          throw new Error("请完整填写主体、源站 Origin、请求头名与凭据明文");
        }
        try {
          return await api(
            "/api/vault/credentials",
            "POST",
            JSON.stringify({
              principal,
              origin,
              header_name: headerName,
              header_value: headerValue,
            })
          );
        } finally {
          if (valEl) valEl.value = "";
        }
      },
      (res) => notice(`主体 ${res.principal} 凭据已加密写入 SessionVault`)
    );
  });
}
if ($("wiz-import-source")) {
  $("wiz-import-source").addEventListener("click", () =>
    action(
      $("wiz-import-source"),
      async () => {
        const tid = ($("wiz-task-select").value || "").trim();
        const sourceDir = ($("wiz-source-dir").value || "").trim();
        const host = ($("wiz-source-host").value || "").trim();
        if (!tid) throw new Error("请先选择或创建任务");
        if (!sourceDir || !host) throw new Error("请填写源码目录与绑定 Host");
        return api(
          `/api/tasks/${encodeURIComponent(tid)}/import-source`,
          "POST",
          JSON.stringify({ source_dir: sourceDir, host })
        );
      },
      (res) => notice(`源码线索导入完成：提取 ${res.routes_extracted} 条路由`)
    )
  );
}
if ($("wiz-jump-overview")) {
  $("wiz-jump-overview").addEventListener("click", () => switchView("overview"));
}
if ($("wiz-jump-eval")) {
  $("wiz-jump-eval").addEventListener("click", () => switchView("evaluation"));
}
if ($("wiz-run-eval")) {
  $("wiz-run-eval").addEventListener("click", () =>
    action($("wiz-run-eval"), async () => renderEval(await api("/api/eval", "POST")), () => {
      switchView("evaluation");
      notice("黄金集门禁自检完成");
    })
  );
}
if ($("wiz-run-range")) {
  $("wiz-run-range").addEventListener("click", () =>
    action($("wiz-run-range"), () => api("/api/range-run", "POST"), (res) => {
      switchView("findings");
      notice(`本地 7 场景靶场完成 (${shortId(res.task_id)})`);
    })
  );
}
if ($("wiz-open-findings")) {
  $("wiz-open-findings").addEventListener("click", () => switchView("findings"));
}
if ($("wiz-open-chat")) {
  $("wiz-open-chat").addEventListener("click", () => switchView("chat"));
}

refresh().catch((e) => notice(e.message, true));
