"use strict";
const $ = (id) => document.getElementById(id);
const STATES = ["CONFIRMED", "NEEDS_HUMAN_INPUT", "INDETERMINATE", "RETRACTED", "UNKNOWN"];
let selectedStatus = "";
let searchQuery = "";
let selectedFindingKey = "";
let activeView = "overview";
let records = [];
let previousFocus = null;
let sliceRequest = 0;
let runtimeStatus = { mode: "isolated", llm_ready: false, vault_enabled: false, vault_principals: [] };
let chatTurns = [];
let jobsPollTimer = null;

function el(tag, text, cls) {
  const node = document.createElement(tag);
  if (text !== undefined && text !== null) node.textContent = String(text);
  if (cls) node.className = cls;
  return node;
}

function notice(message, error = false) {
  const node = $("notice");
  node.textContent = message;
  node.className = error ? "error" : "";
}

async function api(path, method = "GET", body) {
  const headers =
    method === "GET"
      ? {}
      : { "X-Jinni-Action": "local-workbench", "Content-Type": "application/json" };
  const response = await fetch(path, { method, body, headers });
  const data = await response.json();
  if (!response.ok) {
    throw new Error(typeof data.detail === "string" ? data.detail : "本地操作失败");
  }
  return data;
}

function metric(label, value) {
  const node = el("div", null, "metric");
  node.append(el("small", label), el("strong", value));
  return node;
}

function badge(status) {
  return el("span", status, "badge " + status);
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

function switchView(viewId) {
  activeView = viewId;
  document.querySelectorAll(".view").forEach((view) => {
    view.hidden = view.id !== viewId;
  });
  let titleText = "";
  document.querySelectorAll("[data-view]").forEach((btn) => {
    const isTarget = btn.dataset.view === viewId;
    btn.classList.toggle("active", isTarget);
    if (isTarget) {
      const labelSpan = btn.querySelector("span");
      titleText = (labelSpan ? labelSpan.textContent : btn.textContent).trim();
    }
  });
  if (titleText) $("view-title").textContent = titleText;
}

function updateCounts(overviewData, inboxData, evalData) {
  $("count-overview").textContent = String(overviewData.tasks.length);
  $("count-findings").textContent = String(records.length);
  const inboxTotal =
    inboxData.findings.length +
    inboxData.unknown_hypotheses.length +
    inboxData.unknown_intents.length +
    (inboxData.resumable_hypotheses || []).length;
  $("count-inbox").textContent = String(inboxTotal);
  if (evalData && evalData.report) {
    const m = evalData.report.metrics;
    $("count-evaluation").textContent = `${m.passed_cases}/${m.total_cases}`;
  }
}

function renderOverview(data) {
  $("summary").replaceChildren(
    metric("任务总数", data.tasks.length),
    metric("结论记录", records.length),
    metric("已实证 (CONFIRMED)", records.filter((r) => r.status === "CONFIRMED").length),
    metric("待人工补充", records.filter((r) => r.status === "NEEDS_HUMAN_INPUT").length)
  );

  $("tasks").replaceChildren();
  const taskSelect = $("import-task-select");
  const prevSelected = taskSelect ? taskSelect.value : "";
  if (taskSelect) taskSelect.replaceChildren();
  for (const task of data.tasks) {
    if (taskSelect) {
      const opt = el("option", `${task.name} (${task.task_id})`);
      opt.value = task.task_id;
      taskSelect.append(opt);
    }
    const card = el("article", null, "panel-card");
    const top = el("div", null, "card-top");
    top.append(el("h3", task.name, "card-title"), badge(task.state));
    card.append(top, el("p", task.task_id, "mono-id"));

    const taskActions = el("div", null, "actions");
    const checkBtn = el("button", "检查就绪状态", "btn btn-sm");
    checkBtn.type = "button";
    checkBtn.addEventListener("click", () =>
      action(
        checkBtn,
        () => api(`/api/tasks/${encodeURIComponent(task.task_id)}/readiness`),
        (r) => {
          const msg = r.ready
            ? `任务 ${task.task_id} 已就绪（端点数 ${r.endpoint_count} · 限速 ${r.max_rps} RPS）`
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
          notice(`已入队 Web/API 托管试跑作业 ${res.job ? res.job.job_id : ""}`);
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
          notice(`已入队自主 ReAct 规划作业 ${res.job ? res.job.job_id : ""}`);
          switchView("overview");
        }
      )
    );
    taskActions.append(checkBtn, trialBtn, autoBtn);
    card.append(taskActions);

    for (const b of data.budgets.filter((item) => item.task_id === task.task_id)) {
      const block = el("div", null, "budget-block");
      block.append(el("div", `${b.level} · ${b.owner_id}`, "budget-owner"));
      const grid = el("div", null, "budget-grid");
      budgetBar(grid, "steps", b.used_steps, b.max_steps);
      budgetBar(grid, "prompt_tokens", b.used_prompt_tokens, b.max_prompt_tokens);
      budgetBar(grid, "completion_tokens", b.used_completion_tokens, b.max_completion_tokens);
      budgetBar(grid, "http_requests", b.used_http_requests, b.max_http_requests);
      block.append(grid);
      card.append(block);
    }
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
    row.append(
      el("span", new Date(event.ts).toLocaleString(), "event-time"),
      el("span", event.kind, "event-kind"),
      el("span", event.task_id, "event-task"),
      el("span", `${event.ref_id ? event.ref_id + " · " : ""}${event.payload}`, "event-payload")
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
    list.append(el("li", item));
  }
  block.append(list);
  parent.append(block);
}

function findingKey(record) {
  return `${record.task_id}:${record.finding_id}`;
}

function visibleFindings() {
  const q = searchQuery.trim().toLowerCase();
  return records.filter((r) => {
    if (selectedStatus && r.status !== selectedStatus) return false;
    if (!q) return true;
    const haystack = [
      r.title,
      r.target,
      r.vuln_class,
      r.reasoning_summary,
      ...(r.reason_codes || []),
    ]
      .join(" ")
      .toLowerCase();
    return haystack.includes(q);
  });
}

function renderFindingDetail(record) {
  const container = $("finding-detail");
  if (!record) {
    empty(container, "在左侧选择一条结论，查看推理依据、原因码与 L2 证据链。");
    return;
  }

  const head = el("div", null, "card-top");
  head.append(badge(record.status), el("span", `${record.vuln_class} · ${record.finding_id}`, "mono-meta"));

  const title = el("h2", record.title, "detail-title");
  const target = el("p", `${record.target} · ${record.task_id}`, "mono-id");

  const summaryBlock = el("div", null, "detail-block");
  summaryBlock.append(el("div", "推理摘要与裁决依据", "detail-label"), el("p", record.reasoning_summary));
  if (record.reason_codes && record.reason_codes.length) {
    const reasons = el("div", null, "reason-row");
    for (const code of record.reason_codes) {
      reasons.append(el("span", code, "code-chip"));
    }
    summaryBlock.append(reasons);
  }

  container.replaceChildren(head, title, target, summaryBlock);

  appendBulletSection(container, "待人工回答问题", record.questions_for_human);
  appendBulletSection(container, "未验证边界", record.unverified_boundaries);

  const evBlock = el("div", null, "detail-block");
  evBlock.append(el("div", `证据链（点击下钻 L2 原文 · ${record.evidence_chain.length} 项）`, "detail-label"));
  if (!record.evidence_chain.length) {
    evBlock.append(el("p", "暂无网关证据链记录。", "mono-meta"));
  } else {
    for (const ev of record.evidence_chain) {
      const btn = el("button", null, "evidence-btn");
      btn.type = "button";
      btn.append(
        el("span", `${ev.role} · principal=${ev.principal} · ${ev.gateway_evidence_id}`, "evidence-role"),
        el("span", ev.artifact_locator, "evidence-loc"),
        el("span", ev.summary, "evidence-sum")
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
      `成本统计: LLM=${c.llm_calls} 次 · Prompt=${c.prompt_tokens} · Completion=${c.completion_tokens} · HTTP=${c.http_requests_sent} 次`,
      "mono-meta"
    )
  );
  container.append(costBlock);

  const exportBlock = el("div", null, "detail-block export-bar");
  for (const fmt of [
    { id: "md", label: "下载脱敏 SRC 报告 (.md)" },
    { id: "json", label: "下载 JSON 报告 (.json)" },
  ]) {
    const btn = el("button", fmt.label, "btn btn-sm");
    btn.type = "button";
    btn.addEventListener("click", () => downloadFindingExport(btn, record.task_id, record.finding_id, fmt.id));
    exportBlock.append(btn);
  }
  container.append(exportBlock);
}

async function downloadFindingExport(button, taskId, findingId, format) {
  button.disabled = true;
  notice(`正在生成脱敏 ${format.toUpperCase()} 报告…`);
  try {
    const res = await api(
      `/api/tasks/${encodeURIComponent(taskId)}/findings/${encodeURIComponent(findingId)}/export?format=${encodeURIComponent(format)}`
    );
    const mime = format === "md" ? "text/markdown;charset=utf-8" : "application/json;charset=utf-8";
    const blob = new Blob([res.content], { type: mime });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = res.filename || `jinni-${findingId}.${format}`;
    document.body.append(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    notice(`已生成脱敏报告 ${link.download}`);
  } catch (e) {
    notice(e.message, true);
  } finally {
    button.disabled = false;
  }
}

function renderFindings() {
  const visible = visibleFindings();
  if (!visible.length) {
    selectedFindingKey = "";
  } else if (!visible.some((r) => findingKey(r) === selectedFindingKey)) {
    selectedFindingKey = findingKey(visible[0]);
  }

  const listEl = $("finding-cards");
  listEl.replaceChildren();
  for (const r of visible) {
    const key = findingKey(r);
    const isSelected = key === selectedFindingKey;
    const item = el("button", null, isSelected ? "finding-item selected" : "finding-item");
    item.type = "button";
    item.setAttribute("role", "option");
    item.setAttribute("aria-selected", String(isSelected));

    const top = el("div", null, "finding-item-top");
    top.append(badge(r.status), el("span", r.vuln_class, "mono-meta"));
    item.append(top, el("div", r.title, "finding-item-title"), el("div", r.target, "finding-item-target"));

    item.addEventListener("click", () => {
      selectedFindingKey = key;
      renderFindings();
    });
    listEl.append(item);
  }
  if (!visible.length) {
    empty(listEl, "当前筛选条件无匹配结论");
  }

  const current = visible.find((r) => findingKey(r) === selectedFindingKey) || null;
  renderFindingDetail(current);

  $("filters").replaceChildren();
  for (const status of ["", ...STATES]) {
    const count = records.filter((r) => !status || r.status === status).length;
    const b = el("button", `${status || "全部"} ${count}`, status === selectedStatus ? "active" : "");
    b.type = "button";
    b.setAttribute("aria-pressed", String(status === selectedStatus));
    b.addEventListener("click", () => {
      selectedStatus = status;
      renderFindings();
    });
    $("filters").append(b);
  }
}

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
      ? "确认有效 (CONFIRMED)" : "驳回撤回 (RETRACTED)");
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

function renderInbox(data) {
  const container = $("inbox-items");
  container.replaceChildren();

  for (const record of data.findings) {
    const card = el("article", null, "panel-card");
    const top = el("div", null, "card-top");
    top.append(badge(record.status), el("span", `${record.vuln_class} · ${record.task_id}`, "mono-meta"));
    card.append(top, el("h3", record.title, "detail-title"), el("p", record.target, "mono-id"));
    appendBulletSection(card, "待答问题", record.questions_for_human);
    appendBulletSection(card, "未验证边界", record.unverified_boundaries);
    for (const ev of record.evidence_chain) {
      const btn = el("button", null, "evidence-btn");
      btn.type = "button";
      btn.append(
        el("span", `${ev.role} · ${ev.principal}`, "evidence-role"),
        el("span", ev.artifact_locator, "evidence-loc"),
        el("span", ev.summary, "evidence-sum")
      );
      btn.addEventListener("click", () => openSlice(record.task_id, ev.artifact_locator));
      card.append(btn);
    }
    if (record.unverified_boundaries.some((v) => v.includes("STATE_MUTATING"))) {
      const by = el("input");
      by.placeholder = "审批人";
      const reason = el("input");
      reason.placeholder = "审批理由";
      const approve = el("button", "批准受控写验证");
      approve.type = "button";
      approve.addEventListener("click", () => action(approve, () => {
        if (!by.value.trim() || !reason.value.trim()) throw new Error("请填写审批人与理由");
        return api(`/api/tasks/${encodeURIComponent(record.task_id)}/hypotheses/${encodeURIComponent(record.hypothesis_id)}/approve`,
          "POST", JSON.stringify({approved_by: by.value, reason: reason.value}));
      }));
      card.append(by, reason, approve);
    }
    resolutionControls(card, record.task_id, record.finding_id, record.status === "NEEDS_HUMAN_INPUT");
    container.append(card);
  }

  for (const item of data.resumable_hypotheses || []) {
    const card = el("article", null, "panel-card");
    const top = el("div", null, "card-top");
    top.append(badge("INDETERMINATE"), el("span", `${item.vuln_class} · ${item.reason_code} · ${item.task_id}`, "mono-meta"));
    card.append(
      top,
      el("h3", item.title, "detail-title"),
      el("p", `${item.hypothesis_id} · 可刷新凭据后仅复测本假设 (epoch=${item.resume_epoch})`, "mono-id")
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
    card.append(resumeBtn);
    container.append(card);
  }

  for (const item of [...data.unknown_hypotheses, ...data.unknown_intents]) {
    const card = el("article", null, "panel-card");
    const top = el("div", null, "card-top");
    top.append(badge("UNKNOWN"), el("span", item.task_id, "mono-meta"));
    card.append(
      top,
      el("h3", item.title || "写操作/执行状态 UNKNOWN · 需人工核查恢复", "detail-title"),
      el("p", item.node_id || item.intent_id, "mono-id")
    );
    resolutionControls(card, item.task_id, item.node_id || item.intent_id, false);
    container.append(card);
  }

  if (!container.children.length) {
    empty(container, "收件箱已清空，暂无待人工补充或 UNKNOWN 挂起项。");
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
    api("/api/inbox"),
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
  renderOverview(overview);
  renderJobsPanel(jobsData.jobs || []);
  renderFindings();
  renderInbox(inbox);
  renderEval(evaluation);
  updateCounts(overview, inbox, evaluation);
  renderRuntimeAndSelectors(overview);
  await loadChatHistory();
}

function formatJobResultSummary(result) {
  if (!result || typeof result !== "object") return "";
  if (result.hypotheses_proposed !== undefined) {
    return (
      `\n自主轮次: ${result.agent_turns ?? 0} · 工具调用: ${result.tool_calls ?? 0}` +
      ` · 只读探针: ${result.probes_sent ?? 0} · 新建假设: ${result.hypotheses_proposed ?? 0}` +
      ` · 独立实证: ${result.verifications_run ?? 0} · 已实证(CONFIRMED): ${result.confirmed_count ?? 0}` +
      ` · 模式: ${result.audit_mode || "offline"}`
    );
  }
  if (result.trial_status !== undefined) {
    return (
      `\n试跑状态: ${result.trial_status} · 生成线索: ${result.findings_created ?? 0}` +
      ` · LLM: ${result.llm_calls ?? 0} · HTTP: ${result.http_requests ?? 0}` +
      ` · 模式: ${result.audit_mode || "fake"}`
    );
  }
  const reactPart =
    Number(result.agent_turns || 0) > 0
      ? ` · 自主轮次: ${result.agent_turns} · 工具调用: ${result.tool_calls ?? 0}`
      : "";
  return (
    `\n已索引端点: ${result.endpoints_indexed ?? 0} · 提取路由: ${result.routes_extracted ?? 0} · 缺鉴权线索: ${result.missing_auth_hints ?? 0}` +
    `\n候选审计: ${result.candidates_analyzed ?? 0} · 生成线索: ${result.findings_created ?? 0} · 模式: ${result.audit_mode || "offline"}${reactPart}`
  );
}

function scheduleJobsAutoRefresh(jobs) {
  const hasActive = (jobs || []).some((j) => j.status === "QUEUED" || j.status === "RUNNING");
  if (hasActive && jobsPollTimer === null) {
    jobsPollTimer = window.setInterval(async () => {
      try {
        const res = await api("/api/jobs");
        const nextJobs = res.jobs || [];
        renderJobsPanel(nextJobs);
        const stillActive = nextJobs.some(
          (j) => j.status === "QUEUED" || j.status === "RUNNING"
        );
        if (!stillActive) {
          window.clearInterval(jobsPollTimer);
          jobsPollTimer = null;
          await refresh();
        }
      } catch {
        if (jobsPollTimer !== null) {
          window.clearInterval(jobsPollTimer);
          jobsPollTimer = null;
        }
      }
    }, 1500);
  } else if (!hasActive && jobsPollTimer !== null) {
    window.clearInterval(jobsPollTimer);
    jobsPollTimer = null;
  }
}

function renderJobsPanel(jobs) {
  scheduleJobsAutoRefresh(jobs);
  const panel = $("jobs-panel");
  if (!panel) return;
  panel.replaceChildren();
  if (!jobs.length) {
    empty(panel, "暂无后台托管作业；可通过智能体对话或任务卡片启动。");
    return;
  }
  for (const job of jobs) {
    const card = el("article", null, "panel-card job-card");
    const top = el("div", null, "card-top");
    top.append(
      el("span", `${job.job_id} · ${job.task_id} · ${job.kind}`, "mono-meta"),
      badge(job.status)
    );
    const bar = el("progress");
    bar.className = "job-progress";
    bar.max = 100;
    bar.value = job.progress || 0;
    const msg = `${job.stage || "queued"} (${job.progress || 0}%) · ${job.message || ""}` + formatJobResultSummary(job.result);
    const msgNode = el("p", msg, "chat-text");
    const row = el("div", null, "actions");
    if (job.status === "QUEUED" || job.status === "RUNNING") {
      const cancelBtn = el("button", "取消作业", "btn btn-sm");
      cancelBtn.type = "button";
      cancelBtn.addEventListener("click", () =>
        action(
          cancelBtn,
          () => api(`/api/jobs/${encodeURIComponent(job.job_id)}/cancel`, "POST", "{}"),
          () => notice(`已发送取消信号：${job.job_id}`)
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
    card.append(top, bar, msgNode, row);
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
    if (!overview.tasks.length) {
      const opt = el("option", "暂无任务");
      opt.value = "";
      selectEl.append(opt);
      return;
    }
    for (const t of overview.tasks) {
      const opt = el("option", `${t.name} (${t.task_id})`);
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

  const fSelect = $("chat-finding-select");
  if (fSelect) {
    const prevF = fSelect.value;
    const activeTid = $("chat-task-select") ? $("chat-task-select").value : "";
    fSelect.replaceChildren();
    const noneOpt = el("option", "（不绑定单条结论，聊全局）");
    noneOpt.value = "";
    fSelect.append(noneOpt);
    const filtered = activeTid ? records.filter((r) => r.task_id === activeTid) : records;
    for (const r of filtered) {
      const opt = el("option", `[${r.status}] ${r.title}`);
      opt.value = r.finding_id;
      fSelect.append(opt);
    }
    if (prevF && filtered.some((r) => r.finding_id === prevF)) {
      fSelect.value = prevF;
    }
  }
}

async function loadChatHistory() {
  const container = $("chat-messages");
  if (!container) return;
  const tid = $("chat-task-select") ? $("chat-task-select").value : "";
  const url = tid ? `/api/chat/history?task_id=${encodeURIComponent(tid)}` : "/api/chat/history";
  try {
    const res = await api(url);
    chatTurns = res.turns || [];
  } catch {
    chatTurns = [];
  }
  renderChatMessages();
}

function executeChatAction(btn, act) {
  const params = act.params || {};
  if (act.type === "switch_view" && params.view) {
    switchView(params.view);
    return;
  }
  if (act.type === "run_range") {
    action(btn, () => api("/api/range-run", "POST"), (res) => {
      switchView("findings");
      notice(`本地 7 场景靶场完成 (${res.task_id})`);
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
          notice(`任务 ${params.task_id} 续跑完成`);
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
        notice(`已创建授权任务 ${res.name} (${res.task_id})`);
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

async function trackJobInChat(container, job, taskId) {
  if (!container || !job) {
    await refresh();
    notice(`已提交后台托管作业 (${taskId})`);
    return;
  }

  const card = el("div", null, "chat-bubble assistant job-card");
  const top = el("div", null, "card-top");
  const statusBadge = badge(job.status);
  top.append(statusBadge, el("span", `${job.job_id} · ${taskId}`, "mono-meta"));
  const msgNode = el("p", job.message || "作业已入队", "chat-text");
  const bar = el("progress");
  bar.className = "job-progress";
  bar.max = 100;
  bar.value = job.progress || 0;

  const actionsRow = el("div", null, "chat-actions");
  const cancelBtn = el("button", "取消作业", "btn btn-sm");
  cancelBtn.type = "button";
  cancelBtn.addEventListener("click", async () => {
    cancelBtn.disabled = true;
    try {
      await api(`/api/jobs/${encodeURIComponent(job.job_id)}/cancel`, "POST", "{}");
    } catch (err) {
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

  card.append(top, msgNode, bar, actionsRow);
  container.append(card);
  container.scrollTop = container.scrollHeight;

  for (let i = 0; i < 60; i++) {
    await new Promise((r) => setTimeout(r, 400));
    let cur;
    try {
      cur = await api(`/api/jobs/${encodeURIComponent(job.job_id)}`);
    } catch {
      return;
    }
    statusBadge.textContent = cur.status;
    statusBadge.className = "badge " + cur.status;
    bar.value = cur.progress || 0;
    msgNode.textContent =
      `${cur.stage} (${cur.progress || 0}%) · ${cur.message || ""}` +
      formatJobResultSummary(cur.result);
    if (["COMPLETED", "FAILED", "CANCELLED"].includes(cur.status)) {
      cancelBtn.disabled = true;
      await refresh();
      if ($("chat-task-select")) $("chat-task-select").value = taskId;
      notice(`托管作业 ${cur.job_id} 状态: ${cur.status}`);
      return;
    }
  }
}

async function launchManagedMission(btn, params) {
  const container = $("chat-messages");
  btn.disabled = true;
  notice("正在自动建项并提交后台托管作业…");
  try {
    const res = await api("/api/missions/launch", "POST", JSON.stringify(params));
    await trackJobInChat(container, res.job, res.task_id);
  } catch (e) {
    notice(e.message, true);
    btn.disabled = false;
  }
}

async function runManagedTrialFromChat(btn, params) {
  const container = $("chat-messages");
  btn.disabled = true;
  notice("正在自检授权与网关并入队 Web/API 托管试跑…");
  try {
    const res = await api(
      `/api/tasks/${encodeURIComponent(params.task_id)}/run-trial`,
      "POST",
      JSON.stringify({ scheme: params.scheme || "https" })
    );
    await trackJobInChat(container, res.job, res.task_id);
  } catch (e) {
    notice(e.message, true);
    btn.disabled = false;
  }
}

async function runAutonomousFromChat(btn, params) {
  const container = $("chat-messages");
  btn.disabled = true;
  notice("正在启动多轮自主 Web/API 规划挖掘（ReAct）…");
  try {
    const res = await api(
      `/api/tasks/${encodeURIComponent(params.task_id)}/run-autonomous`,
      "POST",
      JSON.stringify({ scheme: params.scheme || "https" })
    );
    await trackJobInChat(container, res.job, res.task_id);
  } catch (e) {
    notice(e.message, true);
    btn.disabled = false;
  }
}

function renderChatMessages() {
  const container = $("chat-messages");
  if (!container) return;
  container.replaceChildren();
  if (!chatTurns.length) {
    const welcome = el("div", null, "chat-bubble assistant");
    welcome.append(
      el("div", "Jinni 研究副驾驶", "chat-role"),
      el(
        "p",
        "你好！我会基于当前脱敏后的任务账本、结论状态和证据摘要陪你一起分析，也可以直接给出可点击的工作台快捷按钮。点击上方快捷提问或输入问题开始吧。",
        "chat-text"
      )
    );
    container.append(welcome);
    return;
  }
  for (const turn of chatTurns) {
    if (turn.user_message) {
      const u = el("div", null, "chat-bubble user");
      u.append(el("div", "你", "chat-role"), el("p", turn.user_message, "chat-text"));
      container.append(u);
    }
    if (turn.reply) {
      const a = el("div", null, "chat-bubble assistant");
      const modeTag =
        turn.mode === "live"
          ? "在线智能体"
          : turn.mode === "offline_fallback"
            ? "离线降级"
            : "离线副驾驶";
      a.append(el("div", `Jinni · ${modeTag}`, "chat-role"), el("p", turn.reply, "chat-text"));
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
  }
  container.scrollTop = container.scrollHeight;
}

async function sendChatMessage(rawText) {
  const input = $("chat-input");
  const sendBtn = $("chat-send");
  const text = (rawText !== undefined ? rawText : input.value || "").trim();
  if (!text) return;
  const tid = $("chat-task-select") ? $("chat-task-select").value || null : null;
  const fid = $("chat-finding-select") ? $("chat-finding-select").value || null : null;

  sendBtn.disabled = true;
  if (rawText === undefined) input.value = "";
  chatTurns.push({ user_message: text, reply: "正在思考…", suggested_actions: [], mode: "pending" });
  renderChatMessages();
  try {
    const res = await api(
      "/api/chat",
      "POST",
      JSON.stringify({ message: text, task_id: tid, finding_id: fid })
    );
    chatTurns[chatTurns.length - 1] = {
      user_message: text,
      reply: res.reply,
      suggested_actions: res.suggested_actions || [],
      mode: res.mode || "offline",
    };
    renderChatMessages();
  } catch (e) {
    chatTurns.pop();
    renderChatMessages();
    notice(e.message, true);
  } finally {
    sendBtn.disabled = false;
  }
}

async function openAgentTrace(button, taskId) {
  const request = ++sliceRequest;
  previousFocus = document.activeElement;
  $("drawer").hidden = false;
  $("drawer").focus();
  $("slice-locator").textContent = `AGENT_STEP 推理轨迹 · ${taskId}`;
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
      $("slice-text").append(el("span", "该任务暂无自主规划 AGENT_STEP 记录。"));
      return;
    }
    for (const s of steps) {
      const line =
        `[Turn ${s.turn ?? "?"}] action=${s.action || ""}\n` +
        `  thought: ${s.thought || ""}\n` +
        `  args: ${JSON.stringify(s.args || {})}\n` +
        `  obs: ${s.observation_preview || ""}\n\n`;
      $("slice-text").append(el("span", line));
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
  previousFocus = document.activeElement;
  $("drawer").hidden = false;
  $("drawer").focus();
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

function closeDrawer() {
  ++sliceRequest;
  $("drawer").hidden = true;
  previousFocus?.focus();
}

function stepFindingSelection(delta) {
  const visible = visibleFindings();
  if (!visible.length) return;
  const idx = visible.findIndex((r) => findingKey(r) === selectedFindingKey);
  const nextIdx = idx < 0 ? 0 : Math.max(0, Math.min(visible.length - 1, idx + delta));
  selectedFindingKey = findingKey(visible[nextIdx]);
  renderFindings();
  const activeItem = $("finding-cards").querySelector(".finding-item.selected");
  if (activeItem && typeof activeItem.scrollIntoView === "function") {
    activeItem.scrollIntoView({ block: "nearest" });
  }
}

$("close-drawer").addEventListener("click", closeDrawer);

document.addEventListener("keydown", (e) => {
  if (!$("drawer").hidden) {
    if (e.key === "Escape") closeDrawer();
    if (e.key === "Tab") {
      e.preventDefault();
      $("close-drawer").focus();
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

$("refresh").addEventListener("click", () => action($("refresh"), refresh));
$("run-eval").addEventListener("click", () =>
  action($("run-eval"), async () => renderEval(await api("/api/eval", "POST")))
);
$("load-demo").addEventListener("click", () =>
  action($("load-demo"), () => api("/api/demo", "POST"), (res) => {
    notice(`已加载演示任务 ${res.task_id}`);
  })
);
$("run-range").addEventListener("click", () =>
  action(
    $("run-range"),
    () => api("/api/range-run", "POST"),
    (res) => {
      switchView("findings");
      notice(
        `本地 7 场景靶场完成 (${res.task_id}) · LLM=${res.llm_calls} · HTTP=${res.http_requests}`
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
      notice(`已创建授权任务 ${res.name} (${res.task_id})`);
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
        `已导入至 ${res.task_id} · snapshot=${res.snapshot_id} · ${res.delta_empty ? "无增量变化" : `新增 ${res.added} / 变更 ${res.changed}`}`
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
    if (e.key === "Enter" && !e.shiftKey) {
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
    loadChatHistory();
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
        notice(`已创建授权任务 ${res.name} (${res.task_id})`);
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
      notice(`本地 7 场景靶场完成 (${res.task_id})`);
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
