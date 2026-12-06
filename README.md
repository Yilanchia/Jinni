# Jinni：本地证据驱动的 API 授权审计工作台

Jinni 是一个离线优先的 Python 项目：将 HAR 或本地靶场观测转换为证据图，
生成授权验证候选，通过独立 Verifier 进行差分裁决，并保留账本与原文溯源。

## 架构

- **配置装配层**：`common/config.py` 读取 TOML；`kernel/runtime.py` 管理资源生命周期，
  装配 Writer、CAS、网关或 ReplayEgress、LLM 路由器与 Supervisor。
- **证据与状态**：脱敏材料进入内容寻址 CAS；EKG / PTG、StepIntent / StepReceipt、
  预算和审计事件统一通过单写者 Writer 入库。冻结契约与账本表结构保持稳定。
- **推理与裁决**：L3 Extractor 仅输出受限结构化事实；Workers 只能提出候选，
  CONFIRMED 必须经过独立 Verifier。缺证据、共享租户未知和认证边界会保守降级。
- **执行边界**：ReplayEgress 完全离线；HttpGatewayClient 接入现有 Scope、TLS、
  会话库、幂等、限流与预算守卫。
- **可视化**：原生 HTML/CSS/JS 四视图工作台，支持任务预算、结论筛选、L2 溯源、
  人工问题收件箱、黄金集评测、演示数据和 HAR 上传。无需 Node/npm。

## 安装与运行环境

使用 Python 3.12 和 [uv](https://docs.astral.sh/uv/getting-started/installation/)。
Windows PowerShell 中进入项目目录后执行：

```powershell
cd D:\jinni
$env:UV_LINK_MODE="copy"
uv sync --python 3.12
```

`uv run` 会按锁文件准备依赖。首次安装需要访问 Python 包源；fake 验证阶段不调用公网服务。

## 双击体验本地工作台

双击项目根目录的 `start-jinni.bat`。启动器检查 uv，设置 `UV_LINK_MODE=copy`，
加载四类演示结论，并打开 `http://127.0.0.1:8080`。也可运行：

```powershell
uv run jinni ui --data-dir data --demo
```

默认只绑定 `127.0.0.1`，空库会自动灌入演示；重复加载不会重复建演示任务。
加 `--no-browser` 可关闭自动打开浏览器。按 Ctrl+C 停止。
原有 `jinni web` 只读页面仍然可用。

## 配置与自检

```powershell
Copy-Item examples/jinni.example.toml jinni.toml
uv run jinni doctor --config jinni.toml
```

`data_dir` 相对于 TOML 文件目录解析；运行工作台时请传入相同的数据目录。
`gateway_url` 可选，通用运行时在配置后使用 HttpGatewayClient，否则使用 ReplayEgress。
Doctor 检查 TOML、已有数据库 WAL、可选网关 `/health` 和各环境变量是否非空；
不存在的数据库显示 `uninitialized`，不会为自检创建数据库；离线网关显示 `offline`。
已存在的非 WAL 数据库、在线但不健康的网关、远程 live 槽位缺少密钥会让自检返回非零。

`[llm] mode` 支持 `fake` 和 `openai_compatible`，`extractor` 与 `worker` 各自配置
`base_url`、`model`、`api_key_env`；Supervisor 共用 worker 槽位。
默认读取 `JINNI_EXTRACTOR_API_KEY`、`JINNI_LLM_API_KEY`，也可以指定其他环境变量名。
TOML 不接受明文 `api_key` 字段；配置打印、doctor 输出和账本都不会包含密钥值。
环境变量值在装配时读取，不从 `.env` 自动加载，也不创建或保存 API 密钥。
本地 Ollama 可使用 `http://127.0.0.1:11434/v1`，不设密钥时使用非秘密占位值。
兼容 API 的地址和模型名请以服务方提供的信息为准，模板中提供了替换示例。

`[budget]` 设置 `max_steps`、`max_prompt_tokens`、`max_completion_tokens`、
`max_http_requests`。LLM 调用、网关请求和失败重试均通过现有预算机制记账。
`examples/` 同时提供 scope、budget、principals 和 authorization 独立模板。

## 本地靶场端到端运行

```powershell
uv run jinni range run --config jinni.toml --llm-mode fake
uv run jinni ui --data-dir data
```

默认使用内置 ASGI 靶场与专用进程内安全网关，无需 Docker、网关服务或 API 密钥。
执行 EKG 增量 → L3 Extractor → Workers → 网关回放 → 独立 Verifier → 账本入库，
覆盖 BOLA、共享租户、未认证账单、软 404、GraphQL、CSRF、WAF 七个场景。
命令输出 task_id、各场景结果和成本，工作台可直接查看结论和 L2 证据。
fake 的 Token 数是测试用量，不代表真实账单；结论来自实际靶场响应的独立裁决。

`range_backend="asgi"` 时 `range_url` 是虚拟回环 origin，不会连接该端口。
如需连接另行启动的同款本地靶场，设置 `range_backend="loopback"` 和
`range_url="http://127.0.0.1:8000"`；可先运行：

```powershell
uv run uvicorn jinni.kernel.range_app:app --host 127.0.0.1 --port 8000
```

靶场 URL 只允许数字回环 IP，拒绝公网、私网与域名；重定向不自动跟随。
`range run` 使用独立进程内网关，不使用通用 `gateway_url`；若配置该字段，也必须为回环地址。
专用回环放行只存在于本地靶场装配中，普通安全网关的公网执行防护保持不变。

需要真实模型时显式传 `--llm-mode live`，它映射到 `openai_compatible` 模式；
这会调用你配置的模型服务，并将允许的脱敏材料发送给该服务。
命令默认始终是 fake，避免仅修改配置就意外触发模型调用。
模型结果可能降级或未提出候选，请查看账本中的结果和审计事件。

## 离线 HAR 分析

最便捷的入口是工作台「评测与本地操作台」上传 `.har`，上限 8 MiB。
原始 HAR 留在内存中，只有现有 sanitizer 的输出进入 CAS；
缺少跨主体或负对照样本时会保守降级，不向目标发起公网请求。

也可以使用现有 CLI 分步分析。先按实际授权目标修改 scope 模板：

```powershell
uv run jinni init --data-dir data
uv run jinni task create --name "HAR 分析" --scope examples/scope.example.toml --budget examples/budget.example.toml --data-dir data
# 将下面的 TASK_ID 替换为上一条命令输出的 task_id
uv run jinni import har TASK_ID capture.har --principal user_a --data-dir data
uv run jinni principals set TASK_ID examples/principals.example.toml --data-dir data
uv run jinni hypothesize TASK_ID --data-dir data
# 将 HYPOTHESIS_ID 替换为输出的 hypothesis_id；replay.yaml 需准备本地对照响应。
uv run jinni verify TASK_ID HYPOTHESIS_ID --replay-script replay.yaml --data-dir data
uv run jinni findings TASK_ID --format md --data-dir data
```

不提供 replay 脚本时，缺失对照响应会降级，不能据此确认漏洞。
真实目标执行还需要有效书面授权与隔离网关；authorization 模板默认 `authorized=false`，
不能用模板替代授权。当前 `verify --real` 仅执行准入检查，尚未配置真实执行后端。

## 测试

```powershell
$env:UV_LINK_MODE="copy"
uv run pytest -m "not docker"
uv run ruff check src tests docker/range
uv run mypy --strict src/jinni/contracts src/jinni/ledger
```

Docker 用例单独通过 `-m docker` 选择，需预先准备 Docker 隔离环境。
