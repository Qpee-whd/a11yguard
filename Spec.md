# A11yGuard MVP 规范

## 1. 项目边界

A11yGuard 是面向单页 HTML 的无障碍体检和修复预览工具。用户可粘贴 HTML、上传 `.html`、审计四套离线快照或抓取公开 HTTP/HTTPS 页面。目标是把确定性 WCAG 检查、可解释报告、安全修复预览和人工复核串成一条闭环。

MVP 必做包含对比度计算、图片 alt、按钮和链接可访问名称、键盘语义、正值 tabindex、标题层级、模拟读屏、健康分、Diff、sandbox 预览、HITL 导出门、SSRF 防护、离线修复和 pytest 红线测试。浏览器扩展、多浏览器 Runner、分布式爬虫、账号租户、复杂 Shadow DOM 和全量 axe 规则进入 V2。

## 2. SDD 契约

核心角色为普通使用者、人工复核者和系统服务。SQLite 使用 WAL，四张核心表为 `audit_tasks`、`audit_findings`、`repair_patches`、`event_logs`。

状态约定为 `DRAFT -> RUNNING -> REVIEW_PENDING -> APPROVED`。同步审计会先持久化 DRAFT，再持久化 RUNNING，并在计算完成后进入 REVIEW_PENDING；每次状态跃迁同时写入 event_logs，便于重放和审计。复核者可撤销复核，使补丁状态退回 REVIEW_PENDING；退回后导出再次返回 422。只有数据库中的补丁 APPROVED 状态允许导出。

接口包括 `POST /api/audits`、`POST /api/audits/url`、`GET /api/audits/{task_id}/stream`、`POST /api/repairs`、`POST /api/repairs/{patch_id}/review`、`POST /api/repairs/{patch_id}/export` 和 `GET /api/health`。

业务不变量如下。

1. 对比度和评分由 Python 确定性代码计算。
2. URL 抓取必须拒绝回环、内网、链路本地、保留和多播地址。
3. 修复白名单禁止脚本、事件属性和 `javascript:`，未人工确认导出返回 HTTP 422。输入 HTML 可以包含待移除的主动内容；修复先净化，再校验输出。危险原始 HTML 不等于客户端可提交任意补丁，当前接口不接受客户端 `fixed_html`。输出校验失败才返回 403，不能把原始脚本输入的净化成功误报为 403。
4. 任务和修复结果保留可追溯 ID，SSE 事件按解析、规则、评分、完成顺序发送。

## 3. 规则和评分

普通文字（含按钮文字）对比度最低 4.5:1；大字（至少 24px，或粗体至少约 18.67px）最低 3.0:1。非文本 UI 的 3.0:1 规则不等于所有按钮文字都可用 3.0:1。四维启发式健康分的权重为可感知 0.30、可操作 0.30、可理解 0.25、稳健 0.15。示例 `#9ca3af` 对 `#ffffff` 按标准公式约为 **2.54:1**，判定违规；课程资料中的 2.68:1 为数值勘误，程序不硬编码该错误结果。

## 4. 验收红线

- 4 套快照均可审计。
- 对比度计算误差小于 0.01。
- 缺 alt、空名称、假按钮、正值 tabindex、标题跳级均能定位到元素。
- 页面展示行号、选择器、焦点序号、模拟读屏序列和四维分数。
- 本地模板在没有 API Key 时仍可生成语义补丁。
- 修复输出统一 Diff，并在两个空 sandbox iframe 中通过独立预览 URL 对照显示；预览接口仅返回净化后的 HTML，响应 CSP 额外禁止脚本、同源权限、表单和外部资源。
- 恶意修复载荷返回 403，未人工复核导出返回 422。
- 至少 8 条 pytest 红线用例通过。
