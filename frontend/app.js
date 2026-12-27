'use strict';
const $ = id => document.getElementById(id);
let auditData = null, patch = null, sourceHtml = '', eventStream = null, operation = 0;
let controller = null, reviewOperation = 0, reviewQueue = Promise.resolve();
const labels = {perceivable:'可感知',operable:'可操作',understandable:'可理解',robust:'稳健',overall:'综合评分'};
const severity = {critical:'严重',high:'高',medium:'中',low:'低'};
const status = message => { $('status').textContent = message; };
const node = (tag, text, className) => { const item = document.createElement(tag); if (text !== undefined) item.textContent = text; if (className) item.className = className; return item; };
async function request(path, body, options = {}) {
  const response = await fetch(path, {...options, ...(body !== undefined ? {method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)} : {})});
  if (!response.ok) {
    let message = `请求失败 (${response.status})`;
    try { const data = await response.json(); message = typeof data.detail === 'string' ? data.detail : `${message}：请检查输入与必填字段`; } catch (_) { /* non-JSON error */ }
    throw new Error(message);
  }
  return response;
}
function resetPatch() {
  patch = null; $('reviewCheck').checked = false; $('reviewBtn').disabled = true; $('exportBtn').disabled = true;
  $('repairContent').classList.add('hidden'); $('patchStatus').textContent = '尚未生成补丁';
  $('before').removeAttribute('srcdoc'); $('after').removeAttribute('srcdoc');
  $('before').src = 'about:blank'; $('after').src = 'about:blank';
}
function invalidate() {
  operation++; controller?.abort(); if (eventStream) { eventStream.close(); eventStream = null; }
  auditData = null; resetPatch(); $('result').classList.add('hidden'); $('auditBtn').disabled = false; $('urlBtn').disabled = false;
}
async function action(work) {
  try { await work(); } catch (error) { if (error.name !== 'AbortError') status(error.message); }
}
async function loadSnapshot(name) {
  invalidate(); const version = operation;
  await action(async () => {
    let response;
    try {
      response = await request(`/snapshots/${encodeURIComponent(name)}`, undefined, {cache:'no-store'});
    } catch (error) {
      if (error.message.includes('(404)')) {
        status('离线样例暂不可用，请粘贴 HTML 或上传文件。');
        return;
      }
      throw error;
    }
    const html = await response.text();
    if (version !== operation) return;
    $('htmlInput').value = html;
    document.querySelectorAll('[data-snapshot]').forEach(button => button.setAttribute('aria-pressed', String(button.dataset.snapshot === name)));
    status(`已载入离线样例：${name}。点击开始审计。`);
  });
}
function trace(text) { $('trace').append(node('li', text)); }
function connectEvents(taskId) {
  if (eventStream) eventStream.close();
  // 四阶段进度条：parse → rules → score → done
  const stages = ['parse', 'rules', 'score', 'done'];
  stages.forEach(s => { const el = document.getElementById(`stage-${s}`); if (el) el.classList.remove('active', 'done'); });
  const stream = new EventSource(`/api/audits/${encodeURIComponent(taskId)}/stream`); eventStream = stream;
  stages.forEach(type => stream.addEventListener(type, event => {
    const el = document.getElementById(`stage-${type}`);
    if (el) { el.classList.add('active', 'done'); }
    try { const data = JSON.parse(event.data); trace(`${type} · ${data.message || JSON.stringify(data)}`); }
    catch (_) { trace(`${type} · ${event.data}`); }
    if (type === 'done') { stream.close(); if (eventStream === stream) eventStream = null; }
  }));
  // reader 是可选附加事件（不在四阶段内）
  stream.addEventListener('reader', event => {
    try { const data = JSON.parse(event.data); trace(`reader · ${data.message}`); }
    catch (_) { trace(`reader · ${event.data}`); }
  });
  stream.onerror = () => { trace('SSE 连接中断；审计结果已保存在本地，可重新审计。'); stream.close(); };
}
async function audit(fromUrl = false) {
  invalidate(); const version = operation; controller = new AbortController();
  $('auditBtn').disabled = true; $('urlBtn').disabled = true; $('trace').replaceChildren();
  status(fromUrl ? '正在安全抓取公开页面…' : '正在解析 HTML 并执行确定性规则…');
  try {
    const body = fromUrl ? {url:$('urlInput').value} : {html:$('htmlInput').value,source:'paste'};
    const response = await request(fromUrl ? '/api/audits/url' : '/api/audits', body, {signal:controller.signal});
    let payload = await response.json();
    if (version !== operation) return;
    // The persisted endpoint returns {html, result}. Retain compatibility with a direct result response.
    if (fromUrl && payload.task_id && !payload.result) {
      payload = await (await request(`/api/audits/${encodeURIComponent(payload.task_id)}`)).json();
      if (version !== operation) return;
    }
    const data = payload.result || payload;
    auditData = data;
    const savedHtml = payload.html || payload.source_html || data.html || (fromUrl ? '' : body.html);
    $('htmlInput').value = savedHtml;
    sourceHtml = savedHtml;
    render(data); connectEvents(data.task_id);
    status(`审计完成：发现 ${data.findings.length} 个问题。结果与事件已保存在本机。`);
    $('resultTitle').focus({preventScroll:true});
  } catch (error) { if (error.name !== 'AbortError') status(error.message); }
  finally { if (version === operation) { $('auditBtn').disabled = false; $('urlBtn').disabled = false; } }
}
function locate(line) {
  $('sourceCode').querySelectorAll('.selected').forEach(item => item.classList.remove('selected'));
  const target = $(`source-line-${Math.max(1, Number(line) || 1)}`);
  if (target) { target.classList.add('selected'); target.scrollIntoView({block:'nearest',behavior:'smooth'}); }
}
function locateSelector(selector) {
  if (!selector || !sourceHtml) return;
  try {
    const parsed = new DOMParser().parseFromString(sourceHtml, 'text/html');
    const target = parsed.querySelector(selector);
    if (!target) return;
    const offset = sourceHtml.indexOf(target.outerHTML);
    if (offset >= 0) locate(sourceHtml.slice(0, offset).split('\n').length);
  } catch (_) { /* invalid selectors are backend data, so leave the source unchanged */ }
}
function renderFindings() {
  const root = $('findings'); root.replaceChildren();
  const filter = $('ruleFilter').value;
  const findings = auditData.findings.filter(f => filter === 'all' || f.rule === filter);
  if (!findings.length) root.append(node('p', filter === 'all' ? '✓ 本工具覆盖的规则中未发现问题。' : '该规则没有发现问题。'));
  findings.forEach(finding => {
    const item = node('article', undefined, 'finding');
    const head = node('div', undefined, 'finding-head');
    head.append(node('span', `! ${severity[finding.severity] || finding.severity}`, 'severity'),node('code',finding.rule));
    const jump = node('button', `第 ${finding.line} 行 ↗`, 'line-link'); jump.type = 'button'; jump.onclick = () => locate(finding.line); head.append(jump);
    item.append(head, node('p',finding.message),node('code',finding.selector,'selector'));
    if (finding.suggested_fix) item.append(node('p',`建议：${finding.suggested_fix}`,'muted'));
    root.append(item);
  });
}
function renderDiff(diff) {
  const root = $('diff');
  root.replaceChildren();
  for (const line of String(diff || '没有源码变更。').split('\n')) {
    const kind = line.startsWith('-') && !line.startsWith('---') ? 'diff-remove' : line.startsWith('+') && !line.startsWith('+++') ? 'diff-add' : 'diff-context';
    root.append(node('div', line, kind));
  }
}

function renderSandbox(patchId) {
  for (const side of ['before', 'after']) {
    const frame = $(side);
    frame.setAttribute('sandbox', '');
    frame.removeAttribute('srcdoc');
    frame.src = `/api/repairs/${encodeURIComponent(patchId)}/preview/${side}`;
  }
}

function render(data) {
  $('result').classList.remove('hidden'); $('findingCount').textContent = `${data.findings.length} 项问题`;
  const scores = $('scores'); scores.replaceChildren();
  for (const key of ['overall','perceivable','operable','understandable','robust']) {
    const item = node('div',undefined,'score'); item.append(node('span',labels[key]),node('strong',String(data.scores[key] ?? '—')),node('small','/ 100')); scores.append(item);
  }
  const code = $('sourceCode'); code.replaceChildren();
  sourceHtml.split('\n').forEach((text,index) => { const row = node('span',undefined,'source-line'); row.id = `source-line-${index+1}`; row.append(node('span',String(index+1),'line-number'),document.createTextNode(text || ' ')); code.append(row); });
  renderFindings();
  $('focusPath').replaceChildren();
  data.focus_path.forEach(item => {
    const li = node('li'); const jump = node('button',`Tab ${item.order} · ${item.element} · ${item.name}`,'focus-link'); jump.type = 'button';
    jump.onclick = () => locate(item.line || 1); li.append(jump,node('code',item.selector,'selector')); $('focusPath').append(li);
  });
  if (!data.focus_path.length) $('focusPath').append(node('li','没有可进入的静态焦点。'));
  $('reader').replaceChildren(...data.screen_reader_sequence.map(text => node('li',text)));
  $('speakBtn').disabled = !('speechSynthesis' in window);
  $('contrast').replaceChildren();
  data.contrast_examples.forEach(item => {
    const row = node('tr');
    [item.selector,`${item.foreground} / ${item.background}`,`${item.ratio}:1`,`${item.threshold}:1`,item.passes?'✓ 通过':'! 不通过',item.suggested_color || item.suggestion || '—'].forEach(text => row.append(node('td',String(text))));
    $('contrast').append(row);
  });
  if (!data.contrast_examples.length) { const row = node('tr'); const cell = node('td','未找到支持的内联颜色证据；外部 CSS 需浏览器或人工检查。'); cell.colSpan = 6; row.append(cell); $('contrast').append(row); }
}
async function repair() {
  if (!auditData) return status('请先完成审计。');
  const version = operation; $('repairBtn').disabled = true;
  try {
    const data = await (await request('/api/repairs',{html:sourceHtml,task_id:auditData.task_id,finding_ids:auditData.findings.map(f => f.id)})).json();
    if (version !== operation) return;
    resetPatch(); patch = data; $('repairContent').classList.remove('hidden');
    renderDiff(data.diff);
    renderSandbox(data.patch_id);
    $('patchStatus').textContent = `AI 修复草案已生成 · ${data.changed_findings.length} 项规则修复 · 待人工复核`;
    status('请检查差异、图片说明和按钮含义，勾选后点击“确认人工复核”。');
  } finally { $('repairBtn').disabled = false; }
}
async function review() {
  if (!patch || !$('reviewCheck').checked) return;
  const version = operation, reviewVersion = ++reviewOperation, current = patch;
  current.approved = false; $('reviewBtn').disabled = true; $('exportBtn').disabled = true;
  const pending = reviewQueue.then(async () => {
    const response = await request(`/api/repairs/${encodeURIComponent(current.patch_id)}/review`,{approved:true});
    const state = await response.json();
    if (version !== operation || reviewVersion !== reviewOperation || patch !== current || !$('reviewCheck').checked) return;
    if (state.patch_id !== current.patch_id || state.status !== 'APPROVED') throw new Error('后端未确认人工复核状态。');
    current.approved = true; $('exportBtn').disabled = false; $('patchStatus').textContent = '人工复核已确认 · 允许导出'; status('复核状态已保存，可以下载 HTML。');
  });
  reviewQueue = pending.catch(() => {});
  try { await pending; }
  finally { if (version === operation && reviewVersion === reviewOperation && patch === current) $('reviewBtn').disabled = !$('reviewCheck').checked || current.approved === true; }
}
async function exportHtml() {
  if (!patch?.approved) return status('请先完成人工复核。');
  const patchId = patch.patch_id;
  const response = await request(`/api/repairs/${encodeURIComponent(patchId)}/export`,{approved:true});
  if (!response.headers.get('content-type')?.toLowerCase().includes('text/html')) {
    throw new Error('导出接口未返回 HTML 文件。');
  }
  const blob = await response.blob(); const url = URL.createObjectURL(blob); const link = node('a');
  link.href = url; link.download = 'a11yguard-fixed.html'; document.body.append(link); link.click(); link.remove(); setTimeout(() => URL.revokeObjectURL(url),1000);
  status('已下载修复后的 HTML。');
}
$('auditBtn').onclick = () => audit(); $('urlBtn').onclick = () => audit(true);
$('repairBtn').onclick = () => action(repair); $('reviewBtn').onclick = () => action(review); $('exportBtn').onclick = () => action(exportHtml);
$('reviewCheck').onchange = () => {
  const wantsApproval = $('reviewCheck').checked;
  $('reviewBtn').disabled = !patch || !wantsApproval || !!patch.approved;
  if (!wantsApproval && patch?.approved) {
    const current = patch; const version = operation; const reviewVersion = ++reviewOperation;
    $('exportBtn').disabled = true;
    reviewQueue = reviewQueue.then(async () => {
      const response = await request(`/api/repairs/${encodeURIComponent(current.patch_id)}/review`,{approved:false});
      const state = await response.json();
      if (version !== operation || reviewVersion !== reviewOperation || patch !== current) return;
      if (state.status !== 'REVIEW_PENDING') throw new Error('后端未确认撤销复核状态。');
      current.approved = false; $('reviewBtn').disabled = false; status('已撤销人工复核。');
    }).catch(error => status(error.message));
  }
};
$('htmlInput').addEventListener('input', () => { invalidate(); status('源码已修改，请重新审计。'); });
$('ruleFilter').onchange = () => { if (auditData) renderFindings(); };
$('fileInput').onchange = () => action(async () => {
  const file = $('fileInput').files[0]; if (!file) return;
  if (file.size > 1000000 || !/\.html?$/i.test(file.name)) throw new Error('请选择小于 1 MB 的 HTML 文件。');
  invalidate(); const version = operation; const text = await file.text(); if (version !== operation) return;
  $('htmlInput').value = text; status(`已载入 ${file.name}，点击开始审计。`);
});
$('speakBtn').onclick = () => { if (!auditData || !window.speechSynthesis) return; speechSynthesis.cancel(); const speech = new SpeechSynthesisUtterance(auditData.screen_reader_sequence.join('。')); speech.lang = 'zh-CN'; speechSynthesis.speak(speech); };
window.addEventListener('pagehide',() => { controller?.abort(); eventStream?.close(); window.speechSynthesis?.cancel(); });
document.querySelectorAll('[data-snapshot]').forEach(button => button.onclick = () => loadSnapshot(button.dataset.snapshot));
loadSnapshot('01-campus-course.html');
