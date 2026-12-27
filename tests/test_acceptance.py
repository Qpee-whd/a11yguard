"""Real invariants: WCAG arithmetic, persistent HITL, isolation and SSE replay."""
import json
import math
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from a11yguard.audit import audit_html, contrast_ratio
from a11yguard.main import app
from a11yguard.repairs import generate_repair
from a11yguard.security import SecurityError, validate_public_url, validate_repair_html

BAD = '''<h1>标题</h1>
<p style="color:#9ca3af;background:#ffffff">正文</p>
<img src="x">
<button></button>
<div onclick="go()">打开</div>
<button tabindex="3">下一个</button>
<h3>跳级</h3>'''

@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setenv('A11YGUARD_DB', str(tmp_path / 'test.sqlite3'))
    with TestClient(app) as instance:
        yield instance


def test_embedded_simple_selectors_are_used_for_contrast():
    html = '''<style>.muted { color: #9ca3af; } #panel { background-color: #ffffff; } p { font-size: 16px; }</style>
    <p class="muted" id="panel">正文</p>'''
    result = audit_html(html, 'style-test')
    example = next(row for row in result['contrast_examples'] if row['foreground'] == '#9ca3af')
    assert example['selector'].endswith('p:nth-of-type(1)')
    assert example['foreground'] == '#9ca3af'
    assert example['background'] == '#ffffff'
    assert example['passes'] is False
    sources = result['summary']['style_sources']
    assert sources['inline_only'] is False
    assert sources['class_selectors_parsed'] == 3
    assert '组合选择器' in result['summary']['coverage']


def test_contrast_wcag_reference(): 
    # Compute independently from the sRGB definition; never encode course typo 2.68.
    linear = [(c / 255 / 12.92 if c / 255 <= .04045 else ((c / 255 + .055) / 1.055) ** 2.4) for c in (156, 163, 175)]
    expected = 1.05 / (sum(c * w for c, w in zip(linear, (.2126, .7152, .0722))) + .05)
    assert math.isclose(contrast_ratio((156, 163, 175), (255, 255, 255)), expected, abs_tol=.005)
    assert round(expected, 2) == 2.54
    assert contrast_ratio((0, 0, 0), (255, 255, 255)) == 21
    assert contrast_ratio((255, 255, 255), (0, 0, 0)) == 21


def test_all_rules_and_real_line_numbers():
    findings = audit_html(BAD, 'test')['findings']
    assert {'contrast', 'image-alt', 'name', 'keyboard', 'focus-order', 'heading-order'} <= {f['rule'] for f in findings}
    assert next(f for f in findings if f['rule'] == 'image-alt')['line'] == 3
    assert len({f['selector'] for f in findings if f['rule'] == 'name'}) == 1


def test_repair_uses_exact_nodes_and_passes_contrast():
    html = '<p>不变</p><p style="color:#9ca3af;background:white">修复</p><img alt="保留" src="a"><img src="b">'
    findings = audit_html(html, 't')['findings']
    patch = generate_repair(html, findings, 'patch')
    from bs4 import BeautifulSoup
    soup = BeautifulSoup(patch['fixed_html'], 'html.parser')
    assert soup.find_all('p')[0].get('style') is None
    assert soup.find_all('img')[0]['alt'] == '保留'
    assert soup.find_all('img')[1].get('alt')
    assert not any(f['rule'] == 'contrast' for f in audit_html(patch['fixed_html'], 'after')['findings'])
    assert patch['status'] == 'REVIEW_PENDING'
    assert patch['diff']


def test_button_text_uses_normal_threshold():
    result = audit_html('<button style="color:#888;background:#fff">购买</button>', 't')
    assert result['contrast_examples'][0]['threshold'] == 4.5


def test_focus_order_excludes_disabled_and_negative():
    html = '<a href="/">普通</a><button disabled>禁用</button><div tabindex="2">第二</div><button tabindex="1">第一</button><button tabindex="-1">跳过</button>'
    path = audit_html(html, 't')['focus_path']
    assert [item['element'] for item in path] == ['button', 'div', 'a']


@pytest.mark.parametrize('url', ['http://127.0.0.1', 'http://localhost', 'http://[::1]', 'ftp://example.com'])
def test_ssrf_blocks_non_public(url):
    with pytest.raises(SecurityError):
        validate_public_url(url)


@pytest.mark.parametrize('html', ['<script>alert(1)</script>', '<button onclick="go()">x</button>', '<a href="javascript:alert(1)">x</a>'])
def test_dangerous_patch_validation(html):
    with pytest.raises(SecurityError):
        validate_repair_html(html)


def test_offline_repair_sanitizes_source_scripts():
    source = BAD + '<script>alert(1)</script>'
    result = generate_repair(source, audit_html(source, 't')['findings'], 'p')
    validate_repair_html(result['fixed_html'])
    assert '<script' not in result['preview_before'].lower()
    assert 'onclick=' not in result['fixed_html'].lower()
    assert 'Content-Security-Policy' in result['preview_after']


def test_clickable_fake_navigation_becomes_keyboard_accessible_link():
    source = '<div onclick="location.hash=\'course-list\'" data-href="#course-list" tabindex="2">跳转到课程列表</div><section><div id="course-list">课程列表</div></section>'
    result = generate_repair(source, audit_html(source, 't')['findings'], 'p')
    assert '<a data-href="#course-list" href="#course-list"' in result['fixed_html'] or '<a href="#course-list"' in result['fixed_html']
    assert 'onclick=' not in result['fixed_html'].lower()
    assert '课程列表' in result['fixed_html']
    assert 'href="#course-list"' in result['preview_after']
    assert 'id="course-list"' in result['preview_after']


def test_preview_pages_are_sanitized_and_isolated(client):
    source = BAD + '<script>alert(1)</script><img src="https://example.com/a.png">'
    patch = client.post('/api/repairs', json={'html': source}).json()
    for side in ['before', 'after']:
        response = client.get(f"/api/repairs/{patch['patch_id']}/preview/{side}")
        assert response.status_code == 200
        assert response.headers['content-type'].startswith('text/html')
        assert response.text == patch[f'preview_{side}']
        assert '标题' in response.text
        assert '<script' not in response.text.lower()
        assert 'onclick=' not in response.text.lower()
        assert 'https://example.com' not in response.text
        assert "default-src 'none'" in response.headers['content-security-policy']
        assert "; sandbox; frame-ancestors 'self'" in response.headers['content-security-policy']
        assert response.headers['cache-control'] == 'no-store'
    assert client.get('/api/repairs/unknown/preview/before').status_code == 404
    assert client.get(f"/api/repairs/{patch['patch_id']}/preview/invalid").status_code == 422


def test_persisted_hitl_and_real_export(client):
    audit = client.post('/api/audits', json={'html': BAD, 'source': 'test'})
    assert audit.status_code == 200
    data = audit.json()
    assert client.get(f"/api/audits/{data['task_id']}").json()['html'] == BAD
    patch = client.post('/api/repairs', json={'html': BAD, 'task_id': data['task_id']})
    assert patch.status_code == 200, patch.text
    patch = patch.json()
    endpoint = f"/api/repairs/{patch['patch_id']}"
    # A client asserting approved=true must not bypass persisted review.
    assert client.post(endpoint + '/export', json={'approved': True}).status_code == 422
    assert client.post(endpoint + '/review', json={'approved': True}).json()['status'] == 'APPROVED'
    exported = client.post(endpoint + '/export', json={'approved': True})
    assert exported.status_code == 200
    assert exported.text == patch['fixed_html']
    assert 'attachment' in exported.headers['content-disposition']
    assert client.post(endpoint + '/review', json={'approved': False}).json()['status'] == 'REVIEW_PENDING'
    assert client.post(endpoint + '/export', json={'approved': True}).status_code == 422


def test_missing_ids_and_input_validation(client):
    assert client.get('/api/audits/unknown/stream').status_code == 404
    assert client.get('/api/audits/unknown').status_code == 404
    assert client.post('/api/repairs/unknown/export', json={'approved': True}).status_code == 404
    assert client.post('/api/audits', json={}).status_code == 422
    assert client.post('/api/repairs/unknown/review', json={'approved': 'true'}).status_code == 422


def test_sse_replays_real_task_events(client):
    task = client.post('/api/audits', json={'html': BAD}).json()['task_id']
    result = client.get(f'/api/audits/{task}/stream')
    assert result.status_code == 200
    assert 'text/event-stream' in result.headers['content-type']
    # 业务阶段必须严格且只出现一次：parse → rules → score → done。
    events = [line.removeprefix('event: ') for line in result.text.splitlines() if line.startswith('event: ')]
    assert events == ['parse', 'rules', 'score', 'done']
    ids = [line.removeprefix('id: ') for line in result.text.splitlines() if line.startswith('id: ')]
    resumed = client.get(f'/api/audits/{task}/stream', headers={'Last-Event-ID': ids[1]})
    assert [line[7:] for line in resumed.text.splitlines() if line.startswith('event: ')] == ['score', 'done']
    assert task in result.text
    assert client.get(f'/api/audits/{task}/stream', headers={'Last-Event-ID': 'invalid'}).status_code == 400


def test_audit_task_state_machine(client):
    """状态机：数据库和 event_logs 都记录 DRAFT → RUNNING → REVIEW_PENDING。"""
    data = client.post('/api/audits', json={'html': BAD}).json()
    task_id = data['task_id']
    audit = client.get(f'/api/audits/{task_id}').json()
    assert audit['status'] == 'REVIEW_PENDING'
    # 直接查数据库表，确认状态确实是 REVIEW_PENDING 且 result_json 已填充
    from a11yguard.db import get_db_path
    import sqlite3
    conn = sqlite3.connect(get_db_path())
    conn.row_factory = sqlite3.Row
    row = conn.execute("SELECT status, result_json IS NOT NULL AS has_result FROM audit_tasks WHERE id=?", (task_id,)).fetchone()
    assert row['status'] == 'REVIEW_PENDING'
    assert row['has_result'] == 1
    transitions = [json.loads(item[0]) for item in conn.execute("SELECT payload_json FROM event_logs WHERE task_id=? AND event='status' ORDER BY id", (task_id,)).fetchall()]
    assert transitions == [{'from': 'DRAFT', 'to': 'RUNNING'}, {'from': 'RUNNING', 'to': 'REVIEW_PENDING'}]
    conn.close()


def test_running_state_is_committed_before_computation(client, monkeypatch):
    import a11yguard.main as main
    from a11yguard.db import read_connection
    original = main.audit_html

    def observe(html, task_id):
        with read_connection() as db:
            assert db.execute("SELECT status FROM audit_tasks WHERE id=?", (task_id,)).fetchone()[0] == 'RUNNING'
        assert client.get(f'/api/audits/{task_id}').json()['status'] == 'RUNNING'
        return original(html, task_id)

    monkeypatch.setattr(main, 'audit_html', observe)
    assert client.post('/api/audits', json={'html': BAD}).status_code == 200


def test_review_rejects_running_audit(client):
    from a11yguard.db import transaction
    patch = client.post('/api/repairs', json={'html': BAD}).json()
    with transaction() as db:
        db.execute("UPDATE audit_tasks SET status='RUNNING' WHERE id=?", (patch['task_id'],))
    assert client.post(f"/api/repairs/{patch['patch_id']}/review", json={'approved': True}).status_code == 409


def test_static_app_and_snapshots(client):
    for path in ['/', '/app.js', '/styles.css', '/openapi.json', '/api/health']:
        assert client.get(path).status_code == 200
    snapshots = client.get('/api/snapshots').json()
    assert snapshots == ['01-campus-course.html']
    assert client.get('/snapshots/01-campus-course.html').status_code == 200
