"""Run a real loopback server with an isolated database and capture evidence."""
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone

import httpx
from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parents[1]


def run():
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        port = sock.getsockname()[1]
    base = f'http://127.0.0.1:{port}'
    stamp = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
    out = ROOT / 'evidence' / f'iteration-{stamp}'
    out.mkdir()
    records = []
    with tempfile.TemporaryDirectory(prefix='a11yguard-live-') as tmp:
        env = dict(os.environ, A11YGUARD_DB=str(Path(tmp) / 'live.sqlite3'))
        with (out / 'server.log').open('w', encoding='utf-8') as log:
            server = subprocess.Popen([sys.executable, '-m', 'uvicorn', 'a11yguard.main:app', '--host', '127.0.0.1', '--port', str(port)], cwd=ROOT, env=env, stdout=log, stderr=subprocess.STDOUT)
            try:
                with httpx.Client(base_url=base, trust_env=False, timeout=10) as client:
                    for _ in range(100):
                        try:
                            if client.get('/api/health').status_code == 200:
                                break
                        except httpx.TransportError:
                            pass
                        if server.poll() is not None:
                            raise RuntimeError('Server exited; see server.log')
                        time.sleep(.1)
                    else:
                        raise RuntimeError('Server startup timed out')

                    def check(method, path, expected, **kwargs):
                        response = client.request(method, path, **kwargs)
                        records.append({'at': datetime.now(timezone.utc).isoformat(), 'method': method, 'path': path, 'expected': expected, 'actual': response.status_code, 'body': response.text})
                        assert response.status_code == expected, response.text
                        return response

                    check('GET', '/api/health', 200)
                    check('POST', '/api/audits', 422, json={})
                    check('POST', '/api/audits', 422)
                    check('POST', '/api/audits/url', 403, json={'url': 'http://127.0.0.1/'})
                    # Existing contract: sanitize source, not reject the whole source document.
                    clean = check('POST', '/api/repairs', 200, json={'html': '<h1>Test</h1><script>void 0</script>'}).json()
                    assert '<script' not in clean['fixed_html'].lower()
                    check('POST', '/api/repairs', 422, json={'html': '<h1>Test</h1>', 'fixed_html': '<script>void 0</script>'})
                    patch = check('POST', '/api/repairs', 200, json={'html': '<h1>Test</h1><img src="x">'}).json()
                    endpoint = f"/api/repairs/{patch['patch_id']}"
                    check('POST', endpoint + '/export', 422, json={'approved': True})
                    check('POST', endpoint + '/review', 200, json={'approved': True})
                    check('POST', endpoint + '/export', 200, json={'approved': True})
                    check('POST', endpoint + '/review', 200, json={'approved': False})
                    check('POST', endpoint + '/export', 422, json={'approved': True})

                with sync_playwright() as p:
                    browser = p.chromium.launch(channel='msedge', headless=True)
                    try:
                        page = browser.new_page(viewport={'width': 1440, 'height': 1000})
                        errors = []
                        page.on('pageerror', lambda error: errors.append(str(error)))
                        page.goto(base, wait_until='networkidle')
                        page.wait_for_function("document.getElementById('htmlInput').value.length > 0")
                        page.locator('#auditBtn').click()
                        page.locator('#result').wait_for(state='visible')
                        page.locator('.line-link').first.click()
                        assert page.locator('.source-line.selected').count() == 1
                        assert page.locator('#reader li').count() > 0
                        page.screenshot(path=str(out / '01-audit.png'), full_page=True)
                        page.locator('#repairBtn').click()
                        page.locator('#repairContent').wait_for(state='visible')
                        assert page.locator('#exportBtn').is_disabled()
                        assert page.locator('#diff').inner_text().strip()
                        page.locator('#diff').screenshot(path=str(out / '02-diff.png'))
                        assert page.locator('#before').get_attribute('sandbox') == ''
                        assert page.locator('#after').get_attribute('sandbox') == ''
                        page.locator('.previews').screenshot(path=str(out / '03-sandbox.png'))
                        page.locator('#reviewCheck').check()
                        page.locator('#reviewBtn').click()
                        page.wait_for_function("!document.getElementById('exportBtn').disabled")
                        with page.expect_download() as info:
                            page.locator('#exportBtn').click()
                        info.value.save_as(str(out / 'fixed.html'))
                        page.wait_for_function("document.getElementById('status').textContent.includes('已下载')")
                        page.screenshot(path=str(out / '04-export.png'), full_page=True)
                        assert not errors, errors
                    finally:
                        browser.close()
                result = {'at': datetime.now(timezone.utc).isoformat(), 'base_url': base, 'database': 'isolated temporary database; removed after run', 'result': 'PASS', 'http_checks': records, 'page_errors': errors}
                (out / 'live-result.json').write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding='utf-8')
                print(json.dumps({'result': 'PASS', 'base_url': base, 'http_checks': len(records), 'evidence': str(out)}, ensure_ascii=False))
            finally:
                (out / 'http-checks.json').write_text(json.dumps(records, ensure_ascii=False, indent=2), encoding='utf-8')
                server.terminate()
                server.wait(timeout=15)


if __name__ == '__main__':
    run()
