"""Optional browser acceptance: python tests/browser_smoke.py (requires playwright)."""
import json
from pathlib import Path
from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parent.parent

def run():
    evidence = ROOT / 'evidence'
    evidence.mkdir(exist_ok=True)
    with sync_playwright() as p:
        try:
            browser = p.chromium.launch(channel='msedge', headless=True)
        except Exception:
            browser = p.chromium.launch(headless=True)
        page = browser.new_page(viewport={'width': 1440, 'height': 1000}, device_scale_factor=1)
        errors = []
        page.on('pageerror', lambda error: errors.append(str(error)))
        page.goto('http://127.0.0.1:8001/', wait_until='domcontentloaded')
        page.wait_for_function("document.getElementById('htmlInput').value.length > 0")
        page.screenshot(path=str(evidence / '01-input.png'), full_page=True)
        page.locator('#auditBtn').click()
        page.locator('#result').wait_for(state='visible')
        page.locator('.line-link').first.click()
        assert page.locator('.source-line.selected').count() == 1
        assert page.locator('#findings .finding').count() >= 6
        page.locator('#resultTitle').scroll_into_view_if_needed()
        page.screenshot(path=str(evidence / '02-audit.png'), full_page=True)
        page.wait_for_function("document.querySelectorAll('.stage.done').length === 4")
        with page.expect_response(lambda response: response.url.endswith('/api/repairs') and response.request.method == 'POST') as repair_response:
            page.locator('#repairBtn').click()
        repair = repair_response.value.json()
        page.locator('#repairContent').wait_for(state='visible')
        assert page.locator('#exportBtn').is_disabled()
        assert page.locator('#before').get_attribute('sandbox') == ''
        assert page.locator('#after').get_attribute('sandbox') == ''
        assert page.locator('#before').is_visible() and page.locator('#after').is_visible()
        for side in ['before', 'after']:
            frame = page.locator('#' + side)
            assert frame.get_attribute('srcdoc') is None
            preview_path = f"/api/repairs/{repair['patch_id']}/preview/{side}"
            assert frame.get_attribute('src') == preview_path
            response = page.request.get(preview_path)
            assert response.status == 200
            assert response.text() == repair[f'preview_{side}']
        page.wait_for_load_state('networkidle')
        assert page.locator('#diff').is_visible()
        assert page.locator('#diff .diff-add').count() > 0
        assert page.locator('#diff .diff-remove').count() > 0
        assert page.locator('#diff').inner_text() == repair['diff'].rstrip('\n')
        page.locator('#repairTitle').scroll_into_view_if_needed()
        page.screenshot(path=str(evidence / '05-sandbox-diff.png'), full_page=True)
        page.locator('#reviewCheck').check()
        page.locator('#reviewBtn').click()
        page.wait_for_function("!document.getElementById('exportBtn').disabled")
        with page.expect_download() as download_info:
            page.locator('#exportBtn').click()
        download = download_info.value
        download.save_as(str(evidence / 'browser-fixed.html'))
        exported = (evidence / 'browser-fixed.html').read_text(encoding='utf-8')
        assert '<script' not in exported.lower()
        assert 'onclick=' not in exported.lower()
        page.locator('#repairTitle').scroll_into_view_if_needed()
        page.screenshot(path=str(evidence / '03-repair.png'), full_page=True)
        assert not errors, errors
        result = {'browser':'Chromium / Edge','app_url':'http://127.0.0.1:8001/', 'result':'PASS',
                  'checks':['single campus-course snapshot load','audit >=6 findings','source location','safe repair','four SSE stages completed','dual sandbox preview URLs return sanitized repair HTML','unified diff matches response with added/removed lines','sandbox','persisted review','HTML download'], 'page_errors':errors}
        (evidence / 'browser-result.json').write_text(json.dumps(result,ensure_ascii=False,indent=2),encoding='utf-8')
        print(json.dumps(result,ensure_ascii=False))
        browser.close()

if __name__ == '__main__':
    run()
