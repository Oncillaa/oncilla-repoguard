"""Integration with real Chromium, Node entry point and synthetic user-picked files.
Use --screens to update the two README images. No account or network is required.
"""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
from urllib.request import urlopen
from urllib.error import HTTPError
from urllib.parse import urlparse
from playwright.sync_api import sync_playwright, expect
ROOT=Path(__file__).resolve().parents[1]
def main(screens=False):
    browser_bin=os.environ.get('REPOGUARD_CHROMIUM') or shutil.which('chromium') or shutil.which('google-chrome')
    with tempfile.TemporaryDirectory() as tmp:
        root=Path(tmp)/'synthetic-private-selection'
        for p in ['src','node_modules/unused','docs']: (root/p).mkdir(parents=True,exist_ok=True)
        secret='vM7'+'zP4fX8qJ1gN6cR2'
        (root/'src'/'app.js').write_text('const tag="fixture";\nconst api_key = "'+secret+'";',encoding='utf-8')
        (root/'node_modules'/'unused'/'private.js').write_text('const unread = 99;',encoding='utf-8')
        (root/'README.md').write_text('# A synthetic repository\n',encoding='utf-8')
        (root/'package.json').write_text('{"dependencies":{"alpha":"1.0.0"}}',encoding='utf-8')
        (root/'docs'/'photo.png').write_bytes(b'\x89PNG\x00')
        srv=subprocess.Popen(['node','server.mjs','0'],cwd=ROOT,text=True,stdout=subprocess.PIPE)
        try:
            url=srv.stdout.readline().strip().split(' ')[-1]
            assert url.startswith('http://127.0.0.1:')
            try:urlopen(url+'tests/browser.py',timeout=4)
            except HTTPError as e:assert e.code==404
            else:raise AssertionError('dev server exposed test sources')
            with sync_playwright() as pw:
                br=pw.chromium.launch(executable_path=browser_bin,headless=True,args=['--no-sandbox','--disable-dev-shm-usage'])
                ctx=br.new_context(viewport={'width':1440,'height':900},locale='en-US',accept_downloads=True)
                origins=[]; errors=[]; net=[]
                ctx.on('request',lambda r:(origins.append(urlparse(r.url).netloc),net.append(r.url)))
                page=ctx.new_page();page.on('pageerror',lambda e:errors.append(str(e)))
                page.goto(url);expect(page.locator('#dataset-text')).to_have_text('Synthetic demo')
                expect(page.locator('.row').first).to_be_visible();expect(page.locator('.metric').first).to_contain_text('9')
                expect(page.locator('#detail h4')).to_have_text('Possible hardcoded credential')
                if screens:page.screenshot(path=str(ROOT/'docs/desktop.png'),animations='disabled')
                page.locator('#severity').select_option('high');expect(page.locator('.row')).to_have_count(0)
                page.locator('#severity').select_option('all');page.locator('#category').select_option('dependencies')
                expect(page.locator('.row')).to_have_count(2);page.locator('.row').last.click();expect(page.locator('#detail h4')).to_have_text('No lockfile detected')
                page.locator('#clear').click();expect(page.locator('#json-btn')).to_be_disabled()
                page.locator('#lang').click();expect(page.locator('html')).to_have_attribute('lang','ru')
                # Capture a genuine directory chosen through the browser's picker, not injected application state.
                with page.expect_file_chooser() as picker:page.locator('#folder-btn').click()
                picker.value.set_files(root)
                expect(page.locator('#dataset-text')).to_have_text('Твоя выборка');expect(page.locator('#status')).to_have_text('Проверка завершена.')
                expect(page.locator('#metrics .metric').first.locator('b')).to_have_text('3')
                expect(page.locator('#skips')).to_contain_text('2 / 5')
                expect(page.locator('#rows')).to_contain_text('src/app.js:2');assert secret not in page.locator('body').inner_text()
                for btn,ext in [('json-btn','json'),('md-btn','md')]:
                    with page.expect_download() as downloaded:page.locator('#'+btn).click()
                    f=Path(tmp)/('record.'+ext);downloaded.value.save_as(f);raw=f.read_text()
                    assert secret not in raw and 'synthetic-private-selection' not in raw and 'node_modules/unused' not in raw and 'src/app' not in raw and 'package.json' not in raw
                    if ext=='json':
                        doc=json.loads(raw);assert doc['summary']['filesScanned']==3 and doc['skipped']['excluded']==1
                        assert any(x['category']=='secret' and x['redacted']=='[REDACTED]' for x in doc['findings'])
                    else:assert 'Локальные' in raw
                page.locator('#include-paths').check()
                with page.expect_download() as downloaded:page.locator('#json-btn').click()
                pathful=Path(tmp)/'pathful.json';downloaded.value.save_as(pathful);text=pathful.read_text();assert 'src/app.js' in text and secret not in text
                # File-list path fidelity disclaimer & synthetic XSS/markup is text only.
                odd=Path(tmp)/'tiny.js';odd.write_text("const note = '<svg onload=alert(1)>';")
                with page.expect_file_chooser() as picker:page.locator('#files-btn').click()
                picker.value.set_files(odd)
                expect(page.locator('#status')).to_contain_text('отдельные файлы')
                assert page.evaluate('localStorage.length+sessionStorage.length')==0
                assert not ctx.cookies()
                page.reload();expect(page.locator('#dataset-text')).to_have_text('Synthetic demo')
                page.locator('nav a[href="#method"]').click();expect(page.locator('#method')).to_have_attribute('open','')
                assert set(origins)=={urlparse(url).netloc},net
                for request in net:assert secret not in request
                assert not errors,errors
                m=br.new_context(viewport={'width':390,'height':844},device_scale_factor=1,is_mobile=True,has_touch=True,locale='ru-RU');mo=m.new_page();mo.goto(url);expect(mo.locator('#dataset-text')).to_have_text('Демопример')
                expect(mo.locator('.row').first).to_be_visible()
                if screens:mo.screenshot(path=str(ROOT/'docs/mobile.png'),animations='disabled')
                mo.locator('.row').first.click();expect(mo.locator('#detail h4')).to_contain_text('Возможный секрет')
                expect(mo.locator('#detail h4')).to_be_in_viewport()
                for width in [320,360,390,680,768,1024,1440]:
                    page.set_viewport_size({'width':width,'height':840});a,b=page.evaluate('()=>[document.documentElement.scrollWidth,innerWidth]');assert a<=b,(width,a,b)
                br.close()
            print('PASS: desktop/mobile, both locales, filters/details, folder and individual pickers, excluded files, two exports, no external traffic/storage, reset and overflow.')
        finally:srv.terminate();srv.wait(timeout=6)
if __name__=='__main__':
    args=argparse.ArgumentParser();args.add_argument('--screens',action='store_true');main(args.parse_args().screens)
