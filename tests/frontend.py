#!/usr/bin/env python3
"""Browser tests with a deterministic API fixture; no real cloud configuration is changed."""
import json, threading, http.server, pathlib, time, os, uuid, math
from playwright.sync_api import sync_playwright, expect
ROOT=pathlib.Path(__file__).resolve().parents[1]
class Handler(http.server.SimpleHTTPRequestHandler):
    def __init__(self,*args,**kwargs):super().__init__(*args,directory=str(ROOT/'web'),**kwargs)
    def log_message(self,*_):pass

def main():
    server=http.server.ThreadingHTTPServer(('127.0.0.1',0),Handler);threading.Thread(target=server.serve_forever,daemon=True).start()
    base=f'http://127.0.0.1:{server.server_port}';sites=[];events=[];state={'init':False,'auth':False,'environment_database':os.getenv('TEST_ENV_DB')};saved=[];errors=[]
    def handler(route):
        req=route.request;path=req.url.split('/api',1)[1];method=req.method
        if path=='/status':res={'initialized':state['init'],'authenticated':state['auth'],'version':'0.4.0','environment_database':state['environment_database']}
        elif path=='/setup':state.update(init=True,auth=True);saved.append(req.post_data_json);res={'ok':True}
        elif path=='/login':state['auth']=True;res={'ok':True}
        elif path=='/logout':state['auth']=False;res={'ok':True}
        elif path=='/overview':res={'sites':sites,'metrics':[],'events':events,'database':'postgresql','environment_database':bool(state['environment_database']),'retention_days':30}
        elif path=='/sites' and method=='POST':
            cfg=req.post_data_json;saved.append(cfg);now=int(time.time());p=cfg['origins'][0]['id'];health={};assert len({o['id'] for o in cfg['origins']})==len(cfg['origins'])
            for i,o in enumerate(cfg['origins']):health[o['id']]={'status':'suppressed' if i==0 else 'healthy','successes':0 if i==0 else 3,'failures':0,'last':{'ok':i!=0,'eligible':False,'conditions':[True,False] if i==0 else [False],'latency':54,'detail':'HTTP 503；切换条件未全部满足' if i==0 else 'HTTP 200','ts':now}}
            site_id=f'test-{len(sites)+1}';sites.append({'id':site_id,'config':cfg,'runtime':{'active':p,'status':'primary','health':health,'last_cycle':now,'public':{'ok':False,'eligible':True,'latency':51,'detail':'HTTP 503'}},'has_credentials':False});res={'id':site_id}
        elif path.endswith('/enable') and method=='PUT':
            site=next(s for s in sites if s['id']==path.split('/')[2]);site['config']['enabled']=req.post_data_json['enabled'];res={'enabled':site['config']['enabled']}
        elif path.endswith('/probe') and method=='POST':
            site=next(s for s in sites if s['id']==path.split('/')[2]);res={'origins':[{'id':o['id'],'name':o['name'],'sample':site['runtime']['health'][o['id']]['last']} for o in site['config']['origins']]}
        elif '/report?' in path:
            now=int(time.time());hours=int(path.split('hours=')[-1]);interval=hours*30;start=(now-hours*3600)//interval*interval;buckets=[]
            site=next(s for s in sites if s['id']==path.split('/')[2]);
            for j,o in enumerate([{'id':'@public'},*site['config']['origins']]):
                for k in range(120):
                    ts=start+k*interval;n=30;bad=0;supp=0
                    if j in (0,1) and 43<=k<=50:bad=12
                    if j==1 and 87<=k<=93:supp=19
                    if j==0 and 87<=k<=93:bad=19
                    ms=round(43+j*13+7*math.sin(k/7+j)+(65 if bad else 0)+(25 if supp else 0))
                    buckets.append({'origin_id':o['id'],'ts':ts,'total':n,'passed':n-bad-supp,'eligible':bad,'avg_ms':ms,'min_ms':max(1,ms-10),'max_ms':ms+22})
            res={'since':now-hours*3600,'until':now,'bucket_seconds':interval,'buckets':buckets,'events':[]}
        elif method=='DELETE':sites.clear();res={'ok':True}
        else:res={'ok':True}
        route.fulfill(status=200,content_type='application/json',body=json.dumps(res))
    with sync_playwright() as p:
        exe=os.getenv('CHROMIUM_PATH') or ('/usr/bin/chromium' if pathlib.Path('/usr/bin/chromium').exists() else None)
        browser=p.chromium.launch(executable_path=exe,headless=True,args=['--no-sandbox'])
        page=browser.new_page(viewport={'width':1440,'height':1000});page.on('pageerror',lambda e:errors.append(str(e)))
        # Run an isolated page with local source and a fixture fetch implementation.
        # No navigation or actual network request is required.
        page.set_content('<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"></head><body><div id="app"></div><dialog id="modal"></dialog><div id="toast"></div></body></html>')
        page.add_style_tag(content=(ROOT/'web/style.css').read_text())
        class FixtureRequest:
            def __init__(self,path,method,body): self.url=base+path;self.method=method;self.post_data_json=body
        class FixtureRoute:
            def __init__(self,path,method,body):self.request=FixtureRequest(path,method,body);self.result=None
            def fulfill(self,**kwargs):self.result=json.loads(kwargs['body'])
        def fixture(path,method,body):
            route=FixtureRoute(path,method,body);handler(route);return route.result
        page.expose_function('fixture',fixture)
        page.evaluate("""() => { window.fetch=async(path,options={})=>({ok:true,status:200,json:()=>window.fixture(path,options.method||'GET',options.body?JSON.parse(options.body):null)}); }""")
        page.add_script_tag(content=(ROOT/'web/app.js').read_text())
        expect(page.get_by_role('heading',name='初始化服务')).to_be_visible();page.locator('[name=token]').fill('test-token');page.locator('[name=password]').fill('long-test-password')
        if state['environment_database']:
            expect(page.locator('[name=db_kind]')).to_have_count(0)
        else:
            page.locator('[name=db_kind]').select_option('postgresql');page.locator('[name=db_url]').fill('postgresql://test:pass@localhost/test')
        page.get_by_role('button',name='初始化并登录').click();expect(page.get_by_role('heading',name='源站运行总览')).to_be_visible();assert saved[-1].get('db_kind')==(None if state['environment_database'] else 'postgresql')
        page.get_by_role('button',name='＋ 添加站点').click();form=page.locator('#editor');form.locator('input[name=name]').first.fill('Production web');form.locator('input[name=website]').fill('Production website');form.locator('input[name=domain]').fill('www.example.com');form.locator('[name=provider]').select_option('esa');form.locator('[name=record_id]').fill('123456');form.locator('[name=region]').select_option('ap-southeast-1');form.locator('[name=public_url]').fill('https://www.example.com/health');form.locator('[name=public_target]').fill('esa.example.net');form.get_by_role('button',name='＋ 添加备用源站').click();
        for i in range(3):
            o=form.locator(f'[data-origin="{i}"]');o.locator('[name=target]').fill(f'192.0.2.{i+1}');o.locator('[name=health_url]').fill('https://www.example.com/health');expect(o.locator('[name=connect_mode]')).to_have_value('direct')
            if i==1:
                o.locator('[name=connect_ip]').fill('192.0.2.42');o.locator('[name=connect_mode]').select_option('independent');o.locator('[name=health_url]').fill('https://health-b.example.net/health');expect(o.locator('[name=connect_ip]')).to_have_count(0)
            if i==2:
                o.locator('[name=connect_ip]').fill('192.0.2.43')
        o=form.locator('[data-origin="0"]');o.locator('[data-condition="0"] [data-field=kind]').select_option('http_status_or_transport');o.get_by_role('button',name='＋ 添加 AND 条件').click();o.locator('[data-condition="1"] [data-field=kind]').select_option('header_not_equals_or_no_response');o.locator('[data-condition="1"] [data-field=name]').fill('X-Maintenance');o.locator('[data-condition="1"] [data-field=value]').fill('true');form.get_by_role('button',name='保存配置').click();expect(page.get_by_role('heading',name='Production web',exact=True)).to_be_visible();assert len(saved[-1]['origins'])==3 and saved[-1]['provider']=='esa';assert saved[-1]['origins'][0]['failure_conditions'][1]['name']=='X-Maintenance';assert saved[-1]['origins'][0]['connect_mode']=='direct';assert saved[-1]['origins'][1]['connect_mode']=='independent' and saved[-1]['origins'][1]['connect_ip']=='';assert saved[-1]['origins'][2]['connect_ip']=='192.0.2.43'
        page.get_by_role('button',name='暂停',exact=True).click();expect(page.get_by_role('button',name='启用',exact=True)).to_be_visible();assert not sites[0]['config']['enabled']
        page.get_by_role('button',name='启用',exact=True).click();expect(page.get_by_role('button',name='暂停',exact=True)).to_be_visible();assert sites[0]['config']['enabled']
        page.get_by_role('button',name='监控报告').click();expect(page.get_by_role('heading',name='可用性时间轴')).to_be_visible();expect(page.get_by_role('heading',name='响应时间趋势 (ms)')).to_be_visible();expect(page.get_by_text('● 不可用，切换条件未满足',exact=True)).to_be_visible();assert page.locator('.cell').count()>0
        page.get_by_role('button',name='立即检查源站').click();expect(page.get_by_role('heading',name='独立源站检查结果')).to_be_visible();assert page.locator('#modal .origin-editor').count()==3;page.locator('#modal').get_by_role('button',name='关闭').click()
        with page.expect_download() as download:
            page.get_by_role('button',name='导出 CSV').click()
        csv=download.value.path().read_text(encoding='utf-8-sig');assert '切换条件未满足' in csv and '公网网站' in csv
        if os.getenv('SCREENSHOT_PATH'):
            page.evaluate("document.querySelector('#toast').classList.remove('visible')");page.screenshot(path=os.environ['SCREENSHOT_PATH'],full_page=True)
        page.get_by_role('button',name='← 总览').click();expect(page.get_by_role('heading',name='源站运行总览')).to_be_visible()
        screenshot_dir=os.getenv('SCREENSHOT_DIR')
        if screenshot_dir:pathlib.Path(screenshot_dir).mkdir(parents=True,exist_ok=True)
        for provider,name,website in [('tencent_cdn','Tencent CDN · web','Production website'),('alibaba_cdn','Alibaba CDN · web','Production website'),('edgeone','EdgeOne · API','API website'),('cloudflare','Cloudflare · web','Production website'),('cloudfront','CloudFront · web','Production website'),('huawei_cdn','Huawei CDN · web','Production website'),('bunny','bunny.net · web','Production website')]:
            page.get_by_role('button',name='＋ 添加同站点加速实例').first.click();form=page.locator('#editor');form.locator('[name=provider]').select_option(provider);form.locator('input[name=name]').first.fill(name);form.locator('input[name=website]').fill(website)
            if provider=='edgeone':form.locator('[name=zone_id]').fill('zone-demo');form.locator('[name=domain]').fill('api.example.com')
            elif provider=='cloudflare':form.locator('[name=zone_id]').fill('a'*32)
            elif provider=='cloudfront':
                form.locator('[name=zone_id]').fill('E123ABC')
                for i in range(3):form.locator(f'[data-origin="{i}"] [name=target]').fill(f'origin{i}.example.net')
            elif provider=='huawei_cdn':form.locator('[name=zone_id]').fill('0')
            elif provider=='bunny':form.locator('[name=record_id]').fill('42')
            else:expect(form.locator('[name=zone_id]')).to_have_count(0);expect(form.locator('[name=record_id]')).to_have_count(0)
            if provider in ('cloudflare','bunny'):
                expect(form.locator('[name=access_id]')).to_have_count(0)
                form.locator('[name=secret_key]').fill('fixture-only-token')
            else:expect(form.locator('[name=access_id]')).to_have_count(1)
            form.locator('[name=public_target]').fill(provider.replace('_','-')+'.example.net');assert len({o['id'] for o in sites[0]['config']['origins']})==3
            if screenshot_dir:
                form.locator('[name=secret_key]').fill('')
                page.locator('#modal').screenshot(path=str(pathlib.Path(screenshot_dir)/f'editor-{provider}.png'))
                if provider in ('cloudflare','bunny'):form.locator('[name=secret_key]').fill('fixture-only-token')
            form.get_by_role('button',name='保存配置').click();expect(page.get_by_role('heading',name=name,exact=True)).to_be_visible();assert saved[-1]['provider']==provider and saved[-1]['website']==website and saved[-1]['mode']=='simulation';assert len(saved[-1]['origins'])==3;assert not saved[-1]['access_id'];assert {o['id'] for o in saved[-1]['origins']}.isdisjoint({o['id'] for o in sites[0]['config']['origins']})
            if provider in ('cloudflare','bunny'):assert saved[-1]['secret_key']=='fixture-only-token'
        expect(page.locator('.website-group')).to_have_count(2);expect(page.locator('.site')).to_have_count(8);page.locator('#provider-filter').select_option('alibaba_cdn');expect(page.locator('.site')).to_have_count(1);page.locator('#provider-filter').select_option('');page.locator('#site-search').fill('API website');expect(page.locator('.site')).to_have_count(1);page.locator('#site-search').fill('');expect(page.locator('.site')).to_have_count(8);page.locator('h1').click();page.evaluate("document.querySelector('#toast').classList.remove('visible')")
        if screenshot_dir:page.screenshot(path=str(pathlib.Path(screenshot_dir)/'overview-desktop.png'),full_page=True)
        page.set_viewport_size({'width':390,'height':844});assert page.evaluate('document.documentElement.scrollWidth <= window.innerWidth + 1')
        if screenshot_dir:page.screenshot(path=str(pathlib.Path(screenshot_dir)/'overview-mobile.png'),full_page=True)
        page.get_by_role('button',name='监控报告').first.click();expect(page.get_by_role('heading',name='可用性时间轴')).to_be_visible();assert page.evaluate('document.documentElement.scrollWidth <= window.innerWidth + 1')
        if screenshot_dir:page.screenshot(path=str(pathlib.Path(screenshot_dir)/'report-mobile.png'),full_page=True)
        page.get_by_role('button',name='← 总览').click();expect(page.get_by_role('heading',name='源站运行总览')).to_be_visible();page.get_by_role('button',name='退出',exact=True).click();expect(page.get_by_role('heading',name='管理员登录')).to_be_visible();assert not errors,errors;browser.close()
    server.shutdown();print('Chromium UI: initialization, eight providers, two website groups, clone, filter, AND conditions, pause/resume, independent check, CSV export, charts and mobile layout passed')
if __name__=='__main__':main()
