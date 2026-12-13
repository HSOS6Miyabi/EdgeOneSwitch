#!/usr/bin/env python3
"""Exercise the real server and three local mock origins in simulation mode."""
import copy, http.server, json, os, pathlib, socket, subprocess, sys, tempfile, threading, time, urllib.request, urllib.error, http.cookiejar

class Mock(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.headers.get('Host') not in (f'www.example.invalid:{self.server.server_port}', f'127.0.0.1:{self.server.server_port}'):
            self.send_error(400)
            return
        code, maintenance = self.server.response
        self.send_response(code)
        if maintenance:
            self.send_header('X-Maintenance', 'true')
        self.end_headers()
        self.wfile.write(b'healthy' if code == 200 else b'unavailable')
    def log_message(self, *_): pass

def run(binary, kind, db_url=''):
    primary = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Mock)
    origins = [primary] + [http.server.ThreadingHTTPServer((f'127.0.0.{i}', primary.server_port), Mock) for i in (2,3)]
    public_edge=http.server.ThreadingHTTPServer(('127.0.0.4',primary.server_port),Mock)
    for server in [*origins,public_edge]:
        server.response = (200, False)
        threading.Thread(target=server.serve_forever, daemon=True).start()
    with tempfile.TemporaryDirectory() as temp:
        with socket.socket() as s:
            s.bind(('127.0.0.1',0)); port=s.getsockname()[1]
        base=f'http://127.0.0.1:{port}'
        env=dict(os.environ, ORIGINPILOT_DATA=temp, ORIGINPILOT_LISTEN=f'127.0.0.1:{port}')
        with open(pathlib.Path(temp)/'output.log','w+') as log:
            process=subprocess.Popen([str(pathlib.Path(binary).resolve())], env=env,stdout=log,stderr=log)
            opener=urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
            def api(path, method='GET', data=None):
                req=urllib.request.Request(base+path,data=None if data is None else json.dumps(data).encode(),method=method,headers={'Content-Type':'application/json','X-OriginPilot-Request':'1'})
                with opener.open(req,timeout=5) as r: return json.load(r)
            def wait(check, limit=35):
                end=time.monotonic()+limit
                last=None
                while time.monotonic()<end:
                    try:
                        last=check()
                        if last: return last
                    except (OSError,urllib.error.URLError): pass
                    if process.poll() is not None: raise RuntimeError('server stopped')
                    time.sleep(.4)
                raise AssertionError(f'condition did not become true: {last!r}')
            try:
                wait(lambda:api('/api/status').get('initialized') is False)
                try: api('/api/overview'); raise AssertionError('anonymous access accepted')
                except urllib.error.HTTPError as e: assert e.code==401
                token=(pathlib.Path(temp)/'setup-token').read_text()
                api('/api/setup','POST',{'token':token,'password':'integration-test-password','db_kind':kind,'db_url':db_url})
                cfg={'name':'integration','website':'Production','domain':'www.example.com','provider':'edgeone','mode':'simulation','enabled':True,'zone_id':'zone-integration','record_id':'','region':'cn-hangzhou','origin_host':'','public_url':f'http://127.0.0.1:{origins[0].server_port}/health','interval':5,'timeout':2,'failure_count':1,'recovery_count':1,'recovery_seconds':0,'dwell_seconds':0,'retry_seconds':10,'confirm_seconds':30,'origins':[]}
                import uuid
                for i,server in enumerate(origins):
                    cfg['origins'].append({'id':str(uuid.uuid4()),'name':f'P{i+1}','target':f'127.0.0.{i+1}','health_url':f'http://www.example.invalid:{server.server_port}/health','connect_mode':'direct','status_min':200,'status_max':299,'failure_conditions':[{'kind':'http_status_or_transport','min':500,'max':599},{'kind':'header_not_equals_or_no_response','name':'x-maintenance','value':'true'}]})
                sid=api('/api/sites','POST',cfg)['id']; p=[o['id'] for o in cfg['origins']]
                instances={sid:p}
                for provider in ('esa','tencent_cdn','alibaba_cdn','cloudflare','cloudfront','huawei_cdn','bunny'):
                    clone=copy.deepcopy(cfg);clone.update(name=provider,provider=provider,record_id='4321',public_url=f'http://www.example.invalid:{public_edge.server_port}/health',public_target='127.0.0.4')
                    if provider=='esa':clone.update(zone_id='1234')
                    if provider=='alibaba_cdn':clone.update(website='API',domain='api.example.com')
                    if provider=='cloudflare':clone.update(zone_id='a'*32,secret_key='integration-test-token')
                    if provider=='bunny':clone.update(record_id='42',secret_key='integration-test-token')
                    if provider=='huawei_cdn':clone.update(zone_id='0')
                    if provider=='cloudfront':
                        clone.update(zone_id='E123ABC')
                        for i,origin in enumerate(clone['origins']):origin.update(target=f'origin{i}.example.net',connect_ip=f'127.0.0.{i+1}')
                    for origin in clone['origins']:origin['id']=str(uuid.uuid4())
                    if provider=='esa':
                        invalid=copy.deepcopy(clone);invalid['zone_id']='zone-invalid'
                        try:
                            api('/api/sites','POST',invalid)
                        except urllib.error.HTTPError as e:
                            assert e.code==400 and 'SiteId' in json.load(e)['error']
                        else:
                            raise AssertionError('ESA accepted an invalid SiteId')
                    try:
                        other=api('/api/sites','POST',clone)['id']
                    except urllib.error.HTTPError as e:
                        raise AssertionError(f"{provider}: HTTP {e.code}: {e.read().decode('utf-8', errors='replace')}") from e
                    instances[other]=[o['id'] for o in clone['origins']]
                def runtime(): return next(s['runtime'] for s in api('/api/overview')['sites'] if s['id']==sid)
                def all_active(rank):
                    rows=api('/api/overview')['sites']
                    return len(rows)==8 and all(s['runtime'].get('active')==instances[s['id']][rank] for s in rows)
                wait(lambda:all_active(0))
                all_sites=api('/api/overview')['sites']
                assert len(all_sites)==8 and len({s['config']['provider'] for s in all_sites})==8
                assert all(s['has_credentials'] for s in all_sites if s['config']['provider'] in ('cloudflare','bunny'))
                assert 'integration-test-token' not in json.dumps(all_sites)
                assert {s['config']['website'] for s in api('/api/overview')['sites']}=={'Production','API'}
                wait(lambda: runtime().get('status')=='primary')
                assert api('/api/sites/'+sid+'/enable','PUT',{'enabled':False})['enabled'] is False
                before=runtime()
                check=api('/api/sites/'+sid+'/probe','POST',{})
                assert len(check['origins'])==3 and all(o['sample']['ok'] for o in check['origins'])
                assert runtime()['health']==before['health']
                assert api('/api/sites/'+sid+'/enable','PUT',{'enabled':True})['enabled'] is True
                wait(lambda: runtime().get('status')=='primary')
                origins[0].response=(503,True)
                wait(lambda:runtime().get('health',{}).get(p[0],{}).get('status')=='suppressed')
                assert runtime()['active']==p[0]
                origins[0].response=(503,False)
                wait(lambda:all_active(1))
                assert all(s['runtime']['public']['ok'] for s in api('/api/overview')['sites'] if s['id']!=sid)
                origins[1].response=(503,False)
                wait(lambda:all_active(2))
                origins[1].response=(200,False)
                wait(lambda:all_active(1))
                origins[0].response=(200,False)
                wait(lambda:all_active(0))
                report=api(f'/api/sites/{sid}/report?hours=1')
                buckets=[b for b in report['buckets'] if b['origin_id']==p[0]]
                assert sum(b['eligible'] for b in buckets)>0
                assert sum(b['total']-b['passed']-b['eligible'] for b in buckets)>0
                assert sum(b['passed'] for b in buckets)>0
                assert sum(e['kind']=='switch_simulated' for e in report['events'])==4
                for instance in instances:api('/api/sites/'+instance,'DELETE')
                assert api('/api/overview')['sites']==[]
                local=copy.deepcopy(cfg);local.update(name='local groups',provider='cloudflare',zone_id='b'*32,origin_mode='local_group')
                members=local['origins']
                local['origins']=[
                    {'id':str(uuid.uuid4()),'name':'Primary group','target':'','priority':1,'members':members[:2],'min_healthy':1},
                    {'id':str(uuid.uuid4()),'name':'Backup group','target':'','priority':2,'members':members[2:],'min_healthy':1},
                ]
                local_id=api('/api/sites','POST',local)['id']
                def local_runtime():return next(s['runtime'] for s in api('/api/overview')['sites'] if s['id']==local_id)
                wait(lambda:local_runtime().get('active')==p[0])
                assert len(api('/api/sites/'+local_id+'/probe','POST',{})['origins'])==5
                origins[0].response=(503,False)
                wait(lambda:local_runtime().get('active')==p[1])
                assert local_runtime()['status']=='primary'
                origins[1].response=(503,False)
                wait(lambda:local_runtime().get('active')==p[2])
                assert local_runtime()['status']=='fallback'
                origins[0].response=(200,False)
                wait(lambda:local_runtime().get('active')==p[0])
                report=api(f'/api/sites/{local_id}/report?hours=1')
                assert {g['id'] for g in local['origins']}.issubset({b['origin_id'] for b in report['buckets']})
                assert sum(e['kind']=='switch_simulated' for e in report['events'])==3
                api('/api/sites/'+local_id,'DELETE')
                assert api('/api/overview')['sites']==[]
                origins[1].response=(200,False)
                print(f'{kind}: eight simultaneous CDN services, local group failover and failback, suppression, cascade and reports passed',flush=True)
            except BaseException:
                log.seek(0); print(log.read(),file=sys.stderr); raise
            finally:
                process.terminate()
                try: process.wait(timeout=10)
                except subprocess.TimeoutExpired: process.kill();process.wait()
                for server in [*origins,public_edge]:server.shutdown();server.server_close()
if __name__=='__main__':
    run(sys.argv[1],'sqlite')
    if os.environ.get('TEST_POSTGRES_URL'): run(sys.argv[1],'postgresql',os.environ['TEST_POSTGRES_URL'])
