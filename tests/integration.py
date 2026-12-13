#!/usr/bin/env python3
"""Exercise the real server and three local mock origins in simulation mode."""
import http.server, json, os, pathlib, socket, subprocess, sys, tempfile, threading, time, urllib.request, urllib.error, http.cookiejar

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
    for server in origins:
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
                cfg={'name':'integration','domain':'www.example.com','provider':'edgeone','mode':'simulation','enabled':True,'zone_id':'zone-integration','record_id':'','region':'cn-hangzhou','origin_host':'','public_url':f'http://127.0.0.1:{origins[0].server_port}/health','interval':5,'timeout':2,'failure_count':1,'recovery_count':1,'recovery_seconds':0,'dwell_seconds':0,'retry_seconds':10,'confirm_seconds':30,'origins':[]}
                import uuid
                for i,server in enumerate(origins):
                    cfg['origins'].append({'id':str(uuid.uuid4()),'name':f'P{i+1}','target':f'127.0.0.{i+1}','health_url':f'http://www.example.invalid:{server.server_port}/health','connect_mode':'direct','status_min':200,'status_max':299,'failure_conditions':[{'kind':'http_status_or_transport','min':500,'max':599},{'kind':'header_not_equals_or_no_response','name':'x-maintenance','value':'true'}]})
                sid=api('/api/sites','POST',cfg)['id']; p=[o['id'] for o in cfg['origins']]
                def runtime(): return next(s['runtime'] for s in api('/api/overview')['sites'] if s['id']==sid)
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
                wait(lambda:runtime().get('active')==p[1])
                origins[1].response=(503,False)
                wait(lambda:runtime().get('active')==p[2])
                origins[1].response=(200,False)
                wait(lambda:runtime().get('active')==p[1])
                origins[0].response=(200,False)
                wait(lambda:runtime().get('active')==p[0])
                report=api(f'/api/sites/{sid}/report?hours=1')
                buckets=[b for b in report['buckets'] if b['origin_id']==p[0]]
                assert sum(b['eligible'] for b in buckets)>0
                assert sum(b['total']-b['passed']-b['eligible'] for b in buckets)>0
                assert sum(b['passed'] for b in buckets)>0
                assert sum(e['kind']=='switch_simulated' for e in report['events'])==4
                api('/api/sites/'+sid,'DELETE')
                assert api('/api/overview')['sites']==[]
                print(f'{kind}: live HTTP simulation, suppression, cascade, failback and reports passed',flush=True)
            except BaseException:
                log.seek(0); print(log.read(),file=sys.stderr); raise
            finally:
                process.terminate()
                try: process.wait(timeout=10)
                except subprocess.TimeoutExpired: process.kill();process.wait()
                for server in origins:server.shutdown();server.server_close()
if __name__=='__main__':
    run(sys.argv[1],'sqlite')
    if os.environ.get('TEST_POSTGRES_URL'): run(sys.argv[1],'postgresql',os.environ['TEST_POSTGRES_URL'])
