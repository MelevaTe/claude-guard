import subprocess, json, time, hashlib, socket, concurrent.futures
from pathlib import Path
APP='/Applications/Claude Guard.app/Contents/MacOS/Claude Guard'
OUT=Path(__file__).with_name('trial-outage.json')
report={'started':time.time(),'pf_before':hashlib.sha256(Path('/etc/pf.conf').read_bytes()).hexdigest()}
def run(args,timeout=30):
    try:
        p=subprocess.run(args,capture_output=True,text=True,timeout=timeout)
        r={'exit':p.returncode,'stdout':p.stdout,'stderr':p.stderr[-1000:]}
        try:r['value']=json.loads(r['stdout']);del r['stdout']
        except ValueError:pass
        return r
    except Exception as e:return {'error':str(e)}
def save():OUT.write_text(json.dumps(report,ensure_ascii=False,indent=2))
def country(interface=None,proxy=None,limit='0.7'):
    args=['/usr/bin/curl','-sS','--max-time',limit,'--connect-timeout',str(min(2,float(limit)))]
    if proxy:args+=['--proxy',proxy]
    else:args+=['--noproxy','*','--resolve',f'api.country.is:443:{target}']
    if interface:args+=['--interface',interface]
    return run(args+['https://api.country.is/'],timeout=3)
target=next(x[4][0] for x in socket.getaddrinfo('api.country.is',443,socket.AF_INET,socket.SOCK_STREAM))
try:
    report['trial']=run([APP,'--trial']);save()
    if report['trial'].get('value',{}).get('mode')=='allowed':
        report['before_disconnect']=country(limit='4')
        report['disconnect_command']=run(['/usr/bin/open','-g','-b','com.happ.www','happ://disconnect'],timeout=4)
        started=time.monotonic(); report['samples']=[];save()
        for index in range(10):
            with concurrent.futures.ThreadPoolExecutor() as pool:
                fs={'normal':pool.submit(country),'physical':pool.submit(country,interface='en0'),
                    'local_proxy':pool.submit(country,proxy='http://127.0.0.1:10809'),
                    'status':pool.submit(run,[APP,'--status'],4)}
                sample={name:f.result() for name,f in fs.items()}
            sample['seconds_after_disconnect']=round(time.monotonic()-started,3)
            report['samples'].append(sample);save()
            time.sleep(0.25)
    # Recovery is a separate root process. Wait to observe its automatic result.
    deadline=report['started']+35
    if time.time()<deadline:time.sleep(deadline-time.time())
    report['automatic_status']=run([APP,'--status'])
finally:
    route=run(['/sbin/route','-n','get','1.1.1.1'],timeout=3)
    if 'utun' not in route.get('stdout',''):
        report['cleanup_connect']=run(['/usr/bin/open','-g','-b','com.happ.www','happ://connect'],timeout=5)
        time.sleep(4)
    else:report['cleanup_connect']={'skipped':'HAPP tunnel already connected; no restart'}
    report['cleanup_disable']=run([APP,'--disable'])
    report['pf_after']=hashlib.sha256(Path('/etc/pf.conf').read_bytes()).hexdigest()
    report['pf_restored']=report['pf_before']==report['pf_after']
    report['after_recovery']=country(limit='4')
    report['finished']=time.time();save()
print(json.dumps(report,ensure_ascii=False,indent=2))
