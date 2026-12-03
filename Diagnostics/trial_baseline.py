import subprocess, json, time, hashlib, concurrent.futures
from pathlib import Path
APP='/Applications/Claude Guard.app/Contents/MacOS/Claude Guard'
OUT=Path(__file__).with_name('trial-baseline.json')
report={'started':time.time(),'pf_before':hashlib.sha256(Path('/etc/pf.conf').read_bytes()).hexdigest()}
def run(args,timeout=30):
    try:
        p=subprocess.run(args,capture_output=True,text=True,timeout=timeout)
        return {'exit':p.returncode,'stdout':p.stdout,'stderr':p.stderr[-1000:]}
    except Exception as e:return {'error':str(e)}
def check(args):
    r=run(args)
    if 'stdout' in r:
        try:r['value']=json.loads(r['stdout']); del r['stdout']
        except ValueError:pass
    return r
def save():OUT.write_text(json.dumps(report,ensure_ascii=False,indent=2))
try:
    report['trial']=check([APP,'--trial']);save()
    report['failure_status']=check([APP,'--status']);save()
    report['diagnostics_during']=check([APP,'--diagnostics']);save()
    if report['trial'].get('value',{}).get('mode')=='allowed':
        cmds={
          'normal':['/usr/bin/curl','-sS','--max-time','3','https://api.country.is/'],
          'physical':['/usr/bin/curl','-sS','--noproxy','*','--interface','en0','--connect-timeout','1','--max-time','2','--resolve','www.cloudflare.com:443:104.16.124.96','https://www.cloudflare.com/cdn-cgi/trace'],
        }
        with concurrent.futures.ThreadPoolExecutor() as pool:
            fs={name:pool.submit(check,args) for name,args in cmds.items()}
            report['probes']={name:f.result() for name,f in fs.items()}
        report['status_during']=check([APP,'--status']);save()
    time.sleep(24)
    report['status_after_recovery']=check([APP,'--status'])
finally:
    report['cleanup']=check([APP,'--disable'])
    report['pf_after']=hashlib.sha256(Path('/etc/pf.conf').read_bytes()).hexdigest()
    report['pf_restored']=report['pf_before']==report['pf_after']
    report['finished']=time.time();save()
print(json.dumps(report,ensure_ascii=False,indent=2))
