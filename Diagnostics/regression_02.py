import subprocess, json, time, hashlib, socket, concurrent.futures, sys
from pathlib import Path
APP='/Applications/Claude Guard.app/Contents/MacOS/Claude Guard'
mode=sys.argv[1] if len(sys.argv)>1 else 'recovery'
OUT=Path(__file__).with_name('regression-02-'+mode+'.json')
report={'mode':mode,'started':time.time(),'pf_before':hashlib.sha256(Path('/etc/pf.conf').read_bytes()).hexdigest()}
def run(args,timeout=26):
    try:
        p=subprocess.run(args,capture_output=True,text=True,timeout=timeout)
        r={'exit':p.returncode,'stdout':p.stdout,'stderr':p.stderr[-1000:]}
        try:r['value']=json.loads(r['stdout']);del r['stdout']
        except ValueError:pass
        return r
    except Exception as e:return {'error':str(e)}
def save():OUT.write_text(json.dumps(report,ensure_ascii=False,indent=2))
def status():return run([APP,'--status'],4)
def probe(direct=False,limit='1'):
    args=['/usr/bin/curl','-sS','--noproxy','*','--max-time',limit,'--connect-timeout','2' if not direct else '0.7']
    if direct:args+=['--interface','en0','--resolve',f'api.country.is:443:{target}']
    return run(args+['https://api.country.is/'],max(4,float(limit)+1))
target=next(x[4][0] for x in socket.getaddrinfo('api.country.is',443,socket.AF_INET,socket.SOCK_STREAM))
try:
    # Refuse overlapping trials and record a complete baseline before mutations.
    report['initial_status']=status();save()
    assert report['initial_status'].get('value',{}).get('enabled') is False
    report['trial']=run([APP,'--trial-45']);save()
    assert report['trial'].get('value',{}).get('mode')=='allowed', 'Trial did not confirm Germany'
    started=time.monotonic()
    report['normal_before']=probe(limit='3')
    report['direct_before']=probe(True,limit='1')
    report['samples']=[];save()
    if mode=='recovery':
        time.sleep(3)
        report['injected_failure']=run([APP,'--test-health-failure']);save()
        report['network_after_single_failure']=probe(limit='4');save()
        report['injected_expiry']=run([APP,'--test-health-expiry']);save()
        report['blocked_probe']=probe(limit='0.5');save()
        deadline=time.monotonic()+14
        while time.monotonic()<deadline:
            sample=status();sample['seconds']=round(time.monotonic()-started,3)
            report['samples'].append(sample);save()
            if sample.get('value',{}).get('mode')=='allowed':break
            time.sleep(0.6)
        report['normal_after']=probe(limit='3')
        report['direct_after']=probe(True,limit='1')
    else:
        # Observe two scheduled checks without letting probe deadlines reach expiry.
        i=0
        while time.monotonic()-started < 24:
            sample=status();sample['seconds']=round(time.monotonic()-started,3)
            if i in (0,7,14):sample['network']=probe(limit='5')
            report['samples'].append(sample);save();time.sleep(1);i+=1
        report['dns']=run(['/usr/bin/dig','@1.1.1.1',str(time.time_ns())+'.example.com','A','+time=3','+tries=1','+noall','+comments'],5)
        report['web']=run(['/usr/bin/curl','-sS','--noproxy','*','--max-time','5','--connect-timeout','4','-o','/dev/null','-w','%{http_code}','https://www.apple.com/library/test/success.html'],6)
    report['diagnostics']=run([APP,'--diagnostics']);save()
finally:
    report['cleanup']=run([APP,'--disable'])
    report['pf_after']=hashlib.sha256(Path('/etc/pf.conf').read_bytes()).hexdigest()
    report['pf_restored']=report['pf_before']==report['pf_after']
    report['finished']=time.time();save()
print(json.dumps(report,ensure_ascii=False,indent=2))
