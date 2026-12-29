#!/usr/bin/env python3
"""R10 independent node-local collection and consolidated operational reports."""
import argparse
import copy
import datetime as dt
import email.message
import email.utils
import hashlib
import html
import json
import math
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import time
from zoneinfo import ZoneInfo

sys.path.insert(0, '/usr/local/lib/freepbx-care')
import care_incidents as inc

DEFAULTS = dict(mode='shadow', timezone='UTC', daily_hour=8, summary_hours=4,
                max_health_age=7200, collection_timeout=10, collection_budget=40,
                collection_limit=32, lease_seconds=600, incident_policy={})
ROOT = Path('/var/lib/proxmox-care')
SAFE_ID = re.compile(r'[a-f0-9]{32,64}\Z')
EMAIL = re.compile(r'[A-Za-z0-9_.+%-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\Z')


def config(root=ROOT):
    c = dict(DEFAULTS, **inc.read(root / 'reporting-config.json', {}))
    node = inc.read(root / 'config.json', {})
    for field in ('sender', 'email', 'reply_to'):
        if field not in c and field in node: c[field] = node[field]
    ZoneInfo(c['timezone'])
    if c['mode'] not in ('legacy', 'shadow', 'consolidated'): raise ValueError('Invalid reporting mode')
    for key in ('daily_hour', 'summary_hours', 'collection_timeout', 'collection_budget',
                'collection_limit', 'max_health_age', 'lease_seconds'):
        if type(c[key]) is not int: raise ValueError('Invalid reporting threshold')
    if not 0 <= c['daily_hour'] <= 23 or c['summary_hours'] not in (1,2,3,4,6,8,12,24): raise ValueError('Invalid report schedule')
    if not 1 <= c['collection_timeout'] <= 15 or not 1 <= c['collection_budget'] <= 45: raise ValueError('Invalid collection timeout')
    if not 1 <= c['collection_limit'] <= 256 or not 60 <= c['max_health_age'] <= 86400: raise ValueError('Invalid collection bounds')
    if not 60 <= c['lease_seconds'] <= inc.POLICY['lease_seconds']: raise ValueError('Invalid lease duration')
    inc.policy(c['incident_policy'])
    return c


def run(argv, timeout=15, data=None):
    # Temporary output files avoid inherited-pipe hangs and bound memory use.
    import tempfile
    with tempfile.TemporaryFile() as output, tempfile.TemporaryFile() as error, tempfile.TemporaryFile() as inp:
        if data is not None:inp.write(data.encode() if isinstance(data,str) else data)
        inp.seek(0)
        p = subprocess.Popen(argv, stdin=inp, stdout=output, stderr=error)
        deadline=time.monotonic()+timeout
        while p.poll() is None:
            if time.monotonic()>deadline or output.tell()+error.tell()>2*1024*1024:
                p.terminate()
                try:p.wait(timeout=2)
                except subprocess.TimeoutExpired:p.kill();p.wait(timeout=2)
                raise RuntimeError('Local control deadline/output limit; inspect journal')
            time.sleep(0.05)
        if p.returncode: raise RuntimeError('Local control/submission failed; inspect journal')
        output.seek(0); raw = output.read(1024*1024+1)
        if len(raw) > 1024*1024: raise RuntimeError('Collection output exceeds limit')
        return raw.decode().strip()


EXPORT = r'''
import sys,json,pathlib,time
if not pathlib.Path('/etc/freepbx.conf').is_file():
    print(json.dumps({'status':'not_freepbx'}));raise SystemExit()
if not pathlib.Path('/usr/local/lib/freepbx-care/care_incidents.py').is_file():
    print(json.dumps({'status':'missing_installation'}));raise SystemExit()
sys.path.insert(0,'/usr/local/lib/freepbx-care')
import care_incidents as inc
base=pathlib.Path('/var/lib/freepbx-care');etc=pathlib.Path('/etc/freepbx-care')
if not pathlib.Path('/root/freepbx-care.sh').is_file() or not (etc/'config.json').is_file():
    print(json.dumps({'status':'missing_installation'}));raise SystemExit()
state=inc.read(base/'state.json',{})
saved=state.get('last_check_result',{})
enabled=inc.read(etc/'monitoring.json',{}).get('enabled',True)
result=dict(status='complete',enabled=enabled,hostname=inc.label(__import__('socket').gethostname()),
            check={k:saved.get(k) for k in ('status','reason','observed_at','checked_at','last_successful_health_verification',
                'counts_since','attempts','consecutive_deferred','deferred_since',
                'status_totals','status_counts_since','consecutive_status','status_since')},
            recovery={label:dict({k:state.get('recovery_counts',{}).get(label,{}).get(k) for k in
                ('since','attempts','failed','verified','consecutive_failed','last_attempt_at','last_result_at','last_outcome')},
                blocked=bool(state.get(prefix+'recovery_blocked') or state.get(prefix+'recovery_inflight')))
                for label,prefix in [('Asterisk',''),('MariaDB','database_')]},
            sources=[inc.export(base),inc.export(base/'voicemail')])
print(json.dumps(result))
'''
ACK = r'''
import sys,json,pathlib,time
sys.path.insert(0,'/usr/local/lib/freepbx-care')
import care_incidents as inc
data=json.loads(sys.argv[1]);base=pathlib.Path('/var/lib/freepbx-care')
for name,sequence in data['sequences'].items():
    if name not in ('core','voicemail'):raise ValueError('Invalid source')
    inc.acknowledge(base if name=='core' else base/'voicemail',sequence)
    inc.node_receipts(base if name=='core' else base/'voicemail',data.get('receipts',{}).get(name,[]))
lease=data.get('lease')
if lease:
    lease['boot']=pathlib.Path('/proc/sys/kernel/random/boot_id').read_text().strip()
    lease['installation']=inc.Store(base/'incidents').snapshot()['producer']
    inc.atomic(base/'incidents'/'lease.json',lease)
    inc.atomic(pathlib.Path('/etc/freepbx-care/operational-reporting.json'),{'mode':'consolidated'})
'''


def finite(value, nullable=False):
    if nullable and value is None: return None
    if type(value) not in (int,float) or not math.isfinite(value) or not 0 <= value <= 4102444800: raise ValueError('Invalid event time/count')
    return value


def validate_export(source):
    if not isinstance(source,dict):raise ValueError('Invalid export document')
    if source.get('schema') != inc.SCHEMA: raise ValueError('Unsupported export')
    if source.get('status') == 'unknown': return None
    if source.get('status') != 'complete' or not SAFE_ID.fullmatch(source.get('producer','')): raise ValueError('Invalid producer')
    if type(source.get('sequence')) is not int or source['sequence'] < 0: raise ValueError('Invalid sequence')
    if len(source.get('incidents',[])) > 5000 or len(source.get('events',[])) > 10000: raise ValueError('Export limit')
    clean = dict(producer=source['producer'], sequence=source['sequence'], incidents=[], events=[])
    for r in source['incidents']:
        if not isinstance(r,dict):raise ValueError('Invalid incident record')
        if not SAFE_ID.fullmatch(r.get('id','')) or not SAFE_ID.fullmatch(r.get('episode','')): raise ValueError('Invalid identity')
        if r.get('category') not in inc.CATEGORIES or r.get('severity') not in inc.SEVERITIES or r.get('status') not in inc.STATUSES or r.get('observation') not in inc.STATES: raise ValueError('Invalid incident enum')
        item = {k:r[k] for k in ('id','episode','category','severity','status','observation')}
        for k in ('first_observed','confirmed_at','last_observed','last_successful_health_verification','resolved_at'):
            item[k]=finite(r.get(k),nullable=k not in ('first_observed','last_observed'))
        item['occurrence_count']=finite(r.get('occurrence_count'))
        if r.get('coverage') not in ('monitored','excluded','removed'):raise ValueError('Invalid object coverage')
        item['scope_coverage']=r['coverage']
        item['notification_history']=[]
        for receipt in r.get('notification_history', [])[-100:]:
            if not isinstance(receipt,dict):raise ValueError('Invalid notification receipt')
            if (receipt.get('episode')==r['episode'] and receipt.get('kind') in ('critical','resolution','legacy')
                    and receipt.get('result') in ('queued','submission_failed','submitting')):
                item['notification_history'].append(dict(episode=r['episode'], kind=receipt['kind'],
                    result=receipt['result'],time=finite(receipt['time']),delivery='unknown'))
                if SAFE_ID.fullmatch(str(receipt.get('report_id',''))):item['notification_history'][-1]['report_id']=receipt['report_id']
        clean['incidents'].append(item)
    previous=0
    for e in source['events']:
        if not isinstance(e,dict):raise ValueError('Invalid event record')
        if type(e.get('sequence')) is not int or not previous < e['sequence'] <= source['sequence']: raise ValueError('Invalid event ordering')
        previous=e['sequence']
        if (not SAFE_ID.fullmatch(e.get('incident','')) or not SAFE_ID.fullmatch(e.get('episode',''))
                or e.get('category') not in inc.CATEGORIES or e.get('severity') not in inc.SEVERITIES
                or e.get('kind') not in ('opened','resolved','escalated','recovery_verified','migrated','coverage_changed')): raise ValueError('Invalid lifecycle event')
        clean['events'].append({k:e[k] for k in ('sequence','incident','episode','category','severity','kind','time')})
        finite(e['time'])
        if 'first_observed' in e:clean['events'][-1]['first_observed']=finite(e['first_observed'])
    return clean


def ingest(data, source, ctid, hostname, now):
    source=validate_export(source)
    if source is None:return None
    prefix=str(ctid)+'/'+source['producer']
    high=data.setdefault('imports',{}).get(prefix,0)
    if source['sequence'] < high:raise ValueError('Producer sequence regression')
    for r in source['incidents']:
        if ctid=='host' and r['category']=='pressure':continue
        ident=hashlib.sha256((prefix+'/'+r['id']).encode()).hexdigest()
        old=data['incidents'].get(ident,{})
        record=dict(r,id=ident,ctid=str(ctid),hostname=inc.label(hostname),
                    node=inc.label(socket.gethostname()),coverage=r.get('scope_coverage','monitored'),
                    recommended_action=inc.ACTIONS[r['category']],source=prefix)
        record['source_id']=r['id']
        history=old.get('notification_history',[])
        record['notification_history']=history+[h for h in r['notification_history'] if h not in history]
        # A missing/unknown observation must not close a locally known outage.
        if old.get('status') in ('open','recovery_pending') and r['observation'] in ('unknown','stale','deferred'):
            for k in ('status','resolved_at','confirmed_at','first_observed','episode','severity'):
                record[k]=old[k]
        data['incidents'][ident]=record
    for e in source['events']:
        if ctid=='host' and e['category']=='pressure':continue
        if e['sequence']<=high:continue
        item=dict(e)
        item['incident']=hashlib.sha256((prefix+'/'+e['incident']).encode()).hexdigest()
        data['sequence']+=1;item['sequence']=data['sequence'];item['ctid']=str(ctid)
        data['events'].append(item)
    data['imports'][prefix]=source['sequence']
    return source['sequence']


def coverage(data, ctid, state, now, settings):
    previous=data['coverage'].get(str(ctid),{})
    data['coverage'][str(ctid)]=dict(previous,status=state,attempted_at=now)
    item=data['coverage'][str(ctid)]
    counted=state in ('monitored','deferred','unknown','stale','maintenance')
    totals=dict(previous.get('status_totals') or {})
    if counted:totals[state]=totals.get(state,0)+1
    item.update(status_totals=totals,status_counts_since=previous.get('status_counts_since') or now,
        consecutive_status=(previous.get('consecutive_status') or 0)+1 if counted and previous.get('status')==state else 1 if counted else None,
        status_since=(previous.get('status_since') or now) if previous.get('status')==state else now)
    for r in data['incidents'].values():
        if r.get('ctid')==str(ctid):r['coverage']=r.get('scope_coverage','monitored') if state=='monitored' else state
    inc.observe(data,'CT '+str(ctid)+' coverage',
        'verified_healthy' if state=='monitored' else 'failed' if state in ('unknown','stale','missing_installation') else 'deferred',
        issue='coverage',now=now,ctid=str(ctid),settings=settings)


def resources():
    result=dict(observed_at=time.time(),status='unknown')
    try:
        mem={line.split(':')[0]:int(line.split()[1]) for line in Path('/proc/meminfo').read_text().splitlines()}
        disk=os.statvfs('/')
        result.update(status='verified',memory_available_percent=round(100*mem['MemAvailable']/mem['MemTotal'],1),
            load_per_cpu=round(os.getloadavg()[0]/(os.cpu_count() or 1),2),
            disk_free_percent=round(100*disk.f_bavail/max(disk.f_blocks,1),1),pressure={})
        for name in ('cpu','memory','io'):
            text=Path('/proc/pressure',name).read_text()
            result['pressure'][name]=max(float(line.split('avg10=')[1].split()[0]) for line in text.splitlines())
    except (OSError,ValueError,KeyError,AttributeError):pass
    return result


def collect(store, root, c, now=None):
    now=time.time() if now is None else now
    # Inventory failure never becomes an empty inventory/mass false recovery.
    listing={}
    for line in run(['pct','list']).splitlines()[1:]:
        row=line.split()
        if len(row)>=2 and row[0].isdigit():listing[row[0]]=row[1]
    scheduling=inc.read(root/'state.json',{})
    with store.transaction() as data:
        for ctid in set(data['coverage'])-set(listing):coverage(data,ctid,'no_longer_local',now,c['incident_policy'])
        targets=sorted(listing,key=int)
        cursor=data.get('collection_cursor',-1)
        targets=[t for t in targets if int(t)>cursor]+[t for t in targets if int(t)<=cursor]
        data['resources']=resources()
        metrics=data['resources'];node_config=inc.read(root/'config.json',{})
        pressured=(metrics.get('memory_available_percent',100)<node_config.get('min_memory_percent',15)
                   or metrics.get('load_per_cpu',0)>node_config.get('max_load_per_cpu',1.5)
                   or max(metrics.get('pressure',{}).values(),default=0)>node_config.get('max_pressure_percent',25))
        inc.observe(data,'host pressure','failed' if pressured else 'verified_healthy' if metrics['status']=='verified' else 'unknown',
                    issue='pressure',now=now,settings=c['incident_policy'])
    deadline=time.monotonic()+c['collection_budget']
    for ctid in targets[:c['collection_limit']]:
        if time.monotonic()>=deadline:break
        outcome='unknown';payload=None;sequences={}
        if ctid in scheduling.get('excluded',[]):outcome='excluded'
        elif listing[ctid]!='running':outcome='stopped'
        else:
            try:
                cfg=run(['pct','config',ctid],timeout=min(c['collection_timeout'],max(1,deadline-time.monotonic())))
                if re.search(r'(?m)^lock:',cfg):outcome='maintenance'
                else:
                    payload=json.loads(run(['pct','exec',ctid,'--','python3','-c',EXPORT],timeout=min(c['collection_timeout'],max(1,deadline-time.monotonic()))))
                    outcome=payload['status']
                    if outcome=='not_freepbx':outcome='excluded'
                    if outcome=='complete':
                        outcome='monitored' if payload.get('enabled',True) else 'excluded'
                        check=payload.get('check',{})
                        if outcome=='monitored' and now-(check.get('checked_at') or 0)>c['max_health_age']:outcome='stale'
                        if check.get('status')=='disabled':outcome='excluded'
                        elif check.get('status')=='deferred':outcome='deferred'
            except (OSError,RuntimeError,ValueError,KeyError,TypeError,AttributeError,subprocess.SubprocessError):outcome='unknown'
        # Legacy scheduler quarantines no longer affect eligibility or coverage.
        with store.transaction() as data:
            # Validate all sources before importing any or acknowledging.
            if payload and payload.get('status')=='complete':
                try:
                    sources=payload['sources']
                    if len(sources)!=2:raise ValueError('Missing producer')
                    for source in sources:validate_export(source)
                    for name,source in zip(('core','voicemail'),sources):
                        seq=ingest(data,source,ctid,payload.get('hostname','unknown'),now)
                        if seq is not None:sequences[name]=seq
                    if 'core' not in sequences:outcome='unknown'
                except (ValueError,KeyError,TypeError,AttributeError):outcome='unknown';sequences={}
            coverage(data,ctid,outcome,now,c['incident_policy'])
            data['coverage'][ctid]['hostname']=inc.label((payload or {}).get('hostname','unknown'))
            if payload and payload.get('status')=='complete':
                data['coverage'][ctid]['check']=copy.deepcopy(payload.get('check',{}))
                data['coverage'][ctid]['recovery']=copy.deepcopy(payload.get('recovery',{}))
                data['coverage'][ctid]['details_collected_at']=now
            data['collection_cursor']=int(ctid)
            data['last_collection']=now
            data['collection_cycles']=data.get('collection_cycles',0)+1
        if sequences:
            snapshot=store.snapshot()
            receipts={}
            for name,source in zip(('core','voicemail'),payload['sources']):
                prefix=str(ctid)+'/'+str(source.get('producer',''))
                receipts[name]=[dict(h,id=r['source_id']) for r in snapshot['incidents'].values()
                    if r.get('source')==prefix for h in r.get('notification_history',[])
                    if h.get('report_id') and h.get('kind') in ('critical','resolution') and h.get('result')=='queued']
            lease=None
            if (c['mode']=='consolidated' and c.get('verified_inbox') and 'core' in sequences and outcome in ('monitored','deferred')
                    and now-snapshot.get('reporter_healthy_at',0)<180):
                lease=dict(mode='consolidated',node=snapshot['producer'],expires=now+c['lease_seconds'])
            try:
                run(['pct','exec',ctid,'--','python3','-c',ACK,
                    json.dumps(dict(sequences=sequences,lease=lease,receipts=receipts))],timeout=min(c['collection_timeout'],max(1,deadline-time.monotonic())))
            except (OSError,RuntimeError,subprocess.SubprocessError):pass # Durable imports precede ACK; safe replay.
    # Independent node producer import (host pressure/scheduler failures).
    source=inc.export(root)
    if source.get('status')=='complete':
        with store.transaction() as data:seq=ingest(data,source,'host',socket.gethostname(),now)
        inc.acknowledge(root,seq)
    if c['mode']=='consolidated' and c.get('verified_inbox'):
        snapshot=store.snapshot()
        if now-snapshot.get('reporter_healthy_at',0)>=180:
            for record in snapshot['incidents'].values():
                if record.get('source') or record['severity']!='critical':continue
                try:
                    inc.fallback(root,record,lambda r,k:submit(c,
                        '[Care R10]['+inc.label(socket.gethostname())+'][FALLBACK] '+k,
                        render(store.snapshot(),c,now,'fallback'),email.utils.make_msgid(domain='care.local')),
                        now=now,settings=c['incident_policy'],incident_store=store)
                except (OSError,RuntimeError,ValueError,subprocess.SubprocessError):pass
        if any(e['severity']=='critical' and e['sequence']>snapshot['checkpoints'].get('event',0) for e in snapshot['events']):
            try:run(['systemctl','start','--no-block','proxmox-care-report.service'],timeout=5)
            except (OSError,RuntimeError,subprocess.SubprocessError):pass # Independent minute timer remains the backstop.


def due(data,c,now,manual=False):
    local=dt.datetime.fromtimestamp(now,ZoneInfo(c['timezone']))
    daily=local.replace(hour=c['daily_hour'],minute=0,second=0,microsecond=0)
    if local<daily:daily-=dt.timedelta(days=1)
    daily_key=daily.date().isoformat()
    slot=f'{local.date().isoformat()}/{local.hour//c["summary_hours"]}'
    checkpoint=data.get('checkpoints',{})
    events=[e for e in data['events'] if e['sequence']>checkpoint.get('event',0)]
    opened=any(r['status'] in ('open','recovery_pending') for r in data['incidents'].values())
    critical=[]
    for e in events:
        if e['severity']!='critical':continue
        r=data['incidents'].get(e['incident'],{})
        history=[h for h in r.get('notification_history',[]) if h.get('episode')==e['episode'] and h.get('result')=='queued']
        if e['kind'] in ('opened','escalated') and r.get('status') in ('open','recovery_pending') and not any(h['kind']=='critical' for h in history):critical.append(e)
        if e['kind']=='resolved' and any(h['kind']=='critical' for h in history) and not any(h['kind']=='resolution' for h in history):critical.append(e)
    if manual:kind='manual'
    elif checkpoint.get('daily')!=daily_key:kind='daily'
    elif critical:kind='critical'
    elif data.get('last_evaluated_summary',checkpoint.get('summary'))!=slot and (opened or events):kind='summary'
    else:return None
    return dict(kind=kind,daily=daily_key,summary=slot,event=data['sequence'],urgent=bool(critical))


def render(data,c,now,kind='preview'):
    esc=lambda x:html.escape(str(x))
    local=dt.datetime.fromtimestamp(now,ZoneInfo(c['timezone'])).isoformat()
    def verified(value):
        if value is None:return 'unverified'
        return dt.datetime.fromtimestamp(value,ZoneInfo(c['timezone'])).isoformat()+' ('+str(max(0,int(now-value)))+'s ago)'
    rows=[]
    for r in data.get('incidents',{}).values():
        if r['status'] not in ('open','recovery_pending'):continue
        age=max(0,int(now-r['first_observed']))
        observed='stale' if now-r['last_observed']>c['max_health_age'] else r.get('observation','unknown')
        rows.append('<tr>'+''.join('<td>'+esc(v)+'</td>' for v in
            ((r.get('source_id') or r['id'])[:12],r.get('ctid') or 'host',r.get('hostname','unknown'),r['category'],r['severity'],r['status'],
             observed,r.get('coverage','unknown'),str(age)+'s',
             verified(r.get('last_successful_health_verification')),inc.ACTIONS[r['category']]))+'</tr>')
    checkpoint=data.get('checkpoints',{}).get('event',0)
    events=[e for e in data.get('events',[]) if e['sequence']>checkpoint]
    event_lines=['<li>'+esc(str(e.get('ctid','host'))+' '+e['category']+' '+e['kind']+' '+e['severity']+' '+
                    dt.datetime.fromtimestamp(e['time'],ZoneInfo(c['timezone'])).isoformat()+' duration '+
                    (str(max(0,int((e['time'] if e['kind']=='resolved' else now)-e['first_observed'])))+'s'
                     if e.get('first_observed') is not None else 'unknown')+' '+inc.ACTIONS[e['category']])+'</li>' for e in events]
    covers=[]
    for k,v in data.get('coverage',{}).items():
        check=v.get('check') or {}
        if v['status'] in ('stopped','excluded','missing_installation','no_longer_local','removed') or check.get('status')=='disabled':
            covers.append('<li>'+esc(k+' '+v.get('hostname','unknown')+' '+v['status']+
                '; last healthy: '+verified(check.get('last_successful_health_verification')))+ '</li>')
            continue
        detail=(k+' '+v.get('hostname','unknown')+' '+v['status']+
            '; check attempts: '+str(check.get('attempts') if check.get('attempts') is not None else 'unavailable')+
            ' since '+verified(check.get('counts_since'))+
            '; consecutive deferred: '+str(check.get('consecutive_deferred') if check.get('consecutive_deferred') is not None else 'unavailable')+
            '; deferred since '+verified(check.get('deferred_since'))+
            '; latest check: '+str(check.get('status','unknown'))+' '+str(check.get('reason') or '')+
            '; last attempt: '+verified(check.get('observed_at'))+
            '; last healthy: '+verified(check.get('last_successful_health_verification'))+
            '; details collected: '+verified(v.get('details_collected_at')))
        lines=['<li>'+esc(detail)+'<ul>']
        def counts(title,record,statuses):
            totals=record.get('status_totals')
            if totals is None:return '<li>'+esc(title+': counts unavailable')+'</li>'
            text=title+' totals: '+', '.join(s+': '+str(totals.get(s,0)) for s in statuses)
            if record.get('status') in statuses:
                text+='; current '+str(record['status'])+' streak: '+str(record.get('consecutive_status','unavailable'))
                text+=' since '+verified(record.get('status_since'))
            text+='; totals since '+verified(record.get('status_counts_since'))
            return '<li>'+esc(text)+'</li>'
        if check.get('status')!='disabled':
            lines.append(counts('Check',check,('healthy','unhealthy','deferred')))
        lines.append(counts('Coverage observations',v,('monitored','deferred','unknown','stale','maintenance')))
        for label in ('Asterisk','MariaDB'):
            stats=(v.get('recovery') or {}).get(label,{})
            details=label+' recovery: '
            if stats.get('since') is None:details+='counts unavailable (requires updated CT and a recorded attempt)'
            else:
                details+=('; '.join(name+': '+str(stats.get(key,'unknown')) for name,key in
                    [('attempts','attempts'),('failed','failed'),('verified','verified'),('consecutive failed attempts','consecutive_failed')])+
                    '; counting since '+verified(stats.get('since'))+
                    '; last outcome: '+str(stats.get('last_outcome','unknown'))+
                    '; last attempt: '+verified(stats.get('last_attempt_at')))
            details+='; recovery locked: '+str(stats.get('blocked','unknown'))
            lines.append('<li>'+esc(details)+'</li>')
        covers.append(''.join(lines)+'</ul></li>')
    resource=data.get('resources',{'status':'unknown'})
    safe_resources={k:resource[k] for k in ('status','observed_at','memory_available_percent','load_per_cpu','disk_free_percent','pressure') if k in resource}
    fresh='stale' if now-resource.get('observed_at',0)>180 else resource.get('status','unknown')
    return ('<!doctype html><html><head><meta charset="utf-8"><title>Care R10 report</title></head><body>'
        '<h1>FreePBX Care R10 '+esc(kind)+'</h1><p>'+esc(socket.gethostname())+' '+esc(local)+'</p>'
        '<h2>All unresolved incidents</h2><table border="1"><tr><th>Incident ID</th><th>CTID</th><th>Hostname</th><th>Category</th>'
        '<th>Severity</th><th>Status</th><th>Observation</th><th>Coverage</th><th>Duration</th><th>Last verified</th><th>Action</th></tr>'
        +(''.join(rows) or '<tr><td colspan="11">No confirmed open incidents</td></tr>')+'</table>'
        '<h2>New events, resolutions and recovery activity</h2><ul>'+(''.join(event_lines) or '<li>None</li>')+'</ul>'
        '<h2>Container monitoring coverage</h2><ul>'+(''.join(covers) or '<li>Unknown; collection required</li>')+'</ul>'
        '<h2>Host resources ('+esc(fresh)+')</h2><pre>'+esc(json.dumps(safe_resources,sort_keys=True))+'</pre>'
        '<p>Email status records local queue acceptance only. Recipient delivery is unknown.</p></body></html>')


def submit(c,subject,body,message_id):
    if any(not EMAIL.fullmatch(c.get(k,'')) for k in ('sender','email')):raise ValueError('Configure valid node email/sender')
    msg=email.message.EmailMessage()
    msg['To']=c['email'];msg['From']=c['sender'];msg['Subject']=subject
    msg['Date']=email.utils.formatdate(localtime=False);msg['Message-ID']=message_id
    if c.get('reply_to'):
        if not EMAIL.fullmatch(c['reply_to']):raise ValueError('Invalid Reply-To')
        msg['Reply-To']=c['reply_to']
    msg.set_content(re.sub('<[^>]+>',' ',html.unescape(body)))
    msg.add_alternative(body,subtype='html')
    run(['/usr/sbin/sendmail','-oi','-f',c['sender'],'--',c['email']],data=msg.as_bytes())


def renew_node_lease(store,c,now):
    if c['mode']!='consolidated' or not c.get('verified_inbox'):return
    base=store.directory.parent
    inc.private(base/'incidents')
    installation=inc.Store(base/'incidents').snapshot().get('producer')
    if not installation:return
    inc.atomic(base/'incidents'/'lease.json',dict(mode='consolidated',node=store.snapshot()['producer'],
        installation=installation,
        boot=Path('/proc/sys/kernel/random/boot_id').read_text().strip(),expires=now+c['lease_seconds']))


def report_slot(data,c,now,manual):
    slot=due(data,c,now,manual)
    pending=data.get('pending_report')
    if slot is None and pending:
        if pending['slot']['kind']=='critical' and pending['state']=='submission_failed':
            # An opening that definitely failed and has already recovered must
            # not be retried as an obsolete critical opening. Keep its events.
            data.setdefault('superseded_reports',[]).append({k:pending[k] for k in ('id','state','slot','payload_hash')})
            data.pop('pending_report')
        else:slot=dict(pending['slot'],event=data['sequence'])
    return slot


def report(store,c,now=None,manual=False,sender=submit):
    now=time.time() if now is None else now
    inc.private(store.directory)
    with inc.lock(store.directory/'report-worker.lock',blocking=False):
        with store.transaction() as data:
            if c['mode']!='consolidated' and not manual:
                data['reporter_healthy_at']=now;return None
            slot=report_slot(data,c,now,manual)
            if not slot:
                # Probe sendmail presence without sending an empty report.
                if Path('/usr/sbin/sendmail').is_file():data['reporter_healthy_at']=now
                local=dt.datetime.fromtimestamp(now,ZoneInfo(c['timezone']))
                data['last_evaluated_summary']=f'{local.date().isoformat()}/{local.hour//c["summary_hours"]}'
                # Lease refresh is committed outside this state transaction.
                slot=None
            if slot is None:
                claimed=None
            else:
                claimed=True
        if claimed is None:
            if time.time()-store.snapshot().get('reporter_healthy_at',0)<180:renew_node_lease(store,c,now)
            return None
        with store.transaction() as data:
            # Backoff applies to failed periodic submissions; critical events bypass it.
            slot=report_slot(data,c,now,manual)
            if not slot.get('urgent') and slot['kind']!='critical' and not manual and now<data.get('report_retry_after',0):return None
            pending=data.get('pending_report')
            if pending and pending.get('state') in ('submission_failed','submitting','delivery_unknown'):
                if slot['event']>pending['slot']['event']:
                    data.setdefault('superseded_reports',[]).append({k:pending[k] for k in ('id','state','slot','payload_hash')})
                    pending=None
                elif not manual and now<data.get('report_retry_after',0):return None
            if pending and pending.get('state') in ('submitting','delivery_unknown'):
                pending['state']='delivery_unknown'
                if now-pending['attempted_at']<300:return None
            if not pending or pending.get('state')=='queued':
                rid=hashlib.sha256((data['producer']+'/'+str(now)+'/'+str(slot)).encode()).hexdigest()
                pending=dict(id=rid,slot=slot,state='pending',message_id='<'+rid+'@care.local>',
                    html=render(copy.deepcopy(data),c,now,slot['kind']),attempts=0)
                pending['payload_hash']=hashlib.sha256(pending['html'].encode()).hexdigest()
                pending['incident_ids']=sorted({r['id'] for r in data['incidents'].values() if r['status'] in ('open','recovery_pending')} |
                    {e['incident'] for e in data['events'] if e['sequence']>data['checkpoints'].get('event',0)})
                data['pending_report']=pending
            pending.update(state='submitting',attempted_at=now,attempts=pending['attempts']+1)
            claimed=copy.deepcopy(pending)
        try:
            sender(c,'[Care R10]['+inc.label(socket.gethostname())+']['+claimed['slot']['kind'].upper()+'] Incident report',
                   claimed['html'],claimed['message_id'])
            ok=True
        except (OSError,RuntimeError,ValueError,subprocess.SubprocessError):ok=False
        # If this commit fails after sendmail accepts, restart preserves submitting
        # and explicitly treats it as ambiguous. Same Message-ID on bounded retry.
        with store.transaction() as data:
            p=data['pending_report'];p['state']='queued' if ok else 'submission_failed'
            p['delivery']='unknown';p['submitted_at']=now if ok else None
            data['report_retry_after']=now+min(3600,60*2**min(p['attempts'],5))
            if ok:
                slot=p['slot'];checkpoint=data['checkpoints']
                previous_event=checkpoint.get('event',0)
                checkpoint['event']=max(checkpoint.get('event',0),slot['event'])
                if slot['kind']=='daily':checkpoint['daily']=slot['daily']
                if slot['kind'] in ('daily','summary'):
                    checkpoint['summary']=slot['summary'];data['last_evaluated_summary']=slot['summary']
                for e in data['events']:
                    if not previous_event<e['sequence']<=slot['event']:continue
                    r=data['incidents'].get(e['incident'])
                    if not r:continue
                    kind=('resolution' if e['kind']=='resolved' else 'critical') if e['severity']=='critical' else 'summary'
                    receipt=dict(episode=e['episode'],kind=kind,result='queued',delivery='unknown',time=now,report_id=p['id'])
                    if receipt not in r['notification_history']:r['notification_history'].append(receipt)
                data['reporter_healthy_at']=now
                data['reports'][p['id']]={k:p[k] for k in ('id','slot','state','delivery','submitted_at','message_id','attempts','payload_hash','incident_ids')}
                data.pop('pending_report',None)
        if ok:renew_node_lease(store,c,now)
        return ok


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('command',choices=('status','preview','collect','run','send','test-email','activate','shadow','verify'))
    p.add_argument('--root',type=Path,default=ROOT)
    p.add_argument('--confirm-inbox',help='Message-ID from the received test email')
    a=p.parse_args();root=a.root;store=inc.Store(root/'reporting');c=config(root)
    if a.command=='status':
        data=store.snapshot();records=[copy.deepcopy(r) for r in data.get('incidents',{}).values() if r['status'] in ('open','recovery_pending')]
        for r in records:
            r['evidence_age_seconds']=max(0,int(time.time()-r['last_observed']))
            if r['evidence_age_seconds']>c['max_health_age']:r['observation']='stale'
        print(json.dumps(records,indent=2));return
    if a.command=='preview':print(render(store.snapshot(),c,time.time()));return
    if os.geteuid()!=0:p.error('Root on this local node required')
    if a.command=='collect':collect(store,root,c)
    elif a.command in ('run','send'):report(store,c,manual=a.command=='send')
    elif a.command=='test-email':
        mid=email.utils.make_msgid(domain='care.local')
        submit(c,'[Care R10]['+inc.label(socket.gethostname())+'][TEST] Reporting handoff',
               '<p>Confirm receipt using this Message-ID: '+html.escape(mid)+'</p>',mid)
        with store.transaction() as data:data['test_submission']=dict(message_id=mid,time=time.time(),delivery='unknown')
        print(mid)
    elif a.command=='activate':
        data=store.snapshot();test=data.get('test_submission',{})
        if (not a.confirm_inbox or test.get('message_id')!=a.confirm_inbox or time.time()-test.get('time',0)>86400
                or data.get('collection_cycles',0)<2 or time.time()-data.get('last_collection',0)>180):
            p.error('Require recent collection and actual test inbox Message-ID confirmation')
        c.update(mode='consolidated',verified_inbox=dict(time=time.time(),message_id=a.confirm_inbox))
        inc.atomic(root/'reporting-config.json',c)
    elif a.command=='shadow':
        c.update(mode='shadow');c.pop('verified_inbox',None);inc.atomic(root/'reporting-config.json',c)
    else:
        data=store.snapshot()
        issues=[]
        if time.time()-data.get('last_collection',0)>180:issues.append('collection stale')
        if time.time()-data.get('reporter_healthy_at',0)>180:issues.append('reporter stale')
        if not c.get('verified_inbox'):issues.append('inbox receipt unverified')
        print(json.dumps(dict(version=inc.VERSION,mode=c['mode'],issues=issues)))
        if issues:raise SystemExit(1)


if __name__=='__main__':
    try:main()
    except (OSError,RuntimeError,ValueError,KeyError,subprocess.SubprocessError):
        print('Reporting failed; state retained. Inspect local journal/private state.',file=sys.stderr);sys.exit(1)
