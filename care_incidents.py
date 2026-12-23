"""R10 local incident transactions. No PBX commands, credentials or customer data.

Linux runtime; tests on other platforms must explicitly supply locking mocks.
"""
from contextlib import contextmanager
import copy
import fcntl
import hashlib
import json
import math
import os
from pathlib import Path
import re
import socket
import stat
import tempfile
import time
import uuid

VERSION = '2026.12.17-local-care-r10'
SCHEMA = 10
POLICY = dict(debounce_checks=3, debounce_seconds=120, recovery_checks=3,
              recovery_seconds=120, escalation_seconds=1800, max_gap=300,
              fallback_hourly_limit=3, lease_seconds=600)
CATEGORIES = {'pbx', 'database', 'recovery_lock', 'recovery_activity', 'fastagi',
              'extension', 'trunk', 'voicemail', 'pressure', 'coverage', 'scheduler'}
STATES = {'failed', 'deferred', 'stale', 'unknown', 'verified_healthy'}
STATUSES = {'pending', 'open', 'recovery_pending', 'resolved'}
SEVERITIES = {'info', 'warning', 'critical'}
ACTIONS = dict(pbx='Review local PBX service health and recovery evidence.',
               database='Review MariaDB locally; respect automatic recovery lockouts.',
               recovery_lock='Review recovery evidence before explicitly unlocking recovery.',
               recovery_activity='Review the local recovery result and verify calls.',
               fastagi='Review the configured FastAGI service and local recovery evidence.',
               extension='Review the affected configured extension group locally.',
               trunk='Review the affected configured SIP trunk locally.',
               voicemail='Review local voicemail worker, listener and delivery status.',
               pressure='Review node resources; expensive work remains deferred while pressured.',
               coverage='Restore monitoring coverage; component health is unverified.',
               scheduler='Review the local scheduler journal and configuration.')


def label(value):
    return re.sub(r'[^A-Za-z0-9_.-]', '_', str(value))[:80]


def category(key):
    text = key.lower()
    if 'pressure' in text: return 'pressure'
    if 'lock' in text: return 'recovery_lock'
    if 'recovery' in text: return 'recovery_activity'
    if 'mariadb' in text: return 'database'
    if 'fastagi' in text: return 'fastagi'
    if 'trunk' in text: return 'trunk'
    if 'extension' in text: return 'extension'
    if 'voicemail' in text: return 'voicemail'
    if key in ('PBX', 'AMI configuration'): return 'pbx'
    if 'scheduler' in text: return 'scheduler'
    return 'coverage'


def policy(values=None):
    result = dict(POLICY, **(values or {}))
    for key in POLICY:
        value = result[key]
        if type(value) not in (int, float) or not math.isfinite(value) or not 0 < value <= 604800:
            raise ValueError('Invalid incident policy: ' + key)
        if key.endswith(('checks', 'limit')) and (int(value) != value or value > 100):
            raise ValueError('Invalid incident count: ' + key)
    return result


def read(path, default):
    path = Path(path)
    if path.is_symlink(): raise RuntimeError('Refusing symlink incident path')
    if not path.exists(): return copy.deepcopy(default)
    with os.fdopen(os.open(path, os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0)), 'rb') as stream:
        mode = os.fstat(stream.fileno())
        if not stat.S_ISREG(mode.st_mode): raise RuntimeError('Incident path is not regular')
        if os.name == 'posix' and (mode.st_uid != 0 or mode.st_mode & 0o077):
            raise RuntimeError('Incident state must be private and root-owned')
        raw = stream.read(16 * 1024 * 1024 + 1)
        if len(raw) > 16 * 1024 * 1024: raise RuntimeError('Incident document limit; review retention')
    return json.loads(raw)


def private(directory):
    directory = Path(directory)
    for part in (directory, *directory.parents):
        if part.is_symlink(): raise RuntimeError('Refusing symlink incident directory')
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    mode = directory.stat()
    if os.name == 'posix' and (mode.st_uid != 0 or mode.st_mode & 0o077):
        raise RuntimeError('Incident directory must be private and root-owned')


def atomic(path, value):
    path = Path(path)
    if path.is_symlink(): raise RuntimeError('Refusing symlink state')
    raw = (json.dumps(value, sort_keys=True, allow_nan=False) + '\n').encode()
    if len(raw) > 16 * 1024 * 1024: raise RuntimeError('Incident storage full; no event discarded')
    fd, name = tempfile.mkstemp(prefix='.incident-', dir=path.parent)
    try:
        with os.fdopen(fd, 'wb') as stream:
            if hasattr(os, 'fchmod'): os.fchmod(stream.fileno(), 0o600)
            stream.write(raw); stream.flush(); os.fsync(stream.fileno())
        os.replace(name, path)
        if os.name == 'posix':
            handle = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
            try: os.fsync(handle)
            finally: os.close(handle)
    finally:
        if os.path.exists(name): os.unlink(name)


@contextmanager
def lock(path, blocking=True):
    fd = os.open(path, os.O_RDWR | os.O_CREAT | getattr(os, 'O_NOFOLLOW', 0), 0o600)
    with os.fdopen(fd, 'a') as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode): raise RuntimeError('Invalid incident lock')
        fcntl.flock(stream, fcntl.LOCK_EX | (0 if blocking else fcntl.LOCK_NB))
        try: yield
        finally: fcntl.flock(stream, getattr(fcntl, 'LOCK_UN', 8))


def empty():
    return dict(schema=SCHEMA, producer=uuid.uuid4().hex, incidents={}, events=[], sequence=0,
                acknowledged=0, coverage={}, reports={}, checkpoints={}, attempts=[])


class Store:
    def __init__(self, directory): self.directory = Path(directory)
    def snapshot(self):
        data = read(self.directory / 'incidents.json', {})
        if not isinstance(data,dict):raise RuntimeError('Invalid incident document')
        if data and data.get('schema') != SCHEMA: raise RuntimeError('Unsupported incident schema')
        return data
    @contextmanager
    def transaction(self):
        private(self.directory)
        with lock(self.directory / 'incident.lock'):
            state = self.snapshot() or empty()
            yield state
            atomic(self.directory / 'incidents.json', state)
    def observe(self, key, state, **kwargs):
        with self.transaction() as data:
            record = observe(data, key, state, **kwargs)
        return record


def event(data, record, kind, now):
    data['sequence'] += 1
    data['events'].append(dict(sequence=data['sequence'], incident=record['id'],
                               episode=record['episode'], kind=kind, time=now,
                               first_observed=record['first_observed'],
                               category=record['category'], severity=record['severity']))


def observe(data, key, state, *, issue=None, severity='warning', now=None,
            confirmed=False, settings=None, evidence=None, node=None, ctid=None, hostname=None):
    """Reduce independent observations. Unknown evidence cannot verify recovery."""
    now = time.time() if now is None else now
    p = policy(settings)
    if state not in STATES or severity not in SEVERITIES: raise ValueError('Invalid observation')
    issue = issue or category(key)
    if issue not in CATEGORIES: raise ValueError('Invalid issue category')
    ident = hashlib.sha256((data['producer'] + '/' + issue + '/' + key).encode()).hexdigest()
    records = data['incidents']
    r = records.setdefault(ident, dict(id=ident, episode=uuid.uuid4().hex, category=issue,
        node=label(node or socket.gethostname()), ctid=ctid, hostname=label(hostname or socket.gethostname()),
        severity=severity, first_observed=now, confirmed_at=None, last_observed=now,
        last_successful_health_verification=None, status='pending', resolved_at=None,
        occurrence_count=0, notification_history=[], recommended_action=ACTIONS[issue],
        observation='unknown', coverage='monitored', bad=0, good=0))
    # A collected saved snapshot is not another health verification.
    stamp = now if evidence is None else evidence
    if stamp <= r.get('evidence', -1): return r
    gap = now - r['last_observed']
    if gap < 0 or gap > p['max_gap']:
        r.update(bad=0, good=0); r.pop('bad_since', None); r.pop('good_since', None)
    r.update(last_observed=now, observation=state, evidence=stamp)
    if state in ('unknown', 'deferred', 'stale'):
        r.update(bad=0, good=0); r.pop('bad_since', None); r.pop('good_since', None)
        return r
    if state == 'failed':
        if r['status'] == 'resolved':
            r.update(status='pending', episode=uuid.uuid4().hex, first_observed=now,
                     confirmed_at=None, resolved_at=None, severity=severity, bad=0)
        r['good'] = 0; r.pop('good_since', None)
        r['bad'] += 1; r.setdefault('bad_since', now)
        if r['status'] == 'recovery_pending': r['status'] = 'open'
        if r['status'] == 'pending' and (confirmed or
                (r['bad'] >= p['debounce_checks'] and now-r['bad_since'] >= p['debounce_seconds'])):
            r.update(status='open', confirmed_at=now, occurrence_count=r['occurrence_count']+1)
            event(data, r, 'opened', now)
        if r['status'] == 'open' and r['severity'] != 'critical' and (
                severity == 'critical' or now-r['confirmed_at'] >= p['escalation_seconds']):
            r['severity'] = 'critical'; event(data, r, 'escalated', now)
    else:
        r['last_successful_health_verification'] = stamp
        r['bad'] = 0; r.pop('bad_since', None)
        if r['status'] in ('open', 'recovery_pending'):
            r['status'] = 'recovery_pending'; r['good'] += 1; r.setdefault('good_since', now)
            if confirmed or (r['good'] >= p['recovery_checks'] and now-r['good_since'] >= p['recovery_seconds']):
                r.update(status='resolved', resolved_at=now); event(data, r, 'resolved', now)
        elif r['status'] == 'pending':
            # Unconfirmed pressure is not an outage or a reportable recovery.
            r.update(status='resolved', resolved_at=now)
            if issue=='recovery_activity':event(data,r,'recovery_verified',now)
    return r


def producer_observe(directory, key, status, **kwargs):
    # Keys may contain configured names locally; exports contain only opaque IDs.
    return Store(Path(directory) / 'incidents').observe(key, status, **kwargs)


def delivery_receipt(directory, record, result):
    if not record:return
    with Store(Path(directory)/'incidents').transaction() as data:
        r=data['incidents'].get(record['id'])
        if not r:return
        kind=('resolution' if r['status']=='resolved' else 'critical') if r['severity']=='critical' and r['status'] in ('open','resolved') else 'legacy'
        r['notification_history'].append(dict(episode=r['episode'],kind=kind,result=result,
                                               time=time.time(),delivery='unknown'))


def node_receipts(directory, receipts):
    with Store(Path(directory)/'incidents').transaction() as data:
        for receipt in receipts:
            r=data['incidents'].get(receipt.get('id'))
            if not r or receipt.get('episode')!=r['episode']:continue
            if receipt.get('kind') not in ('critical','resolution') or receipt.get('result')!='queued':continue
            value={k:receipt[k] for k in ('episode','kind','result','time','report_id')}
            value['delivery']='unknown'
            if value not in r['notification_history']:r['notification_history'].append(value)


def reconcile_category(directory,kind,configured,excluded=(),enabled=True):
    with Store(Path(directory)/'incidents').transaction() as data:
        ident=lambda key:hashlib.sha256((data['producer']+'/'+kind+'/'+key).encode()).hexdigest()
        known={ident(k) for k in configured};maintenance={ident(k) for k in excluded}
        for r in data['incidents'].values():
            if r['category']!=kind:continue
            coverage='excluded' if not enabled or r['id'] in maintenance else 'removed' if r['id'] not in known else 'monitored'
            if r['coverage']!=coverage:
                r['coverage']=coverage;event(data,r,'coverage_changed',time.time())


def migrate_r9(directory, saved, thresholds=None):
    """Additive conservative import. Never rewrite legacy state or infer recovery."""
    thresholds=thresholds or {}
    store=Store(Path(directory)/'incidents')
    if store.snapshot().get('r9_imported'):return
    with store.transaction() as data:
        if data.get('r9_imported'):return
        check=saved.get('last_check_result',{})
        stamp=check.get('checked_at') or check.get('observed_at') or time.time()
        health=saved.get('last_health',{})
        conditions=[]
        if (check.get('status')=='unhealthy' and not health.get('healthy',True)
                and saved.get('failures',0)>=thresholds.get('failures',3)):
            conditions.append(('PBX','pbx'))
        db=health.get('database',{})
        if db.get('healthy') is False and saved.get('database_failures',0)>=thresholds.get('failures',3):
            conditions.append(('MariaDB','database'))
        for prefix,name in (('','Asterisk'),('database_','MariaDB'),('core_fastagi_','Core FastAGI')):
            if saved.get(prefix+'recovery_blocked') or saved.get(prefix+'recovery_inflight'):
                conditions.append((name+' recovery lock','recovery_lock'))
        for key,kind in conditions:
            r=observe(data,key,'failed',issue=kind,severity='critical',confirmed=True,now=stamp)
            r['observation']='stale';r['migrated_from']=9
            data['events'][-1]['kind']='migrated'
        success=check.get('last_successful_health_verification')
        if success is None and check.get('status')=='healthy':success=check.get('checked_at')
        data['legacy_last_successful_health_verification']=success
        data['r9_imported']=True


def lease_valid(directory, now=None):
    now = time.time() if now is None else now
    try:
        lease = read(Path(directory) / 'incidents' / 'lease.json', {})
        if lease.get('mode')!='consolidated':return False
        if not lease.get('installation'):return False
        if lease.get('installation')!=Store(Path(directory)/'incidents').snapshot().get('producer'):return False
        boot = Path('/proc/sys/kernel/random/boot_id').read_text().strip()
        return (lease.get('mode') == 'consolidated' and lease.get('boot') == boot
                and now <= lease.get('expires', 0) <= now + POLICY['lease_seconds']
                and bool(lease.get('node')))
    except (OSError, RuntimeError, ValueError): return False


def fallback(directory, record, send, *, now=None, settings=None, incident_store=None):
    """Durable bounded critical fallback. Send callback contains static safe text."""
    now = time.time() if now is None else now; p = policy(settings)
    if record['severity'] != 'critical' or record['status'] not in ('open', 'resolved'): return False
    store = incident_store or Store(Path(directory) / 'incidents')
    # Dedicated sender lock: never hold the state lock across sendmail.
    private(store.directory)
    with lock(store.directory / 'fallback.lock', blocking=False):
        with store.transaction() as data:
            r = data['incidents'].get(record['id'])
            if not r: return False
            kind = 'resolution' if r['status'] == 'resolved' else 'critical'
            receipts = [h for h in r['notification_history'] if h['episode'] == r['episode']]
            if kind == 'resolution' and not any(h['kind'] == 'critical' and h['result'] == 'queued' for h in receipts): return False
            if any(h['kind'] == kind and h['result'] == 'queued' for h in receipts): return False
            attempts = [a for a in data['attempts'] if now-a < 3600]
            if len(attempts) >= p['fallback_hourly_limit'] or now < r.get('retry_after', 0): return False
            data['attempts'] = attempts + [now]
            r['retry_after'] = now + 300
            receipt = dict(episode=r['episode'], kind=kind, time=now, result='submitting')
            r['notification_history'].append(receipt)
        try: ok = send(r, kind) is not False
        except (OSError, RuntimeError): ok = False
        with store.transaction() as data:
            r = data['incidents'][record['id']]
            r['notification_history'][-1]['result'] = 'queued' if ok else 'submission_failed'
            r['notification_history'][-1]['delivery'] = 'unknown'
        return ok


def export(directory):
    data = Store(Path(directory) / 'incidents').snapshot()
    if not data: return dict(schema=SCHEMA, status='unknown')
    # Incident records are created exclusively from the schema above, never raw diagnostics.
    fields = ('id', 'episode', 'category', 'severity', 'first_observed', 'confirmed_at',
              'last_observed', 'last_successful_health_verification', 'status', 'resolved_at',
              'occurrence_count', 'notification_history', 'observation', 'coverage')
    return dict(schema=SCHEMA, status='complete', producer=data['producer'],
                sequence=data['sequence'], generated_at=time.time(), hostname=label(socket.gethostname()),
                incidents=[{k: r[k] for k in fields} for r in data['incidents'].values()],
                events=[e for e in data['events'] if e['sequence'] > data.get('acknowledged', 0)])


def acknowledge(directory, sequence, lease=None):
    store = Store(Path(directory) / 'incidents')
    with store.transaction() as data:
        if type(sequence) is not int or not 0 <= sequence <= data['sequence']: raise ValueError('Invalid acknowledgement')
        data['acknowledged'] = max(sequence, data.get('acknowledged', 0))
        # Keep a bounded recent acknowledged audit tail; unacknowledged events never removed.
        data['events'] = [e for e in data['events'] if e['sequence'] > data['acknowledged']-1000]
    if lease is not None: atomic(store.directory / 'lease.json', lease)
