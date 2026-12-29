#!/usr/bin/env python3
"""Update an already enrolled R10 node without resetting reporting configuration."""
import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import sys
import time

ROOT=Path('/var/lib/proxmox-care')
TIMERS=['proxmox-care.timer','proxmox-care-collect.timer','proxmox-care-report.timer']
SERVICES=['proxmox-care.service','proxmox-care-collect.service','proxmox-care-report.service']
TARGETS={'proxmox-care-scheduler.sh':Path('/root/proxmox-care-scheduler.sh'),
         'proxmox-care-report.py':Path('/root/proxmox-care-report.py'),
         'care_incidents.py':Path('/usr/local/lib/freepbx-care/care_incidents.py')}
INSPECT=r'''
import json,pathlib,platform
p=pathlib.Path
info={}
for line in p('/etc/os-release').read_text().splitlines():
    if '=' in line:
        k,v=line.split('=',1);info[k]=v.strip('"\x27')
print(json.dumps(dict(freepbx=p('/etc/freepbx.conf').is_file(),
    care=p('/etc/freepbx-care/config.json').is_file(),
    managed=p('/etc/freepbx-care/node-managed.json').is_file(),
    os=info.get('ID'),version=info.get('VERSION_ID'),python=platform.python_version())))
'''


def run(args,timeout=90):
    result=subprocess.run([str(x) for x in args],capture_output=True,text=True,timeout=timeout)
    if result.returncode:raise RuntimeError('Command failed: '+str(args[0])+' '+str(args[1]))
    return result.stdout.strip()


def ctl(*args):return run(['systemctl',*args])


def verify_bundle(source):
    names=set()
    for line in (source/'RUNTIME-SHA256SUMS').read_text().splitlines():
        digest,name=line.split()
        if not re.fullmatch(r'[a-f0-9]{64}',digest) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]*',name) or name in names:
            raise RuntimeError('Invalid release manifest')
        names.add(name);path=source/name
        if path.is_symlink() or hashlib.sha256(path.read_bytes()).hexdigest()!=digest:
            raise RuntimeError('Release checksum mismatch: '+name)
    required=set(TARGETS)|{'update-r10-node.py','proxmox-install-host-tools.sh',
        'proxmox-update-freepbx.sh','proxmox-verify-freepbx.sh'}
    if not required<=names:raise RuntimeError('Incomplete release manifest')


def inventory():
    return {row[0]:row[1] for line in run(['pct','list']).splitlines()[1:]
            if len(row:=line.split())>=2 and row[0].isdigit()}


def classify(listing,excluded):
    targets=[];skipped={};details={};failed=[]
    for ctid,status in sorted(listing.items(),key=lambda pair:int(pair[0])):
        if status!='running':skipped[ctid]='stopped/unverified';continue
        if ctid in excluded:skipped[ctid]='excluded';continue
        try:
            if re.search(r'(?m)^lock:',run(['pct','config',ctid])):
                failed.append(ctid);skipped[ctid]='Proxmox backup/migration lock';continue
            info=json.loads(run(['pct','exec',ctid,'--','python3','-c',INSPECT]))
            details[ctid]=info
            if not info['freepbx']:skipped[ctid]='not FreePBX';continue
            if not info['care']:skipped[ctid]='Care missing; initial installation required';continue
            if not info['managed']:skipped[ctid]='not node-managed; review scheduling ownership';continue
            if info['os']!='debian' or info['version'] not in ('12','13'):
                failed.append(ctid);skipped[ctid]='unsupported CT OS';continue
            targets.append(ctid)
        except (OSError,RuntimeError,ValueError,KeyError,subprocess.SubprocessError):
            failed.append(ctid);skipped[ctid]='inventory probe failed; unverified'
    return targets,skipped,details,failed


def apply_ct(source,ctid):
    process=subprocess.run(['bash',str(source/'proxmox-update-freepbx.sh'),ctid,'--apply',
        '--pilot-node',socket.gethostname(),'--bundle-dir',str(source)],
        capture_output=True,text=True,timeout=1500)
    output=process.stdout
    summary=next((json.loads(line[len('Summary: '):]) for line in reversed(output.splitlines())
        if line.startswith('Summary: ')),{})
    # A zero updater exit with "skipped" is never an updated CT.
    return process.returncode==0 and ctid in summary.get('updated',[]),output+'\n'+process.stderr


def replace(path,raw,mode=0o700):
    import tempfile
    fd,name=tempfile.mkstemp(dir=path.parent,prefix='.r10-node-update-')
    try:
        with os.fdopen(fd,'wb') as out:
            os.fchmod(out.fileno(),mode);out.write(raw);out.flush();os.fsync(out.fileno())
        os.replace(name,path)
    finally:
        if os.path.exists(name):os.unlink(name)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--apply',action='store_true')
    a=parser.parse_args();source=Path(__file__).resolve().parent
    if os.geteuid()!=0 or not shutil.which('pct'):parser.error('Run as root on the Proxmox node')
    os.umask(0o077);verify_bundle(source)
    for name in ('config.json','state.json','reporting-config.json'):
        if not (ROOT/name).is_file() or (ROOT/name).is_symlink():
            raise RuntimeError('Existing enrolled R10 node required: '+name)
    original_config=(ROOT/'reporting-config.json').read_bytes()
    for path in TARGETS.values():
        if path.is_symlink() or not path.is_file():raise RuntimeError('Expected installed host component: '+str(path))
    for unit in TIMERS+SERVICES:
        if ctl('show',unit,'-p','LoadState','--value')!='loaded':raise RuntimeError('Missing unit: '+unit)
        if (Path('/etc/systemd/system')/(unit+'.d')).exists() or (Path('/run/systemd/system')/(unit+'.d')).exists():
            raise RuntimeError('Custom unit overrides require review: '+unit)
    if json.loads(original_config).get('mode') not in ('shadow','consolidated'):
        raise RuntimeError('Unrecognized reporting mode')
    state=json.loads((ROOT/'state.json').read_text())
    targets,skipped,details,failed=classify(inventory(),state.get('excluded',[]))
    plan=dict(node=socket.gethostname(),targets=targets,skipped=skipped,inventory=details,failed=failed,updated=[])
    print(json.dumps(plan,indent=2),flush=True)
    if not a.apply:
        print('Preview only. Run with --apply to update these existing installations.');return bool(failed)
    backup=ROOT/('node-update-'+str(time.time_ns()));backup.mkdir(mode=0o700)
    print('Private update record: '+str(backup),flush=True)
    (backup/'plan.json').write_text(json.dumps(plan,indent=2))
    timers={unit:ctl('show',unit,'-p','ActiveState','--value') for unit in TIMERS}
    (backup/'timers.json').write_text(json.dumps(timers,indent=2))
    with (ROOT/'node-update.lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        host_changed=False;host_ready=False
        try:
            for unit in TIMERS:ctl('stop',unit)
            deadline=time.monotonic()+180
            while any(ctl('show',unit,'-p','ActiveState','--value') not in ('inactive','failed') for unit in SERVICES):
                if time.monotonic()>deadline:raise RuntimeError('Care work still active; retry later; no service was killed')
                time.sleep(2)
            # Preserve source state and configuration privately; never reset incidents or locks.
            for name in ('config.json','state.json','reporting-config.json'):
                shutil.copy2(ROOT/name,backup/name)
            for name,path in TARGETS.items():shutil.copy2(path,backup/name)
            with (ROOT/'lock').open('a') as dispatch_lock:
                fcntl.flock(dispatch_lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
                host_changed=True
                for name,path in TARGETS.items():replace(path,(source/name).read_bytes())
                host_ready=True
                print(run(['bash',source/'proxmox-install-host-tools.sh']),flush=True)
                for ctid in targets:
                    print('Updating CT '+ctid+' ...',flush=True)
                    try:
                        updated,output=apply_ct(source,ctid)
                        (backup/('ct-'+ctid+'.log')).write_text(output)
                        plan['updated' if updated else 'failed'].append(ctid)
                        print('CT '+ctid+(': updated' if updated else ': not updated; inspect private record'),flush=True)
                    except (OSError,RuntimeError,ValueError,subprocess.SubprocessError):
                        plan['failed'].append(ctid)
                        print('CT '+ctid+': update refused/failed; inspect CT deployment backups and journal',flush=True)
                    (backup/'results.json').write_text(json.dumps(plan,indent=2))
                if (ROOT/'reporting-config.json').read_bytes()!=original_config:
                    raise RuntimeError('Reporting configuration changed during update; review before proceeding')
        except BaseException:
            if host_changed and not host_ready:
                for name,path in TARGETS.items():
                    replace(path,(backup/name).read_bytes(),(backup/name).stat().st_mode&0o777)
                print('Partial host file replacement rolled back.',flush=True)
            elif host_changed:
                # CT transactions retain their independent backups; do not undo successful CT updates.
                print('Host files installed; update incomplete. Preserve '+str(backup),flush=True)
            raise
        finally:
            errors=[]
            for unit,active in timers.items():
                try:
                    if active=='active':ctl('start',unit)
                except (OSError,RuntimeError,subprocess.SubprocessError):errors.append(unit)
            if errors:raise RuntimeError('Could not resume timers: '+', '.join(errors))
    for unit in ('proxmox-care-collect.service','proxmox-care-report.service'):
        try:ctl('start',unit)
        except (OSError,RuntimeError,subprocess.SubprocessError):plan['failed'].append(unit)
    print(ctl('list-timers','--all','proxmox-care*','--no-pager'),flush=True)
    if plan['updated']:
        try:
            audit=subprocess.run(['bash',str(source/'proxmox-verify-freepbx.sh'),*plan['updated']],
                capture_output=True,text=True,timeout=1500)
            (backup/'verification.log').write_text(audit.stdout+'\n'+audit.stderr)
            print(audit.stdout,flush=True)
            if audit.returncode:plan['failed'].append('post-update verification')
        except (OSError,RuntimeError,subprocess.SubprocessError):plan['failed'].append('post-update verification')
    (backup/'results.json').write_text(json.dumps(plan,indent=2))
    print('Updated CTs: '+str(plan['updated'])+'; failed/unverified: '+str(plan['failed']),flush=True)
    print('Private records: '+str(backup),flush=True)
    print('Fresh health counters appear as scheduled checks complete; inspect a full node rotation.')
    return bool(plan['failed'])


if __name__=='__main__':
    try:sys.exit(main())
    except (OSError,RuntimeError,ValueError,subprocess.SubprocessError) as error:
        print('Node update stopped: '+str(error),file=sys.stderr);sys.exit(1)
