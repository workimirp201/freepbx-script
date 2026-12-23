#!/usr/bin/env python3
"""Node-local reporting install/rollback; preview by default, explicit pilot only."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import time
from zoneinfo import ZoneInfo
import care_incidents as inc

ROOT=Path('/var/lib/proxmox-care')
UNITS=['proxmox-care-collect.service','proxmox-care-collect.timer',
       'proxmox-care-report.service','proxmox-care-report.timer']
TARGETS={'care_incidents.py':Path('/usr/local/lib/freepbx-care/care_incidents.py'),
         'proxmox-care-report.py':Path('/root/proxmox-care-report.py')}
TARGETS.update({name:Path('/etc/systemd/system')/name for name in UNITS})


def ctl(*args):
    p=subprocess.run(['systemctl',*args],capture_output=True,text=True,timeout=20)
    if p.returncode:
        # A first installation (or rollback to no reporting) has no units yet.
        # Ignore only confirmed absence for idempotent stop/disable operations.
        if len(args)==2 and args[0] in ('stop','disable') and args[1] in UNITS:
            state=subprocess.run(['systemctl','show',args[1],'-p','LoadState','--value'],
                                 capture_output=True,text=True,timeout=20)
            if state.stdout.strip()=='not-found':return ''
        raise RuntimeError('systemctl operation failed; inspect journal')
    return p.stdout.strip()


def verify_bundle(source):
    rows=(source/'RUNTIME-SHA256SUMS').read_text().splitlines()
    hashes={name:digest for digest,name in (line.split('  ',1) for line in rows)}
    for name in TARGETS:
        p=source/name
        if p.is_symlink() or hashlib.sha256(p.read_bytes()).hexdigest()!=hashes[name]:raise RuntimeError('Reporting component mismatch')


def restore(manifest,backup):
    allowed={str(p) for p in TARGETS.values()}|{str(ROOT/'reporting-config.json')}
    for item in manifest['files']:
        if item['target'] not in allowed or not item['backup'].isdigit():raise RuntimeError('Invalid rollback path')
        if Path(item['target']).is_symlink() or (backup/item['backup']).is_symlink():raise RuntimeError('Refusing symlink rollback')
    for unit in UNITS:
        if unit.endswith('.timer'):ctl('stop',unit)
    for unit in UNITS:
        if unit.endswith('.service') and ctl('show',unit,'-p','ActiveState','--value') not in ('inactive','failed'):
            raise RuntimeError('Reporting/collection active; retry after completion')
    for item in manifest['files']:
        target=Path(item['target'])
        if item['exists']:
            # Bytes, including previous configuration, restored atomically.
            write(target,(backup/item['backup']).read_bytes(),item['mode'])
            os.chown(target,item['uid'],item['gid'])
        else:target.unlink(missing_ok=True)
    ctl('daemon-reload')
    for unit,old in manifest['units'].items():
        if old['enabled'] in ('masked','masked-runtime'):
            ctl('mask',*(['--runtime'] if old['enabled'].endswith('-runtime') else []),unit)
        elif old['enabled'] in ('enabled','enabled-runtime'):
            ctl('enable',*(['--runtime'] if old['enabled'].endswith('-runtime') else []),unit)
        else:ctl('disable',unit)
        if unit.endswith('.timer'):ctl('start' if old['active']=='active' else 'stop',unit)


def write(path,raw,mode):
    import tempfile
    if path.is_symlink():raise RuntimeError('Refusing symlink target')
    path.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
    fd,name=tempfile.mkstemp(dir=path.parent,prefix='.r10-')
    try:
        with os.fdopen(fd,'wb') as stream:
            os.fchmod(stream.fileno(),mode);stream.write(raw);stream.flush();os.fsync(stream.fileno())
        os.replace(name,path)
    finally:
        if os.path.exists(name):os.unlink(name)


def scheduler_rollback(backup):
    if backup.parent!=ROOT or not backup.name.startswith('install-backup-') or backup.is_symlink():raise RuntimeError('Invalid scheduler backup')
    manifest=inc.read(ROOT/'last-install-backup.json',{})
    allowed=[ROOT/'config.json',ROOT/'alert-fallback.json',Path('/etc/systemd/system/proxmox-care.service'),
             Path('/etc/systemd/system/proxmox-care.timer'),Path('/root/proxmox-care-scheduler.sh')]
    if manifest.get('path')!=str(backup) or set(manifest.get('existed',{}))!={str(p) for p in allowed}:raise RuntimeError('Scheduler backup manifest mismatch')
    for path in allowed:
        if path.is_symlink() or (backup/path.name).is_symlink():raise RuntimeError('Refusing scheduler rollback symlink')
        if type(manifest['existed'][str(path)]) is not bool:raise RuntimeError('Invalid scheduler rollback manifest')
    safety=ROOT/('r10-pre-rollback-'+str(time.time_ns()));inc.private(safety)
    for path in allowed:
        if path.is_file():write(safety/path.name,path.read_bytes(),0o600)
    ctl('stop','proxmox-care.timer')
    if ctl('show','proxmox-care.service','-p','ActiveState','--value') not in ('inactive','failed'):
        raise RuntimeError('Scheduler still active; wait for completion without killing native work')
    for path in allowed:
        if manifest['existed'][str(path)]:write(path,(backup/path.name).read_bytes(),(backup/path.name).stat().st_mode&0o777)
        else:path.unlink(missing_ok=True)
    ctl('daemon-reload');old=manifest['timer'];unit='proxmox-care.timer'
    if old['enabled'] in ('enabled','enabled-runtime'):ctl('enable',*(['--runtime'] if old['enabled'].endswith('-runtime') else []),unit)
    elif old['enabled'] in ('masked','masked-runtime'):ctl('mask',*(['--runtime'] if old['enabled'].endswith('-runtime') else []),unit)
    else:ctl('disable',unit)
    ctl('start' if old['active']=='active' else 'stop',unit)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--apply',action='store_true');p.add_argument('--pilot-node')
    p.add_argument('--timezone',default='UTC');p.add_argument('--rollback',type=Path)
    p.add_argument('--scheduler-backup',type=Path)
    a=p.parse_args();ZoneInfo(a.timezone)
    if a.rollback and a.scheduler_backup:p.error('Choose one rollback operation')
    if a.apply and a.pilot_node!=socket.gethostname():p.error('--apply requires the explicitly approved local --pilot-node hostname')
    if os.geteuid()!=0 or not shutil.which('pct'):p.error('Root on the local Proxmox node required')
    source=Path(__file__).resolve().parent
    if not a.rollback and not a.scheduler_backup:verify_bundle(source)
    if not a.apply:
        print(json.dumps(dict(mode='preview',operation='scheduler-rollback' if a.scheduler_backup else 'rollback' if a.rollback else 'install-shadow',
            targets=[str(t) for t in TARGETS.values()],timezone=a.timezone)));return
    os.umask(0o077);inc.private(ROOT)
    with inc.lock(ROOT/'r10-install.lock',blocking=False):
        if a.scheduler_backup:
            scheduler_rollback(a.scheduler_backup);print('Scheduler restored; additive incident history retained');return
        if a.rollback:
            backup=a.rollback
            if backup.parent!=ROOT or not backup.name.startswith('r10-report-backup-') or backup.is_symlink():p.error('Invalid node backup')
            # Stop renewals first. Container leases expire, enabling critical fallback.
            restore(inc.read(backup/'manifest.json',{}),backup);print('Restored node reporting files; incident history retained');return
        paths=list(TARGETS.values())+[ROOT/'reporting-config.json']
        for path in paths:
            if path.is_symlink():raise RuntimeError('Refusing custom symlink installation')
        for unit in UNITS:
            if (Path('/etc/systemd/system')/(unit+'.d')).exists() or (Path('/run/systemd/system')/(unit+'.d')).exists():raise RuntimeError('Custom reporting unit override requires review')
            if unit.endswith('.service') and ctl('show',unit,'-p','ActiveState','--value') not in ('inactive','failed'):raise RuntimeError('Wait for current reporting/collection work')
        backup=ROOT/('r10-report-backup-'+str(time.time_ns()));inc.private(backup)
        manifest=dict(files=[],units={u:dict(enabled=ctl('show',u,'-p','UnitFileState','--value'),
            active=ctl('show',u,'-p','ActiveState','--value')) for u in UNITS})
        for index,path in enumerate(paths):
            info=dict(target=str(path),backup=str(index),exists=path.exists())
            if path.exists():
                st=path.stat();info.update(mode=st.st_mode&0o777,uid=st.st_uid,gid=st.st_gid)
                write(backup/str(index),path.read_bytes(),0o600)
            manifest['files'].append(info)
        inc.atomic(backup/'manifest.json',manifest)
        try:
            for unit in UNITS:
                if unit.endswith('.timer'):ctl('stop',unit)
            for unit in UNITS:
                if unit.endswith('.service') and ctl('show',unit,'-p','ActiveState','--value') not in ('inactive','failed'):
                    raise RuntimeError('Reporting work started during preflight; retry after completion')
            for name,target in TARGETS.items():write(target,(source/name).read_bytes(),0o644 if name.endswith(('.service','.timer')) else 0o700)
            c=inc.read(ROOT/'reporting-config.json',{})
            c.update(mode='shadow',timezone=a.timezone);c.pop('verified_inbox',None)
            inc.atomic(ROOT/'reporting-config.json',c)
            ctl('daemon-reload')
            for unit in UNITS:
                if unit.endswith('.timer'):ctl('enable','--now',unit)
        except BaseException:
            restore(manifest,backup);raise
        print('Installed shadow collection/reporting. Legacy container alerts remain enabled. Backup: '+str(backup))


if __name__=='__main__':
    try:main()
    except (OSError,ValueError,RuntimeError,subprocess.SubprocessError):
        print('Node install refused/failed; inspect private backup. No PBX restart requested.',file=sys.stderr);sys.exit(1)
