"""Forget the PBS backup group of a guest that no longer exists, in every configured datastore.

Everything is decided here, not by the caller: the guest must be absent from the live PVE cluster, the
cluster must have quorum, no snapshot may be protected and the newest one must be old enough that nobody is
still likely to restore from it. `forget=False` only reports what would be deleted.
"""

import json
import re
import time
from dataclasses import dataclass, field

from alert_triage.fixes.ssh import CommandError

BACKUP_ID = re.compile(r'^[1-9][0-9]{2,8}$')
STORE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._-]*$')
TYPES = {'vm': 'qemu-server', 'ct': 'lxc'}
API = 'proxmox-backup-debug'


@dataclass
class Settings:
    pve_hosts: tuple = ('pve1.internal.curnowtopia.com', 'pve2.internal.curnowtopia.com', 'pve3.internal.curnowtopia.com')
    pbs_host: str = 'pbs.internal.curnowtopia.com'
    stores: tuple = ('pbs', 'pbs-b2')
    min_age_days: int = 14


@dataclass
class Result:
    status: str = 'refused'
    reason: str = ''
    backup_type: str = ''
    backup_id: str = ''
    checks: list = field(default_factory=list)
    stores: dict = field(default_factory=dict)

    def refuse(self, reason):
        self.status, self.reason = 'refused', reason
        return self

    def as_dict(self):
        return {'status': self.status, 'reason': self.reason, 'backup_type': self.backup_type, 'backup_id': self.backup_id, 'checks': self.checks, 'stores': self.stores}


def _pbs_get(runner, settings, store, path, *args):
    out = runner.run(settings.pbs_host, [API, 'api', 'get', f'/admin/datastore/{store}/{path}', *args, '--output-format', 'json'])
    return json.loads(out)


def _cluster_has_guest(runner, settings, backup_id):
    """(True/False, detail) from the first PVE node that answers; None when none could say."""
    last = 'no PVE host configured'
    for host in settings.pve_hosts:
        try:
            status = runner.run(host, ['pvecm', 'status'])
            if not re.search(r'^Quorate:\s+Yes\b', status, re.M):
                return None, f'{host}: cluster is not quorate'
            found = runner.run(host, ['find', '/etc/pve/nodes', '-maxdepth', '3', '-name', f'{backup_id}.conf'])
        except CommandError as e:
            last = str(e)
            continue
        confs = [line for line in found.splitlines() if re.search(r'/(qemu-server|lxc)/[0-9]+\.conf$', line)]
        return bool(confs), (f'guest config exists: {confs[0]}' if confs else f'no guest config for {backup_id} on any node (asked {host})')
    return None, last


def run(runner, settings, backup_type, backup_id, forget=False, now=None):
    result = Result(backup_type=str(backup_type), backup_id=str(backup_id))
    now = time.time() if now is None else now
    if backup_type not in TYPES:
        return result.refuse('backup_type must be vm or ct')
    if not BACKUP_ID.match(str(backup_id)):
        return result.refuse('backup_id must be a numeric guest id')
    if not all(STORE.match(s) for s in settings.stores):
        return result.refuse('invalid datastore name in settings')

    exists, detail = _cluster_has_guest(runner, settings, backup_id)
    result.checks.append({'check': 'no live guest', 'ok': exists is False, 'detail': detail})
    if exists is not False:
        return result.refuse(detail if exists is None else 'a live guest with this id exists')

    present = {}
    try:
        for store in settings.stores:
            group = next((g for g in _pbs_get(runner, settings, store, 'groups') if g['backup-type'] == backup_type and g['backup-id'] == str(backup_id)), None)
            if group is None:
                result.stores[store] = {'state': 'absent'}
                continue
            snapshots = _pbs_get(runner, settings, store, 'snapshots', '--backup-type', backup_type, '--backup-id', str(backup_id))
            protected = [s['backup-time'] for s in snapshots if s.get('protected')]
            newest = max((s['backup-time'] for s in snapshots), default=0)
            age_days = (now - newest) / 86400
            present[store] = {'snapshots': len(snapshots), 'protected': len(protected), 'newest_age_days': round(age_days, 1)}
            result.stores[store] = {'state': 'present', **present[store]}
    except (CommandError, ValueError, KeyError) as e:
        return result.refuse(f'could not read PBS: {e}')

    if not present:
        result.status, result.reason = 'already_clean', 'no group in any datastore'
        return result
    result.checks.append({'check': 'no protected snapshots', 'ok': not any(p['protected'] for p in present.values()), 'detail': {s: p['protected'] for s, p in present.items()}})
    result.checks.append({'check': f'newest snapshot at least {settings.min_age_days} days old', 'ok': all(p['newest_age_days'] >= settings.min_age_days for p in present.values()), 'detail': {s: p['newest_age_days'] for s, p in present.items()}})
    failed = [c for c in result.checks if not c['ok']]
    if failed:
        return result.refuse(f"failed: {failed[-1]['check']}")

    if not forget:
        result.status, result.reason = 'would_forget', 'all checks passed; run with forget to delete'
        return result

    errors = 0
    for store in present:  # the local datastore first: the sync job then has nothing left to mirror to B2
        try:
            runner.run(settings.pbs_host, [API, 'api', 'delete', f'/admin/datastore/{store}/groups', '--backup-type', backup_type, '--backup-id', str(backup_id)])
            still = any(g['backup-type'] == backup_type and g['backup-id'] == str(backup_id) for g in _pbs_get(runner, settings, store, 'groups'))
        except (CommandError, ValueError, KeyError) as e:
            result.stores[store]['state'], result.stores[store]['error'] = 'error', str(e)
            errors += 1
            continue
        result.stores[store]['state'] = 'still_present' if still else 'forgotten'
        errors += still
    result.status = 'forgotten' if not errors else 'partial'
    result.reason = 'group forgotten in every datastore that had it' if not errors else 'at least one datastore still has the group'
    return result
