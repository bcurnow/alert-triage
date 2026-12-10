import time

from alert_triage.fixes.api import ApiError

NOW = time.time()
OLD = NOW - 30 * 86400


def group(backup_id='102', backup_type='vm'):
    return {'backup-type': backup_type, 'backup-id': backup_id}


def snap(when=OLD, protected=False):
    return {'backup-time': when, 'protected': protected}


class FakePve:
    def __init__(self, guests=('100', '101'), problem=''):
        self._guests = set(guests)
        self.problem = problem

    def guests(self):
        return (None, self.problem) if self.problem else (set(self._guests), '')


class FakePbs:
    def __init__(self, groups=None, snapshots=None, fail_delete=(), delete_is_noop=(), fail_read=()):
        self.group_list = {s: list(g) for s, g in (groups or {}).items()}
        self.snapshot_list = snapshots or {}
        self.fail_delete = set(fail_delete)
        self.delete_is_noop = set(delete_is_noop)
        self.fail_read = set(fail_read)
        self.deleted = []

    def groups(self, store):
        if store in self.fail_read:
            raise ApiError('pbs unreachable')
        return list(self.group_list.get(store, []))

    def snapshots(self, store, backup_type, backup_id):
        return list(self.snapshot_list.get(store, []))

    def forget_group(self, store, backup_type, backup_id):
        if store in self.fail_delete:
            raise ApiError('HTTP 500')
        self.deleted.append((store, backup_type, backup_id))
        if store not in self.delete_is_noop:
            self.group_list[store] = [g for g in self.group_list.get(store, []) if (g['backup-type'], g['backup-id']) != (backup_type, backup_id)]


def both(**extra):
    return FakePbs(groups={'pbs': [group()], 'pbs-b2': [group()]}, snapshots={'pbs': [snap()], 'pbs-b2': [snap()]}, **extra)
