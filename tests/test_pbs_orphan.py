import json

import pytest

from alert_triage.fixes import pbs_orphan
from alert_triage.fixes.ssh import CommandError

NOW = 1_800_000_000
OLD = NOW - 30 * 86400
QUORATE = 'Nodes:            6\nQuorate:          Yes\n'


class FakeRunner:
    """Answers the exact commands the fix issues; anything else fails the test."""

    def __init__(self, confs=(), quorate=True, groups=None, snapshots=None, down=(), fail_delete=(), delete_is_noop=()):
        self.confs = list(confs)
        self.quorate = quorate
        self.groups = {s: list(g) for s, g in (groups or {}).items()}
        self.snapshots = snapshots or {}
        self.down = set(down)
        self.fail_delete = set(fail_delete)
        self.delete_is_noop = set(delete_is_noop)
        self.calls = []

    def run(self, host, argv):
        self.calls.append((host, argv))
        if host in self.down:
            raise CommandError(f'{host}: unreachable')
        if argv[0] == 'pvecm':
            return QUORATE if self.quorate else 'Quorate:          No\n'
        if argv[0] == 'find':
            return ''.join(f'{c}\n' for c in self.confs)
        assert argv[0] == 'proxmox-backup-debug' and argv[1] == 'api'
        verb, path = argv[2], argv[3]
        store = path.split('/')[3]
        if verb == 'get' and path.endswith('/groups'):
            return json.dumps(self.groups.get(store, []))
        if verb == 'get' and path.endswith('/snapshots'):
            return json.dumps(self.snapshots.get(store, []))
        if verb == 'delete':
            if store in self.fail_delete:
                raise CommandError('delete failed')
            if store not in self.delete_is_noop:
                self.groups[store] = []
            return ''
        raise AssertionError(argv)

    def deletes(self):
        return [argv[3] for _, argv in self.calls if argv[2:3] == ['delete']]


def group(backup_id='102', backup_type='vm'):
    return {'backup-type': backup_type, 'backup-id': backup_id}


def snap(when=OLD, protected=False):
    return {'backup-time': when, 'protected': protected}


def both(**extra):
    return {'groups': {'pbs': [group()], 'pbs-b2': [group()]}, 'snapshots': {'pbs': [snap()], 'pbs-b2': [snap()]}, **extra}


@pytest.fixture
def settings():
    return pbs_orphan.Settings(pve_hosts=('pve-a', 'pve-b'), pbs_host='pbs', stores=('pbs', 'pbs-b2'), min_age_days=14)


def go(runner, settings, forget=False, backup_type='vm', backup_id='102'):
    return pbs_orphan.run(runner, settings, backup_type, backup_id, forget=forget, now=NOW)


def test_dry_run_reports_and_deletes_nothing(settings):
    runner = FakeRunner(**both())
    result = go(runner, settings)
    assert result.status == 'would_forget'
    assert runner.deletes() == []


def test_forget_deletes_local_first_then_b2(settings):
    runner = FakeRunner(**both())
    result = go(runner, settings, forget=True)
    assert result.status == 'forgotten'
    assert runner.deletes() == ['/admin/datastore/pbs/groups', '/admin/datastore/pbs-b2/groups']
    assert {s: v['state'] for s, v in result.stores.items()} == {'pbs': 'forgotten', 'pbs-b2': 'forgotten'}


def test_a_live_guest_blocks_everything(settings):
    runner = FakeRunner(confs=['/etc/pve/nodes/pve2/qemu-server/102.conf'], **both())
    result = go(runner, settings, forget=True)
    assert result.status == 'refused' and 'live guest' in result.reason
    assert runner.deletes() == []


def test_a_live_container_with_the_same_id_also_blocks(settings):
    runner = FakeRunner(confs=['/etc/pve/nodes/pve2/lxc/102.conf'], **both())
    assert go(runner, settings, forget=True).status == 'refused'


def test_no_quorum_means_no_deletion(settings):
    runner = FakeRunner(quorate=False, **both())
    result = go(runner, settings, forget=True)
    assert result.status == 'refused' and 'quorate' in result.reason
    assert runner.deletes() == []


def test_unreachable_pve_hosts_mean_no_deletion(settings):
    runner = FakeRunner(down={'pve-a', 'pve-b'}, **both())
    assert go(runner, settings, forget=True).status == 'refused'
    assert runner.deletes() == []


def test_falls_back_to_the_next_pve_host(settings):
    runner = FakeRunner(down={'pve-a'}, **both())
    assert go(runner, settings).status == 'would_forget'


def test_a_protected_snapshot_blocks_deletion_in_every_store(settings):
    runner = FakeRunner(groups=both()['groups'], snapshots={'pbs': [snap()], 'pbs-b2': [snap(), snap(protected=True)]})
    result = go(runner, settings, forget=True)
    assert result.status == 'refused' and 'protected' in result.reason
    assert runner.deletes() == []


def test_a_recent_snapshot_blocks_deletion(settings):
    runner = FakeRunner(groups=both()['groups'], snapshots={'pbs': [snap(NOW - 3 * 86400)], 'pbs-b2': [snap()]})
    result = go(runner, settings, forget=True)
    assert result.status == 'refused' and 'days old' in result.reason
    assert runner.deletes() == []


def test_a_group_in_only_one_store_is_forgotten_there(settings):
    runner = FakeRunner(groups={'pbs-b2': [group()]}, snapshots={'pbs-b2': [snap()]})
    result = go(runner, settings, forget=True)
    assert result.status == 'forgotten'
    assert runner.deletes() == ['/admin/datastore/pbs-b2/groups']
    assert result.stores['pbs']['state'] == 'absent'


def test_no_group_anywhere_is_already_clean(settings):
    result = go(FakeRunner(), settings, forget=True)
    assert result.status == 'already_clean'


def test_other_groups_are_never_touched(settings):
    runner = FakeRunner(groups={'pbs': [group(), group('103'), group('102', 'ct')]}, snapshots={'pbs': [snap()]})
    go(runner, settings, forget=True)
    assert all('--backup-id' not in a or a[a.index('--backup-id') + 1] == '102' for _, a in runner.calls)
    assert [a[a.index('--backup-type') + 1] for _, a in runner.calls if a[2:3] == ['delete']] == ['vm']


def test_a_failed_delete_is_reported_and_the_other_store_is_still_attempted(settings):
    runner = FakeRunner(fail_delete={'pbs'}, **both())
    result = go(runner, settings, forget=True)
    assert result.status == 'partial'
    assert result.stores['pbs']['state'] == 'error'
    assert result.stores['pbs-b2']['state'] == 'forgotten'


def test_a_delete_that_did_not_take_effect_is_not_reported_as_success(settings):
    runner = FakeRunner(delete_is_noop={'pbs'}, **both())
    result = go(runner, settings, forget=True)
    assert result.status == 'partial'
    assert result.stores['pbs']['state'] == 'still_present'


@pytest.mark.parametrize('backup_type,backup_id', [('host', '102'), ('vm', '0'), ('vm', '102; rm -rf /'), ('vm', '../1'), ('vm', ''), ('ct', 'x')])
def test_invalid_arguments_never_reach_a_host(settings, backup_type, backup_id):
    runner = FakeRunner(**both())
    assert go(runner, settings, forget=True, backup_type=backup_type, backup_id=backup_id).status == 'refused'
    assert runner.calls == []
