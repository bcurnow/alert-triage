import pytest
from fakes import NOW, FakePbs, FakePve, both, group, snap

from alert_triage.fixes import pbs_orphan


@pytest.fixture
def settings():
    return pbs_orphan.Settings(stores=('pbs', 'pbs-b2'), min_age_days=14)


def go(pve, pbs, settings, forget=False, backup_type='vm', backup_id='102'):
    return pbs_orphan.run(pve, pbs, settings, backup_type, backup_id, forget=forget, now=NOW)


def test_dry_run_reports_and_deletes_nothing(settings):
    pbs = both()
    assert go(FakePve(), pbs, settings).status == 'would_forget'
    assert pbs.deleted == []


def test_forget_deletes_local_first_then_b2(settings):
    pbs = both()
    result = go(FakePve(), pbs, settings, forget=True)
    assert result.status == 'forgotten'
    assert pbs.deleted == [('pbs', 'vm', '102'), ('pbs-b2', 'vm', '102')]
    assert {s: v['state'] for s, v in result.stores.items()} == {'pbs': 'forgotten', 'pbs-b2': 'forgotten'}


def test_a_live_guest_blocks_everything(settings):
    pbs = both()
    result = go(FakePve(guests=('100', '102')), pbs, settings, forget=True)
    assert result.status == 'refused' and 'live guest' in result.reason
    assert pbs.deleted == []


def test_a_cluster_that_cannot_vouch_for_its_guests_blocks_everything(settings):
    pbs = both()
    result = go(FakePve(problem='pve1: cluster is not quorate'), pbs, settings, forget=True)
    assert result.status == 'refused' and 'quorate' in result.reason
    assert pbs.deleted == []


def test_a_protected_snapshot_blocks_deletion_in_every_store(settings):
    pbs = FakePbs(groups=both().group_list, snapshots={'pbs': [snap()], 'pbs-b2': [snap(), snap(protected=True)]})
    result = go(FakePve(), pbs, settings, forget=True)
    assert result.status == 'refused' and 'protected' in result.reason
    assert pbs.deleted == []


def test_a_recent_snapshot_blocks_deletion(settings):
    pbs = FakePbs(groups=both().group_list, snapshots={'pbs': [snap(NOW - 3 * 86400)], 'pbs-b2': [snap()]})
    result = go(FakePve(), pbs, settings, forget=True)
    assert result.status == 'refused' and 'days old' in result.reason
    assert pbs.deleted == []


def test_a_group_in_only_one_store_is_forgotten_there(settings):
    pbs = FakePbs(groups={'pbs-b2': [group()]}, snapshots={'pbs-b2': [snap()]})
    result = go(FakePve(), pbs, settings, forget=True)
    assert result.status == 'forgotten'
    assert pbs.deleted == [('pbs-b2', 'vm', '102')]
    assert result.stores['pbs']['state'] == 'absent'


def test_no_group_anywhere_is_already_clean(settings):
    assert go(FakePve(), FakePbs(), settings, forget=True).status == 'already_clean'


def test_other_groups_are_never_touched(settings):
    pbs = FakePbs(groups={'pbs': [group(), group('103'), group('102', 'ct')]}, snapshots={'pbs': [snap()]})
    go(FakePve(), pbs, settings, forget=True)
    assert pbs.deleted == [('pbs', 'vm', '102')]
    assert sorted((g['backup-type'], g['backup-id']) for g in pbs.group_list['pbs']) == [('ct', '102'), ('vm', '103')]


def test_a_failed_delete_is_reported_and_the_other_store_is_still_attempted(settings):
    result = go(FakePve(), both(fail_delete={'pbs'}), settings, forget=True)
    assert result.status == 'partial'
    assert result.stores['pbs']['state'] == 'error'
    assert result.stores['pbs-b2']['state'] == 'forgotten'


def test_a_delete_that_did_not_take_effect_is_not_reported_as_success(settings):
    result = go(FakePve(), both(delete_is_noop={'pbs'}), settings, forget=True)
    assert result.status == 'partial'
    assert result.stores['pbs']['state'] == 'still_present'


def test_an_unreadable_pbs_means_no_deletion(settings):
    pbs = both(fail_read={'pbs-b2'})
    result = go(FakePve(), pbs, settings, forget=True)
    assert result.status == 'refused' and 'PBS' in result.reason
    assert pbs.deleted == []


@pytest.mark.parametrize('backup_type,backup_id', [('host', '102'), ('vm', '0'), ('vm', '102; rm -rf /'), ('vm', '../1'), ('vm', ''), ('ct', 'x')])
def test_invalid_arguments_never_reach_a_backend(settings, backup_type, backup_id):
    class Boom:
        def __getattr__(self, name):
            raise AssertionError('backend used')

    assert go(Boom(), Boom(), settings, forget=True, backup_type=backup_type, backup_id=backup_id).status == 'refused'
