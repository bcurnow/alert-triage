from alert_triage.store import Store
from conftest import make_alert


def test_filters_severity_and_ignored_names(build):
    service, _, _, _ = build()
    service.ingest([make_alert(severity='info'), make_alert(name='Watchdog', severity='none'), make_alert()], now=0)
    assert service.pending() == 1


def test_emails_once_per_incident_with_still_firing_alerts(build):
    a, b = make_alert(target='a'), make_alert(target='b')
    service, _, mailer, store = build(active={a.fingerprint})
    service.ingest([a, b], now=0)
    assert service.tick(now=100) is None
    service.tick(now=300)
    assert len(mailer.sent) == 1
    subject, body = mailer.sent[0]
    assert subject.startswith('[triage] 1 alert: HostDown')
    assert 'No longer active at dispatch (1): HostDown x1' in body
    assert store.incidents()[0][3] == 'emailed'


def test_all_resolved_is_recorded_but_not_mailed(build):
    service, _, mailer, store = build(active=set())
    service.ingest([make_alert()], now=0)
    service.tick(now=300)
    assert mailer.sent == []
    assert store.incidents()[0][3] == 'self_resolved'


def test_cooldown_holds_back_a_repeat(build):
    alert = make_alert()
    service, am, mailer, store = build(active={alert.fingerprint})
    service.ingest([alert], now=0)
    service.tick(now=300)
    service.ingest([alert], now=4 * 3600)
    assert service.pending() == 0


def test_a_continuously_resent_alert_never_leaves_cooldown(build):
    alert = make_alert()
    service, am, mailer, store = build(active={alert.fingerprint})
    service.ingest([alert], now=0)
    service.tick(now=300)
    for hour in range(4, 49, 4):
        service.ingest([alert], now=hour * 3600)
        assert service.pending() == 0
    service.tick(now=49 * 3600)
    assert len(mailer.sent) == 1


def test_an_alert_quiet_for_the_whole_cooldown_gets_a_new_digest(build):
    alert = make_alert()
    service, am, mailer, store = build(active={alert.fingerprint})
    service.ingest([alert], now=0)
    service.tick(now=300)
    service.ingest([alert], now=4 * 3600)
    service.ingest([alert], now=4 * 3600 + 21600 + 1)
    assert service.pending() == 1


def test_suppressed_alerts_are_reported_in_the_next_digest(build):
    first, other = make_alert(target='a'), make_alert(target='b')
    service, am, mailer, store = build(active={first.fingerprint, other.fingerprint})
    service.ingest([first], now=0)
    service.tick(now=300)
    service.ingest([first, other], now=3600)
    service.tick(now=3600 + 300)
    assert 'Held back by the cooldown since the last digest (1): HostDown x1' in mailer.sent[1][1]


def test_alertmanager_failure_fails_open(build):
    service, _, mailer, store = build(fail_am=True)
    service.ingest([make_alert()], now=0)
    service.tick(now=300)
    assert len(mailer.sent) == 1
    assert 'could not be queried' in mailer.sent[0][1]


def test_mail_failure_is_recorded_and_does_not_start_cooldown(build):
    alert = make_alert()
    service, _, _, store = build(active={alert.fingerprint}, fail_mail=True)
    service.ingest([alert], now=0)
    service.tick(now=300)
    assert store.incidents()[0][3] == 'mail_failed'
    service.ingest([alert], now=400)
    assert service.pending() == 1


def test_pending_alerts_survive_a_restart(build, tmp_path):
    alert = make_alert()
    path = str(tmp_path / 'state.db')
    service, _, _, _ = build(store=Store(path))
    service.ingest([alert], now=0)
    restarted, _, mailer, _ = build(active={alert.fingerprint}, store=Store(path))
    restarted.restore()
    assert restarted.pending() == 1
    restarted.tick(now=300)
    assert len(mailer.sent) == 1


def test_cooldown_held_alerts_that_have_since_resolved_are_not_listed(build):
    held, still, fresh = make_alert(target='held'), make_alert(target='still'), make_alert(target='fresh')
    service, am, mailer, store = build(active={held.fingerprint, still.fingerprint})
    service.ingest([held, still], now=0)
    service.tick(now=900)
    service.ingest([held, still], now=3600)
    am.active = {still.fingerprint, fresh.fingerprint}
    service.ingest([fresh], now=3600)
    service.tick(now=3600 + 900)
    body = mailer.sent[1][1]
    assert 'Held back by the cooldown since the last digest (1): HostDown x1' in body
    assert store.incidents()[1][6] == 1


def test_an_alert_that_clears_during_the_confirm_interval_is_not_mailed(build, config):
    config.confirm_seconds = 900
    alert = make_alert()
    service, am, mailer, store = build(active={alert.fingerprint})
    service.ingest([alert], now=0)
    service.tick(now=300)
    assert mailer.sent == []
    assert service.pending() == 1
    am.active = set()
    service.tick(now=300 + 900)
    assert mailer.sent == []
    assert store.incidents()[0][3] == 'self_resolved'
    assert service.pending() == 0


def test_an_alert_still_firing_after_the_confirm_interval_is_mailed(build, config):
    config.confirm_seconds = 900
    alert = make_alert()
    service, _, mailer, store = build(active={alert.fingerprint})
    service.ingest([alert], now=0)
    service.tick(now=300)
    service.tick(now=300 + 899)
    assert mailer.sent == []
    service.tick(now=300 + 900)
    assert len(mailer.sent) == 1
    assert store.incidents()[0][3] == 'emailed'


def test_an_alert_resent_while_confirming_does_not_start_a_second_incident(build, config):
    config.confirm_seconds = 900
    alert = make_alert()
    service, _, mailer, _ = build(active={alert.fingerprint})
    service.ingest([alert], now=0)
    service.tick(now=300)
    service.ingest([alert], now=600)
    assert service.pending() == 1
    service.tick(now=1200)
    service.tick(now=2000)
    assert len(mailer.sent) == 1


def test_only_the_alerts_that_survive_both_checks_are_listed(build, config):
    config.confirm_seconds = 900
    flaps, stays, gone = make_alert(target='flaps'), make_alert(target='stays'), make_alert(target='gone')
    service, am, mailer, store = build(active={flaps.fingerprint, stays.fingerprint})
    service.ingest([flaps, stays, gone], now=0)
    service.tick(now=300)
    am.active = {stays.fingerprint}
    service.tick(now=1200)
    subject, body = mailer.sent[0]
    assert subject.startswith('[triage] 1 alert')
    assert store.incidents()[0][5] == 1
    assert store.incidents()[0][4] == 3


def test_confirm_check_failure_fails_open(build, config):
    config.confirm_seconds = 900
    alert = make_alert()
    service, am, mailer, _ = build(active={alert.fingerprint})
    service.ingest([alert], now=0)
    service.tick(now=300)
    am.fail = True
    service.tick(now=1200)
    assert len(mailer.sent) == 1
    assert 'could not be queried' in mailer.sent[0][1]


def _wait_until_mailed(service, mailer, start, limit=3 * 3600):
    for t in range(start, limit, 60):
        service.tick(now=t)
        if mailer.sent:
            return t
    return None


def test_confirm_wait_follows_the_rules_for_duration(build, config):
    from conftest import FakeRules

    config.confirm_seconds = 900
    config.confirm_min_seconds = 300
    config.confirm_max_seconds = 1800
    alert = make_alert(name='SlowRule')
    service, _, mailer, _ = build(active={alert.fingerprint}, rules=FakeRules({'SlowRule': 1200}))
    service.ingest([alert], now=0)
    service.tick(now=300)
    assert _wait_until_mailed(service, mailer, 360) == 300 + 1200


def test_confirm_wait_is_clamped_to_the_floor_and_the_cap(build, config):
    from conftest import FakeRules

    config.confirm_min_seconds = 300
    config.confirm_max_seconds = 1800
    quick, long = make_alert(name='Quick'), make_alert(name='Long')
    rules = FakeRules({'Quick': 0, 'Long': 172800})
    for alert, expected in ((quick, 300), (long, 1800)):
        service, _, mailer, _ = build(active={alert.fingerprint}, rules=rules)
        service.ingest([alert], now=0)
        service.tick(now=300)
        assert _wait_until_mailed(service, mailer, 360) == 300 + expected


def test_an_incident_waits_for_its_slowest_alert(build, config):
    from conftest import FakeRules

    config.confirm_max_seconds = 1800
    fast, slow = make_alert(name='Fast'), make_alert(name='Slow')
    service, _, mailer, _ = build(active={fast.fingerprint, slow.fingerprint}, rules=FakeRules({'Fast': 300, 'Slow': 1200}))
    service.ingest([fast, slow], now=0)
    service.tick(now=300)
    assert _wait_until_mailed(service, mailer, 360) == 300 + 1200


def test_unknown_rule_or_prometheus_failure_uses_confirm_seconds(build, config):
    from conftest import FakeRules

    config.confirm_seconds = 600
    config.confirm_min_seconds = 0
    unknown = make_alert(name='FromElsewhere')
    for rules in (FakeRules({}), FakeRules(fail=True)):
        service, _, mailer, _ = build(active={unknown.fingerprint}, rules=rules)
        service.ingest([unknown], now=0)
        service.tick(now=300)
        assert _wait_until_mailed(service, mailer, 360) == 300 + 600
