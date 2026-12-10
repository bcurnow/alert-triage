import logging
import threading
import time

from alert_triage import digest
from alert_triage.clusterer import Clusterer

log = logging.getLogger(__name__)


class Service:
    """Webhook alerts in, one digest per incident out.

    Pipeline: severity/ignore filter, cooldown, cluster, wait for quiet, check still firing, wait one more
    confirm interval, check again, mail only what survived both checks.
    """

    def __init__(self, config, store, alertmanager, mailer, clock=time.time, rules=None):
        self.config = config
        self.store = store
        self.alertmanager = alertmanager
        self.mailer = mailer
        self.clock = clock
        self.rules = rules
        self.clusterer = Clusterer(config.debounce_seconds, config.max_hold_seconds)
        self._suppressed = {}
        self._confirming = []
        self._lock = threading.Lock()

    def restore(self):
        """Reload alerts that were waiting out the quiet period when the service last stopped."""
        with self._lock:
            for alert, arrived in self.store.load_pending():
                self.clusterer.add(alert, arrived)

    def pending(self):
        return len(self.clusterer) + sum(len(c[2]) for c in self._confirming)

    def ingest(self, firing, now=None):
        """Resolved notifications are deliberately not handled: whether an alert is still firing is decided
        against Alertmanager at dispatch, so a storm that clears before then is recorded, not lost."""
        now = self.clock() if now is None else now
        with self._lock:
            for alert in firing:
                if alert.severity not in self.config.severities or alert.alertname in self.config.ignore_alertnames:
                    continue
                if self.store.in_cooldown(alert.fingerprint, now, self.config.cooldown_seconds):
                    # Sliding: Alertmanager re-sending it means it never went quiet, so it stays held back.
                    self.store.touch_cooldown(alert.fingerprint, now)
                    self._suppressed[alert.fingerprint] = alert
                elif alert.fingerprint in self._confirming_fingerprints():
                    continue
                elif self.clusterer.add(alert, now):
                    self.store.add_pending(alert, now)

    def _confirming_fingerprints(self):
        return {a.fingerprint for _, _, candidates in self._confirming for a in candidates}

    def tick(self, now=None):
        now = self.clock() if now is None else now
        with self._lock:
            incident = self.clusterer.due(now)
        if incident:
            self._first_check(incident, now)
        self._confirm_due(now)
        return incident

    def _active(self):
        """Fingerprints still firing, or None when Alertmanager cannot be queried."""
        try:
            return self.alertmanager.active_fingerprints()
        except Exception:
            # Fail open: an unreachable Alertmanager must not hide an incident.
            log.exception('could not confirm which alerts are still firing; treating all as active')
            return None

    def _first_check(self, incident, now):
        active = self._active()
        if active is None:
            self._dispatch(incident, incident.alerts, True, now)
            return
        candidates = [a for a in incident.alerts if a.fingerprint in active]
        if not candidates:
            self._dispatch(incident, [], False, now)
            return
        # Alerts that cleared after the first check are done with; the rest wait out the confirm interval
        # and keep their pending rows, so a restart only restarts their wait.
        for alert in incident.alerts:
            if alert not in candidates:
                self.store.remove_pending(alert.fingerprint)
        with self._lock:
            self._confirming.append((now + self._confirm_wait(candidates), incident, candidates))

    def _confirm_wait(self, candidates):
        """Long enough for the slowest candidate's own rule to have re-proven itself, within the configured clamp."""
        config = self.config
        try:
            holds = self.rules.rule_hold_seconds() if self.rules else {}
        except Exception:
            log.exception('could not read rule durations from Prometheus; using confirm_seconds')
            holds = {}
        waits = [holds.get(a.alertname, config.confirm_seconds) for a in candidates]
        return min(max(max(waits), config.confirm_min_seconds), config.confirm_max_seconds)

    def _confirm_due(self, now):
        with self._lock:
            due = [c for c in self._confirming if c[0] <= now]
            self._confirming = [c for c in self._confirming if c[0] > now]
        for _, incident, candidates in due:
            self._dispatch(incident, candidates, False, now)

    def _dispatch(self, incident, candidates, check_failed, now):
        """Mail the candidates that are still firing now; `candidates` already passed the earlier check."""
        with self._lock:
            suppressed = list(self._suppressed.values())
            self._suppressed.clear()
        for alert in incident.alerts:
            self.store.remove_pending(alert.fingerprint)
        if check_failed:
            active = None
        else:
            active = self._active()
            check_failed = active is None
        kept = candidates if active is None else [a for a in candidates if a.fingerprint in active]
        dropped = [a for a in incident.alerts if a not in kept]
        if active is not None:
            # Held back since an earlier digest, possibly hours ago: list only the ones still firing.
            suppressed = [a for a in suppressed if a.fingerprint in active]
        outcome = 'self_resolved'
        if kept or self.config.notify_self_resolved:
            subject, body = digest.render(incident, kept, dropped, suppressed, self.config.mail_subject_prefix, check_failed)
            try:
                self.mailer.send(subject, body)
                outcome = 'emailed' if kept else 'self_resolved'
            except Exception:
                log.exception('digest mail failed for incident %s', incident.id)
                outcome = 'mail_failed'
        if outcome == 'emailed':
            self.store.mark_dispatched(kept, now)
        detail = {'alerts': sorted(f'{a.alertname} {a.target}'.strip() for a in incident.alerts), 'check_failed': check_failed}
        self.store.record_incident(incident, now, outcome, kept, suppressed, detail)
        log.info('incident %s: %d alerts, %d still firing, %d suppressed, %s', incident.id, len(incident.alerts), len(kept), len(suppressed), outcome)
