import tomllib
from dataclasses import dataclass, fields


@dataclass
class Config:
    listen_host: str = '127.0.0.1'
    listen_port: int = 9199
    alertmanager_url: str = 'https://alertmanager.internal.curnowtopia.com:9093'
    state_path: str = '/var/lib/alert-triage/state.db'
    # Alerts arriving within this much quiet time of each other are one incident. Alerts from one cause
    # reach Alertmanager at different times (each rule has its own `for`), seen up to about 13 minutes apart,
    # so a shorter window splits them into separate digests.
    debounce_seconds: int = 900
    # A storm that never goes quiet is still dispatched after this long.
    max_hold_seconds: int = 1800
    # After the quiet period an alert still has to be firing a second time, one more of its own rule's
    # `for` (plus `keep_firing_for`) later, before it is mailed, so alerts that clear on their own cost no
    # mail. That wait is clamped to [confirm_min_seconds, confirm_max_seconds]; confirm_seconds is used for
    # an alert whose rule is unknown (not from Prometheus) or when Prometheus cannot be queried.
    prometheus_url: str = 'https://prometheus.internal.curnowtopia.com:9090'
    confirm_seconds: int = 900
    confirm_min_seconds: int = 300
    confirm_max_seconds: int = 1800
    # An alert (by Alertmanager fingerprint) already dispatched inside this window is not re-investigated.
    cooldown_seconds: int = 86400
    tick_seconds: int = 15
    severities: tuple = ('critical', 'warning')
    ignore_alertnames: tuple = ('Watchdog',)
    mail_sender: str = 'homelab@curnowtopia.com'
    mail_to: str = ''
    mail_subject_prefix: str = '[triage]'
    sendmail_command: tuple = ('msmtp', '-t')
    notify_self_resolved: bool = False


def load(path):
    with open(path, 'rb') as f:
        data = tomllib.load(f)
    known = {f.name: f for f in fields(Config)}
    unknown = set(data) - set(known)
    if unknown:
        raise ValueError(f'unknown config keys: {sorted(unknown)}')
    for name, value in data.items():
        if isinstance(known[name].default, tuple):
            data[name] = tuple(value)
    return Config(**data)
