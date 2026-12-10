from alert_triage.fixes import api
from alert_triage.fixes.backends import Pbs, Pve


def read_token(path):
    with open(path) as f:
        return f.read()


def build(pbs_url, pbs_token, pve_urls, pve_token, pbs_fingerprint=None, pve_fingerprint=None):
    """Backends for the PBS orphan fix from the tokens' text; each call builds fresh clients."""
    pve = Pve([api.pve_client(url, pve_token, pve_fingerprint) for url in pve_urls])
    return pve, Pbs(api.pbs_client(pbs_url, pbs_token, pbs_fingerprint))
