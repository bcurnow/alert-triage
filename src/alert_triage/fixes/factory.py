from alert_triage.fixes import api
from alert_triage.fixes.backends import Pbs, Pve


def read_token(path):
    with open(path) as f:
        return f.read()


def build(pbs_url, pbs_token, pve_urls, pve_token):
    """Backends for the PBS orphan fix from the tokens' text; each call builds fresh clients."""
    pve = Pve([api.pve_client(url, pve_token) for url in pve_urls])
    return pve, Pbs(api.pbs_client(pbs_url, pbs_token))
