import json
import urllib.request


class PrometheusClient:
    def __init__(self, base_url, timeout=10):
        self.base_url = base_url.rstrip('/')
        self.timeout = timeout

    def rule_hold_seconds(self):
        """alertname -> seconds the rule's condition has to hold before the alert fires plus how long it is kept
        firing after the condition clears, i.e. the shortest time in which a transient can have fully played out.
        A name used by several rules gets the longest."""
        with urllib.request.urlopen(f'{self.base_url}/api/v1/rules?type=alert', timeout=self.timeout) as response:
            groups = json.load(response)['data']['groups']
        holds = {}
        for group in groups:
            for rule in group['rules']:
                hold = rule.get('duration', 0) + rule.get('keepFiringFor', 0)
                holds[rule['name']] = max(holds.get(rule['name'], 0), hold)
        return holds
