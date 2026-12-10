import json
from unittest import mock

from alert_triage.prometheus import PrometheusClient

RULES = {'data': {'groups': [
    {'rules': [{'name': 'A', 'duration': 600}, {'name': 'B', 'duration': 3600, 'keepFiringFor': 900}, {'name': 'C'}]},
    {'rules': [{'name': 'A', 'duration': 60}]},
]}}


def test_hold_is_for_plus_keep_firing_and_the_longest_wins_for_a_shared_name():
    response = mock.MagicMock()
    response.__enter__.return_value.read.return_value = json.dumps(RULES).encode()
    with mock.patch('urllib.request.urlopen', return_value=response):
        assert PrometheusClient('https://prom:9090/').rule_hold_seconds() == {'A': 600, 'B': 4500, 'C': 0}
