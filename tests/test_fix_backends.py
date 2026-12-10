import hashlib

import pytest

from alert_triage.fixes import api
from alert_triage.fixes.api import ApiError
from alert_triage.fixes.backends import Pbs, Pve


class FakeClient:
    def __init__(self, responses=None, host='pve-a'):
        self.responses = responses or {}
        self.host = host
        self.calls = []

    def request(self, method, path, params=None):
        self.calls.append((method, path, params))
        answer = self.responses[(method, path)]
        if isinstance(answer, Exception):
            raise answer
        return answer


def cluster(quorate=1, nodes=('a', 'b')):
    return [{'type': 'cluster', 'quorate': quorate}, *[{'type': 'node', 'name': n} for n in nodes]]


def resources(nodes=('a', 'b'), guests=((100, 'qemu'), (101, 'lxc'))):
    return [*[{'type': 'node', 'node': n} for n in nodes], *[{'type': t, 'vmid': v} for v, t in guests]]


def pve(status, res, host='pve-a'):
    return Pve([FakeClient({('GET', '/cluster/status'): status, ('GET', '/cluster/resources'): res}, host)])


def test_guests_are_listed_from_a_quorate_fully_visible_cluster():
    assert pve(cluster(), resources()).guests() == ({'100', '101'}, '')


def test_no_quorum_means_no_answer():
    guests, why = pve(cluster(quorate=0), resources()).guests()
    assert guests is None and 'quorate' in why


def test_a_token_that_sees_only_some_nodes_is_not_trusted():
    guests, why = pve(cluster(), resources(nodes=('a',))).guests()
    assert guests is None and '1 of 2 nodes' in why


def test_a_token_that_sees_no_guests_is_not_trusted():
    guests, why = pve(cluster(), resources(guests=())).guests()
    assert guests is None and 'no guests' in why


def test_falls_back_to_the_next_api():
    down = FakeClient({('GET', '/cluster/status'): ApiError('pve-a: refused')})
    up = FakeClient({('GET', '/cluster/status'): cluster(), ('GET', '/cluster/resources'): resources()}, 'pve-b')
    assert Pve([down, up]).guests()[0] == {'100', '101'}


def test_every_api_down_means_no_answer():
    down = FakeClient({('GET', '/cluster/status'): ApiError('pve-a: refused')})
    guests, why = Pve([down]).guests()
    assert guests is None and 'refused' in why


def test_pbs_calls_use_the_documented_paths_and_parameters():
    client = FakeClient({('GET', '/admin/datastore/pbs/groups'): [], ('GET', '/admin/datastore/pbs/snapshots'): [], ('DELETE', '/admin/datastore/pbs/groups'): None})
    pbs = Pbs(client)
    pbs.groups('pbs')
    pbs.snapshots('pbs', 'vm', '102')
    pbs.forget_group('pbs', 'vm', '102')
    assert client.calls[1][2] == {'backup-type': 'vm', 'backup-id': '102'}
    assert client.calls[2] == ('DELETE', '/admin/datastore/pbs/groups', {'backup-type': 'vm', 'backup-id': '102', 'error-on-protected': 1})


def test_token_headers_follow_each_products_format():
    token = 'svc@pbs!fix:abc-123\n'
    assert api.pbs_client('https://pbs:8007', token).authorization == 'PBSAPIToken=svc@pbs!fix:abc-123'
    assert api.pve_client('https://pve:8006', token).authorization == 'PVEAPIToken=svc@pbs!fix=abc-123'


@pytest.mark.parametrize('bad', ['', 'nosecret', 'user@pbs:secret', 'user@pbs!name:'])
def test_malformed_tokens_are_rejected(bad):
    with pytest.raises(ApiError):
        api.split_token(bad)


def test_only_https_urls_are_accepted():
    with pytest.raises(ApiError):
        api.ApiClient('http://pbs:8007', 'x')


def test_fingerprint_comparison_ignores_colons_and_case():
    der = b'certificate bytes'
    digest = hashlib.sha256(der).hexdigest()
    assert api.fingerprint_matches(der, ':'.join(digest[i:i + 2] for i in range(0, 64, 2)).upper())
    assert not api.fingerprint_matches(b'other', digest)
