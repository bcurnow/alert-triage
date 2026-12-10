import asyncio
import json
import logging

import pytest
from fakes import FakePve, both

from alert_triage.tools import config as tools_config
from alert_triage.tools import pbs_forget_orphan, server
from alert_triage.tools.credentials import CredentialError, Credentials

KEY = pbs_forget_orphan.PBS_TOKEN
PVE_KEY = pbs_forget_orphan.PVE_TOKEN


@pytest.fixture
def creds_dir(tmp_path):
    (tmp_path / KEY).write_text('t1')
    (tmp_path / PVE_KEY).write_text('t2')
    (tmp_path / 'other-tool-secret').write_text('secret')
    return str(tmp_path)


def cfg(creds_dir, **tool_settings):
    return tools_config.ToolsConfig(credentials_dir=creds_dir, tools={'pbs_forget_orphan': {'pve_urls': ['https://pve-a:8006'], 'pbs_url': 'https://pbs:8007', **tool_settings}})


def test_a_tool_sees_only_the_credentials_it_declared(creds_dir):
    credentials = Credentials(creds_dir, 'pbs_forget_orphan', [KEY])
    assert credentials.path(KEY).endswith(KEY)
    for undeclared in (PVE_KEY, 'other-tool-secret'):
        with pytest.raises(CredentialError):
            credentials.path(undeclared)


def test_a_missing_credential_fails_at_startup(tmp_path):
    with pytest.raises(CredentialError):
        server.build(cfg(str(tmp_path)))


def test_unknown_tool_in_config_is_rejected(creds_dir):
    config = cfg(creds_dir)
    config.tools['made_up'] = {}
    with pytest.raises(ValueError):
        server.build(config)


def test_a_tool_not_in_the_config_is_not_served(creds_dir):
    config = tools_config.ToolsConfig(credentials_dir=creds_dir, tools={})
    assert asyncio.run(server.build(config).list_tools()) == []


def call(creds_dir, pve, pbs, **arguments):
    # The tool module takes the backends as an argument so tests never open a connection.
    s = server.MCPServer('t')
    pbs_forget_orphan.register(s, {}, Credentials(creds_dir, 'pbs_forget_orphan', pbs_forget_orphan.CREDENTIALS), backends=(pve, pbs))
    return asyncio.run(s.call_tool('pbs_forget_orphan', arguments))


def payload(result):
    return json.loads(result.content[0].text)


def test_the_tool_deletes_when_the_checks_pass(creds_dir):
    pbs = both()
    out = payload(call(creds_dir, FakePve(), pbs, backup_type='vm', backup_id='102'))
    assert out['status'] == 'forgotten'
    assert pbs.deleted == [('pbs', 'vm', '102'), ('pbs-b2', 'vm', '102')]


def test_dry_run_does_not_delete(creds_dir):
    pbs = both()
    out = payload(call(creds_dir, FakePve(), pbs, backup_type='vm', backup_id='102', dry_run=True))
    assert out['status'] == 'would_forget'
    assert pbs.deleted == []


def test_a_live_guest_is_refused_through_the_tool(creds_dir):
    pbs = both()
    out = payload(call(creds_dir, FakePve(guests=('102',)), pbs, backup_type='vm', backup_id='102'))
    assert out['status'] == 'refused'
    assert pbs.deleted == []


def test_calls_are_audited_without_credentials(creds_dir, caplog):
    caplog.set_level(logging.INFO)
    s = server.build(cfg(creds_dir))
    with pytest.raises(Exception):
        asyncio.run(s.call_tool('no_such_tool', {}))
    lines = [json.loads(r.message) for r in caplog.records if r.message.startswith('{')]
    assert lines and lines[0]['tool'] == 'no_such_tool' and lines[0]['outcome'] == 'error'
    assert 'key' not in json.dumps(lines)


def test_bad_arguments_are_refused_before_any_backend_is_built(creds_dir):
    s = server.MCPServer('t')
    pbs_forget_orphan.register(s, {}, Credentials(creds_dir, 'pbs_forget_orphan', pbs_forget_orphan.CREDENTIALS))
    out = payload(asyncio.run(s.call_tool('pbs_forget_orphan', {'backup_type': 'vm', 'backup_id': '1; reboot'})))
    assert out['status'] == 'refused' and 'numeric' in out['reason']


def test_a_broken_token_or_missing_setting_is_a_refusal_not_a_crash(creds_dir):
    s = server.MCPServer('t')
    pbs_forget_orphan.register(s, {'pbs_url': 'https://pbs:8007', 'pve_urls': ['https://pve:8006']}, Credentials(creds_dir, 'pbs_forget_orphan', pbs_forget_orphan.CREDENTIALS))
    out = payload(asyncio.run(s.call_tool('pbs_forget_orphan', {'backup_type': 'vm', 'backup_id': '102'})))
    assert out['status'] == 'refused' and 'not configured' in out['reason']
    s = server.MCPServer('t')
    pbs_forget_orphan.register(s, {}, Credentials(creds_dir, 'pbs_forget_orphan', pbs_forget_orphan.CREDENTIALS))
    out = payload(asyncio.run(s.call_tool('pbs_forget_orphan', {'backup_type': 'vm', 'backup_id': '102'})))
    assert out['status'] == 'refused' and 'not configured' in out['reason']
