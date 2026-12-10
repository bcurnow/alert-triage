import functools
import json
import logging
import time

from mcp.server.mcpserver import MCPServer

from alert_triage.tools import pbs_forget_orphan
from alert_triage.tools.credentials import Credentials

log = logging.getLogger(__name__)

# Every tool module defines NAME, CREDENTIALS and register(server, settings, credentials).
TOOLS = {pbs_forget_orphan.NAME: pbs_forget_orphan}


def build(config):
    unknown = set(config.tools) - set(TOOLS)
    if unknown:
        raise ValueError(f'unknown tools in config: {sorted(unknown)}')
    server = MCPServer('alert-triage-tools')
    _audit(server)
    for name, settings in config.tools.items():
        module = TOOLS[name]
        # Raises at startup when a declared credential is missing, instead of failing on the first call.
        credentials = Credentials(config.credentials_directory(), name, module.CREDENTIALS)
        module.register(server, settings, credentials)
        log.info('serving tool %s', name)
    return server


def _audit(server):
    """One JSON line per call: tool, arguments, outcome, duration. Credentials never pass through here."""
    original = server.call_tool

    @functools.wraps(original)
    async def audited(name, arguments, *args, **kwargs):
        started = time.monotonic()
        outcome = 'error'
        try:
            result = await original(name, arguments, *args, **kwargs)
            outcome = 'ok'
            return result
        finally:
            log.info(json.dumps({'event': 'tool_call', 'tool': name, 'arguments': arguments, 'outcome': outcome, 'seconds': round(time.monotonic() - started, 2)}))

    server.call_tool = audited
