import argparse
import logging
import os
import socket

from alert_triage.tools import config as tools_config


def serve(args):
    import uvicorn
    from mcp.server.transport_security import TransportSecuritySettings

    from alert_triage.tools import server

    config = tools_config.load(args.config)
    # No browser can reach a unix socket, so DNS-rebinding protection (which rejects any Host header but
    # localhost) has nothing to protect here.
    app = server.build(config).streamable_http_app(transport_security=TransportSecuritySettings(enable_dns_rebinding_protection=False))
    sock = _listen(config.socket_path)
    try:
        uvicorn.Server(uvicorn.Config(app, log_level='warning')).run(sockets=[sock])
    finally:
        sock.close()
        if os.path.exists(config.socket_path):
            os.unlink(config.socket_path)


def _listen(path):
    """A unix socket only the owner and group can open: uvicorn would make its own world-writable."""
    if os.path.exists(path):
        os.unlink(path)
    previous = os.umask(0o117)
    try:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.bind(path)
    finally:
        os.umask(previous)
    sock.listen(128)
    return sock


def main(argv=None):
    parser = argparse.ArgumentParser(prog='alert-triage-tools')
    sub = parser.add_subparsers(dest='command', required=True)
    p = sub.add_parser('serve', help='run the MCP tool server on a unix socket')
    p.add_argument('--config', required=True)
    p.set_defaults(func=serve)
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format='%(levelname)s %(name)s: %(message)s')
    args.func(args)
