import argparse
import json
import sys

from alert_triage.fixes import pbs_orphan
from alert_triage.fixes.ssh import SshRunner


def pbs_orphan_command(args):
    settings = pbs_orphan.Settings()
    if args.pve_host:
        settings.pve_hosts = tuple(args.pve_host)
    if args.pbs_host:
        settings.pbs_host = args.pbs_host
    if args.store:
        settings.stores = tuple(args.store)
    settings.min_age_days = args.min_age_days
    backup_type, _, backup_id = args.group.partition('/')
    result = pbs_orphan.run(SshRunner(identity=args.identity), settings, backup_type, backup_id, forget=args.forget)
    print(json.dumps(result.as_dict(), indent=2))
    return 0 if result.status in ('forgotten', 'would_forget', 'already_clean') else 1


def main(argv=None):
    parser = argparse.ArgumentParser(prog='alert-triage-fix', description='Write-capable fixes; kept apart from the read-only tools.')
    sub = parser.add_subparsers(dest='command', required=True)
    p = sub.add_parser('pbs-orphan', help='forget the PBS backup group of a guest that no longer exists')
    p.add_argument('group', help='<vm|ct>/<id>, e.g. vm/102')
    p.add_argument('--forget', action='store_true', help='delete; without it only report what would be deleted')
    p.add_argument('--pve-host', action='append', help='PVE node to ask about live guests; repeat for fallbacks')
    p.add_argument('--pbs-host')
    p.add_argument('--store', action='append', help='datastore to clean; repeat (default: pbs and pbs-b2)')
    p.add_argument('--min-age-days', type=int, default=14)
    p.add_argument('--identity', help='ssh private key')
    p.set_defaults(func=pbs_orphan_command)
    args = parser.parse_args(argv)
    sys.exit(args.func(args))
