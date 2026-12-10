import argparse
import json
import sys

from alert_triage.fixes import factory, pbs_orphan


def pbs_orphan_command(args):
    settings = pbs_orphan.Settings(min_age_days=args.min_age_days)
    if args.store:
        settings.stores = tuple(args.store)
    pve, pbs = factory.build(
        args.pbs_url,
        factory.read_token(args.pbs_token_file),
        args.pve_url,
        factory.read_token(args.pve_token_file),
        args.pbs_fingerprint,
        args.pve_fingerprint,
    )
    backup_type, _, backup_id = args.group.partition('/')
    result = pbs_orphan.run(pve, pbs, settings, backup_type, backup_id, forget=args.forget)
    print(json.dumps(result.as_dict(), indent=2))
    return 0 if result.status in ('forgotten', 'would_forget', 'already_clean') else 1


def main(argv=None):
    parser = argparse.ArgumentParser(prog='alert-triage-fix', description='Run a fix by hand, the same code the tool server runs.')
    sub = parser.add_subparsers(dest='command', required=True)
    p = sub.add_parser('pbs-orphan', help='forget the PBS backup group of a guest that no longer exists')
    p.add_argument('group', help='<vm|ct>/<id>, e.g. vm/102')
    p.add_argument('--forget', action='store_true', help='delete; without it only report what would be deleted')
    p.add_argument('--pbs-url', required=True)
    p.add_argument('--pbs-token-file', required=True, help='file holding user@realm!name:secret')
    p.add_argument('--pbs-fingerprint')
    p.add_argument('--pve-url', action='append', required=True, help='PVE API URL; repeat for fallbacks')
    p.add_argument('--pve-token-file', required=True)
    p.add_argument('--pve-fingerprint')
    p.add_argument('--store', action='append', help='datastore to clean; repeat (default: pbs and pbs-b2)')
    p.add_argument('--min-age-days', type=int, default=14)
    p.set_defaults(func=pbs_orphan_command)
    args = parser.parse_args(argv)
    sys.exit(args.func(args))
