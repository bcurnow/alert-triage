import anyio

from alert_triage.fixes import factory, pbs_orphan
from alert_triage.fixes.api import ApiError

NAME = 'pbs_forget_orphan'
PBS_TOKEN = 'pbs-forget-orphan-pbs-token'
PVE_TOKEN = 'pbs-forget-orphan-pve-token'
CREDENTIALS = (PBS_TOKEN, PVE_TOKEN)
DESCRIPTION = (
    'Forget the Proxmox Backup Server backup group of a guest that no longer exists, in every datastore '
    '(pbs and pbs-b2). It checks for itself that the PVE cluster is quorate and has no guest with that id, '
    'that no snapshot is protected and that the newest snapshot is old enough, and refuses otherwise. '
    'Deletes when the checks pass; with dry_run it only reports. Use it for PBSOrphanedBackupGroup.'
)


def register(server, settings, credentials, backends=None):
    """`settings` is this tool's table from the config; `credentials` is its own Credentials view.

    `backends` is a (pve, pbs) pair and exists so tests never open a connection; normally the clients are
    built on every call from the credential files, so a rotated token is picked up without a restart.
    """
    config = pbs_orphan.Settings()
    if 'stores' in settings:
        config.stores = tuple(settings['stores'])
    config.min_age_days = settings.get('min_age_days', config.min_age_days)

    def build():
        if backends:
            return backends
        return factory.build(
            settings['pbs_url'],
            factory.read_token(credentials.path(PBS_TOKEN)),
            settings['pve_urls'],
            factory.read_token(credentials.path(PVE_TOKEN)),
            settings.get('pbs_fingerprint'),
            settings.get('pve_fingerprint'),
        )

    @server.tool(name=NAME, description=DESCRIPTION)
    async def pbs_forget_orphan(backup_type: str, backup_id: str, dry_run: bool = False) -> dict:
        """backup_type is vm or ct; backup_id is the numeric guest id, as in the alert's labels."""
        result = pbs_orphan.Result(backup_type=backup_type, backup_id=backup_id)
        problem = pbs_orphan.validate(backup_type, backup_id, config)
        if problem:
            return result.refuse(problem).as_dict()
        try:
            pve, pbs = build()
        except (ApiError, KeyError, OSError) as e:
            return result.refuse(f'tool is not configured correctly: {e}').as_dict()
        result = await anyio.to_thread.run_sync(lambda: pbs_orphan.run(pve, pbs, config, backup_type, backup_id, forget=not dry_run))
        return result.as_dict()
