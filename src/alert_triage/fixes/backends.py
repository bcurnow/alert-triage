from alert_triage.fixes.api import ApiError


class Pve:
    """What the fix needs to know about the live cluster, read through a read-only API token."""

    def __init__(self, clients):
        self.clients = list(clients)

    def guests(self):
        """(guest ids, why not) from the first node that answers.

        Refuses to answer (returns None) unless the cluster is quorate and the token can see every cluster
        node: a token with too little access would otherwise show a partial guest list and make live guests
        look like orphans.
        """
        last = 'no PVE API configured'
        for client in self.clients:
            try:
                status = client.request('GET', '/cluster/status')
                cluster = [s for s in status if s.get('type') == 'cluster']
                nodes = [s for s in status if s.get('type') == 'node']
                if not cluster or not cluster[0].get('quorate'):
                    return None, f'{client.host}: cluster is not quorate'
                resources = client.request('GET', '/cluster/resources')
            except ApiError as e:
                last = str(e)
                continue
            visible = {r.get('node') for r in resources if r.get('type') == 'node'}
            if len(visible) < len(nodes):
                return None, f'{client.host}: token sees {len(visible)} of {len(nodes)} nodes; it needs read access to all of them'
            guests = {str(r['vmid']) for r in resources if r.get('type') in ('qemu', 'lxc') and 'vmid' in r}
            if not guests:
                return None, f'{client.host}: token sees no guests at all; it needs read access to them'
            return guests, ''
        return None, last


class Pbs:
    def __init__(self, client):
        self.client = client

    def groups(self, store):
        return self.client.request('GET', f'/admin/datastore/{store}/groups')

    def snapshots(self, store, backup_type, backup_id):
        return self.client.request('GET', f'/admin/datastore/{store}/snapshots', {'backup-type': backup_type, 'backup-id': backup_id})

    def forget_group(self, store, backup_type, backup_id):
        self.client.request('DELETE', f'/admin/datastore/{store}/groups', {'backup-type': backup_type, 'backup-id': backup_id, 'error-on-protected': 1})
