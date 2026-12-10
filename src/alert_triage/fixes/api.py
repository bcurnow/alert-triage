import http.client
import json
import urllib.parse


class ApiError(Exception):
    pass


def split_token(text):
    """Credential files hold `<user>@<realm>!<tokenname>:<secret>` on one line."""
    userid_name, sep, secret = text.strip().rpartition(':')
    if not sep or '!' not in userid_name or not secret:
        raise ApiError('token must look like user@realm!name:secret')
    return userid_name, secret


class ApiClient:
    """Minimal JSON client for the PVE and PBS REST APIs, which share their envelope (`{"data": ...}`).

    Server certificates are verified against the system CA store: both products serve Let's Encrypt
    certificates here, which renew too often to pin.
    """

    def __init__(self, base_url, authorization, timeout=20):
        parts = urllib.parse.urlsplit(base_url)
        if parts.scheme != 'https' or not parts.hostname:
            raise ApiError('base_url must be an https URL')
        self.host, self.port = parts.hostname, parts.port or 443
        self.authorization = authorization
        self.timeout = timeout

    def _connection(self):
        return http.client.HTTPSConnection(self.host, self.port, timeout=self.timeout)

    def request(self, method, path, params=None):
        query = f'?{urllib.parse.urlencode(params)}' if params else ''
        conn = self._connection()
        try:
            conn.request(method, f'/api2/json{path}{query}', headers={'Authorization': self.authorization, 'Accept': 'application/json'})
            response = conn.getresponse()
            body = response.read()
        except (OSError, http.client.HTTPException) as e:
            raise ApiError(f'{self.host}: {e}') from e
        finally:
            conn.close()
        if response.status != 200:
            raise ApiError(f'{self.host}: {method} {path}: HTTP {response.status} {response.reason}')
        try:
            return json.loads(body)['data']
        except (ValueError, KeyError) as e:
            raise ApiError(f'{self.host}: {method} {path}: unexpected response') from e


def pbs_client(base_url, token):
    userid_name, secret = split_token(token)
    return ApiClient(base_url, f'PBSAPIToken={userid_name}:{secret}')


def pve_client(base_url, token):
    userid_name, secret = split_token(token)
    return ApiClient(base_url, f'PVEAPIToken={userid_name}={secret}')
