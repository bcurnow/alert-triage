import hashlib
import http.client
import json
import ssl
import urllib.parse


class ApiError(Exception):
    pass


def fingerprint_matches(der_cert, expected):
    """expected is a SHA-256 certificate fingerprint as printed by PVE and PBS, colons optional."""
    return hashlib.sha256(der_cert).hexdigest() == expected.replace(':', '').lower()


def split_token(text):
    """Credential files hold `<user>@<realm>!<tokenname>:<secret>` on one line."""
    userid_name, sep, secret = text.strip().rpartition(':')
    if not sep or '!' not in userid_name or not secret:
        raise ApiError('token must look like user@realm!name:secret')
    return userid_name, secret


class ApiClient:
    """Minimal JSON client for the PVE and PBS REST APIs, which share their envelope (`{"data": ...}`).

    With a pinned fingerprint the server certificate is checked against it instead of the system CA store,
    which is how both products are normally run on a private network.
    """

    def __init__(self, base_url, authorization, fingerprint=None, timeout=20):
        parts = urllib.parse.urlsplit(base_url)
        if parts.scheme != 'https' or not parts.hostname:
            raise ApiError('base_url must be an https URL')
        self.host, self.port = parts.hostname, parts.port or 443
        self.authorization = authorization
        self.fingerprint = fingerprint
        self.timeout = timeout

    def _connection(self):
        if self.fingerprint:
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
        else:
            context = ssl.create_default_context()
        return http.client.HTTPSConnection(self.host, self.port, timeout=self.timeout, context=context)

    def request(self, method, path, params=None):
        query = f'?{urllib.parse.urlencode(params)}' if params else ''
        conn = self._connection()
        try:
            conn.connect()
            if self.fingerprint and not fingerprint_matches(conn.sock.getpeercert(binary_form=True), self.fingerprint):
                raise ApiError(f'{self.host}: certificate does not match the pinned fingerprint')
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


def pbs_client(base_url, token, fingerprint=None):
    userid_name, secret = split_token(token)
    return ApiClient(base_url, f'PBSAPIToken={userid_name}:{secret}', fingerprint)


def pve_client(base_url, token, fingerprint=None):
    userid_name, secret = split_token(token)
    return ApiClient(base_url, f'PVEAPIToken={userid_name}={secret}', fingerprint)
