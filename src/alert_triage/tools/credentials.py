import os
import re

NAME = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._-]*$')


class CredentialError(Exception):
    pass


class Credentials:
    """The credential files one tool declared, and nothing else.

    Files come from the systemd credentials directory (LoadCredential=). A tool is handed only this view,
    so it cannot read another tool's credential even though they share a process.
    """

    def __init__(self, directory, tool, names):
        self._directory = directory
        self._tool = tool
        self._names = tuple(names)
        for name in self._names:
            if not NAME.match(name):
                raise CredentialError(f'{tool}: invalid credential name {name!r}')
            if not directory or not os.path.isfile(os.path.join(directory, name)):
                raise CredentialError(f'{tool}: credential {name!r} is not available')

    def path(self, name):
        if name not in self._names:
            raise CredentialError(f'{self._tool}: credential {name!r} was not declared')
        return os.path.join(self._directory, name)
