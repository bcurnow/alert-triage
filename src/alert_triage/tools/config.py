import os
import tomllib
from dataclasses import dataclass, field


@dataclass
class ToolsConfig:
    socket_path: str = '/run/alert-triage-tools/tools.sock'
    # Defaults to $CREDENTIALS_DIRECTORY, which systemd sets for LoadCredential=.
    credentials_dir: str = ''
    # Tool name -> that tool's settings table. A tool that is not listed is not served.
    tools: dict = field(default_factory=dict)

    def credentials_directory(self):
        return self.credentials_dir or os.environ.get('CREDENTIALS_DIRECTORY', '')


def load(path):
    with open(path, 'rb') as f:
        data = tomllib.load(f)
    unknown = set(data) - {'socket_path', 'credentials_dir', 'tools'}
    if unknown:
        raise ValueError(f'unknown config keys: {sorted(unknown)}')
    return ToolsConfig(**data)
