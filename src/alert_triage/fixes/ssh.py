import shlex
import subprocess


class CommandError(Exception):
    pass


class SshRunner:
    """Runs one fixed command on one host over ssh. Callers pass argv lists built from validated values only."""

    def __init__(self, timeout=60, identity=None):
        self.timeout = timeout
        self.identity = identity

    def run(self, host, argv):
        ssh = ['ssh', '-o', 'BatchMode=yes', '-o', 'ConnectTimeout=10']
        if self.identity:
            ssh += ['-i', self.identity, '-o', 'IdentitiesOnly=yes']
        try:
            done = subprocess.run([*ssh, host, shlex.join(argv)], capture_output=True, text=True, timeout=self.timeout)
        except subprocess.TimeoutExpired as e:
            raise CommandError(f'{host}: timed out') from e
        if done.returncode != 0:
            raise CommandError(f'{host}: exit {done.returncode}: {done.stderr.strip()[:200]}')
        return done.stdout
