"""Loopback end-to-end exhaustion tests with a test-only patched smux copy.

The local copy changes ONLY the initial client stream ID to force exhaustion
in three opens. Wire protocol and project dependencies remain unchanged. The
real binary is built using a temporary modfile; no production files are edited.
"""
import os
import pathlib
import shutil
import socket
import subprocess
import tempfile
import threading
import time
import unittest

from qa.integration import test_fssh_deployment as fssh

ROOT = pathlib.Path(__file__).resolve().parents[2]


class ExhaustionRecoveryTests(unittest.TestCase):
    server: subprocess.Popen
    client: subprocess.Popen
    pool: str
    ingress: str
    processes: list
    logs: list

    # Reuse the deployment fixture without inheriting/discovering its tests.
    setUp = fssh.FsshDeploymentTests.setUp
    start_server = fssh.FsshDeploymentTests.start_server
    start_client = fssh.FsshDeploymentTests.start_client
    start_process = fssh.FsshDeploymentTests.start_process
    connect_from = fssh.FsshDeploymentTests.connect_from
    diagnostics = fssh.FsshDeploymentTests.diagnostics
    stop_processes = fssh.FsshDeploymentTests.stop_processes

    @classmethod
    def setUpClass(cls):
        if not pathlib.Path('/proc/self/net/tcp').is_file():
            raise unittest.SkipTest('Linux /proc required for process socket ownership')
        cls.tmp = tempfile.TemporaryDirectory(prefix='tun-exhaustion-qa-')
        cls.addClassCleanup(cls.tmp.cleanup)
        cls.path = pathlib.Path(cls.tmp.name)
        cls.binary = cls.path / 'tun-instrumented'
        version = subprocess.check_output(['go', 'list', '-m', '-f', '{{.Version}}', 'github.com/xtaci/smux'], cwd=ROOT, text=True, timeout=30).strip()
        if version != 'v1.5.58':
            raise RuntimeError('update exhaustion fixture for unexpected smux version: ' + version)
        cache = pathlib.Path(subprocess.check_output(['go', 'env', 'GOMODCACHE'], cwd=ROOT, text=True, timeout=30).strip())
        original = cache / ('github.com/xtaci/smux@' + version)
        patched = cls.path / 'smux'
        shutil.copytree(original, patched)
        source = patched / 'session.go'
        source.chmod(source.stat().st_mode | 0o200)
        code = source.read_text()
        old = 'if client {\n\t\ts.nextStreamID = 1\n\t} else {'
        new = 'if client {\n\t\ts.nextStreamID = ^uint32(0) - 6 // TEST ONLY: three opens\n\t} else {'
        if code.count(old) != 1:
            raise RuntimeError('smux exhaustion fixture source shape changed')
        source.write_text(code.replace(old, new))
        modfile = cls.path / 'fixture.mod'
        shutil.copyfile(ROOT / 'go.mod', modfile)
        shutil.copyfile(ROOT / 'go.sum', cls.path / 'fixture.sum')
        subprocess.run(['go', 'mod', 'edit', '-modfile=' + str(modfile), '-replace=github.com/xtaci/smux=' + str(patched)], cwd=ROOT, check=True, timeout=30)
        subprocess.run(['go', 'build', '-modfile=' + str(modfile), '-o', str(cls.binary), '.'], cwd=ROOT, check=True, timeout=180)
        (cls.path / 'empty-ca-dir').mkdir()
        cls.cert, cls.key = cls.path / 'cert.pem', cls.path / 'key.pem'
        subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
                        '-subj', '/CN=' + fssh.SERVER_NAME, '-addext', 'subjectAltName=DNS:' + fssh.SERVER_NAME,
                        '-keyout', str(cls.key), '-out', str(cls.cert)],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30)

    def start_watchdog(self):
        stop = threading.Event()
        exceeded = []
        def watch():
            while not stop.wait(0.02):
                try:
                    status = pathlib.Path('/proc', str(self.server.pid), 'status').read_text()
                    rss = next(int(line.split()[1]) for line in status.splitlines() if line.startswith('VmRSS:'))
                except (FileNotFoundError, StopIteration, ProcessLookupError):
                    return
                if rss > 150 * 1024:
                    exceeded.append(rss)
                    self.server.kill()
                    return
        thread = threading.Thread(target=watch, daemon=True)
        thread.start()
        def cleanup():
            stop.set()
            thread.join(timeout=2)
            if exceeded:
                self.fail('server exceeded 150 MiB RSS watchdog: %r KiB' % exceeded)
        self.addCleanup(cleanup)

    def wait_pool(self, size):
        port = int(self.pool.rsplit(':', 1)[1])
        deadline = time.monotonic() + 35
        while time.monotonic() < deadline:
            if self.server.poll() is not None or self.client.poll() is not None:
                self.fail('tunnel exited: ' + self.diagnostics())
            if fssh.server_established_socket_count(self.server.pid, port) == size:
                return
            time.sleep(0.05)
        self.fail('pool did not reach %d sockets: %s' % (size, self.diagnostics()))

    def server_log(self):
        log = self.logs[self.processes.index(self.server)]
        log.flush()
        return pathlib.Path(log.name).read_text(errors='replace')

    def request(self, payload):
        with self.connect_from('127.0.0.1', self.ingress, timeout=3) as conn:
            conn.sendall(payload)
            received = bytearray()
            while len(received) < len(payload):
                chunk = conn.recv(len(payload) - len(received))
                if not chunk:
                    break
                received.extend(chunk)
            self.assertEqual(bytes(received), payload, self.diagnostics())

    def exhaust_pool(self, size, configured, hold_stream=False):
        self.start_server(reset_on_exhaustion_pool_size=configured)
        self.start_watchdog()
        self.start_client(size, trusted_ca=True, allow_insecure=False)
        self.wait_pool(size)
        deadline = time.monotonic() + 5
        while self.server_log().count(' - mainpool') < size:
            if time.monotonic() >= deadline:
                self.fail('not all verified TLS sessions were registered: ' + self.diagnostics())
            time.sleep(0.02)
        # Allow registration to finish after the routing log line.
        time.sleep(0.15)
        held = None
        if hold_stream:
            held = self.connect_from('127.0.0.1', self.ingress, timeout=3)
            self.addCleanup(held.close)
            held.sendall(b'held-stream')
            received = bytearray()
            while len(received) < len(b'held-stream'):
                chunk = held.recv(len(b'held-stream') - len(received))
                if not chunk:
                    break
                received.extend(chunk)
            self.assertEqual(bytes(received), b'held-stream', 'held stream was not active before reset')
        for i in range(3 * size - (1 if hold_stream else 0)):
            self.request(('payload-%d-%d' % (size, i)).encode())
        # The next request must not be forwarded; no healthy stream remains.
        with self.connect_from('127.0.0.1', self.ingress, timeout=3) as conn:
            conn.sendall(b'exhausted-request')
            try:
                response = conn.recv(1)
            except ConnectionResetError:
                response = b''
            self.assertEqual(response, b'')
        return held

    def assert_recovery(self, size):
        self.exhaust_pool(size, size)
        marker = 'smux pool: resetting %d sessions after stream ID exhaustion' % size
        deadline = time.monotonic() + 8
        while marker not in self.server_log():
            if time.monotonic() >= deadline:
                self.fail('exhaustion did not trigger reset: ' + self.diagnostics())
            time.sleep(0.02)
        self.wait_pool(size)
        # A successful payload proves the reconnected TLS/smux path is usable.
        deadline = time.monotonic() + 8
        while True:
            try:
                self.request(b'after-exhaustion-reconnect')
                break
            except (OSError, AssertionError):
                if time.monotonic() >= deadline:
                    raise
                time.sleep(0.05)
        self.assertEqual(self.server_log().count(marker), 1, 'repeated reset during recovery')

    def test_reset_and_reconnect_pool_1(self):
        self.assert_recovery(1)

    def test_reset_and_reconnect_pool_2(self):
        self.assert_recovery(2)

    def test_reset_and_reconnect_pool_32(self):
        self.assert_recovery(32)

    def test_reset_disconnects_active_stream(self):
        held = self.exhaust_pool(2, 2, hold_stream=True)
        if held is None:
            self.fail('fixture did not create an active stream')
            return
        try:
            data = held.recv(1)
        except ConnectionResetError:
            data = b''
        self.assertEqual(data, b'', 'reset did not disconnect the active stream')
        self.assertIn('smux pool: resetting 2 sessions', self.server_log())
        self.wait_pool(2)
        self.request(b'fresh-stream-after-active-disconnect')

    def test_disabled_does_not_reset(self):
        self.exhaust_pool(1, None)
        time.sleep(0.25)
        self.assertNotIn('smux pool: resetting', self.server_log())
        self.wait_pool(1)

    def test_incomplete_pool_does_not_reset(self):
        self.exhaust_pool(1, 2)
        time.sleep(0.25)
        self.assertNotIn('smux pool: resetting', self.server_log())
        self.wait_pool(1)


if __name__ == '__main__':
    unittest.main()
