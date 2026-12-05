"""Real-process tests for the fake-SSH deployment topology.

Linux CI is required for /proc-based counting of the server's live sockets.
All endpoints and generated certificates are local and temporary.
"""
import concurrent.futures
import contextlib
import json
import os
import pathlib
import socket
import ssl
import subprocess
import tempfile
import threading
import time
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
SERVER_NAME = "tunnel.qa.test"
SSH_BANNER = b"SSH-2.0-QA-real-ssh-backend\r\n"


def unused_address():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return "127.0.0.1:%d" % sock.getsockname()[1]


class Backend:
    def __init__(self, banner=b""):
        self.banner = banner
        self.listener = socket.socket()
        self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(128)
        self.listener.settimeout(0.2)
        self.address = "127.0.0.1:%d" % self.listener.getsockname()[1]
        self.stop = threading.Event()
        self.lock = threading.Lock()
        self.accepted = 0
        self.active = 0
        self.peer_addresses = []
        self.connections = set()
        self.workers = []
        self.thread = threading.Thread(target=self.serve, daemon=True)
        self.thread.start()

    def serve(self):
        while not self.stop.is_set():
            try:
                conn, peer = self.listener.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            worker = threading.Thread(target=self.handle, args=(conn,), daemon=True)
            with self.lock:
                self.accepted += 1
                self.active += 1
                self.peer_addresses.append(peer[0])
                self.connections.add(conn)
                self.workers.append(worker)
            worker.start()

    def handle(self, conn):
        with conn:
            try:
                conn.settimeout(10)
                if self.banner:
                    conn.sendall(self.banner)
                while True:
                    data = conn.recv(65536)
                    if not data:
                        break
                    conn.sendall(data)
            except OSError:
                pass
            finally:
                with self.lock:
                    self.active -= 1
                    self.connections.discard(conn)

    def close(self):
        self.stop.set()
        self.listener.close()
        self.thread.join(timeout=2)
        accept_stuck = self.thread.is_alive()
        with self.lock:
            connections, workers = list(self.connections), list(self.workers)
        for conn in connections:
            try:
                conn.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            conn.close()
        deadline = time.monotonic() + 3
        for worker in workers:
            worker.join(timeout=max(0, deadline - time.monotonic()))
        if accept_stuck:
            raise AssertionError('backend accept thread did not stop')
        if any(worker.is_alive() for worker in workers):
            raise AssertionError('backend worker threads did not stop')


def server_socket_count(pid, port, state):
    """Count server-owned IPv4 TCP sockets on port in a Linux /proc state.

    /proc/net/tcp contains all sockets in the network namespace. The fd inode
    intersection prevents counting the client end or unrelated local processes.
    """
    owned = set()
    for fd in pathlib.Path('/proc', str(pid), 'fd').iterdir():
        try:
            target = os.readlink(fd)
        except FileNotFoundError:
            continue
        if target.startswith('socket:[') and target.endswith(']'):
            owned.add(target[8:-1])
    count = 0
    for line in pathlib.Path('/proc', str(pid), 'net', 'tcp').read_text().splitlines()[1:]:
        fields = line.split()
        if int(fields[1].split(':')[1], 16) == port and fields[3] == state and fields[9] in owned:
            count += 1
    return count


def server_established_socket_count(pid, port):
    return server_socket_count(pid, port, '01')


class FsshDeploymentTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not pathlib.Path('/proc/self/net/tcp').is_file():
            raise RuntimeError('These integration tests require Linux /proc/net/tcp')
        cls.tmp = tempfile.TemporaryDirectory(prefix='tun-fssh-qa-')
        cls.addClassCleanup(cls.tmp.cleanup)
        cls.path = pathlib.Path(cls.tmp.name)
        cls.binary = cls.path / 'tun'
        cls.ssh_binary = cls.path / 'qa-ssh-server'
        subprocess.run(['go', 'build', '-o', str(cls.binary), '.'], cwd=ROOT, check=True, timeout=180)
        subprocess.run(['go', 'build', '-o', str(cls.ssh_binary), './qa/fixtures/ssh_server'], cwd=ROOT, check=True, timeout=180)
        cls.host_key, cls.client_key, cls.wrong_key = (cls.path / name for name in ('hostkey', 'clientkey', 'wrongkey'))
        for key in (cls.host_key, cls.client_key, cls.wrong_key):
            subprocess.run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', str(key)],
                           check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30)
        (cls.path / 'empty-ca-dir').mkdir()
        cls.cert, cls.key = cls.path / 'cert.pem', cls.path / 'key.pem'
        subprocess.run([
            'openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
            '-subj', '/CN=' + SERVER_NAME, '-addext', 'subjectAltName=DNS:' + SERVER_NAME,
            '-keyout', str(cls.key), '-out', str(cls.cert),
        ], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30)

    def setUp(self):
        self.processes, self.logs = [], []
        self.echo = Backend()
        self.addCleanup(self.echo.close)
        self.ssh = Backend(SSH_BANNER)
        self.addCleanup(self.ssh.close)
        # Cleanups are LIFO: stop tunnel processes before backend listeners.
        self.addCleanup(self.stop_processes)
        self.pool = unused_address()
        self.ingress = unused_address()
        while self.ingress == self.pool:
            self.ingress = unused_address()

    def close_and_join_backend(self, listener, thread):
        listener.close()
        thread.join(timeout=9)
        self.assertFalse(thread.is_alive(), 'backend worker did not stop during cleanup')

    def stop_processes(self):
        unexpected_exits = [(process.pid, process.poll()) for process in self.processes
                            if process.poll() is not None]
        for process in self.processes:
            if process.poll() is None:
                process.terminate()
        for process in self.processes:
            try:
                process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=3)
        race_reports, log_outputs = [], []
        for log in self.logs:
            log.flush()
            output = pathlib.Path(log.name).read_text(errors='replace')
            log_outputs.append(output[-3000:])
            if 'WARNING: DATA RACE' in output:
                race_reports.append(output)
            log.close()
        if race_reports:
            self.fail('Go race detector reported a race:\n' + '\n'.join(race_reports))
        if unexpected_exits:
            self.fail('QA child processes exited unexpectedly before cleanup: %r\n%s' %
                      (unexpected_exits, '\n'.join(log_outputs)))

    def start_process(self, name, config, trusted_ca=None):
        config_path = self.path / (name + '.json')
        config_path.write_text(json.dumps(config))
        log = open(self.path / (name + '.log'), 'w+')
        self.logs.append(log)
        env = os.environ.copy()
        if trusted_ca is not None:
            ca_file = self.cert if trusted_ca else self.path / 'untrusted-ca.pem'
            env['SSL_CERT_FILE'] = str(ca_file)
            env['SSL_CERT_DIR'] = str(self.path / 'empty-ca-dir')
        process = subprocess.Popen([str(self.binary), '-c', str(config_path)], stdout=log, stderr=subprocess.STDOUT, env=env)
        self.processes.append(process)
        return process

    def diagnostics(self):
        parts = []
        for process, log in zip(self.processes, self.logs):
            log.flush()
            parts.append('pid=%s exit=%s log=%s' % (process.pid, process.poll(), pathlib.Path(log.name).read_text(errors='replace')[-3000:]))
        return '\n'.join(parts)

    def start_server(self, multiplex=True, ssh_target=None, retry_on_write=1, reset_on_exhaustion_pool_size=None):
        server = {
            'router_map': {
                'main': {'mode': 'smux', 'retry_on_write': retry_on_write},
                'ssh': {'mode': 'fwtcp', 'back_addr': ssh_target or self.ssh.address},
            },
            'handler_map': {
                'fsshH': {
                    'mode': 'serversmux',
                    'sec': {'sec_mode': 'multiplex', 'default_sec': {'sec_mode': 'none'},
                            'sni_map': {SERVER_NAME: {'sec_mode': 'tls-server', 'key': str(self.key), 'cert': str(self.cert)}}},
                    'filters': [{'mode': 'addr', 'default_tag': 'ssh', 'map': {'127.0.0.1': 'mainpool'}}],
                    'routers': ['ssh', 'mainpool'],
                },
                'ingress': {
                    'mode': 'serversmux', 'sec': {'sec_mode': 'none'},
                    'filters': [{'mode': 'addr', 'default_tag': 'main', 'map': {}}],
                    'routers': ['main'],
                },
            },
            'listeners': [
                {'addr': self.pool, 'network_type': 'fssh', 'fssh_version': 'SSH-2.0-QA-server\r\n',
                 'fssh_trusted_addr': ['127.0.0.1'], 'handler_tag': 'fsshH'},
                {'addr': self.ingress, 'network_type': 'tcp', 'handler_tag': 'ingress'},
            ],
        }
        if reset_on_exhaustion_pool_size is not None:
            server['router_map']['main']['reset_on_exhaustion_pool_size'] = reset_on_exhaustion_pool_size
        if not multiplex:
            server['handler_map']['fsshH']['sec'] = {'sec_mode': 'none'}
        self.server = self.start_process('server', server)
        _, port = self.pool.rsplit(':', 1)
        deadline = time.monotonic() + 8
        # Check that this process owns the listener, without making a fake
        # trusted connection or mistaking another process's port for readiness.
        while time.monotonic() < deadline:
            if self.server.poll() is not None:
                self.fail('server exited during startup: ' + self.diagnostics())
            if server_socket_count(self.server.pid, int(port), '0A') == 1:
                return
            time.sleep(0.05)
        self.fail('server failed to listen: ' + self.diagnostics())

    def start_client(self, size, trusted_ca=True, allow_insecure=False, server_name=SERVER_NAME):
        client = {
            'router_map': {'backend': {'mode': 'fwtcp', 'back_addr': self.echo.address}},
            'handler_map': {'dialer': {'mode': 'dialersmux',
                'sec': {'sec_mode': 'tls-client', 'allow_insecure': allow_insecure, 'server_name': server_name},
                'routers': ['backend']}},
            'dialers': [{'addr': self.pool, 'network_type': 'fssh', 'fssh_version': 'SSH-2.0-QA-client\r\n',
                         'handler_tag': 'dialer', 'dial_size': size}],
        }
        self.client = self.start_process('client', client, trusted_ca=trusted_ca)

    def connect_from(self, source, address, timeout=2):
        host, port = address.rsplit(':', 1)
        conn = socket.socket()
        conn.settimeout(timeout)
        try:
            conn.bind((source, 0))
            conn.connect((host, int(port)))
        except BaseException:
            conn.close()
            raise
        return conn

    def start_qa_ssh_server(self):
        address = unused_address()
        log = open(self.path / 'qa-ssh-server.log', 'w+')
        self.logs.append(log)
        process = subprocess.Popen([str(self.ssh_binary), '-addr', address,
            '-host-key', str(self.host_key), '-authorized-key', str(self.client_key) + '.pub'],
            stdout=log, stderr=subprocess.STDOUT)
        self.processes.append(process)
        deadline = time.monotonic() + 8
        while time.monotonic() < deadline:
            log.flush()
            if process.poll() is not None:
                self.fail('SSH fixture exited: ' + self.diagnostics())
            if 'READY ' + address in pathlib.Path(log.name).read_text(errors='replace'):
                return address
            time.sleep(0.05)
        self.fail('SSH fixture did not start: ' + self.diagnostics())

    def run_ssh(self, key, known_host_key=None):
        port = self.pool.rsplit(':', 1)[1]
        known_hosts = self.path / ('known-hosts-' + port)
        host_public_key = pathlib.Path(str(known_host_key or self.host_key) + '.pub').read_text().strip()
        known_hosts.write_text('[127.0.0.1]:' + port + ' ' + host_public_key + '\n')
        return subprocess.run(['ssh', '-F', '/dev/null', '-b', '127.0.0.2',
            '-o', 'BatchMode=yes', '-o', 'IdentitiesOnly=yes', '-o', 'ConnectTimeout=5',
            '-o', 'StrictHostKeyChecking=yes', '-o', 'UserKnownHostsFile=' + str(known_hosts),
            '-o', 'GlobalKnownHostsFile=/dev/null', '-o', 'LogLevel=ERROR',
            '-i', str(key), '-p', port, 'qa@127.0.0.1', 'qa-check'],
            capture_output=True, text=True, timeout=15)

    def test_untrusted_openssh_client_authenticates_to_ssh_backend(self):
        ssh_target = self.start_qa_ssh_server()
        self.start_server(ssh_target=ssh_target)
        result = self.run_ssh(self.client_key)
        self.assertEqual(result.returncode, 0, 'OpenSSH failed: %s\n%s' % (result.stderr, self.diagnostics()))
        self.assertEqual(result.stdout, 'qa-ssh-authenticated\n')

    def test_untrusted_openssh_client_with_wrong_key_is_rejected(self):
        ssh_target = self.start_qa_ssh_server()
        self.start_server(ssh_target=ssh_target)
        result = self.run_ssh(self.wrong_key)
        self.assertNotEqual(result.returncode, 0, 'wrong key unexpectedly authenticated')
        self.assertIn('Permission denied', result.stderr)
        self.assertEqual(result.stdout, '')

    def test_untrusted_openssh_client_rejects_wrong_pinned_host_key(self):
        ssh_target = self.start_qa_ssh_server()
        self.start_server(ssh_target=ssh_target)
        result = self.run_ssh(self.client_key, known_host_key=self.wrong_key)
        self.assertNotEqual(result.returncode, 0, 'incorrect host key was unexpectedly accepted')
        self.assertIn('Host key verification failed', result.stderr)
        self.assertEqual(result.stdout, '')

    def test_untrusted_ssh_client_sending_first_reaches_ssh_backend(self):
        self.start_server()
        client_banner = b'SSH-2.0-QA-external-client\r\n'
        with self.connect_from('127.0.0.2', self.pool) as conn:
            conn.sendall(client_banner)
            received = bytearray()
            while len(received) < len(SSH_BANNER) + len(client_banner):
                part = conn.recv(4096)
                if not part:
                    break
                received.extend(part)
        self.assertEqual(bytes(received), SSH_BANNER + client_banner, self.diagnostics())
        with self.ssh.lock:
            self.assertEqual(self.ssh.accepted, 1)

    def test_server_first_ssh_fallback_without_multiplex_control(self):
        # Control: same fake-SSH/addr route, only the TLS peeker is absent.
        self.start_server(multiplex=False)
        with self.connect_from('127.0.0.2', self.pool) as conn:
            data = bytearray()
            while len(data) < len(SSH_BANNER):
                part = conn.recv(len(SSH_BANNER) - len(data))
                if not part:
                    break
                data.extend(part)
            self.assertEqual(bytes(data), SSH_BANNER)
        with self.ssh.lock:
            self.assertEqual(self.ssh.accepted, 1)

    @unittest.skipUnless(os.environ.get('TUN_QA_SECONDARY') == '1',
                         'secondary test; set TUN_QA_SECONDARY=1 to run')
    def test_untrusted_server_first_ssh_banner_reaches_client(self):
        self.start_server()
        with self.connect_from('127.0.0.2', self.pool) as conn:
            received = bytearray()
            try:
                while len(received) < len(SSH_BANNER):
                    part = conn.recv(len(SSH_BANNER) - len(received))
                    if not part:
                        break
                    received.extend(part)
            except socket.timeout:
                self.fail('server-first SSH banner did not arrive without client bytes: ' + self.diagnostics())
            self.assertEqual(bytes(received), SSH_BANNER)
            conn.sendall(b'SSH-2.0-QA-client\r\n')
            echoed = bytearray()
            expected = b'SSH-2.0-QA-client\r\n'
            while len(echoed) < len(expected):
                chunk = conn.recv(len(expected) - len(echoed))
                if not chunk:
                    break
                echoed.extend(chunk)
            self.assertEqual(bytes(echoed), expected)
        with self.ssh.lock:
            self.assertEqual(self.ssh.accepted, 1)

    def test_untrusted_malformed_tls_replays_bytes_to_ssh(self):
        self.start_server()
        hello = b'\x16\x03\x03\x00\x05hello'
        with self.connect_from('127.0.0.2', self.pool) as conn:
            conn.sendall(hello)
            received = bytearray()
            while len(received) < len(SSH_BANNER) + len(hello):
                data = conn.recv(4096)
                if not data:
                    break
                received.extend(data)
        self.assertEqual(bytes(received), SSH_BANNER + hello)
        with self.ssh.lock:
            self.assertEqual(self.ssh.accepted, 1)
        with self.echo.lock:
            self.assertEqual(self.echo.accepted, 0)

    def test_trusted_tunnel_and_untrusted_ssh_coexist(self):
        self.start_server()
        self.start_client(2)
        port = int(self.pool.rsplit(':', 1)[1])
        deadline = time.monotonic() + 8
        while time.monotonic() < deadline:
            if server_established_socket_count(self.server.pid, port) == 2:
                break
            time.sleep(0.1)
        else:
            self.fail('trusted pool did not establish: ' + self.diagnostics())
        with self.connect_from('127.0.0.2', self.pool) as conn:
            # This tests the client-first route; server-first behavior is
            # asserted separately rather than silently accepting a stall.
            conn.sendall(b'SSH-2.0-QA-client\r\n')
            banner = bytearray()
            while len(banner) < len(SSH_BANNER):
                data = conn.recv(len(SSH_BANNER) - len(banner))
                if not data:
                    break
                banner.extend(data)
            self.assertEqual(bytes(banner), SSH_BANNER)
        payload = b'trusted-encrypted-tunnel-check'
        with self.connect_from('127.0.0.1', self.ingress, timeout=5) as conn:
            conn.sendall(payload)
            received = bytearray()
            while len(received) < len(payload):
                data = conn.recv(len(payload) - len(received))
                if not data:
                    break
                received.extend(data)
            self.assertEqual(bytes(received), payload)
        with self.ssh.lock:
            self.assertEqual(self.ssh.accepted, 1)
        self.assertIsNone(self.server.poll(), self.diagnostics())
        self.assertIsNone(self.client.poll(), self.diagnostics())

    def check_ipv6_source_routing(self, trusted):
        if not socket.has_ipv6:
            self.skipTest('IPv6 is unavailable on this runner')
        with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as reserve:
            try:
                reserve.bind(('::1', 0))
            except OSError as exc:
                self.skipTest('IPv6 loopback is unavailable: %s' % exc)
            port = reserve.getsockname()[1]
        trusted_backend = Backend(b'trusted-backend:')
        self.addCleanup(trusted_backend.close)
        server = {
            'router_map': {
                'ssh': {'mode': 'fwtcp', 'back_addr': self.ssh.address},
                'trusted': {'mode': 'fwtcp', 'back_addr': trusted_backend.address},
            },
            'handler_map': {'h': {
                'mode': 'serversmux', 'sec': {'sec_mode': 'none'},
                'filters': [{'mode': 'addr', 'default_tag': 'ssh', 'map': {'::1': 'trusted'}}],
                'routers': ['ssh', 'trusted'],
            }},
            'listeners': [{'addr': '[::1]:%d' % port, 'network_type': 'fssh',
                'fssh_version': 'SSH-2.0-QA-fake\r\n',
                'fssh_trusted_addr': ['::1'] if trusted else ['2001:db8::1'],
                'handler_tag': 'h'}],
        }
        proc = self.start_process('ipv6-server', server)
        deadline = time.monotonic() + 8
        while True:
            if proc.poll() is not None:
                self.fail('IPv6 listener exited: ' + self.diagnostics())
            conn = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
            conn.settimeout(2)
            try:
                conn.connect(('::1', port))
                break
            except ConnectionRefusedError:
                conn.close()
                if time.monotonic() >= deadline:
                    self.fail('IPv6 listener did not start: ' + self.diagnostics())
                time.sleep(0.05)
        with conn:
            expected = b'SSH-2.0-QA-fake\r\n' if trusted else SSH_BANNER
            got = bytearray()
            while len(got) < len(expected):
                data = conn.recv(len(expected) - len(got))
                if not data:
                    break
                got.extend(data)
            self.assertEqual(bytes(got), expected, self.diagnostics())
            if trusted:
                conn.sendall(b'SSH-2.0-QA-client\r\n')
                wanted = b'trusted-backend:'
                got = bytearray()
                while len(got) < len(wanted):
                    data = conn.recv(len(wanted) - len(got))
                    if not data:
                        break
                    got.extend(data)
                self.assertEqual(bytes(got), wanted, self.diagnostics())
        with self.ssh.lock:
            self.assertEqual(self.ssh.accepted, 0 if trusted else 1)

    @unittest.skipUnless(os.environ.get('TUN_QA_IPV6') == '1',
                         'IPv6 is outside the release scope; set TUN_QA_IPV6=1 to run')
    def test_ipv6_trusted_source_uses_handler_not_untrusted_fallback(self):
        self.check_ipv6_source_routing(trusted=True)

    @unittest.skipUnless(os.environ.get('TUN_QA_IPV6') == '1',
                         'IPv6 is outside the release scope; set TUN_QA_IPV6=1 to run')
    def test_ipv6_untrusted_source_uses_ssh_fallback(self):
        self.check_ipv6_source_routing(trusted=False)

    def test_unreachable_ssh_fallback_closes_client_and_server_stays_up(self):
        missing_target = unused_address()
        self.start_server(ssh_target=missing_target)
        for _ in range(4):
            with self.connect_from('127.0.0.2', self.pool, timeout=3) as conn:
                # Trigger multiplex classification without assuming the
                # backend's banner can arrive before any client bytes.
                conn.sendall(b'SSH-2.0-QA-client\r\n')
                try:
                    data = conn.recv(1)
                except ConnectionResetError:
                    data = b''
                self.assertEqual(data, b'', 'unreachable fallback returned unexpected data')
            self.assertIsNone(self.server.poll(), self.diagnostics())
        self.logs[0].flush()
        output = pathlib.Path(self.logs[0].name).read_text(errors='replace')
        self.assertIn(missing_target, output, 'fallback route never attempted its backend: ' + output)
        self.assertIn('connection refused', output.lower(), 'fallback did not report the expected dial failure')

    def test_untrusted_fallback_disconnects_release_backend_connections(self):
        self.start_server()
        with contextlib.ExitStack() as stack:
            for _ in range(16):
                conn = stack.enter_context(self.connect_from('127.0.0.2', self.pool))
                preface = b'SSH-2.0-QA-client\r\n'
                conn.sendall(preface)
                received = bytearray()
                expected = SSH_BANNER + preface
                while len(received) < len(expected):
                    data = conn.recv(len(expected) - len(received))
                    if not data:
                        break
                    received.extend(data)
                self.assertEqual(bytes(received), expected)
            with self.ssh.lock:
                self.assertEqual(self.ssh.active, 16)
                self.assertEqual(self.ssh.peer_addresses, ['127.0.0.1'] * 16,
                                 'SSH backend should see the proxy address')
        deadline = time.monotonic() + 4
        while time.monotonic() < deadline:
            with self.ssh.lock:
                if self.ssh.active == 0:
                    break
            time.sleep(0.05)
        else:
            self.fail('SSH backend connections remained active after clients disconnected')
        self.assertIsNone(self.server.poll(), self.diagnostics())

    def test_untrusted_fallback_preserves_half_closed_response(self):
        listener = socket.socket()
        listener.bind(('127.0.0.1', 0))
        listener.listen(1)
        listener.settimeout(5)
        self.addCleanup(listener.close)
        target = '127.0.0.1:%d' % listener.getsockname()[1]
        backend_result = []

        def reply_after_eof():
            try:
                conn, _ = listener.accept()
                with conn:
                    conn.settimeout(3)
                    request = bytearray()
                    while True:
                        data = conn.recv(1024)
                        if not data:
                            break
                        request.extend(data)
                    if request != b'fallback-request':
                        raise AssertionError('unexpected backend request: %r' % request)
                    conn.sendall(b'fallback-response')
            except Exception as exc:
                backend_result.append(repr(exc))

        thread = threading.Thread(target=reply_after_eof, daemon=True)
        thread.start()
        self.addCleanup(self.close_and_join_backend, listener, thread)
        self.start_server(ssh_target=target)
        with self.connect_from('127.0.0.2', self.pool, timeout=5) as conn:
            conn.sendall(b'fallback-request')
            conn.shutdown(socket.SHUT_WR)
            response = bytearray()
            while True:
                data = conn.recv(1024)
                if not data:
                    break
                response.extend(data)
        thread.join(timeout=4)
        self.assertFalse(thread.is_alive(), 'backend did not finish')
        self.assertFalse(backend_result, 'backend failed: %s' % backend_result)
        self.assertEqual(bytes(response), b'fallback-response', 'fallback lost response after half-close')

    def test_untrusted_fallback_preserves_client_write_after_backend_half_close(self):
        listener = socket.socket()
        listener.bind(('127.0.0.1', 0))
        listener.listen(1)
        listener.settimeout(5)
        self.addCleanup(listener.close)
        target = '127.0.0.1:%d' % listener.getsockname()[1]
        backend_result = []

        def half_close_then_read():
            try:
                conn, _ = listener.accept()
                with conn:
                    conn.settimeout(3)
                    conn.sendall(b'backend-finished-writing')
                    conn.shutdown(socket.SHUT_WR)
                    received = bytearray()
                    while len(received) < len(b'preface-client-still-writing'):
                        data = conn.recv(1024)
                        if not data:
                            break
                        received.extend(data)
                    backend_result.append(bytes(received))
            except Exception as exc:
                backend_result.append(repr(exc))

        thread = threading.Thread(target=half_close_then_read, daemon=True)
        thread.start()
        self.addCleanup(self.close_and_join_backend, listener, thread)
        self.start_server(ssh_target=target)
        with self.connect_from('127.0.0.2', self.pool, timeout=5) as conn:
            # Client-first bytes allow TLS classification to finish so this
            # test isolates the backend-to-client half-close behavior.
            conn.sendall(b'preface-')
            greeting = bytearray()
            while True:
                data = conn.recv(1024)
                if not data:
                    break
                greeting.extend(data)
            self.assertEqual(bytes(greeting), b'backend-finished-writing')
            conn.sendall(b'client-still-writing')
        thread.join(timeout=4)
        self.assertFalse(thread.is_alive(), 'backend did not finish')
        self.assertEqual(backend_result, [b'preface-client-still-writing'],
                         'fallback lost client data after backend half-close')

    def test_trusted_source_rejects_untrusted_tls_certificate(self):
        self.start_server()
        with self.connect_from('127.0.0.1', self.pool) as conn:
            banner = bytearray()
            expected = b'SSH-2.0-QA-server\r\n'
            while len(banner) < len(expected):
                data = conn.recv(len(expected) - len(banner))
                if not data:
                    break
                banner.extend(data)
            self.assertEqual(bytes(banner), expected)
            conn.sendall(b'SSH-2.0-QA-client\r\n')
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            # This context has no trusted CAs. Verify the precise certificate
            # error, rather than treating an arbitrary timeout as success.
            with self.assertRaises(ssl.SSLCertVerificationError):
                context.wrap_socket(conn, server_hostname=SERVER_NAME)
        self.assertIsNone(self.server.poll(), self.diagnostics())
        with self.ssh.lock:
            self.assertEqual(self.ssh.accepted, 0)

    def test_insecure_test_control_accepts_untrusted_certificate(self):
        # Control only: in the same topology with the same empty trust store,
        # disabling verification allows traffic. Never use this in production.
        self.start_server()
        self.start_client(1, trusted_ca=False, allow_insecure=True)
        deadline = time.monotonic() + 8
        payload = b'test-only-insecure-control'
        last_error = None
        while time.monotonic() < deadline:
            try:
                with self.connect_from('127.0.0.1', self.ingress, timeout=1) as conn:
                    conn.sendall(payload)
                    received = bytearray()
                    while len(received) < len(payload):
                        data = conn.recv(len(payload) - len(received))
                        if not data:
                            break
                        received.extend(data)
                    if received == payload:
                        return
                    last_error = 'received %r' % bytes(received)
            except OSError as exc:
                last_error = repr(exc)
            time.sleep(0.1)
        self.fail('test-only insecure control did not pass traffic: %s\n%s' % (last_error, self.diagnostics()))

    def check_go_dialer_certificate_handshake(self, trusted_ca, server_name=SERVER_NAME):
        # Exercise the Go dialer directly against a controlled fake-SSH/TLS
        # peer. A server-side TLS alert distinguishes certificate rejection
        # from a stalled tunnel or a different routing failure.
        listener = socket.socket()
        listener.bind(('127.0.0.1', 0))
        listener.listen(1)
        listener.settimeout(8)
        self.addCleanup(listener.close)
        self.pool = '127.0.0.1:%d' % listener.getsockname()[1]
        results = []

        def peer():
            try:
                conn, _ = listener.accept()
                with conn:
                    conn.settimeout(6)
                    conn.sendall(b'SSH-2.0-QA-server\r\n')
                    banner = bytearray()
                    while not banner.endswith(b'\n') and len(banner) < 256:
                        part = conn.recv(1)
                        if not part:
                            raise AssertionError('client closed before fake-SSH banner')
                        banner.extend(part)
                    if banner != b'SSH-2.0-QA-client\r\n':
                        raise AssertionError('unexpected client fake-SSH banner: %r' % banner)
                    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                    context.load_cert_chain(str(self.cert), str(self.key))
                    try:
                        with context.wrap_socket(conn, server_side=True):
                            results.append(('accepted', ''))
                    except ssl.SSLError as exc:
                        results.append(('rejected', exc.reason or str(exc)))
            except Exception as exc:
                results.append(('peer-error', repr(exc)))

        thread = threading.Thread(target=peer, daemon=True)
        thread.start()
        self.addCleanup(self.close_and_join_backend, listener, thread)
        self.start_client(1, trusted_ca=trusted_ca, server_name=server_name)
        thread.join(timeout=9)
        self.assertFalse(thread.is_alive(), 'TLS peer did not complete: ' + self.diagnostics())
        self.assertEqual(len(results), 1, 'TLS peer produced no result: ' + self.diagnostics())
        if trusted_ca and server_name == SERVER_NAME:
            self.assertEqual(results[0][0], 'accepted', 'trusted Go dialer TLS failed: %r' % (results,))
        else:
            self.assertEqual(results[0][0], 'rejected', 'invalid certificate unexpectedly accepted: %r' % (results,))
            self.assertIn(results[0][1], {'TLSV1_ALERT_UNKNOWN_CA', 'SSLV3_ALERT_BAD_CERTIFICATE',
                                          'SSLV3_ALERT_CERTIFICATE_UNKNOWN'},
                          'TLS peer did not receive a certificate alert: %r' % (results,))
        self.assertIsNone(self.client.poll(), self.diagnostics())

    def test_go_dialer_rejects_untrusted_ca_with_tls_certificate_alert(self):
        self.check_go_dialer_certificate_handshake(trusted_ca=False)

    def test_go_dialer_accepts_trusted_ca_in_same_handshake_fixture(self):
        self.check_go_dialer_certificate_handshake(trusted_ca=True)

    def test_go_dialer_rejects_wrong_hostname_with_trusted_ca(self):
        self.check_go_dialer_certificate_handshake(trusted_ca=True, server_name='wrong.qa.test')

    def test_untrusted_certificate_does_not_forward_data(self):
        self.start_server()
        self.start_client(1, trusted_ca=False)
        deadline = time.monotonic() + 8
        while time.monotonic() < deadline:
            self.assertIsNone(self.client.poll(), 'client exited before TLS attempt: ' + self.diagnostics())
            self.assertIsNone(self.server.poll(), 'server exited before TLS attempt: ' + self.diagnostics())
            self.logs[0].flush()
            if 'SSH-2.0-QA-client' in pathlib.Path(self.logs[0].name).read_text(errors='replace'):
                break
            time.sleep(0.1)
        else:
            self.fail('fake-SSH handshake was never attempted: ' + self.diagnostics())
        # Allow TLS rejection, then verify no backend stream can be reached.
        time.sleep(0.5)
        with self.connect_from('127.0.0.1', self.ingress, timeout=1) as conn:
            conn.sendall(b'certificate must be verified')
            try:
                received = conn.recv(128)
            except (socket.timeout, ConnectionResetError):
                received = b''
        self.assertEqual(received, b'', 'untrusted TLS certificate unexpectedly forwarded data')
        with self.echo.lock:
            self.assertEqual(self.echo.accepted, 0, 'untrusted TLS client reached backend')

    def assert_dialer_pool_size(self, size):
        self.start_server()
        self.start_client(size)
        port = int(self.pool.rsplit(':', 1)[1])
        deadline = time.monotonic() + size * 0.5 + 15
        stable_since = None
        count = 0
        while time.monotonic() < deadline:
            if self.client.poll() is not None or self.server.poll() is not None:
                self.fail('process exited while building pool: ' + self.diagnostics())
            count = server_established_socket_count(self.server.pid, port)
            if count == size:
                if stable_since is None:
                    stable_since = time.monotonic()
                if time.monotonic() - stable_since >= 1.0:
                    break
            else:
                stable_since = None
            time.sleep(0.1)
        else:
            self.fail('expected %d live pool connections, got %d: %s' % (size, count, self.diagnostics()))

        def request(i):
            payload = ('pool-%d-client-%d-' % (size, i)).encode() + os.urandom(4096)
            with self.connect_from('127.0.0.1', self.ingress, timeout=5) as conn:
                conn.sendall(payload)
                received = bytearray()
                while len(received) < len(payload):
                    part = conn.recv(len(payload) - len(received))
                    if not part:
                        break
                    received.extend(part)
            if received != payload:
                raise AssertionError('data mismatch for pool %d request %d' % (size, i))
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as executor:
            list(executor.map(request, range(max(8, size))))
        self.assertEqual(server_established_socket_count(self.server.pid, port), size,
                         'pool size changed after forwarding: ' + self.diagnostics())

    def assert_dead_pool_recovery(self, size, trigger):
        self.start_server()
        stop_watch = threading.Event()
        over_limit = []
        peak = [0]

        def watch_server():
            while not stop_watch.wait(0.02):
                try:
                    status = pathlib.Path('/proc', str(self.server.pid), 'status').read_text()
                    rss = next(int(line.split()[1]) for line in status.splitlines() if line.startswith('VmRSS:'))
                except (FileNotFoundError, StopIteration, ProcessLookupError):
                    return
                peak[0] = max(peak[0], rss)
                if rss > 150 * 1024:
                    over_limit.append(rss)
                    self.server.kill()
                    return

        watcher = threading.Thread(target=watch_server, daemon=True)
        watcher.start()
        def stop_watcher():
            stop_watch.set()
            watcher.join(timeout=2)
        self.addCleanup(stop_watcher)
        self.start_client(size, trusted_ca=True, allow_insecure=False)
        port = int(self.pool.rsplit(':', 1)[1])

        def wait_count(wanted):
            deadline = time.monotonic() + 30
            while time.monotonic() < deadline:
                if self.server.poll() is not None:
                    self.fail('server exited or watchdog stopped it; RSS KiB=%s: %s' % (over_limit, self.diagnostics()))
                if server_established_socket_count(self.server.pid, port) == wanted:
                    return
                time.sleep(0.05)
            self.fail('pool never reached %d sockets: %s' % (wanted, self.diagnostics()))

        def roundtrip(payload):
            with self.connect_from('127.0.0.1', self.ingress, timeout=2) as conn:
                conn.sendall(payload)
                received = bytearray()
                while len(received) < len(payload):
                    data = conn.recv(len(payload) - len(received))
                    if not data:
                        break
                    received.extend(data)
                self.assertEqual(bytes(received), payload, self.diagnostics())

        wait_count(size)
        roundtrip(b'before-disconnect')
        self.client.terminate()
        self.client.wait(timeout=3)
        # This exit is intentional, so remove it from unexpected-exit cleanup.
        index = self.processes.index(self.client)
        self.processes.pop(index)
        self.logs.pop(index).close()
        wait_count(0)
        if trigger:
            with self.connect_from('127.0.0.1', self.ingress, timeout=2) as conn:
                conn.sendall(b'request-while-pool-dead')
                try:
                    response = conn.recv(1)
                except ConnectionResetError:
                    response = b''  # TCP reset also reports a prompt rejection.
                self.assertEqual(response, b'', 'dead pool request did not close promptly')
        self.start_client(size, trusted_ca=True, allow_insecure=False)
        wait_count(size)
        roundtrip(b'after-reconnect')
        self.assertFalse(over_limit, 'server exceeded RSS watchdog: %r' % over_limit)
        print('pool=%d trigger=%s peak_server_rss_kib=%d' % (size, trigger, peak[0]), flush=True)

    def test_dead_pool_recovery_1(self):
        self.assert_dead_pool_recovery(1, True)

    def test_dead_pool_recovery_2(self):
        self.assert_dead_pool_recovery(2, True)

    def test_dead_pool_recovery_32(self):
        self.assert_dead_pool_recovery(32, True)

    def test_dead_pool_control_1(self):
        self.assert_dead_pool_recovery(1, False)

    def test_dead_pool_control_2(self):
        self.assert_dead_pool_recovery(2, False)

    def test_dead_pool_control_32(self):
        self.assert_dead_pool_recovery(32, False)

    def assert_one_backend_per_ingress(self, size):
        self.start_server(retry_on_write={1: 0, 2: 1, 32: 3}[size])
        self.start_client(size, trusted_ca=True, allow_insecure=False)
        port = int(self.pool.rsplit(':', 1)[1])
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            if self.server.poll() is not None or self.client.poll() is not None:
                self.fail('tunnel exited while establishing pool: ' + self.diagnostics())
            if server_established_socket_count(self.server.pid, port) == size:
                break
            time.sleep(0.05)
        else:
            self.fail('pool did not establish: ' + self.diagnostics())

        def request(payload):
            with self.connect_from('127.0.0.1', self.ingress, timeout=3) as conn:
                conn.sendall(payload)
                received = bytearray()
                while len(received) < len(payload):
                    part = conn.recv(len(payload) - len(received))
                    if not part:
                        break
                    received.extend(part)
            self.assertEqual(bytes(received), payload, self.diagnostics())

        # TCP socket count alone does not establish that fake-SSH/TLS/smux is ready.
        deadline = time.monotonic() + 8
        while True:
            try:
                request(b'positive-control')
                break
            except (OSError, AssertionError):
                if time.monotonic() >= deadline:
                    raise
                time.sleep(0.1)
        time.sleep(0.3)  # let any readiness-probe backend accepts settle
        with self.echo.lock:
            previous = self.echo.accepted
        for i in range(4):
            request(('pool-%d-request-%d-' % (size, i)).encode() + os.urandom(128))
            time.sleep(0.3)  # catch phantom accepts associated with this request
            with self.echo.lock:
                current = self.echo.accepted
            self.assertEqual(current - previous, 1,
                             'ingress %d opened %d backend connections, expected 1: %s' %
                             (i, current - previous, self.diagnostics()))
            previous = current

    def test_one_backend_per_ingress_verified_tls_pool_1(self):
        self.assert_one_backend_per_ingress(1)

    def test_one_backend_per_ingress_verified_tls_pool_2(self):
        self.assert_one_backend_per_ingress(2)

    def test_one_backend_per_ingress_verified_tls_pool_32(self):
        self.assert_one_backend_per_ingress(32)

    def test_dialer_pool_size_1(self):
        self.assert_dialer_pool_size(1)

    def test_dialer_pool_size_2(self):
        self.assert_dialer_pool_size(2)

    def test_dialer_pool_size_32(self):
        self.assert_dialer_pool_size(32)


if __name__ == '__main__':
    unittest.main()
