"""Loopback half-close checks through the verified-TLS fake-SSH deployment."""
import concurrent.futures
import os
import pathlib
import socket
import subprocess
import threading
import time
import unittest

from qa.integration import test_fssh_deployment as fssh


class HalfCloseDeploymentTests(unittest.TestCase):
    server: subprocess.Popen
    client: subprocess.Popen
    pool: str
    ingress: str
    echo: fssh.Backend
    processes: list
    logs: list

    @classmethod
    def setUpClass(cls):
        fssh.FsshDeploymentTests.setUpClass.__func__(cls)

    setUp = fssh.FsshDeploymentTests.setUp
    start_server = fssh.FsshDeploymentTests.start_server
    start_client = fssh.FsshDeploymentTests.start_client
    start_process = fssh.FsshDeploymentTests.start_process
    connect_from = fssh.FsshDeploymentTests.connect_from
    diagnostics = fssh.FsshDeploymentTests.diagnostics
    stop_processes = fssh.FsshDeploymentTests.stop_processes

    def run_halfclose(self, size, direction, reset_enabled=False, empty_request=False, large_response=False):
        listener = socket.socket()
        listener.bind(('127.0.0.1', 0))
        listener.listen(4)
        listener.settimeout(0.2)
        address = '127.0.0.1:%d' % listener.getsockname()[1]
        stop = threading.Event()
        results = []
        request = b'' if empty_request else b'request-' + bytes(range(256)) * 17
        response = b'response-' + bytes(range(255, -1, -1)) * (4096 if large_response else 33)
        prefix, suffix = b'client-preface-', b'client-data-after-backend-eof'
        greeting = b'backend-response-before-eof'

        def backend():
            deadline = time.monotonic() + 40
            while len(results) < 2 and not stop.is_set() and time.monotonic() < deadline:
                try:
                    conn, _ = listener.accept()
                except socket.timeout:
                    continue
                except OSError:
                    return
                with conn:
                    try:
                        conn.settimeout(6)
                        received = bytearray()
                        if direction == 'client':
                            while True:
                                data = conn.recv(65536)
                                if not data:
                                    break
                                received.extend(data)
                            if bytes(received) != request:
                                raise AssertionError('backend request mismatch: %d bytes' % len(received))
                            conn.sendall(response)
                            conn.shutdown(socket.SHUT_WR)
                        else:
                            while len(received) < len(prefix):
                                part = conn.recv(len(prefix) - len(received))
                                if not part:
                                    break
                                received.extend(part)
                            if bytes(received) != prefix:
                                raise AssertionError('backend preface mismatch: %r' % bytes(received))
                            conn.sendall(greeting)
                            conn.shutdown(socket.SHUT_WR)
                            while True:
                                data = conn.recv(65536)
                                if not data:
                                    break
                                received.extend(data)
                            if bytes(received) != prefix + suffix:
                                raise AssertionError('backend lost post-EOF data: %r' % bytes(received))
                        results.append(('ok', bytes(received)))
                    except Exception as exc:
                        results.append(('error', repr(exc)))

        thread = threading.Thread(target=backend, daemon=True)
        thread.start()
        def cleanup_backend():
            stop.set()
            listener.close()
            thread.join(timeout=8)
            self.assertFalse(thread.is_alive(), 'half-close backend worker failed to stop')
        self.addCleanup(cleanup_backend)

        def exchange(conn):
            with conn:
                conn.settimeout(6)
                if direction == 'client':
                    conn.sendall(request)
                    conn.shutdown(socket.SHUT_WR)
                    expected = response
                else:
                    conn.sendall(prefix)
                    expected = greeting
                received = bytearray()
                while True:
                    data = conn.recv(65536)
                    if not data:
                        break
                    received.extend(data)
                self.assertEqual(bytes(received), expected, 'half-closed response mismatch')
                if direction == 'backend':
                    conn.sendall(suffix)
                    conn.shutdown(socket.SHUT_WR)

        # Same fixture without tun: confirms backend and client expectations.
        exchange(self.connect_from('127.0.0.1', address, timeout=3))
        self.echo.address = address
        self.start_server(reset_on_exhaustion_pool_size=size if reset_enabled else None)
        self.start_client(size, trusted_ca=True, allow_insecure=False)
        port = int(self.pool.rsplit(':', 1)[1])
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            if self.server.poll() is not None or self.client.poll() is not None:
                self.fail('tunnel exited: ' + self.diagnostics())
            log = self.logs[self.processes.index(self.server)]
            log.flush()
            output = pathlib.Path(log.name).read_text(errors='replace')
            if fssh.server_established_socket_count(self.server.pid, port) == size and output.count(' - mainpool') >= size:
                break
            time.sleep(0.05)
        else:
            self.fail('verified TLS pool was not established: ' + self.diagnostics())
        time.sleep(0.15)
        exchange(self.connect_from('127.0.0.1', self.ingress, timeout=3))
        thread.join(timeout=8)
        self.assertFalse(thread.is_alive(), 'backend did not complete both direct and tunneled connections')
        self.assertEqual([r[0] for r in results], ['ok', 'ok'], 'backend results: %r' % (results,))

    def test_concurrent_client_halfcloses(self):
        listener = socket.socket()
        listener.bind(('127.0.0.1', 0))
        listener.listen(16)
        listener.settimeout(0.2)
        address = '127.0.0.1:%d' % listener.getsockname()[1]
        stop = threading.Event()
        lock = threading.Lock()
        active, workers, results = set(), [], []

        def handle(conn):
            with conn:
                try:
                    conn.settimeout(8)
                    request = bytearray()
                    while True:
                        part = conn.recv(65536)
                        if not part:
                            break
                        request.extend(part)
                    conn.sendall(b'reply:' + request)
                    conn.shutdown(socket.SHUT_WR)
                    with lock:
                        results.append(('ok', bytes(request)))
                except Exception as exc:
                    with lock:
                        results.append(('error', repr(exc)))
                finally:
                    with lock:
                        active.discard(conn)

        def accept():
            while not stop.is_set():
                try:
                    conn, _ = listener.accept()
                except socket.timeout:
                    continue
                except OSError:
                    return
                worker = threading.Thread(target=handle, args=(conn,), daemon=True)
                with lock:
                    active.add(conn)
                    workers.append(worker)
                worker.start()

        thread = threading.Thread(target=accept, daemon=True)
        thread.start()
        def cleanup():
            stop.set()
            listener.close()
            thread.join(timeout=3)
            with lock:
                connections, all_workers = list(active), list(workers)
            for conn in connections:
                try:
                    conn.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                conn.close()
            for worker in all_workers:
                worker.join(timeout=3)
            self.assertFalse(thread.is_alive(), 'backend accept thread did not stop')
            self.assertFalse(any(worker.is_alive() for worker in all_workers), 'backend worker did not stop')
        self.addCleanup(cleanup)

        def exchange(address, payload):
            with self.connect_from('127.0.0.1', address, timeout=5) as conn:
                conn.sendall(payload)
                conn.shutdown(socket.SHUT_WR)
                response = bytearray()
                while True:
                    part = conn.recv(65536)
                    if not part:
                        break
                    response.extend(part)
                if bytes(response) != b'reply:' + payload:
                    raise AssertionError('concurrent response mismatch')

        exchange(address, b'direct-control')
        self.echo.address = address
        self.start_server(reset_on_exhaustion_pool_size=2)
        self.start_client(2, trusted_ca=True, allow_insecure=False)
        port = int(self.pool.rsplit(':', 1)[1])
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            log = self.logs[self.processes.index(self.server)]
            log.flush()
            if (fssh.server_established_socket_count(self.server.pid, port) == 2 and
                    pathlib.Path(log.name).read_text(errors='replace').count(' - mainpool') >= 2):
                break
            if self.server.poll() is not None or self.client.poll() is not None:
                self.fail('tunnel exited: ' + self.diagnostics())
            time.sleep(0.05)
        else:
            self.fail('pool did not establish: ' + self.diagnostics())
        time.sleep(0.15)
        payloads = [bytes([i]) + os.urandom(8192 + i) for i in range(8)]
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as executor:
            list(executor.map(lambda payload: exchange(self.ingress, payload), payloads))
        deadline = time.monotonic() + 5
        current = []
        while time.monotonic() < deadline:
            with lock:
                current = list(results)
            if len(current) == 9:
                break
            time.sleep(0.02)
        self.assertEqual(len(current), 9, 'backend accepted unexpected number of streams: %r' % current)
        self.assertTrue(all(result[0] == 'ok' for result in current), 'backend failure: %r' % current)
        self.assertEqual({result[1] for result in current}, {b'direct-control', *payloads})

    def test_client_halfclose_large_response_pool_2(self): self.run_halfclose(2, 'client', large_response=True)
    def test_client_halfclose_empty_pool_1(self): self.run_halfclose(1, 'client', empty_request=True)
    def test_client_halfclose_pool_1(self): self.run_halfclose(1, 'client')
    def test_client_halfclose_pool_2(self): self.run_halfclose(2, 'client', reset_enabled=True)
    def test_client_halfclose_pool_32(self): self.run_halfclose(32, 'client')
    def test_backend_halfclose_pool_1(self): self.run_halfclose(1, 'backend')
    def test_backend_halfclose_pool_2(self): self.run_halfclose(2, 'backend', reset_enabled=True)
    def test_backend_halfclose_pool_32(self): self.run_halfclose(32, 'backend')


if __name__ == '__main__':
    unittest.main()
