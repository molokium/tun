"""Regression checks for the QA harness itself, not the tunnel product."""
import os
import pathlib
import socket
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

try:
    from . import test_fssh_deployment as fssh_tests
    from . import test_tunnel as tunnel_tests
except ImportError:
    # unittest discovery loads modules as top-level modules. Import modules,
    # not TestCase classes, so discovery does not run their suites twice.
    import test_fssh_deployment as fssh_tests
    import test_tunnel as tunnel_tests


class QAHarnessTests(unittest.TestCase):
    def test_listener_readiness_requires_a_socket_owned_by_target_process(self):
        if not pathlib.Path('/proc/self/net/tcp').is_file():
            self.skipTest('Linux /proc TCP table unavailable')
        with socket.socket() as listener:
            listener.bind(('127.0.0.1', 0))
            listener.listen(1)
            port = listener.getsockname()[1]
            self.assertEqual(fssh_tests.server_socket_count(os.getpid(), port, '0A'), 1)
            # A different process's descriptor table must not claim our socket.
            child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(10)'])
            try:
                self.assertEqual(fssh_tests.server_socket_count(child.pid, port, '0A'), 0)
            finally:
                child.terminate()
                child.wait(timeout=3)

    def test_backend_cleanup_closes_active_connections_and_workers(self):
        for backend_class in (fssh_tests.Backend, tunnel_tests.EchoBackend):
            with self.subTest(backend=backend_class.__name__):
                backend = backend_class()
                self.addCleanup(backend.close)
                address = backend.address if isinstance(backend, fssh_tests.Backend) else backend.addr
                host, port = address.rsplit(':', 1)
                with socket.create_connection((host, int(port)), timeout=2) as conn:
                    conn.settimeout(2)
                    conn.sendall(b'qa-harness')
                    received = bytearray()
                    while len(received) < len(b'qa-harness'):
                        part = conn.recv(len(b'qa-harness') - len(received))
                        if not part:
                            break
                        received.extend(part)
                    self.assertEqual(bytes(received), b'qa-harness')
                    backend.close()
                    self.assertFalse(backend.thread.is_alive())
                    self.assertFalse(any(worker.is_alive() for worker in backend.workers))
                    self.assertEqual(conn.recv(1), b'')

    def test_captured_go_race_warning_fails_cleanup(self):
        with tempfile.TemporaryDirectory(prefix='tun-qa-harness-') as tmp:
            log = open(pathlib.Path(tmp) / 'race.log', 'w+')
            log.write('WARNING: DATA RACE\nsimulated race report\n')
            log.flush()
            case = fssh_tests.FsshDeploymentTests(methodName='test_dialer_pool_size_1')
            case.processes = []
            case.logs = [log]
            with self.assertRaisesRegex(AssertionError, 'Go race detector reported'):
                case.stop_processes()
            self.assertTrue(log.closed)

    def test_log_is_closed_if_child_process_cannot_start(self):
        with tempfile.TemporaryDirectory(prefix='tun-qa-harness-') as tmp:
            case = fssh_tests.FsshDeploymentTests(methodName='test_dialer_pool_size_1')
            case.path = pathlib.Path(tmp)
            case.binary = case.path / 'nonexistent'
            case.processes = []
            case.logs = []
            with mock.patch.object(fssh_tests.subprocess, 'Popen', side_effect=OSError('injected')):
                with self.assertRaisesRegex(OSError, 'injected'):
                    case.start_process('test', {})
            self.assertEqual(len(case.logs), 1)
            log = case.logs[0]
            case.stop_processes()
            self.assertTrue(log.closed)

    def test_unexpected_child_exit_fails_cleanup(self):
        child = subprocess.Popen([sys.executable, '-c', 'raise SystemExit(7)'])
        child.wait(timeout=3)
        case = fssh_tests.FsshDeploymentTests(methodName='test_dialer_pool_size_1')
        case.processes = [child]
        case.logs = []
        with self.assertRaisesRegex(AssertionError, 'exited unexpectedly'):
            case.stop_processes()

    def test_clean_log_does_not_fail_cleanup(self):
        with tempfile.TemporaryDirectory(prefix='tun-qa-harness-') as tmp:
            log = open(pathlib.Path(tmp) / 'clean.log', 'w+')
            log.write('normal server output\n')
            log.flush()
            case = fssh_tests.FsshDeploymentTests(methodName='test_dialer_pool_size_1')
            case.processes = []
            case.logs = [log]
            case.stop_processes()
            self.assertTrue(log.closed)


if __name__ == '__main__':
    unittest.main()
