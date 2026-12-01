"""Black-box tunnel checks. Run with: python3 -m unittest discover -s qa/integration -v

Uses actual tun processes, loopback TCP sockets and local echo backends; never
contacts external servers. The suite deliberately exercises the shipping code.
"""
import concurrent.futures
import json
import os
import pathlib
import socket
import subprocess
import tempfile
import threading
import time
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]


def unused_address():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return "127.0.0.1:%s" % sock.getsockname()[1]


class EchoBackend:
    def __init__(self):
        self.listener = socket.socket()
        self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(128)
        self.listener.settimeout(0.2)
        self.addr = "127.0.0.1:%d" % self.listener.getsockname()[1]
        self.stopped = threading.Event()
        self.lock = threading.Lock()
        self.accepted = 0
        self.connections = set()
        self.workers = []
        self.thread = threading.Thread(target=self.serve, daemon=True)
        self.thread.start()

    def serve(self):
        while not self.stopped.is_set():
            try:
                conn, _ = self.listener.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            worker = threading.Thread(target=self.echo, args=(conn,), daemon=True)
            with self.lock:
                self.accepted += 1
                self.connections.add(conn)
                self.workers.append(worker)
            worker.start()

    def echo(self, conn):
        with conn:
            try:
                conn.settimeout(5)
                while True:
                    data = conn.recv(65536)
                    if not data:
                        break
                    conn.sendall(data)
            except OSError:
                pass
            finally:
                with self.lock:
                    self.connections.discard(conn)

    def close(self):
        self.stopped.set()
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
        if accept_stuck or any(worker.is_alive() for worker in workers):
            raise AssertionError('echo backend threads did not stop')


class TunnelTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory(prefix="tun-qa-")
        cls.addClassCleanup(cls.tmp.cleanup)
        cls.bin = pathlib.Path(cls.tmp.name) / "tun"
        subprocess.run(["go", "build", "-o", str(cls.bin), "."], cwd=ROOT, check=True, timeout=180)
        cls.cert = pathlib.Path(cls.tmp.name) / "cert.pem"
        cls.key = pathlib.Path(cls.tmp.name) / "key.pem"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=localhost", "-keyout", str(cls.key), "-out", str(cls.cert)], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30)

    def setUp(self):
        self.backend = EchoBackend()
        self.addCleanup(self.backend.close)
        self.processes = []
        self.logs = []
        self.addCleanup(self.stop_processes)
        self.path = pathlib.Path(self.tmp.name)

    def close_and_join_backend(self, listener, thread):
        listener.close()
        thread.join(timeout=9)
        self.assertFalse(thread.is_alive(), 'backend worker did not stop during cleanup')

    def stop_processes(self):
        for p in self.processes:
            if p.poll() is None:
                p.terminate()
        for p in self.processes:
            try:
                p.wait(timeout=3)
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait(timeout=3)
        for f in self.logs:
            f.close()

    def launch(self, name, conf):
        config = self.path / (name + ".json")
        config.write_text(json.dumps(conf))
        log = open(self.path / (name + ".log"), "w+")
        self.logs.append(log)
        p = subprocess.Popen([str(self.bin), "-c", str(config)], stdout=log, stderr=subprocess.STDOUT)
        self.processes.append(p)
        return p

    def diagnostics(self):
        result = []
        for p, log in zip(self.processes, self.logs):
            log.flush()
            result.append("pid=%s exit=%s log=%s" % (p.pid, p.poll(), pathlib.Path(log.name).read_text(errors="replace")[-4000:]))
        return "\n".join(result)

    def setup_tunnel(self, network, tls):
        pool, ingress = unused_address(), unused_address()
        while ingress == pool:
            ingress = unused_address()
        server_sec = {"sec_mode": "tls-server", "key": str(self.key), "cert": str(self.cert)} if tls else {"sec_mode": "none"}
        client_sec = {"sec_mode": "tls-client", "allow_insecure": True, "server_name": "localhost"} if tls else {"sec_mode": "none"}
        server = {"router_map": {"tunnel": {"mode": "smux", "retry_on_write": 1}},
                  "handler_map": {"pool": {"mode": "serversmux", "sec": server_sec, "filters": [{"mode": "decoy", "default_tag": "tunnelpool"}], "routers": ["tunnelpool"]},
                                  "ingress": {"mode": "serversmux", "sec": {"sec_mode": "none"}, "filters": [{"mode": "decoy", "default_tag": "tunnel"}], "routers": ["tunnel"]}},
                  "listeners": [{"addr": pool, "network_type": network, "ws_path": "/tunnel", "handler_tag": "pool"},
                                {"addr": ingress, "network_type": "tcp", "handler_tag": "ingress"}]}
        client = {"router_map": {"backend": {"mode": "fwtcp", "back_addr": self.backend.addr}},
                  "handler_map": {"client": {"mode": "dialersmux", "sec": client_sec, "routers": ["backend"]}},
                  "dialers": [{"addr": pool, "network_type": network, "ws_path": "/tunnel", "handler_tag": "client", "dial_size": 1}]}
        if network == "fssh":
            server["listeners"][0].update({"fssh_version": "SSH-2.0-QA-server\r\n", "fssh_trusted_addr": ["127.0.0.1"]})
            client["dialers"][0]["fssh_version"] = "SSH-2.0-QA-client\r\n"
        self.launch("server", server)
        self.launch("client", client)
        self.ingress = ingress
        deadline = time.monotonic() + 12
        while time.monotonic() < deadline:
            try:
                self.roundtrip(b"readiness probe", timeout=0.5)
                return client
            except (OSError, AssertionError):
                time.sleep(0.1)
        self.fail("tunnel not ready: " + self.diagnostics())

    def roundtrip(self, payload, timeout=5):
        host, port = self.ingress.rsplit(":", 1)
        with socket.create_connection((host, int(port)), timeout=timeout) as c:
            c.settimeout(timeout)
            c.sendall(payload)
            received = bytearray()
            while len(received) < len(payload):
                data = c.recv(min(65536, len(payload) - len(received)))
                if not data:
                    break
                received.extend(data)
            if received != payload:
                raise AssertionError("payload mismatch: sent=%d received=%d" % (len(payload), len(received)))

    def test_tcp_plaintext_binary_sizes_and_concurrency(self):
        self.setup_tunnel("tcp", False)
        for size in (1, 2, 255, 4095, 4096, 4097, 65536, 1024 * 1024):
            with self.subTest(size=size):
                self.roundtrip(os.urandom(size))
        payloads = [os.urandom(8192 + i) for i in range(16)]
        with concurrent.futures.ThreadPoolExecutor(max_workers=16) as pool:
            list(pool.map(self.roundtrip, payloads))

    def test_websocket_plaintext_roundtrip(self):
        self.setup_tunnel("ws", False)
        self.roundtrip(os.urandom(131073))

    def test_tcp_tls_roundtrip(self):
        self.setup_tunnel("tcp", True)
        self.roundtrip(os.urandom(131073))

    def test_websocket_tls_roundtrip(self):
        self.setup_tunnel("ws", True)
        self.roundtrip(os.urandom(131073))

    def test_fake_ssh_plaintext_roundtrip(self):
        self.setup_tunnel("fssh", False)
        self.roundtrip(os.urandom(131073))

    def test_fake_ssh_tls_roundtrip(self):
        self.setup_tunnel("fssh", True)
        self.roundtrip(os.urandom(131073))

    def test_dialer_recovers_after_restart(self):
        client = self.setup_tunnel("tcp", False)
        process = self.processes[-1]
        process.terminate()
        process.wait(timeout=3)
        self.launch("client-restarted", client)
        deadline = time.monotonic() + 12
        while time.monotonic() < deadline:
            try:
                self.roundtrip(b"after reconnect", timeout=0.5)
                return
            except (OSError, AssertionError):
                time.sleep(0.1)
        self.fail("tunnel did not recover: " + self.diagnostics())

    def test_tcp_forwarder_preserves_response_after_client_half_close(self):
        listener = socket.socket()
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        listener.settimeout(8)
        self.addCleanup(listener.close)
        backend_addr = "127.0.0.1:%d" % listener.getsockname()[1]
        ingress = unused_address()
        errors = []

        def reply_after_eof():
            try:
                conn, _ = listener.accept()
                with conn:
                    conn.settimeout(4)
                    request = bytearray()
                    while True:
                        part = conn.recv(1024)
                        if not part:
                            break
                        request.extend(part)
                    if request != b"request":
                        raise AssertionError("backend request mismatch: %r" % request)
                    conn.sendall(b"delayed response")
            except Exception as exc:
                errors.append(repr(exc))

        thread = threading.Thread(target=reply_after_eof, daemon=True)
        thread.start()
        self.addCleanup(self.close_and_join_backend, listener, thread)
        conf = {"router_map": {"backend": {"mode": "fwtcp", "back_addr": backend_addr}},
                "handler_map": {"in": {"mode": "serversmux", "sec": {"sec_mode": "none"},
                                        "filters": [{"mode": "decoy", "default_tag": "backend"}],
                                        "routers": ["backend"]}},
                "listeners": [{"addr": ingress, "network_type": "tcp", "handler_tag": "in"}]}
        self.launch("forwarder", conf)
        host, port = ingress.rsplit(":", 1)
        deadline = time.monotonic() + 5
        while True:
            try:
                conn = socket.create_connection((host, int(port)), timeout=1)
                break
            except OSError:
                if time.monotonic() >= deadline:
                    self.fail("forwarder did not start: " + self.diagnostics())
                time.sleep(0.05)
        with conn:
            conn.settimeout(5)
            conn.sendall(b"request")
            conn.shutdown(socket.SHUT_WR)
            received = bytearray()
            while True:
                data = conn.recv(1024)
                if not data:
                    break
                received.extend(data)
        thread.join(timeout=5)
        self.assertFalse(thread.is_alive(), "backend did not finish")
        self.assertFalse(errors, "backend failed: %s" % errors)
        self.assertEqual(bytes(received), b"delayed response")

    def test_one_ingress_connection_opens_one_backend_connection(self):
        self.setup_tunnel("tcp", False)
        time.sleep(0.3)
        with self.backend.lock:
            before = self.backend.accepted
        self.roundtrip(b"one client")
        time.sleep(0.3)
        with self.backend.lock:
            delta = self.backend.accepted - before
        self.assertEqual(delta, 1, "a client must not open phantom backend connections")


if __name__ == "__main__":
    unittest.main()
