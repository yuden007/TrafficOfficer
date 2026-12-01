import http.client
import socket
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from proxy import ProxyHandler, TrafficStore, make_dashboard_handler


class EchoHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        body = b"get"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, _format, *args):
        pass


class ProxyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.upstream = ThreadingHTTPServer(("127.0.0.1", 0), EchoHandler)
        threading.Thread(target=cls.upstream.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.upstream.shutdown()
        cls.upstream.server_close()

    def setUp(self):
        self.store = TrafficStore()
        handler = type("TestProxyHandler", (ProxyHandler,), {"store": self.store})
        self.proxy = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        threading.Thread(target=self.proxy.serve_forever, daemon=True).start()

    def tearDown(self):
        self.proxy.shutdown()
        self.proxy.server_close()

    def test_forwards_http_and_redacts_sensitive_headers(self):
        proxy_port = self.proxy.server_address[1]
        upstream_port = self.upstream.server_address[1]
        connection = http.client.HTTPConnection("127.0.0.1", proxy_port)
        connection.request(
            "POST",
            f"http://127.0.0.1:{upstream_port}/inspect?q=1",
            body="hello",
            headers={"Authorization": "secret", "Content-Type": "text/plain"},
        )
        response = connection.getresponse()
        self.assertEqual(response.status, 200)
        self.assertEqual(response.read(), b"hello")
        connection.close()

        record = self.store.list()[0]
        self.assertEqual(record["method"], "POST")
        self.assertEqual(record["status"], 200)
        self.assertIn("/inspect?q=1", record["url"])
        self.assertEqual(record["request_body"], "hello")
        self.assertEqual(record["response_body"], "hello")
        self.assertIn(("Authorization", "[redacted]"), record["request_headers"])

    def test_records_get_method(self):
        connection = http.client.HTTPConnection(
            "127.0.0.1", self.proxy.server_address[1]
        )
        connection.request(
            "GET",
            f"http://127.0.0.1:{self.upstream.server_address[1]}/search?q=test",
        )
        response = connection.getresponse()
        self.assertEqual(response.status, 200)
        self.assertEqual(response.read(), b"get")
        connection.close()

        record = self.store.list()[0]
        self.assertEqual(record["method"], "GET")
        self.assertIn("/search?q=test", record["url"])

    def test_dashboard_returns_captured_records(self):
        self.store.add(
            {
                "method": "GET",
                "url": "http://example.test/",
                "status": 200,
                "request_headers": [],
                "response_headers": [],
                "request_body": "",
                "response_body": "ok",
                "request_bytes": 0,
                "response_bytes": 2,
                "note": "",
            }
        )
        dashboard = ThreadingHTTPServer(
            ("127.0.0.1", 0), make_dashboard_handler(self.store)
        )
        threading.Thread(target=dashboard.serve_forever, daemon=True).start()
        try:
            connection = http.client.HTTPConnection(
                "127.0.0.1", dashboard.server_address[1]
            )
            connection.request("GET", "/api/traffic")
            response = connection.getresponse()
            self.assertEqual(response.status, 200)
            self.assertIn(b"example.test", response.read())
            connection.close()
        finally:
            dashboard.shutdown()
            dashboard.server_close()

    def test_https_connect_is_tunneled_without_decryption(self):
        destination = socket.socket()
        destination.settimeout(2)
        destination.bind(("127.0.0.1", 0))
        destination.listen(1)

        def echo_once():
            peer, _ = destination.accept()
            with peer:
                peer.settimeout(2)
                peer.sendall(peer.recv(16))

        worker = threading.Thread(target=echo_once)
        worker.start()
        connection = http.client.HTTPConnection(
            "127.0.0.1", self.proxy.server_address[1], timeout=2
        )
        connection.set_tunnel("127.0.0.1", destination.getsockname()[1])
        try:
            connection.connect()
            connection.sock.sendall(b"test")
            self.assertEqual(connection.sock.recv(16), b"test")
        finally:
            connection.close()
            destination.close()
            worker.join(timeout=3)

        record = self.store.list()[0]
        self.assertEqual(record["method"], "CONNECT")
        self.assertEqual(record["note"], "HTTPS tunnel metadata only")


if __name__ == "__main__":
    unittest.main()
