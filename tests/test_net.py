"""Anonymat : rien ne sort hors du relais, et les cles ne fuient pas."""
import socket, socketserver, threading, unittest
from unittest import mock
from subveil import net
from subveil.net import DIRECT, PROXY, TOR, Gate, NetError, Response, Route, RouteBlocked

class FakeSocks(socketserver.ThreadingTCPServer):
    """Faux relais : note ce qu'on lui demande, puis refuse la connexion."""
    allow_reuse_address = daemon_threads = True
    def __init__(self):
        self.seen, self.users = [], []
        super().__init__(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.serve_forever, daemon=True).start()

class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        r = self.request
        head = r.recv(2)
        if len(head) < 2: return
        methods = r.recv(head[1])
        if 2 in methods and len(methods) == 1:
            r.sendall(b"\x05\x02")
            n = r.recv(2)[1]; self.server.users.append(r.recv(n).decode()); r.recv(r.recv(1)[0]); r.sendall(b"\x01\x00")
        else:
            r.sendall(b"\x05\x00")
        h = r.recv(4)
        if len(h) < 4: return
        self.server.seen.append((h[3], r.recv(r.recv(1)[0]).decode())); r.recv(2)
        r.sendall(b"\x05\x04\x00\x01" + b"\0" * 6)

class Anonymity(unittest.TestCase):
    def setUp(self):
        self.s = FakeSocks(); self.addCleanup(self.s.server_close); self.addCleanup(self.s.shutdown)
        self.port = self.s.server_address[1]

    def no_direct(self):
        """Toute resolution DNS ou connexion hors 127.0.0.1 fait echouer le test."""
        real = socket.create_connection
        def guard(addr, *a, **k):
            assert addr[0] == "127.0.0.1", f"FUITE vers {addr}"
            return real(addr, *a, **k)
        def dns(host, *a, **k):
            assert host == "127.0.0.1", f"FUITE DNS {host}"
            return real_dns(host, *a, **k)
        real_dns = socket.getaddrinfo
        return mock.patch.multiple(socket, create_connection=guard, getaddrinfo=dns)

    def test_dns_is_resolved_by_the_relay(self):
        g = Gate(Route(PROXY, "127.0.0.1", self.port))
        with self.no_direct(), self.assertRaises(NetError):
            g.get("https://secret-site.example.com/x", "a")
        self.assertEqual(set(self.s.seen), {(3, "secret-site.example.com")})

    def test_dead_relay_never_falls_back(self):
        for mode in (TOR, PROXY):
            with self.no_direct(), self.assertRaises(RouteBlocked):
                Gate(Route(mode, "127.0.0.1", 1)).get("https://example.com/", "a")
            with self.no_direct(), self.assertRaises(RouteBlocked):
                Gate(Route(mode)).get("https://example.com/", "a")

    def test_fake_tor_is_rejected_before_any_request(self):
        g = Gate(Route(TOR, "127.0.0.1", self.port))
        sent = []
        def fake(method, url, *a):
            sent.append(url); return Response(200, {}, b'{"IsTor":false,"IP":"1.2.3.4"}', url)
        with mock.patch.object(g, "_send", fake), self.assertRaises(RouteBlocked):
            g.get("https://example.com/", "a")
        self.assertEqual(sent, [net.TOR_CHECK])

    def test_one_circuit_per_source_and_new_identity(self):
        g = Gate(Route(TOR, "127.0.0.1", self.port)); g._verified = True
        for s in ("a", "b"):
            with self.assertRaises(NetError): g.get("https://example.com/", s)
        first = list(self.s.users)
        self.assertEqual([u.split("-")[1] for u in first], ["a", "a", "b", "b"])
        self.assertEqual(len(set(first)), 4)  # aucun circuit partage, et un neuf apres chaque echec
        g.new_identity(); self.assertFalse(g.verified); g._verified = True
        with self.assertRaises(NetError): g.get("https://example.com/", "a")
        later = self.s.users[4:]
        self.assertTrue(later and not {u.split("-")[0] for u in later} & {u.split("-")[0] for u in first})

    def test_urls(self):
        for bad in ("http://example.com/", "file:///c:/x", "https://127.0.0.1/", "https://[::1]/", "https://localhost/", "https://nas.local/",
                    "https://u:p@example.com/", "https://example.com:8080/", "https://192.168.1.1/", "https://2130706433/", "https://x.onion/", "https:///x", "ftp://a.b/"):
            with self.assertRaises(NetError, msg=bad): net.check_url(bad)
        self.assertEqual(net.check_url("https://Bücher.example.com/"), "xn--bcher-kva.example.com")

    def test_direct_mode_refuses_private_addresses(self):
        for ip in ("127.0.0.1", "10.0.0.1", "192.168.0.1", "169.254.169.254", "::1", "::ffff:10.0.0.1", "fe80::1", "0.0.0.0", "100.64.0.1", "224.0.0.1"):
            self.assertFalse(net.is_public(ip), ip)
        self.assertTrue(net.is_public("1.1.1.1"))
        with mock.patch.object(socket, "getaddrinfo", lambda *a, **k: [(2, 1, 6, "", ("192.168.1.1", 443))]), self.assertRaises(NetError):
            Gate(Route(DIRECT)).get("https://rebind.example.com/", "a")

    def run_redirects(self, chain, **k):
        g, sent = Gate(Route(DIRECT)), []
        def fake(method, url, stream, headers, body, limit, epoch):
            sent.append((url, headers)); loc = chain.get(url)
            return Response(302 if loc else 200, {"location": loc} if loc else {}, b"", url)
        with mock.patch.object(g, "_send", fake): g.get(next(iter(chain)), "a", headers={"X-API-Key": "secret"}, **k)
        return sent

    def test_api_key_is_dropped_on_cross_site_redirect(self):
        sent = self.run_redirects({"https://api.a.com/1": "https://cdn.b.com/2"})
        self.assertEqual(sent[0][1], {"X-API-Key": "secret"}); self.assertEqual(sent[1][1], {})

    def test_bad_redirects(self):
        for to in ("http://a.com/", "https://127.0.0.1/", "https://evil.com/"):
            with self.assertRaises(NetError): self.run_redirects({"https://a.com/1": to}, hosts=("a.com",))
        with self.assertRaises(NetError): self.run_redirects({"https://a.com/1": "https://a.com/1"})

    def test_request_never_continues_on_another_route(self):
        g = Gate(Route(PROXY, "127.0.0.1", self.port)); hops = []
        def fake(method, url, stream, headers, body, limit, epoch):
            hops.append(url)
            if len(hops) == 1:  # l'utilisateur passe en direct pendant que la premiere reponse arrive
                g.set_route(Route(DIRECT)); return Response(302, {"location": "https://b.com/"}, b"", url)
            return real(method, url, stream, headers, body, limit, epoch)
        real = g._send
        with self.no_direct(), mock.patch.object(g, "_send", fake), self.assertRaises(net.RouteChanged):
            g.get("https://a.com/", "a")
        self.assertEqual(len(hops), 2)

    def test_compressed_bomb_is_cut(self):
        import gzip, time
        class R:
            def iter_stream(self): yield gzip.compress(b"0" * (50 << 20))
        with self.assertRaises(NetError): net._read_capped(R(), "gzip", 1 << 20, time.monotonic() + 9)

if __name__ == "__main__":
    unittest.main()
