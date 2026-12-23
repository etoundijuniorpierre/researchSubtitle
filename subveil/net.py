"""Unique porte de sortie vers Internet.

Toute connexion passe par `Gate`. En mode Tor ou proxy il n'existe aucun chemin de code
vers une connexion directe : si le relais tombe, la requete echoue. Les noms de domaine
sont resolus par le relais, jamais par Windows (pas de fuite DNS).
"""
from __future__ import annotations

import ipaddress
import json
import secrets
import socket
import ssl
import struct
import threading
import time
import zlib
from dataclasses import dataclass, field
from urllib.parse import quote, urlencode, urljoin, urlsplit

import certifi
import httpcore

TOR, PROXY, DIRECT = "tor", "proxy", "direct"
TOR_CHECK = "https://check.torproject.org/api/ip"
USER_AGENT = "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:140.0) Gecko/20100101 Firefox/140.0"
BLOCKED_SUFFIXES = (".local", ".localhost", ".internal", ".lan", ".home", ".corp", ".arpa", ".onion")
SENSITIVE = {"authorization", "x-api-key", "x-subscription-token"}


class NetError(Exception):
    """Echec reseau, avec un message affichable."""


class RouteBlocked(NetError):
    """Le relais d'anonymat manque : rien n'est sorti."""


class RouteChanged(NetError):
    """L'utilisateur a change de connexion : la requete lancee avant est abandonnee."""


@dataclass(frozen=True)
class Route:
    mode: str = TOR
    host: str = "127.0.0.1"
    port: int = 0
    user: str = ""
    password: str = field(default="", repr=False)


@dataclass(frozen=True)
class Response:
    status: int
    headers: dict[str, str]
    content: bytes
    url: str

    def json(self):
        try:
            return json.loads(self.content.decode("utf-8", "replace"))
        except ValueError as e:
            raise NetError("La source a renvoyé une réponse illisible.") from e

    def text(self) -> str:
        return self.content.decode("utf-8", "replace")


def check_url(url: str) -> str:
    """Refuse tout ce qui n'est pas du HTTPS vers un vrai domaine public."""
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError as e:
        raise NetError("Adresse invalide.") from e
    if parts.scheme != "https":
        raise NetError("Adresse refusée : seul le HTTPS est accepté.")
    if parts.username or parts.password:
        raise NetError("Adresse refusée : identifiants dans l'URL.")
    if port not in (None, 443):
        raise NetError("Adresse refusée : port inhabituel.")
    host = (parts.hostname or "").rstrip(".").lower()
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        raise NetError("Adresse refusée : IP brute.")
    if "." not in host or host.endswith(BLOCKED_SUFFIXES) or host.rsplit(".", 1)[-1].isdigit():
        raise NetError("Adresse refusée : hôte local ou invalide.")
    try:
        return host.encode("idna").decode("ascii")
    except UnicodeError as e:
        raise NetError("Adresse refusée : nom de domaine invalide.") from e


def is_public(ip: str) -> bool:
    a = ipaddress.ip_address(ip)
    if isinstance(a, ipaddress.IPv6Address):
        inner = a.ipv4_mapped or a.sixtofour
        if inner is not None:
            return is_public(str(inner))
    return a.is_global and not a.is_multicast


class DirectBackend(httpcore.NetworkBackend):
    """Connexion directe, epinglee sur une IP publique verifiee (anti-SSRF, anti-rebinding)."""

    def __init__(self):
        self._tcp = httpcore.SyncBackend()

    def connect_tcp(self, host, port, timeout=None, local_address=None, socket_options=None):
        try:
            infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except OSError as e:
            raise httpcore.ConnectError(f"DNS : {host} introuvable") from e
        ips = list(dict.fromkeys(i[4][0] for i in infos))
        if not ips or not all(is_public(ip) for ip in ips):
            raise httpcore.ConnectError("Adresse interne refusée")
        error: Exception = httpcore.ConnectError("Connexion impossible")
        for ip in sorted(ips, key=lambda i: ":" in i)[:3]:
            try:
                return self._tcp.connect_tcp(ip, port, timeout, None, socket_options)
            except httpcore.ConnectError as e:
                error = e
        raise error


class SocksBackend(httpcore.NetworkBackend):
    """SOCKS5 ecrit a la main : le nom de domaine part tel quel vers le relais."""

    ERRORS = {1: "échec général", 2: "refusé par le relais", 3: "réseau injoignable", 4: "hôte injoignable",
              5: "connexion refusée", 6: "délai dépassé", 7: "commande refusée", 8: "adresse refusée"}

    def __init__(self, route: Route, credentials: tuple[str, str] | None):
        self._route, self._cred = route, credentials
        self._tcp = httpcore.SyncBackend()

    def connect_tcp(self, host, port, timeout=None, local_address=None, socket_options=None):
        try:
            s = self._tcp.connect_tcp(self._route.host, self._route.port, timeout, None, socket_options)
        except (httpcore.ConnectError, httpcore.ConnectTimeout) as e:
            raise RouteBlocked("Le relais d'anonymat ne répond pas. Rien n'a été envoyé.") from e
        try:
            self._handshake(s, host, port, timeout)
        except BaseException:
            s.close()
            raise
        return s

    def _handshake(self, s, host, port, timeout):
        def read(n: int) -> bytes:
            data = b""
            while len(data) < n:
                part = s.read(n - len(data), timeout)
                if not part:
                    raise httpcore.ConnectError("Le relais a coupé la connexion")
                data += part
            return data

        method = 2 if self._cred else 0
        s.write(bytes((5, 1, method)), timeout)
        version, chosen = read(2)
        if version != 5 or chosen != method:
            raise httpcore.ConnectError("Le relais refuse l'authentification")
        if self._cred:
            user, pwd = (c.encode()[:255] for c in self._cred)
            s.write(bytes((1, len(user))) + user + bytes((len(pwd),)) + pwd, timeout)
            if read(2)[1] != 0:
                raise httpcore.ConnectError("Identifiants du relais refusés")
        name = host.encode("ascii")
        s.write(b"\x05\x01\x00\x03" + bytes((len(name),)) + name + struct.pack(">H", port), timeout)
        _, code, _, kind = read(4)
        if code != 0:
            raise httpcore.ConnectError("Relais : " + self.ERRORS.get(code, f"erreur {code}"))
        read({1: 4, 4: 16}.get(kind) or read(1)[0])
        read(2)


def socks_alive(host: str, port: int, timeout: float = 1.5) -> bool:
    """Un serveur SOCKS5 ecoute-t-il vraiment ici ?"""
    try:
        with socket.create_connection((host, port), timeout) as s:
            s.settimeout(timeout)
            s.sendall(b"\x05\x02\x00\x02")
            return s.recv(2)[:1] == b"\x05"
    except OSError:
        return False


class Gate:
    TOTAL = 60.0

    def __init__(self, route: Route | None = None):
        self._lock = threading.RLock()
        self._verify_lock = threading.Lock()
        self._pools: dict[str, httpcore.ConnectionPool] = {}
        self._tls = ssl.create_default_context(cafile=certifi.where())
        self._tls.minimum_version = ssl.TLSVersion.TLSv1_2
        self._route = route or Route()
        self._identity = secrets.token_hex(8)
        self._verified = False
        self._turn: dict[str, int] = {}
        self._epoch = 0

    # ── route ──

    @property
    def route(self) -> Route:
        return self._route

    @property
    def verified(self) -> bool:
        return self._verified

    def set_route(self, route: Route) -> None:
        if route.mode not in (TOR, PROXY, DIRECT):
            raise ValueError(route.mode)
        with self._lock:
            self._route = route
            self._reset()

    def new_identity(self) -> None:
        """Nouveaux identifiants SOCKS : Tor construit de nouveaux circuits."""
        with self._lock:
            self._reset()

    def _reset(self) -> None:
        self._identity = secrets.token_hex(8)
        self._verified = False
        self._epoch += 1
        old, self._pools = self._pools, {}
        for pool in old.values():
            try:
                pool.close()
            except Exception:  # une requete en cours sur l'ancienne route : elle echouera seule
                pass

    def _pool(self, stream: str, epoch: int) -> httpcore.ConnectionPool:
        with self._lock:
            if epoch != self._epoch:
                raise RouteChanged("La connexion a changé : requête annulée.")
            if stream not in self._pools:
                r = self._route
                if r.mode == DIRECT:
                    backend = DirectBackend()
                elif not r.port:
                    raise RouteBlocked("Aucun relais d'anonymat actif. Rien n'a été envoyé.")
                elif r.mode == TOR:
                    # Un identifiant par source = un circuit Tor par source : elles ne peuvent
                    # pas recouper tes recherches par l'adresse IP.
                    backend = SocksBackend(r, (f"{self._identity}-{stream}-{self._turn.get(stream, 0)}", "x"))
                else:
                    backend = SocksBackend(r, (r.user, r.password) if r.user else None)
                self._pools[stream] = httpcore.ConnectionPool(
                    ssl_context=self._tls, max_connections=4, keepalive_expiry=30, retries=0,
                    network_backend=backend)
            return self._pools[stream]

    def _fresh_circuit(self, stream: str) -> None:
        """Apres un echec reseau, le prochain essai de cette source prend un autre circuit Tor."""
        with self._lock:
            if self._route.mode == TOR:
                self._turn[stream] = self._turn.get(stream, 0) + 1
                self._pools.pop(stream, None)

    def verify(self) -> str:
        """Prouve que la sortie est bien Tor avant la premiere vraie requete."""
        with self._verify_lock:
            if self._route.mode != TOR or self._verified:
                return ""
            epoch = self._epoch
            data = self._send("GET", TOR_CHECK, "check", {}, None, 1 << 16, epoch).json()
            if not isinstance(data, dict) or data.get("IsTor") is not True:
                raise RouteBlocked("Ce relais n'est pas Tor. Tout est bloqué par sécurité.")
            with self._lock:
                if epoch == self._epoch:
                    self._verified = True
            return str(data.get("IP", ""))

    # ── requetes ──

    def get(self, url: str, stream: str, *, params=None, headers=None, hosts=(), limit=4 << 20) -> Response:
        return self._request("GET", url, stream, params, headers, None, hosts, limit)

    def post_json(self, url: str, stream: str, payload, *, hosts=(), limit=4 << 20) -> Response:
        body = json.dumps(payload).encode()
        return self._request("POST", url, stream, None, {"Content-Type": "application/json"}, body, hosts, limit)

    def _request(self, method, url, stream, params, headers, body, hosts, limit) -> Response:
        epoch = self._epoch
        self.verify()
        if params:
            url += ("&" if "?" in url else "?") + urlencode(params, quote_via=quote)
        headers = dict(headers or {})
        origin = check_url(url)
        for _ in range(6):
            host = check_url(url)
            if hosts and not any(host == h or host.endswith("." + h) for h in hosts):
                raise NetError(f"Redirection refusée vers {host}.")
            if host != origin:  # une cle API ne suit jamais une redirection vers un autre site
                headers = {k: v for k, v in headers.items() if k.lower() not in SENSITIVE}
            r = self._send(method, url, stream, headers, body, limit, epoch)
            if r.status in (301, 302, 303, 307, 308) and r.headers.get("location"):
                url = urljoin(url, r.headers["location"])
                if r.status in (301, 302, 303):
                    method, body = "GET", None
                continue
            return r
        raise NetError("Trop de redirections.")

    def _send(self, method, url, stream, headers, body, limit, epoch) -> Response:
        check_url(url)
        base = {"User-Agent": USER_AGENT, "Accept": "*/*", "Accept-Language": "en-US,en;q=0.5",
                "Accept-Encoding": "gzip, deflate"}
        base.update(headers)
        base["Host"] = urlsplit(url).hostname.encode("idna").decode()
        parts = urlsplit(url)
        target = quote(parts.path or "/", safe="/%:@!$&'()*+,;=~-._")
        if parts.query:
            target += "?" + quote(parts.query, safe="/%:@!$&'()*+,;=~-._?")
        clean = httpcore.URL(scheme=b"https", host=base["Host"].encode(), port=None, target=target.encode())
        attempts = 2 if method == "GET" else 1
        for attempt in range(attempts):
            try:
                return self._once(method, clean, url, stream, base, body, limit, epoch)
            except RouteBlocked as e:
                if epoch != self._epoch:
                    raise RouteChanged("La connexion a changé : requête annulée.") from e
                raise
            except NetError:
                raise
            except httpcore.TimeoutException as e:
                error, cause = NetError("Délai dépassé."), e
            except (httpcore.NetworkError, httpcore.ProtocolError, httpcore.ProxyError, OSError) as e:
                error, cause = NetError(self._explain(e)), e
            self._fresh_circuit(stream)
            if attempt + 1 == attempts:
                raise error from cause
        raise AssertionError

    @staticmethod
    def _explain(e: Exception) -> str:
        text = str(e)
        if "CERTIFICATE" in text.upper():
            return "Certificat TLS invalide : connexion coupée."
        return text if text.startswith(("Relais", "Le relais", "Adresse", "DNS", "Identifiants")) else "Connexion impossible."

    def _once(self, method, clean, url, stream, headers, body, limit, epoch) -> Response:
        deadline = time.monotonic() + self.TOTAL
        timeouts = {"connect": 25.0, "read": 25.0, "write": 15.0, "pool": 30.0}
        with self._pool(stream, epoch).stream(method, clean, headers=list(headers.items()), content=body,
                                       extensions={"timeout": timeouts}) as r:
            got = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in r.headers}
            data = _read_capped(r, got.get("content-encoding", "").strip().lower(), limit, deadline)
            return Response(r.status, got, data, url)

    def close(self) -> None:
        with self._lock:
            self._reset()


def _read_capped(r, encoding: str, limit: int, deadline: float) -> bytes:
    """Lit la reponse sans jamais depasser `limit`, meme si elle est compressee pour exploser."""
    if encoding in ("", "identity"):
        unzip = None
    elif encoding in ("gzip", "x-gzip", "deflate"):
        unzip = zlib.decompressobj(47)
    else:
        raise NetError("Encodage de réponse inattendu.")
    out = bytearray()
    for chunk in r.iter_stream():
        if time.monotonic() > deadline:
            raise NetError("Délai dépassé.")
        if unzip is not None:
            try:
                chunk = unzip.decompress(chunk, limit - len(out) + 1)
            except zlib.error as e:
                raise NetError("Réponse compressée corrompue.") from e
        out += chunk
        if len(out) > limit:
            raise NetError("Réponse trop volumineuse : téléchargement coupé.")
    return bytes(out)
