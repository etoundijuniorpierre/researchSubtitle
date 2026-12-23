"""Chef d'orchestre : interroge les sources en parallele, classe, telecharge, nettoie, enregistre."""
from __future__ import annotations

import math
import os
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from pathlib import Path

from . import guard
from .config import Settings, Vault
from .lang import LANGS
from .names import episode_of, safe_filename, tokens
from .net import DIRECT, PROXY, TOR, Gate, NetError, Route, RouteBlocked, socks_alive
from .sources import SOURCES, Catalog, Hit, Link, Query, Show
from .tor import TorProcess, find_exe, running_port

TRUST = {"gestdown": 25, "subsource": 20, "opensubtitles": 15, "subdl": 12, "jimaku": 20, "web": 0, "link": 0}


@dataclass(frozen=True)
class Result:
    hits: list[Hit]
    errors: dict[str, str]


@dataclass(frozen=True)
class Target:
    """Ou enregistrer. `video` : le sous-titre prend son nom et va a cote."""
    title: str
    season: int
    episode: int
    video: Path | None = None


class Service:
    def __init__(self, settings: Settings | None = None, gate: Gate | None = None):
        self.settings = settings or Settings.load()
        self.vault = Vault()
        self.gate = gate or Gate()
        self.catalog = Catalog(self.gate)
        self.sources = {c.id: c(self.gate, self.vault) for c in SOURCES}
        self.link = Link(self.gate, self.vault)
        self._tor = TorProcess()
        self._save_lock = threading.Lock()

    # ── connexion ──

    def connect(self, mode: str, progress=lambda pct: None) -> str:
        """Etablit la route demandee et la prouve. Renvoie l'IP de sortie Tor si connue."""
        self.gate.set_route(Route(mode if mode != DIRECT else TOR))  # tout est ferme pendant le changement
        if mode == DIRECT:
            self.gate.set_route(Route(DIRECT))
            return ""
        if mode == PROXY:
            s = self.settings
            if not socks_alive(s.proxy_host, s.proxy_port, 5):
                raise RouteBlocked(f"Aucun proxy SOCKS5 sur {s.proxy_host}:{s.proxy_port}.")
            user, _, password = self.vault.get("proxy").partition(":")
            self.gate.set_route(Route(PROXY, s.proxy_host, s.proxy_port, user, password))
            return ""
        port = running_port()
        if not port:
            exe = find_exe()
            if exe is None:
                raise RouteBlocked("Tor n'est pas installé sur cet ordinateur.")
            try:
                port = self._tor.start(exe, progress)
            except (OSError, RuntimeError) as e:
                raise RouteBlocked(str(e)) from e
        self.gate.set_route(Route(TOR, "127.0.0.1", port))
        for attempt in range(3):  # le tout premier circuit apres le demarrage echoue parfois
            try:
                return self.gate.verify()
            except RouteBlocked:
                raise
            except NetError as e:
                error = e
        raise RouteBlocked("Tor est lancé mais n'arrive pas à joindre Internet.") from error

    def close(self) -> None:
        self.gate.close()
        self._tor.stop()

    # ── recherche ──

    def active(self):
        return [s for s in self.sources.values() if s.ready and s.id not in self.settings.disabled]

    def search(self, q: Query, reference: str = "", on_partial=lambda r: None) -> Result:
        """`reference` : nom du fichier video, pour privilegier la meme version."""
        hits: list[Hit] = []
        errors: dict[str, str] = {}
        sources = self.active()
        if not sources:
            return Result([], {"SubVeil": "aucune source active"})
        with ThreadPoolExecutor(len(sources)) as pool:
            jobs = {pool.submit(s.search, q): s for s in sources}
            for job in as_completed(jobs):
                source = jobs[job]
                try:
                    hits += job.result()
                except NetError as e:
                    errors[source.name] = str(e)
                except Exception:  # une source qui change de format ne doit pas couler les autres
                    errors[source.name] = "réponse inattendue"
                on_partial(Result(self.rank(hits, q, reference), dict(errors)))
        return Result(self.rank(hits, q, reference), errors)

    @staticmethod
    def rank(hits: list[Hit], q: Query, reference: str = "") -> list[Hit]:
        ref = tokens(reference) - tokens(q.show.title)

        def score(h: Hit) -> float:
            s = TRUST.get(h.source, 0) + 4 * math.log10(1 + h.downloads) - 6 * h.hearing - 8 * h.pack
            if ref:
                s += 60 * len(ref & tokens(h.release)) / len(ref)
            season, episode = episode_of(h.release)
            if episode is not None and (episode != q.episode or season not in (None, q.season)):
                s -= 80
            return s

        order = {c: i for i, c in enumerate(q.langs)}
        unique = {(h.source, h.ref): h for h in hits}.values()
        return sorted(unique, key=lambda h: (order.get(h.lang, 99), -score(h)))

    # ── telechargement ──

    def open(self, hit: Hit, season: int, episode: int) -> guard.Subtitle:
        """Telecharge et fait analyser. Dans un pack, choisit le fichier du bon episode."""
        source = self.sources.get(hit.source, self.link)
        data = source.fetch(hit)
        codepage = LANGS[hit.lang].codepage if hit.lang else 1252
        subs = guard.clean(data, codepage, self.settings.strip_links)
        if len(subs) == 1:
            only = episode_of(subs[0].name)[1] if subs[0].name else None
            if hit.pack and only is not None and only != episode:
                raise guard.GuardError("Cette archive ne contient pas l'épisode demandé.")
            return subs[0]
        matching = [s for s in subs if episode_of(s.name)[1] == episode and episode_of(s.name)[0] in (None, season)]
        if not matching:
            raise guard.GuardError("Cette archive ne contient pas l'épisode demandé.")
        return max(matching, key=lambda s: s.cues)

    def save(self, sub: guard.Subtitle, lang: str, target: Target) -> Path:
        """Ecrit sans jamais ecraser ni sortir du dossier choisi."""
        if target.video:
            folder, stem = target.video.parent, target.video.stem
        else:
            folder = Path(self.settings.folder) / safe_filename(target.title)
            stem = safe_filename(f"{target.title} - S{target.season:02d}E{target.episode:02d}")
        folder.mkdir(parents=True, exist_ok=True)
        suffix = f".{lang}" if lang in LANGS else ""
        payload = sub.text.encode("utf-8-sig")
        with self._save_lock:
            for n in range(1, 1000):
                path = folder / f"{stem}{f' ({n})' if n > 1 else ''}{suffix}.{sub.ext}"
                try:
                    with open(path, "xb") as f:
                        f.write(payload)
                        f.flush()
                        os.fsync(f.fileno())
                    return path
                except FileExistsError:
                    if path.is_file() and path.stat().st_size == len(payload) and path.read_bytes() == payload:
                        return path
        raise OSError("Trop de fichiers du même nom.")

    def grab(self, q: Query, target: Target, reference: str = "") -> tuple[Path, Hit]:
        """Mode automatique : le meilleur resultat qui passe l'analyse."""
        result = self.search(q, reference)
        last = "Aucun sous-titre trouvé."
        for hit in result.hits[:5]:
            try:
                return self.save(self.open(hit, q.season, q.episode), hit.lang, target), hit
            except RouteBlocked:
                raise
            except (NetError, guard.GuardError) as e:
                last = str(e)
        if not result.hits and result.errors:
            last = " · ".join(f"{k} : {v}" for k, v in result.errors.items())
        raise NetError(last)


__all__ = ["Service", "Query", "Show", "Target", "Result", "Hit"]
