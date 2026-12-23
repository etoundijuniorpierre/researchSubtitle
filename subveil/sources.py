"""Catalogue (quelle serie ?) et sources de sous-titres (ou les trouver ?)."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from html.parser import HTMLParser
from urllib.parse import quote, unquote, urljoin, urlsplit
from urllib.robotparser import RobotFileParser

from .config import Vault
from .lang import ISO3, LANGS, SUBSOURCE, guess
from .names import episode_of, normalize, similar, tokens
from .net import Gate, NetError, RouteBlocked, check_url

FILE_LIMIT = 30 << 20
SUB_EXT = (".srt", ".ass", ".ssa", ".vtt", ".zip")


@dataclass(frozen=True)
class Show:
    title: str
    imdb: str = ""
    year: str = ""
    anilist: int = 0
    aliases: tuple[str, ...] = ()


@dataclass(frozen=True)
class Episode:
    season: int
    number: int
    title: str = ""


@dataclass(frozen=True)
class Query:
    show: Show
    season: int
    episode: int
    langs: tuple[str, ...]


@dataclass(frozen=True)
class Hit:
    source: str
    lang: str              # vide = inconnue
    release: str
    ref: str               # URL ou identifiant propre a la source
    downloads: int = 0
    hearing: bool = False
    pack: bool = False     # archive de saison : l'episode est choisi apres analyse


def _list(data, key: str) -> list[dict]:
    items = data.get(key) if isinstance(data, dict) else None
    return [i for i in items if isinstance(i, dict)] if isinstance(items, list) else []


def _int(v) -> int:
    try:
        return max(0, int(v))
    except (TypeError, ValueError):
        return 0


def _text(v, limit: int = 200) -> str:
    return " ".join(str(v or "").split())[:limit]


# ───────────────────────── Catalogue ─────────────────────────

class Catalog:
    CINEMETA = "https://v3-cinemeta.strem.io"
    ANILIST = "https://graphql.anilist.co"

    def __init__(self, gate: Gate):
        self._gate = gate

    def _cinemeta(self, text: str) -> list[Show]:
        slug = quote(re.sub(r"[/?#%]+", " ", text).strip(), safe="")
        r = self._gate.get(f"{self.CINEMETA}/catalog/series/top/search={slug}.json", "catalogue", hosts=("strem.io",))
        out = []
        for m in _list(r.json(), "metas")[:15]:
            imdb = str(m.get("imdb_id") or m.get("id") or "")
            if re.fullmatch(r"tt\d{5,12}", imdb):
                out.append(Show(_text(m.get("name")), imdb, _text(m.get("releaseInfo"), 20)))
        return out

    def _anilist(self, text: str) -> list[Show]:
        gql = ("query($q:String){Page(perPage:5){media(search:$q,type:ANIME,sort:SEARCH_MATCH)"
               "{id seasonYear title{romaji english} synonyms}}}")
        data = self._gate.post_json(self.ANILIST, "anilist", {"query": gql, "variables": {"q": text}},
                                    hosts=("anilist.co",)).json()
        page = (data.get("data") or {}).get("Page") if isinstance(data, dict) else None
        out = []
        for m in _list(page, "media"):
            t = m.get("title") or {}
            names = [_text(n) for n in (t.get("english"), t.get("romaji"), *(m.get("synonyms") or [])[:6]) if n]
            if names:
                out.append(Show(names[0], "", str(m.get("seasonYear") or ""), _int(m.get("id")), tuple(names[1:])))
        return out

    def search(self, text: str) -> list[Show]:
        """Cinemeta d'abord ; AniList traduit les titres japonais ("Shingeki no Kyojin")."""
        error: NetError | None = None
        try:
            shows = self._cinemeta(text)
        except NetError as e:
            shows, error = [], e
        try:
            animes = self._anilist(text)
        except NetError:
            animes = []
        for a in animes[:3]:
            names = (a.title, *a.aliases)
            base = [re.sub(r"\b(season|part|cour)\b.*$|\s\d(st|nd|rd|th)\b.*$", "", n, flags=re.I).strip(" :-") for n in names[:3]]
            if max((similar(text, n) for n in (*names, *base)), default=0) < 0.6 and normalize(text) not in normalize(a.title):
                continue
            match = next((i for i, s in enumerate(shows) if any(similar(s.title, n) > 0.9 for n in (*names, *base))), None)
            if match is None and base[0] and normalize(base[0]) != normalize(text):
                try:
                    extra = next((s for s in self._cinemeta(base[0]) if similar(s.title, base[0]) > 0.7), None)
                except NetError:
                    extra = None
                if extra:
                    match = next((i for i, s in enumerate(shows) if s.imdb == extra.imdb), None)
                    if match is None:
                        shows.insert(0, extra)
                        match = 0
            if match is None:
                shows.append(a)
            elif not shows[match].anilist:
                s = shows[match]
                shows[match] = Show(s.title, s.imdb, s.year or a.year, a.anilist, names)
        if not shows and error:
            raise error
        wanted = tokens(text)
        relevant = [s for s in shows if s.anilist or wanted <= tokens(" ".join((s.title, *s.aliases)))
                    or max(similar(text, n) for n in (s.title, *s.aliases)) >= 0.7]
        return relevant or shows

    def episodes(self, show: Show) -> list[Episode]:
        if not show.imdb:
            return []
        r = self._gate.get(f"{self.CINEMETA}/meta/series/{show.imdb}.json", "catalogue", hosts=("strem.io",))
        data = r.json()
        out = {}
        for v in _list(data.get("meta") if isinstance(data, dict) else None, "videos"):
            s, e = _int(v.get("season")), _int(v.get("episode") or v.get("number"))
            if 0 < s < 100 and 0 < e < 5000:
                out[(s, e)] = Episode(s, e, _text(v.get("name") or v.get("title"), 80))
        return [out[k] for k in sorted(out)]


# ───────────────────────── Sources ─────────────────────────

class Source:
    id = name = about = ""
    key_url = ""                 # non vide = cle API necessaire
    hosts: tuple[str, ...] = ()

    def __init__(self, gate: Gate, vault: Vault):
        self.gate, self.vault = gate, vault

    @property
    def ready(self) -> bool:
        return not self.key_url or bool(self.vault.get(self.id))

    def search(self, q: Query) -> list[Hit]:
        raise NotImplementedError

    def fetch(self, hit: Hit) -> bytes:
        return self._file(hit.ref)

    def _get(self, url: str, params=None, headers=None):
        r = self.gate.get(url, self.id, params=params, headers=headers, hosts=self.hosts)
        if r.status in (401, 403):
            raise NetError("clé API refusée" if self.key_url else "accès refusé (ce site bloque peut-être Tor)")
        if r.status == 429:
            raise NetError("trop de requêtes, réessaie plus tard")
        if r.status == 404:
            return {}
        if r.status >= 400:
            raise NetError(f"erreur {r.status}")
        return r.json()

    def _file(self, url: str, headers=None) -> bytes:
        r = self.gate.get(url, self.id, headers=headers, hosts=self.hosts, limit=FILE_LIMIT)
        if r.status != 200:
            raise NetError(f"{self.name} : téléchargement refusé ({r.status}).")
        return r.content


class OpenSubtitles(Source):
    id, name = "opensubtitles", "OpenSubtitles"
    about = "Séries et animés, toutes langues, sans clé"
    hosts = ("strem.io",)

    def search(self, q):
        if not q.show.imdb:
            return []
        data = self._get(f"https://opensubtitles-v3.strem.io/subtitles/series/{q.show.imdb}:{q.season}:{q.episode}.json")
        out = []
        for s in _list(data, "subtitles"):
            lang = ISO3.get(str(s.get("lang")), "")
            if lang in q.langs and isinstance(s.get("url"), str):
                name = _text(s.get("subtitleFileName") or s.get("movieReleaseName") or "Sans nom")
                hearing = bool(re.search(r"(?<![a-z])(sdh|hi|cc)(?![a-z])", name, re.I))
                out.append(Hit(self.id, lang, name, s["url"], hearing=hearing))
        return out


class Gestdown(Source):
    id, name = "gestdown", "Addic7ed (Gestdown)"
    about = "Séries, versions relues, sans clé"
    hosts = ("gestdown.info",)
    API = "https://api.gestdown.info"

    def search(self, q):
        shows = _list(self._get(f"{self.API}/shows/search/{quote(q.show.title, safe='')}"), "shows")
        best = max(shows, key=lambda s: similar(str(s.get("name")), q.show.title), default=None)
        if not best or similar(str(best.get("name")), q.show.title) < 0.85:
            return []
        out = []
        for lang in q.langs:
            code = LANGS[lang].gestdown
            if not code:
                continue
            data = self._get(f"{self.API}/subtitles/get/{quote(str(best.get('id')), safe='')}/{q.season}/{q.episode}/{code}")
            for s in _list(data, "matchingSubtitles"):
                ref = str(s.get("downloadUri") or "")
                if s.get("completed") and ref.startswith("/"):
                    quality = " ".join(str(x) for x in s.get("qualities") or [])
                    out.append(Hit(self.id, lang, _text(f"{s.get('version') or 'Sans nom'} {quality}"), self.API + ref,
                                   _int(s.get("downloadCount")), bool(s.get("hearingImpaired"))))
        return out


class SubSource(Source):
    id, name = "subsource", "SubSource"
    about = "Séries et animés, packs de saison"
    key_url = "https://subsource.net/dashboard"
    hosts = ("subsource.net",)
    API = "https://api.subsource.net/api/v1"

    def _auth(self):
        return {"X-API-Key": self.vault.get(self.id)}

    def search(self, q):
        base = {"searchType": "imdb", "imdb": q.show.imdb} if q.show.imdb else {"searchType": "text", "q": q.show.title}
        movies = _list(self._get(f"{self.API}/movies/search", {**base, "season": q.season}, self._auth()), "data")
        if not movies and q.show.imdb:
            movies = _list(self._get(f"{self.API}/movies/search",
                                     {"searchType": "text", "q": q.show.title, "season": q.season}, self._auth()), "data")
            movies = [m for m in movies if similar(str(m.get("title")), q.show.title) > 0.7]
        movie = next((m for m in movies if m.get("season") in (q.season, str(q.season))), None)
        if movie is None:
            movie = next((m for m in movies if m.get("season") in (None, "", 0)), None)
        if movie is None:
            return []
        out = []
        for lang in q.langs:
            for i, name in enumerate(LANGS[lang].subsource[:3]):
                try:
                    data = self._get(f"{self.API}/subtitles", {"movieId": _int(movie.get("movieId")), "language": name,
                                                               "limit": 100, "sort": "popular"}, self._auth())
                except RouteBlocked:
                    raise
                except NetError:
                    if i == 0:
                        raise
                    continue  # variante regionale que l'API ne connait pas
                for s in _list(data, "data"):
                    info = s.get("releaseInfo")
                    names = [_text(n) for n in info] if isinstance(info, list) else [_text(info)]
                    names = [n for n in names if n] or [_text(s.get("commentary"), 80) or "Sans nom"]
                    marks = [episode_of(n) for n in names]
                    exact = next((n for n, (se, ep) in zip(names, marks) if ep == q.episode and se in (None, q.season)), None)
                    pack = all(ep is None for _, ep in marks)
                    if exact or pack:
                        out.append(Hit(self.id, SUBSOURCE.get(str(s.get("language")).lower(), lang), exact or names[0],
                                       str(_int(s.get("subtitleId"))), _int(s.get("downloads")),
                                       bool(s.get("hearingImpaired")), pack))
        return out

    def fetch(self, hit):
        return self._file(f"{self.API}/subtitles/{hit.ref}/download", self._auth())


class SubDL(Source):
    id, name = "subdl", "SubDL"
    about = "Séries et animés"
    key_url = "https://subdl.com/panel/api"
    hosts = ("subdl.com",)

    def search(self, q):
        base = {"imdb_id": q.show.imdb} if q.show.imdb else {"film_name": q.show.title}
        data = self._get("https://api.subdl.com/api/v1/subtitles", {
            **base, "api_key": self.vault.get(self.id), "type": "tv", "season_number": q.season,
            "episode_number": q.episode, "languages": ",".join(LANGS[c].subdl for c in q.langs), "subs_per_page": 30})
        codes = {LANGS[c].subdl: c for c in q.langs}
        out = []
        for s in _list(data, "subtitles"):
            ref = str(s.get("url") or "")
            lang = codes.get(str(s.get("language") or s.get("lang") or "").upper(), "") or guess(str(s.get("lang")))
            if ref.startswith("/") and lang in q.langs:
                ep = _int(s.get("episode"))
                out.append(Hit(self.id, lang, _text(s.get("release_name") or s.get("name")), "https://dl.subdl.com" + ref,
                               hearing=bool(s.get("hi")), pack=ep != q.episode))
        return out


class Jimaku(Source):
    id, name = "jimaku", "Jimaku"
    about = "Animés, sous-titres japonais"
    key_url = "https://jimaku.cc/account"
    hosts = ("jimaku.cc",)
    API = "https://jimaku.cc/api"

    def _auth(self):
        return {"Authorization": self.vault.get(self.id)}

    def _json_list(self, url, params):
        data = self._get(url, params, self._auth())
        return [i for i in data if isinstance(i, dict)] if isinstance(data, list) else []

    def search(self, q):
        if "ja" not in q.langs:
            return []
        entries = self._json_list(f"{self.API}/entries/search", {"anime": "true", "query": q.show.title})
        if not entries and q.show.anilist:
            entries = self._json_list(f"{self.API}/entries/search", {"anilist_id": q.show.anilist})
        out = []
        for e in entries[:2]:
            for f in self._json_list(f"{self.API}/entries/{_int(e.get('id'))}/files", {"episode": q.episode}):
                name, ref = _text(f.get("name")), str(f.get("url") or "")
                season, ep = episode_of(name)
                if name.lower().endswith(SUB_EXT) and season in (None, q.season):
                    out.append(Hit(self.id, "ja", name, ref, pack=name.lower().endswith(".zip") and ep is None))
        return out


class _Links(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.found: list[tuple[str, str]] = []
        self._href, self._label = "", ""

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            self._href, self._label = dict(attrs).get("href") or "", ""

    def handle_data(self, data):
        if self._href and len(self._label) < 200:
            self._label += data

    def handle_endtag(self, tag):
        if tag == "a" and self._href:
            self.found.append((self._href, _text(self._label)))
            self._href = ""


def subtitle_links(html: str, base: str) -> list[tuple[str, str]]:
    """Liens directs vers des fichiers de sous-titres dans une page : (url, nom)."""
    p = _Links()
    p.feed(html)
    out: dict[str, str] = {}
    for href, label in p.found:
        try:
            url = urljoin(base, href.strip()).split("#")[0]
            path = unquote(urlsplit(url).path)
            if path.lower().endswith(SUB_EXT):
                check_url(url)
                out.setdefault(url, _text(path.rsplit("/", 1)[-1] or label))
        except (NetError, ValueError):
            continue
    return list(out.items())[:300]


class Web(Source):
    """Le reste du web : recherche via l'API Brave, puis visite des pages qui l'autorisent."""
    id, name = "web", "Recherche web (Brave)"
    about = "Fouille les autres sites du web"
    key_url = "https://api-dashboard.search.brave.com/app/keys"

    def _allowed(self, url: str) -> bool:
        parts = urlsplit(url)
        try:
            r = self.gate.get(f"https://{parts.hostname}/robots.txt", self.id, limit=1 << 19)
        except NetError:
            return False
        if r.status != 200:
            return r.status in (404, 410)
        rules = RobotFileParser()
        rules.parse(r.text().splitlines())
        return rules.can_fetch("SubVeil", url)

    def search(self, q):
        out = []
        for lang in q.langs[:2]:
            text = f'"{q.show.title}" S{q.season:02d}E{q.episode:02d} {LANGS[lang].subsource[0]} subtitles srt'
            r = self.gate.get("https://api.search.brave.com/res/v1/web/search", self.id, params={"q": text, "count": 8},
                              headers={"X-Subscription-Token": self.vault.get(self.id), "Accept": "application/json"},
                              hosts=("search.brave.com",))
            if r.status != 200:
                raise NetError("clé API refusée" if r.status in (401, 403, 422) else f"erreur {r.status}")
            data = r.json()
            for item in _list(data.get("web") if isinstance(data, dict) else None, "results")[:5]:
                url = str(item.get("url") or "")
                try:
                    if not self._allowed(url):
                        continue
                    page = self.gate.get(url, self.id, limit=3 << 20)
                except NetError:
                    continue
                for link, name in subtitle_links(page.text(), page.url):
                    season, ep = episode_of(name)
                    if ep == q.episode and season in (None, q.season):
                        out.append(Hit(self.id, guess(name) or lang, f"{name}  ({urlsplit(link).hostname})", link))
        return list({h.ref: h for h in out}.values())


class Link(Source):
    """Lien colle par l'utilisateur : fichier direct, ou page contenant des fichiers."""
    id, name = "link", "Lien collé"

    def inspect(self, url: str) -> list[Hit]:
        r = self.gate.get(url.strip(), self.id, limit=FILE_LIMIT)
        if r.status != 200:
            raise NetError(f"La page répond {r.status}.")
        if "html" in r.headers.get("content-type", "").lower():
            return [Hit(self.id, guess(name), name, link, pack=name.lower().endswith(".zip"))
                    for link, name in subtitle_links(r.text(), r.url)]
        name = _text(unquote(urlsplit(r.url).path).rsplit("/", 1)[-1]) or "Fichier"
        return [Hit(self.id, guess(name), name, r.url)]


SOURCES: tuple[type[Source], ...] = (OpenSubtitles, Gestdown, SubSource, SubDL, Jimaku, Web)
