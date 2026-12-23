"""Noms : comprendre "Serie.S01E02.1080p.mkv", comparer des titres, fabriquer des noms surs."""
from __future__ import annotations

import re
import unicodedata
from difflib import SequenceMatcher

_RESERVED = {"con", "prn", "aux", "nul", *(f"com{i}" for i in range(1, 10)), *(f"lpt{i}" for i in range(1, 10))}
_SE = re.compile(r"(?<![a-z0-9])s(\d{1,2})[ ._-]*e(\d{1,4})(?!\d)|(?<![a-z0-9])(\d{1,2})x(\d{2,3})(?!\d)", re.I)
_SEASON_ONLY = re.compile(r"(?<![a-z0-9])(?:s|season[ ._-]?|saison[ ._-]?)(\d{1,2})(?![\de])", re.I)
_EP = re.compile(r"(?<![a-z0-9])(?:e|ep|episode|épisode)[ ._-]*(\d{1,4})(?!\d)|#(\d{1,4})(?!\d)|第(\d{1,4})[話话集]"
                 r"|(?:^|[\s_\]-])(\d{2,4})(?:v\d)?(?=[\s_.\[(-]|$)(?!p)", re.I)


def normalize(s: str) -> str:
    s = unicodedata.normalize("NFKD", s).encode("ascii", "ignore").decode().lower()
    return re.sub(r"[^a-z0-9]+", " ", s.replace("'", "")).strip()


def similar(a: str, b: str) -> float:
    a, b = normalize(a), normalize(b)
    return SequenceMatcher(None, a, b).ratio() if a and b else 0.0


def episode_of(name: str) -> tuple[int | None, int | None]:
    """(saison, episode) lus dans un nom ; None pour ce qui n'y figure pas."""
    m = _SE.search(name)
    if m:
        return (int(m[1]), int(m[2])) if m[1] else (int(m[3]), int(m[4]))
    season = _SEASON_ONLY.search(name)
    s = int(season[1]) if season else None
    rest = re.sub(r"\b(?:19|20)\d{2}\b|\b\d{3,4}[pi]\b|\b[xh]\.?26[45]\b|\b\d{1,2}[ -]?bit\b", " ", name, flags=re.I)
    if season:
        rest = rest.replace(season[0], " ")
    m = _EP.search(rest)
    return s, int(next(g for g in m.groups() if g)) if m else None


def parse_video(stem: str) -> tuple[str, int | None, int | None]:
    """Nom de fichier video -> (titre, saison, episode)."""
    name = re.sub(r"^\s*[\[(][^\])]*[\])]\s*", "", stem)
    season, episode = episode_of(name)
    m = _SE.search(name)
    if m:
        cut = m.start()
    else:
        cuts = [x.start() for x in (_SEASON_ONLY.search(name), re.search(r"[\s._]-[\s._]*\d{1,4}\b", name),
                                    re.search(r"\b\d{3,4}p\b", name, re.I)) if x]
        cut = min(cuts, default=len(name))
    title = re.sub(r"[._]+", " ", name[:cut])
    title = re.sub(r"[\[(].*$", "", title).strip(" -")
    return title, season, episode


def tokens(s: str) -> set[str]:
    return set(normalize(s).split())


def safe_filename(s: str, limit: int = 120) -> str:
    s = "".join(c for c in s if c.isprintable() and unicodedata.category(c)[0] != "C")
    s = re.sub(r'[<>:"/\\|?*]+', " ", s)
    s = re.sub(r"\s+", " ", s).strip(" .")[:limit].strip(" .")
    if not s or s.split(".")[0].strip().lower() in _RESERVED:
        s = "_" + s
    return s
