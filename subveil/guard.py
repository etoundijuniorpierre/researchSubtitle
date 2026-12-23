"""Pont vers subguard.exe. Python ne fait que transporter les octets, il ne les interprete pas."""
from __future__ import annotations

import hashlib
import os
import struct
import subprocess
from dataclasses import dataclass
from pathlib import Path

from ._guard_hash import SHA256

EXE = Path(__file__).resolve().parent / "bin" / "subguard.exe"

MESSAGES = {
    "EMPTY": "Fichier vide.",
    "HTML": "La source a renvoyé une page web au lieu d'un sous-titre.",
    "RAR": "Archive RAR refusée : format non pris en charge.",
    "7Z": "Archive 7z refusée : format non pris en charge.",
    "EXECUTABLE": "Bloqué : ce fichier est un programme, pas un sous-titre.",
    "BINARY": "Bloqué : contenu binaire inattendu.",
    "ENCRYPTED": "Archive protégée par mot de passe.",
    "BOMB": "Bloqué : archive piégée ou démesurée.",
    "TOOBIG": "Fichier trop volumineux.",
    "TRUNCATED": "Fichier incomplet.",
    "CORRUPT": "Archive corrompue.",
    "NOTSUB": "Aucun sous-titre lisible dans ce fichier.",
    "ENCODING": "Encodage de texte illisible.",
    "SANDBOX": "Le bac à sable n'a pas pu démarrer : analyse refusée.",
}


class GuardError(Exception):
    pass


@dataclass(frozen=True)
class Subtitle:
    name: str       # nom d'origine dans l'archive, nettoye (vide si fichier seul)
    ext: str        # "srt" ou "ass"
    cues: int
    removed: int
    text: str


def _run(args: list[str], data: bytes) -> bytes:
    try:
        digest = hashlib.sha256(EXE.read_bytes()).hexdigest()
    except OSError as e:
        raise GuardError("Noyau de sécurité absent : lance build.ps1.") from e
    if digest != SHA256:
        raise GuardError("Noyau de sécurité modifié : analyse refusée. Relance build.ps1 si c'est voulu.")
    root = os.environ.get("SystemRoot", r"C:\Windows")
    try:
        # Le temps de calcul est deja limite a 15 s par le noyau ; la marge couvre l'antivirus,
        # qui peut retenir le tout premier lancement une trentaine de secondes.
        p = subprocess.run([str(EXE), *args], input=data, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                           timeout=90, cwd=root, env={"SystemRoot": root}, creationflags=subprocess.CREATE_NO_WINDOW)
    except subprocess.TimeoutExpired as e:
        raise GuardError("Analyse trop longue : fichier rejeté.") from e
    except OSError as e:
        raise GuardError("Le noyau de sécurité n'a pas pu démarrer.") from e
    return p.stdout


def clean(data: bytes, codepage: int = 1252, strip_links: bool = True) -> list[Subtitle]:
    """Octets non fiables -> sous-titres propres. Leve GuardError si quoi que ce soit cloche."""
    out = _run(["--cp", str(codepage), *(["--strip-links"] if strip_links else [])], data)
    try:
        if out[:4] != b"SGR1":
            raise ValueError
        status, count = struct.unpack_from("<II", out, 4)
        at = 12
        if status:
            size, = struct.unpack_from("<I", out, at)
            code = out[at + 4:at + 4 + min(size, 32)].decode("ascii")
            raise GuardError(MESSAGES.get(code, "Fichier rejeté par l'analyse."))
        subs = []
        for _ in range(min(count, 600)):
            n, d, fmt, cues, removed = struct.unpack_from("<5I", out, at)
            at += 20
            if at + n + d > len(out):
                raise ValueError
            name = out[at:at + n].decode("utf-8")
            text = out[at + n:at + n + d].decode("utf-8")
            at += n + d
            subs.append(Subtitle(name, {1: "srt", 2: "ass"}[fmt], cues, removed, text))
        if not subs:
            raise ValueError
        return subs
    except (ValueError, struct.error, KeyError) as e:
        raise GuardError("Fichier rejeté : l'analyse a échoué.") from e


def warm_up() -> None:
    """Premier lancement a vide, pour que l'antivirus ait fini avant le premier clic."""
    clean(b"1\n00:00:01,000 --> 00:00:02,000\n.\n")


def probe(victim: Path) -> dict[str, str]:
    """Verifie que le bac a sable bloque reellement (voir --probe dans guard.cpp)."""
    return dict(p.split("=") for p in _run(["--probe", str(victim)], b"").decode("ascii").split(";"))
