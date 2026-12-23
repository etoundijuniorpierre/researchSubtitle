"""Reglages (en clair, sans secret) et coffre des cles API (chiffre par Windows)."""
from __future__ import annotations

import ctypes
import json
import os
from ctypes import wintypes
from dataclasses import asdict, dataclass, field, fields
from pathlib import Path

from .lang import LANGS


def home() -> Path:
    base = os.environ.get("SUBVEIL_HOME") or Path(os.environ.get("LOCALAPPDATA", Path.home())) / "SubVeil"
    p = Path(base)
    p.mkdir(parents=True, exist_ok=True)
    return p


def write_atomic(path: Path, data: bytes) -> None:
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_bytes(data)
    os.replace(tmp, path)


@dataclass
class Settings:
    mode: str = "tor"
    proxy_host: str = "127.0.0.1"
    proxy_port: int = 1080
    langs: list[str] = field(default_factory=lambda: ["fr", "en"])
    folder: str = str(Path.home() / "Downloads" / "Sous-titres")
    strip_links: bool = True
    disabled: list[str] = field(default_factory=list)

    @classmethod
    def load(cls) -> "Settings":
        s = cls()
        try:
            raw = json.loads((home() / "settings.json").read_text("utf-8"))
        except (OSError, ValueError):
            return s
        if isinstance(raw, dict):
            for f in fields(cls):
                if type(raw.get(f.name)) is type(getattr(s, f.name)):
                    setattr(s, f.name, raw[f.name])
        s.langs = [c for c in s.langs if c in LANGS] or ["fr", "en"]
        s.disabled = [d for d in s.disabled if isinstance(d, str)]
        # Le mode direct expose l'adresse IP : il se choisit a chaque session, il ne se memorise pas.
        if s.mode not in ("tor", "proxy") or not 0 < s.proxy_port < 65536:
            s.mode = "tor"
        return s

    def save(self) -> None:
        data = asdict(self)
        if data["mode"] == "direct":
            data["mode"] = "tor"
        write_atomic(home() / "settings.json", json.dumps(data, ensure_ascii=False, indent=2).encode())


class _Blob(ctypes.Structure):
    _fields_ = [("size", wintypes.DWORD), ("data", ctypes.POINTER(ctypes.c_char))]


def _dpapi(name: str, data: bytes) -> bytes:
    crypt32, kernel32 = ctypes.WinDLL("crypt32", use_last_error=True), ctypes.WinDLL("kernel32")
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]

    def blob(b: bytes) -> _Blob:
        return _Blob(len(b), ctypes.cast(ctypes.create_string_buffer(b, len(b)), ctypes.POINTER(ctypes.c_char)))

    src, salt, out = blob(data), blob(b"SubVeil/vault/v1"), _Blob()
    fn = getattr(crypt32, name)
    fn.restype = wintypes.BOOL
    # 0x1 = CRYPTPROTECT_UI_FORBIDDEN
    if not fn(ctypes.byref(src), None, ctypes.byref(salt), None, None, 0x1, ctypes.byref(out)):
        raise OSError(ctypes.get_last_error(), "DPAPI")
    try:
        return ctypes.string_at(out.data, out.size)
    finally:
        kernel32.LocalFree(out.data)


class Vault:
    """Cles API chiffrees par DPAPI : illisibles depuis un autre compte ou un autre PC."""

    def __init__(self):
        self._path = home() / "vault.bin"
        self._keys: dict[str, str] = {}
        try:
            raw = json.loads(_dpapi("CryptUnprotectData", self._path.read_bytes()))
            self._keys = {str(k): str(v) for k, v in raw.items()}
        except (OSError, ValueError, AttributeError):
            pass

    def get(self, name: str) -> str:
        return self._keys.get(name, "")

    def set(self, name: str, value: str) -> None:
        value = value.strip()
        if any(ord(c) < 33 or ord(c) > 126 for c in value):
            raise ValueError("Clé invalide : elle contient des espaces ou des caractères spéciaux.")
        if value:
            self._keys[name] = value
        else:
            self._keys.pop(name, None)
        write_atomic(self._path, _dpapi("CryptProtectData", json.dumps(self._keys).encode()))
