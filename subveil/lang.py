"""Langues : chaque source a ses propres codes, tout est ramene au notre."""
from __future__ import annotations

import re
from typing import NamedTuple


class Lang(NamedTuple):
    name: str
    codepage: int           # encodage Windows historique, si le fichier n'est pas en UTF-8
    iso3: tuple[str, ...]   # OpenSubtitles
    subsource: tuple[str, ...]
    subdl: str
    gestdown: str           # vide = non couvert


LANGS: dict[str, Lang] = {
    "fr": Lang("Français", 1252, ("fra", "fre"), ("french",), "FR", "fr"),
    "en": Lang("Anglais", 1252, ("eng",), ("english",), "EN", "en"),
    "ja": Lang("Japonais", 932, ("jpn",), ("japanese",), "JA", ""),
    "es": Lang("Espagnol", 1252, ("spa", "spl", "spn"), ("spanish", "spanish_spain", "spanish_latin_america"), "ES", "es"),
    "pt": Lang("Portugais", 1252, ("por",), ("portuguese",), "PT", "pt"),
    "pt-br": Lang("Portugais (Brésil)", 1252, ("pob",), ("brazilian_portuguese", "portuguese_brazil"), "BR_PT", "pt-br"),
    "de": Lang("Allemand", 1252, ("deu", "ger"), ("german",), "DE", "de"),
    "it": Lang("Italien", 1252, ("ita",), ("italian",), "IT", "it"),
    "nl": Lang("Néerlandais", 1252, ("nld", "dut"), ("dutch",), "NL", "nl"),
    "ar": Lang("Arabe", 1256, ("ara",), ("arabic",), "AR", "ar"),
    "ru": Lang("Russe", 1251, ("rus",), ("russian",), "RU", "ru"),
    "pl": Lang("Polonais", 1250, ("pol",), ("polish",), "PL", "pl"),
    "tr": Lang("Turc", 1254, ("tur",), ("turkish",), "TR", "tr"),
    "ro": Lang("Roumain", 1250, ("ron", "rum"), ("romanian",), "RO", "ro"),
    "ko": Lang("Coréen", 949, ("kor",), ("korean",), "KO", ""),
    "zh": Lang("Chinois", 936, ("zho", "zht", "chi", "zhe"),
               ("chinese", "chinese_simplified", "chinese_traditional", "chinese_bg_code"), "ZH", ""),
    "id": Lang("Indonésien", 1252, ("ind",), ("indonesian",), "ID", ""),
    "vi": Lang("Vietnamien", 1258, ("vie",), ("vietnamese",), "VI", ""),
}

ISO3 = {code: k for k, v in LANGS.items() for code in v.iso3}
SUBSOURCE = {name: k for k, v in LANGS.items() for name in v.subsource}

_WORDS = {
    "fr": "fr|fra|fre|french|vf|vostfr|francais|français", "en": "en|eng|english", "ja": "ja|jp|jpn|japanese",
    "es": "es|spa|spanish|español", "pt": "pt|por|portuguese", "de": "de|ger|deu|german|deutsch",
    "it": "it|ita|italian", "ar": "ar|ara|arabic", "ru": "ru|rus|russian", "pt-br": r"pt-br|ptbr|pob|brazilian",
}
_GUESS = [(k, re.compile(rf"(?<![a-z0-9])(?:{w})(?![a-z0-9])", re.I)) for k, w in _WORDS.items()]


def guess(text: str) -> str:
    """Devine la langue d'apres un nom de fichier ; vide si rien n'est clair."""
    found = [k for k, rx in _GUESS if rx.search(text)]
    if "pt-br" in found:
        return "pt-br"
    return found[0] if len(found) == 1 else ""
