"""Noms, coffre, reglages, classement, enregistrement."""
import json, os, tempfile, unittest
from pathlib import Path
from subveil import config, guard
from subveil.config import Settings, Vault
from subveil.names import episode_of, parse_video, safe_filename
from subveil.net import NetError, RouteBlocked
from subveil.service import Result, Service, Target
from subveil.sources import Hit, Query, Show, subtitle_links

class App(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory(); self.addCleanup(d.cleanup); self.d = Path(d.name)
        old = os.environ.get("SUBVEIL_HOME"); os.environ["SUBVEIL_HOME"] = str(self.d / "home")
        self.addCleanup(lambda: os.environ.__setitem__("SUBVEIL_HOME", old) if old else os.environ.pop("SUBVEIL_HOME"))

    def test_episode_parsing(self):
        for name, want in {"Breaking.Bad.S01E02.720p": (1, 2), "Show 3x07 fr": (3, 7), "[Sub] Frieren - 05 [1080p].ass": (None, 5),
                           "Frieren.S01.1080p.BluRay.x264": (1, None), "One Piece 1071 (1080p)": (None, 1071), "葬送のフリーレン 第12話.srt": (None, 12),
                           "Show.2019.WEB-DL.1080p": (None, None), "BluRay 1080p": (None, None),
                           "Show Season 2 Complete": (2, None), "Show.S02E10-E11": (2, 10), "Show - 03v2 [720p]": (None, 3), "x265 10bit WEB": (None, None)}.items():
            self.assertEqual(episode_of(name), want, name)

    def test_video_parsing(self):
        for name, want in {"Breaking.Bad.S01E02.720p.BluRay": ("Breaking Bad", 1, 2), "[SubsPlease] Sousou no Frieren - 05 (1080p) [ABC123]": ("Sousou no Frieren", None, 5),
                           "Dark 2x03": ("Dark", 2, 3)}.items(): self.assertEqual(parse_video(name), want)

    def test_filenames(self):
        self.assertEqual(safe_filename("Dark: Saison 1?"), "Dark Saison 1")
        for bad in ("../../etc", "C:\\Windows\\x", "a\u202egnp.exe", "nul", "CON.txt", "...", ""):
            s = safe_filename(bad)
            self.assertTrue(s and not set(s) & set('\\/:*?"<>|\u202e'), bad); self.assertNotIn(s.split(".")[0].lower(), ("nul", "con"))

    def test_vault_is_encrypted(self):
        v = Vault(); v.set("subsource", "fausse-cle-123")
        raw = (config.home() / "vault.bin").read_bytes()
        self.assertNotIn(b"fausse-cle", raw); self.assertEqual(Vault().get("subsource"), "fausse-cle-123")
        with self.assertRaises(ValueError): v.set("x", "a\r\nHost: evil")
        (config.home() / "vault.bin").write_bytes(b"junk"); self.assertEqual(Vault().get("subsource"), "")
        self.assertNotIn("fausse-cle", repr(v))

    def test_direct_mode_is_never_remembered(self):
        s = Settings.load(); s.mode = "direct"; s.save()
        self.assertEqual(Settings.load().mode, "tor")
        (config.home() / "settings.json").write_text(json.dumps({"mode": "direct", "langs": ["xx"], "proxy_port": "a"}))
        s = Settings.load(); self.assertEqual((s.mode, s.langs, s.proxy_port), ("tor", ["fr", "en"], 1080))

    def test_ranking(self):
        q = Query(Show("Dark"), 1, 2, ("fr", "en"))
        h = [Hit("opensubtitles", "en", "Dark.S01E02.1080p.WEB-NTb", "1"), Hit("opensubtitles", "fr", "Dark.S01E03.WEB-NTb", "2"),
             Hit("opensubtitles", "fr", "Dark.S01E02.BluRay-X", "3"), Hit("opensubtitles", "fr", "Dark.S01E02.WEB-NTb", "4")]
        self.assertEqual([x.ref for x in Service.rank(h, q, "Dark.S01E02.WEB-NTb.mkv")], ["4", "3", "2", "1"])

    def test_save_never_overwrites(self):
        s = Service(Settings(folder=str(self.d / "out"))); t = Target("Dark: ../../x", 1, 2)
        a = s.save(guard.Subtitle("", "srt", 1, 0, "un"), "fr", t); b = s.save(guard.Subtitle("", "srt", 1, 0, "deux"), "fr", t)
        self.assertNotEqual(a, b); self.assertEqual(a, s.save(guard.Subtitle("", "srt", 1, 0, "un"), "fr", t))
        for p in (a, b): self.assertTrue(p.resolve().is_relative_to((self.d / "out").resolve()))
        v = self.d / "Dark.S01E02.mkv"; v.write_bytes(b"")
        self.assertEqual(s.save(guard.Subtitle("", "ass", 1, 0, "x"), "fr", Target("Dark", 1, 2, v)).name, "Dark.S01E02.fr.ass")

    def test_batch_skips_wrong_and_existing(self):
        s = Service(Settings(folder=str(self.d / "out"))); q = Query(Show("Dark"), 1, 2, ("fr",)); t = Target("Dark", 1, 2)
        wrong, right = Hit("opensubtitles", "fr", "Dark.S01E03", "x"), Hit("opensubtitles", "fr", "Dark.S01E02", "y")
        opened = []
        s.open = lambda h, *_: opened.append(h.ref) or guard.Subtitle("", "srt", 1, 0, "ok")
        s.search = lambda *_: Result([wrong], {})
        with self.assertRaises(NetError): s.grab(q, t)
        self.assertIsNone(s.existing(t, "fr"))
        s.search = lambda *_: Result([wrong, right], {})
        path, _ = s.grab(q, t); self.assertEqual((opened, s.existing(t, "fr")), (["y"], path)); self.assertIsNone(s.existing(t, "en"))

    def test_dead_relay_is_not_reported_as_no_result(self):
        s = Service(Settings())  # aucune route active
        with self.assertRaises(RouteBlocked): s.search(Query(Show("Dark", "tt5753856"), 1, 2, ("fr",)))

    def test_page_links(self):
        html = '<a href="/s/a.srt">A</a><a href="http://x.com/b.srt">B</a><a href="https://127.0.0.1/c.srt">C</a><a href="x.exe">D</a><a href="javascript:1//.srt">E</a><a href="d%20e.zip?k=1#z">F</a>'
        self.assertEqual(subtitle_links(html, "https://site.com/p/"), [("https://site.com/s/a.srt", "a.srt"), ("https://site.com/p/d%20e.zip?k=1", "d e.zip")])

if __name__ == "__main__":
    unittest.main()
