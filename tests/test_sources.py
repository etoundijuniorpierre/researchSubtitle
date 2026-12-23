"""Sources a cle, sur des reponses conformes a leur documentation publique."""
import io, json, os, tempfile, unittest, zipfile
from subveil.config import Settings
from subveil.net import NetError, Response
from subveil.service import Service
from subveil.sources import Query, Show

SRT = "1\n00:00:01,000 --> 00:00:02,000\nÉpisode %d\n"

class FakeGate:
    def __init__(self, routes): self.routes, self.calls = routes, []
    def get(self, url, stream, *, params=None, headers=None, hosts=(), limit=0):
        self.calls.append((url, params or {}, headers or {}))
        for part, body in self.routes:
            if part in url:
                if isinstance(body, int): return Response(body, {}, b"{}", url)
                return Response(200, {}, body if isinstance(body, bytes) else json.dumps(body).encode(), url)
        return Response(404, {}, b"", url)

class Keyed(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory(); self.addCleanup(d.cleanup); os.environ["SUBVEIL_HOME"] = d.name
        self.addCleanup(os.environ.pop, "SUBVEIL_HOME", None)

    def service(self, sid, routes):
        s = Service(Settings(), FakeGate(routes)); s.vault.set(sid, "k3y"); return s, s.sources[sid]

    def pack(self):
        b = io.BytesIO()
        with zipfile.ZipFile(b, "w") as z:
            for i in (1, 2, 3): z.writestr(f"Dark.S01E0{i}.srt", SRT % i)
        return b.getvalue()

    def test_subsource(self):
        subs = [{"subtitleId": 1, "language": "french", "releaseInfo": ["Dark.S01E02.WEB", "Dark.S01E02.BluRay"], "downloads": 9, "hearingImpaired": False},
                {"subtitleId": 2, "language": "french", "releaseInfo": ["Dark.S01E03.WEB"]}, {"subtitleId": 3, "language": "french", "releaseInfo": ["Dark.S01.COMPLETE.1080p"], "files": 3}]
        s, src = self.service("subsource", [("/movies/search", {"success": True, "data": [{"movieId": 5, "title": "Dark", "season": 2}, {"movieId": 7, "title": "Dark", "season": 1}]}),
                                            ("/download", self.pack()), ("/subtitles", {"success": True, "data": subs})])
        hits = src.search(Query(Show("Dark", "tt5753856"), 1, 2, ("fr",)))
        self.assertEqual([(h.ref, h.pack) for h in hits], [("1", False), ("3", True)])
        self.assertEqual(s.gate.calls[1][1]["movieId"], 7)
        self.assertTrue(all(c[2] == {"X-API-Key": "k3y"} for c in s.gate.calls))
        self.assertIn("Épisode 2", s.open(hits[1], 1, 2).text)
        with self.assertRaises(Exception): s.open(hits[1], 1, 9)

    def test_subdl_and_jimaku(self):
        _, src = self.service("subdl", [("/api/v1/subtitles", {"status": True, "subtitles": [{"release_name": "Dark.S01E02", "lang": "french", "language": "FR", "url": "/subtitle/1-2.zip", "episode": 2}]})])
        h, = src.search(Query(Show("Dark", "tt1"), 1, 2, ("fr",)))
        self.assertEqual((h.lang, h.ref, h.pack), ("fr", "https://dl.subdl.com/subtitle/1-2.zip", False))
        s, src = self.service("jimaku", [("/entries/search", [{"id": 4}]), ("/entries/4/files", [{"name": "Frieren - 02.ass", "url": "https://jimaku.cc/x.ass"}, {"name": "x.7z", "url": "https://jimaku.cc/x.7z"}])])
        self.assertEqual([h.release for h in src.search(Query(Show("Frieren"), 1, 2, ("ja",)))], ["Frieren - 02.ass"])
        self.assertEqual(s.gate.calls[0][2], {"Authorization": "k3y"})

    def test_bad_key_and_broken_source(self):
        s, src = self.service("subsource", [("", 401)])
        with self.assertRaisesRegex(NetError, "clé API refusée"): src.search(Query(Show("Dark", "tt1"), 1, 2, ("fr",)))
        s.gate.routes = [("", ["n'importe", None, 3])]
        self.assertEqual(s.search(Query(Show("Dark", "tt1"), 1, 2, ("fr",))).hits, [])

if __name__ == "__main__":
    unittest.main()
