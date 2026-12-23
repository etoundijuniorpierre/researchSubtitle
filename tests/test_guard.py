"""Le noyau C++ face a des fichiers hostiles."""
import io, tempfile, unittest, zipfile, zlib
from pathlib import Path
from subveil import guard

SRT = "1\n00:00:01,000 --> 00:00:02,500\nBonjour\n\n2\n00:00:03,000 --> 00:00:04,000\nÇa va ?\n"

def zipped(files, method=zipfile.ZIP_DEFLATED):
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w", method) as z:
        for n, d in files.items():
            z.writestr(n, d)
    return b.getvalue()

class Guard(unittest.TestCase):
    def one(self, data, **k):
        subs = guard.clean(data if isinstance(data, bytes) else data.encode(), **k)
        self.assertEqual(len(subs), 1)
        return subs[0]

    def refused(self, data, part):
        with self.assertRaises(guard.GuardError) as e:
            guard.clean(data)
        self.assertIn(part, str(e.exception))

    def test_sandbox_blocks_real_attacks(self):
        with tempfile.TemporaryDirectory() as d:
            v = Path(d) / "pwned.txt"
            self.assertEqual(guard.probe(v), {"write": "blocked", "spawn": "blocked", "jit": "blocked", "memory": "blocked"})
            self.assertFalse(v.exists())

    def test_encodings(self):
        for enc, cp in (("utf-8", 1252), ("utf-8-sig", 1252), ("cp1252", 1252), ("utf-16", 1252)):
            s = self.one(SRT.encode(enc), codepage=cp)
            self.assertIn("Ça va ?", s.text, enc)
            self.assertEqual((s.cues, s.ext), (2, "srt"))
        self.assertIn("こんにちは", self.one(SRT.replace("Bonjour", "こんにちは").replace("Ç", "C").encode("cp932"), codepage=932).text)
        self.assertIn("Привет", self.one(SRT.replace("Bonjour", "Привет").replace("Ç", "C").encode("cp1251"), codepage=1251).text)

    def test_mojibake_is_repaired(self):
        good = SRT.replace("Bonjour", "l’épée à côté… ça marche")
        self.assertIn("l’épée à côté… ça marche", self.one(good.encode().decode("cp1252", "replace").encode()).text)
        for legit in ("Où ça ? — Là-bas, à l’été", "Ã la carte", "ÂGE", "♪ Été ♪", "naïve Ñandú", "日本語"):
            self.assertIn(legit, self.one(SRT.replace("Bonjour", legit)).text)

    def test_script_injection_is_removed(self):
        for evil in ("<script>alert(1)</script>", "<scr<script>ipt>x</scr</script>ipt>", '<img src=x onerror="go()">',
                     '<font color="red" onload="x()">hey</font>', "<iframe/src=//evil>", "<" * 500 + "script>",
                     "< script>x", "<\tscript>x"):
            t = self.one(SRT.replace("Bonjour", "A" + evil)).text.lower()
            for bad in ("<script", "<img", "<iframe", "onload", "onerror", "< script"):
                self.assertNotIn(bad, t, evil)
        self.assertIn("<i>ok</i>", self.one(SRT.replace("Bonjour", "<i>ok</i>")).text)
        self.assertIn('<font color="#ff0000">x</font>', self.one(SRT.replace("Bonjour", '<font color="#FF0000">x</font>')).text)
        self.assertIn("{\\an8}Haut", self.one(SRT.replace("Bonjour", "{\\an8}{\\pos(1,2)}Haut")).text)

    def test_fake_cue_cannot_be_smuggled(self):
        self.assertEqual(self.one(SRT.replace("Bonjour", "x --> y")).text.count("-->"), 2)

    def test_ads_removed_only_on_request(self):
        s = SRT + "\n3\n00:00:05,000 --> 00:00:06,000\nVisit www.evil.com\n"
        self.assertEqual(self.one(s, strip_links=True).removed, 1)
        self.assertIn("evil", self.one(s, strip_links=False).text)

    def test_ass_strips_fonts_commands_and_paths(self):
        a = ("[Script Info]\nTitle: T\nScriptType: v4.00+\nVideo File: C:\\Users\\bob\\x.mkv\n\n[V4+ Styles]\nFormat: Name, Fontname\n"
             "Style: Default,Arial\n\n[Fonts]\nfontname: evil.ttf\nM5&AAA\n\n[Graphics]\nfilename: x.png\nAAAA\n\n[Events]\n"
             "Format: Layer, Start, End, Style, Name, MarginL, MarginR, MarginV, Effect, Text\n"
             "Dialogue: 0,0:00:01.00,0:00:02.00,Default,,0,0,0,,{\\i1}Salut{\\i0}, toi\n"
             "Command: 0,0:00:01.00,0:00:02.00,Default,,0,0,0,,calc.exe\nComment: 0,0:00:01.00,0:00:02.00,Default,,0,0,0,,os.execute()\n")
        s = self.one(a)
        self.assertEqual((s.ext, s.cues), ("ass", 1))
        self.assertIn("{\\i1}Salut{\\i0}, toi", s.text)
        for bad in ("evil.ttf", "x.png", "calc.exe", "os.execute", "bob", "[Fonts]"):
            self.assertNotIn(bad, s.text)

    def test_vtt_and_microdvd_become_srt(self):
        s = self.one("WEBVTT\n\nSTYLE\n::cue { background: url(https://evil/x) }\n\n00:01.000 --> 00:02.000 align:start\nHey\n\nNOTE x\n")
        self.assertIn("00:00:01,000 --> 00:00:02,000\nHey", s.text)
        self.assertNotIn("evil", s.text)
        s = self.one("{1}{1}25.000\n{25}{50}Un|{y:i}Deux\n")
        self.assertIn("00:00:01,000 --> 00:00:02,000\nUn\nDeux", s.text)

    def test_zip(self):
        subs = guard.clean(zipped({"a/S01E01.srt": SRT, "../../../Windows/evil.srt": SRT, "C:\\x\\y.srt": SRT, "run.exe": b"MZ", "x.nfo": "hi"}))
        self.assertEqual([s.name for s in subs], ["S01E01.srt", "evil.srt", "y.srt"])
        self.assertEqual(len(guard.clean(zipped({"a.srt": SRT}, zipfile.ZIP_STORED))), 1)
        big = "".join(f"{i}\n00:{i//60%60:02}:{i%60:02},000 --> 00:{i//60%60:02}:{i%60:02},900\nLigne {i*7919}\n\n" for i in range(1, 3500))
        self.assertEqual(guard.clean(zipped({"a.srt": big}))[0].cues, 3499)

    def test_filename_cannot_hide_its_extension(self):
        n = guard.clean(zipped({"photo\u202etrs.exe.srt": SRT}))[0].name
        self.assertNotIn("\u202e", n)

    def test_hostile_archives(self):
        self.refused(zipped({"a.srt": b"0" * (12 << 20)}), "piégée")
        z = bytearray(zipped({"a.srt": SRT}))
        self.refused(bytes(z[:len(z) // 2]), "corrompue")
        z[40] ^= 0xFF
        with self.assertRaises(guard.GuardError): guard.clean(bytes(z))
        many = zipped({f"{i}.srt": "x" for i in range(700)})
        self.refused(many, "piégée")

    def test_lying_size_cannot_overflow(self):
        z = bytearray(zipped({"a.srt": SRT * 50}))
        c = z.rfind(b"PK\x01\x02")
        z[c + 24:c + 28] = (64).to_bytes(4, "little")
        self.refused(bytes(z), "piégée")

    def test_wrong_types(self):
        self.refused(b"MZ\x90\x00" + b"\0" * 200, "programme")
        self.refused(b"Rar!\x1a\x07\x00", "RAR")
        self.refused(b"<!DOCTYPE html><html><body>captcha</body></html>", "page web")
        self.refused(b"", "vide")
        self.refused(b"\x00\x01\x02\x03" * 40, "binaire")
        self.refused(b"juste du texte", "Aucun")

    def test_modified_core_is_refused(self):
        good, guard.SHA256 = guard.SHA256, "0" * 64
        try:
            self.refused(SRT.encode(), "modifié")
        finally:
            guard.SHA256 = good

if __name__ == "__main__":
    unittest.main()
