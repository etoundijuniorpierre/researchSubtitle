"""L'interface, avec un faux service : aucun reseau."""
import os, tempfile, time, unittest
from pathlib import Path
from PySide6.QtCore import Qt, QThread
from subveil import ui
from subveil.config import Settings
from subveil.guard import Subtitle
from subveil.net import RouteBlocked
from subveil.service import Result, Service
from subveil.sources import Episode, Hit, Show

SRT = "1\n00:00:01,000 --> 00:00:02,000\n<i>Salut</i>\n\n"

class Interface(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory(); self.addCleanup(d.cleanup); self.d = Path(d.name)
        os.environ["SUBVEIL_HOME"] = str(self.d / "home"); self.addCleanup(os.environ.pop, "SUBVEIL_HOME", None)
        self.app = ui.make_app(); s = self.s = Service(Settings(folder=str(self.d / "out")))
        self.opened, self.grabbed = [], []
        s.connect = lambda mode, report=None: ""
        s.catalog.search = lambda text: [Show("Dark", "tt1")]
        s.catalog.episodes = lambda show: [Episode(1, i, f"Titre {i}") for i in (1, 2, 3)]
        s.search = lambda q, ref="", part=None: Result([Hit("opensubtitles", "fr", f"Dark.S01E0{q.episode}.v{i}", str(i)) for i in range(5)], {})
        s.open = lambda h, *_: self.opened.append(h.ref) or Subtitle("", "srt", 1, 0, SRT)
        self.w = ui.Window(s, autoconnect=False); self.w.setAttribute(Qt.WidgetAttribute.WA_DontShowOnScreen); self.w.show()
        self.addCleanup(self.w.close)
        self.w.connect_route("tor"); self.wait(lambda: self.w.online)
        self.w.query.setText("dark"); self.w.find_show(); self.wait(lambda: self.w.episodes)

    def wait(self, cond, t=8):
        end = time.time() + t
        while not cond() and time.time() < end: self.app.processEvents(); time.sleep(.005)
        self.assertTrue(cond())

    def pause(self, t):
        end = time.time() + t
        while time.time() < end: self.app.processEvents(); time.sleep(.005)

    def preview(self, episode=2):
        self.w.episode.setValue(episode); self.w.search(); self.wait(lambda: self.w.results.topLevelItemCount())
        self.w.results.setCurrentItem(self.w.results.topLevelItem(0)); self.wait(lambda: self.w.sub)

    def test_callbacks_run_on_the_interface_thread(self):
        seen = []
        ui.Job(lambda report: report(1), lambda _: seen.append(QThread.currentThread()), lambda _: None, lambda _: seen.append(QThread.currentThread()))
        self.wait(lambda: len(seen) == 2); self.assertTrue(all(t == self.app.thread() for t in seen))

    def test_changing_episode_after_preview_keeps_the_right_name(self):
        self.preview(2); self.w.episode.setValue(3); self.w.save(); self.wait(lambda: self.w.last_folder)
        self.assertEqual([p.name for p in self.w.last_folder.iterdir()], ["Dark - S01E02.fr.srt"])
        self.assertEqual(self.w.screen_.text, "Salut")

    def test_browsing_the_list_downloads_once(self):
        self.w.search(); self.wait(lambda: self.w.results.topLevelItemCount() == 5)
        for i in range(5): self.w.results.setCurrentItem(self.w.results.topLevelItem(i)); self.pause(.02)
        self.wait(lambda: self.w.sub); self.assertEqual(self.opened, ["4"])

    def test_tor_dying_is_shown(self):
        def dead(*_): raise RouteBlocked("Le relais ne répond pas.")
        self.assertTrue(self.w.banner.isHidden()); self.s.search = dead
        self.w.search(); self.wait(lambda: not self.w.online)
        self.assertFalse(self.w.banner.isHidden()); self.assertIn("Bloqué", self.w.pill.text()); self.assertFalse(self.w.go.isEnabled())

    def test_video_is_released_when_episode_changes(self):
        v = self.d / "Dark.S01E02.WEB.mkv"; v.write_bytes(b""); self.w.take_videos([v])
        self.wait(lambda: self.w.results.topLevelItemCount()); self.assertEqual(self.w.video, v)
        self.w.results.setCurrentItem(self.w.results.topLevelItem(0)); self.wait(lambda: self.w.sub); self.w.save(); self.wait(lambda: self.w.last_folder)
        self.assertTrue((self.d / "Dark.S01E02.WEB.fr.srt").is_file())
        self.w.episode.setValue(3); self.assertIsNone(self.w.video)

    def test_season_batch_cannot_be_doubled(self):
        self.w.grab_season(); self.assertFalse(self.w.all.isEnabled()); self.w.refresh_buttons(); self.assertFalse(self.w.go.isEnabled())
        self.wait(lambda: not self.w.batching, 15)
        self.assertEqual(len(list((self.d / "out" / "Dark").iterdir())), 3); self.assertTrue(self.w.go.isEnabled())
        self.w.grab_season(); self.wait(lambda: not self.w.batching, 15)
        self.assertEqual(len(list((self.d / "out" / "Dark").iterdir())), 3); self.assertIn("Déjà présent", self.w.batch.topLevelItem(0).text(1))

    def test_remote_text_is_never_html(self):
        self.s.search = lambda q, ref="", part=None: Result([Hit("opensubtitles", "fr", "<img src=https://evil/x>", "1")], {})
        self.preview(); self.assertEqual(self.w.info.textFormat(), Qt.TextFormat.PlainText)

if __name__ == "__main__":
    unittest.main()
