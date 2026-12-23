"""Interface. Tout texte venu du reseau est affiche en texte brut, jamais en HTML."""
from __future__ import annotations

import os
import re
import sys
import threading
from pathlib import Path

from PySide6.QtCore import QObject, QRunnable, Qt, QThreadPool, QTimer, Signal
from PySide6.QtGui import QColor, QFont, QFontMetricsF, QGuiApplication, QPainter, QPainterPath, QPalette, QPen
from PySide6.QtWidgets import (
    QApplication, QCheckBox, QDialog, QFileDialog, QFrame, QGridLayout, QHBoxLayout, QHeaderView, QLabel, QLineEdit,
    QListWidget, QListWidgetItem, QMainWindow, QMenu, QPushButton, QRadioButton, QSizePolicy, QSlider, QSpinBox,
    QStackedWidget, QTreeWidget, QTreeWidgetItem, QVBoxLayout, QWidget)

from .config import Settings
from .guard import GuardError, Subtitle, warm_up
from .lang import LANGS
from .names import parse_video
from .net import DIRECT, PROXY, TOR, NetError, RouteBlocked
from .service import Service, Target
from .sources import Episode, Hit, Query, Show

VIDEO = {".mkv", ".mp4", ".avi", ".m4v", ".mov", ".webm", ".ts", ".wmv"}
INK, PANEL, LINE, TEXT, MUTED = "#18212c", "#202c3a", "#334355", "#e8edf3", "#9aabbd"
YELLOW, GREEN, ORANGE, RED = "#ffe15a", "#74cba7", "#f2a65a", "#ee7b72"

STYLE = f"""
QWidget {{ color: {TEXT}; font-family: "Segoe UI Variable Text", "Segoe UI"; font-size: 13px; }}
QMainWindow, QDialog {{ background: {INK}; }}
QFrame#panel {{ background: {PANEL}; border-radius: 10px; }}
QLabel {{ background: transparent; }}
QLabel#brand {{ font-family: Bahnschrift; font-size: 23px; font-weight: 600; }}
QLabel#head {{ font-size: 15px; font-weight: 600; }}
QLabel#muted {{ color: {MUTED}; }}
QLabel#code {{ font-family: Bahnschrift; color: {MUTED}; }}
QLineEdit {{ background: {INK}; border: 1px solid {LINE}; border-radius: 6px; padding: 8px 10px; selection-background-color: #4a6078; }}
QLineEdit:focus, QListWidget:focus, QTreeWidget:focus {{ border: 1px solid {YELLOW}; }}
QPushButton {{ background: #2c3b4c; border: 1px solid {LINE}; border-radius: 6px; padding: 8px 14px; }}
QPushButton:hover {{ background: #37495d; }}
QPushButton:focus {{ border: 1px solid {YELLOW}; }}
QPushButton:disabled {{ color: #64768a; background: #232f3d; }}
QPushButton#primary {{ background: {YELLOW}; color: #1b1b12; border: 1px solid {YELLOW}; font-weight: 600; }}
QPushButton#primary:hover {{ background: #ffeb8f; }}
QPushButton#primary:focus {{ border: 1px solid {TEXT}; }}
QPushButton#primary:disabled {{ background: #4b4a35; color: #a9a58a; border-color: #4b4a35; }}
QListWidget, QTreeWidget {{ background: {INK}; border: 1px solid {LINE}; border-radius: 6px; outline: 0; alternate-background-color: #1c2733; }}
QListWidget::item {{ padding: 7px 8px; }}
QTreeWidget::item {{ padding: 6px 4px; }}
QListWidget::item:selected, QTreeWidget::item:selected {{ background: #3b4f65; color: {TEXT}; }}
QHeaderView::section {{ background: {PANEL}; color: {MUTED}; border: 0; border-bottom: 1px solid {LINE}; padding: 7px 6px; }}
QCheckBox::indicator:unchecked, QRadioButton::indicator:unchecked {{ width: 13px; height: 13px; border: 1px solid {MUTED}; background: {INK}; }}
QCheckBox::indicator:unchecked {{ border-radius: 3px; }}
QRadioButton::indicator {{ width: 13px; height: 13px; border-radius: 7px; border: 1px solid {MUTED}; }}
QRadioButton::indicator:checked {{ border: 1px solid {YELLOW}; background: qradialgradient(cx:0.5, cy:0.5, radius:0.5, fx:0.5, fy:0.5, stop:0 {YELLOW}, stop:0.5 {YELLOW}, stop:0.6 {INK}, stop:1 {INK}); }}
QMenu {{ background: {PANEL}; border: 1px solid {LINE}; }}
QMenu::item {{ padding: 6px 26px; }}
QMenu::item:selected {{ background: #3b4f65; }}
QSlider::groove:horizontal {{ height: 4px; background: {LINE}; border-radius: 2px; }}
QSlider::sub-page:horizontal {{ background: {YELLOW}; border-radius: 2px; }}
QSlider::handle:horizontal {{ width: 14px; margin: -5px 0; border-radius: 7px; background: {TEXT}; }}
QScrollBar:vertical {{ background: transparent; width: 10px; }}
QScrollBar::handle:vertical {{ background: {LINE}; border-radius: 5px; min-height: 30px; }}
QScrollBar::add-line, QScrollBar::sub-line {{ height: 0; width: 0; }}
"""


def label(text: str = "", name: str = "", wrap: bool = False) -> QLabel:
    w = QLabel()
    w.setTextFormat(Qt.TextFormat.PlainText)
    w.setText(text)
    w.setObjectName(name)
    w.setWordWrap(wrap)
    return w


def button(text: str, slot, primary: bool = False) -> QPushButton:
    b = QPushButton(text)
    if primary:
        b.setObjectName("primary")
    b.clicked.connect(lambda: slot())
    return b


def panel() -> tuple[QFrame, QVBoxLayout]:
    f = QFrame()
    f.setObjectName("panel")
    v = QVBoxLayout(f)
    v.setContentsMargins(16, 14, 16, 16)
    v.setSpacing(10)
    return f, v


class Signals(QObject):
    done = Signal(object)
    failed = Signal(str)
    progress = Signal(object)
    blocked = Signal(str)


class Job(QRunnable):
    alive: set["Job"] = set()
    on_blocked = None  # appele des qu'une requete decouvre que le relais est tombe

    def __init__(self, work, done, failed, progress=None):
        super().__init__()
        self.setAutoDelete(False)
        self.work, self.s = work, Signals()
        self.s.done.connect(done)
        self.s.failed.connect(failed)
        if progress:
            self.s.progress.connect(progress)
        if Job.on_blocked:
            self.s.blocked.connect(Job.on_blocked)
        for sig in (self.s.done, self.s.failed):
            sig.connect(lambda _=None: Job.alive.discard(self))
        Job.alive.add(self)
        QThreadPool.globalInstance().start(self)

    def run(self):
        try:
            result = self.work(self.s.progress.emit)
        except RouteBlocked as e:
            self.s.blocked.emit(str(e))
            self.s.failed.emit(str(e))
        except (NetError, GuardError, ValueError) as e:
            self.s.failed.emit(str(e))
        except OSError as e:
            self.s.failed.emit(f"Fichier ou dossier inaccessible ({e.strerror or 'erreur système'}).")
        except Exception as e:  # jamais de trace detaillee a l'ecran ni sur disque
            self.s.failed.emit(f"Erreur inattendue ({type(e).__name__}).")
        else:
            self.s.done.emit(result)


def cues(sub: Subtitle) -> list[tuple[str, str]]:
    """Repliques lisibles pour l'apercu : (minutage, texte sans balises)."""
    if sub.ext == "ass":
        rows = (line.split(":", 1)[1].split(",", 9) for line in sub.text.splitlines() if line.startswith("Dialogue:"))
        return [(r[1].strip(), re.sub(r"\{[^}]*\}", "", r[9]).replace("\\N", "\n").replace("\\n", "\n")) for r in rows]
    out = []
    for block in sub.text.split("\n\n"):
        parts = block.strip().split("\n", 2)
        if len(parts) == 3:
            out.append((parts[1].split(" ")[0], re.sub(r"<[^>]*>|\{\\an\d\}", "", parts[2])))
    return out


class Screen(QWidget):
    """Un ecran de projection : le sous-titre tel qu'il apparaitra sur l'image."""

    def __init__(self):
        super().__init__()
        self.text, self.hint = "", "Choisis un résultat pour voir le sous-titre ici"
        self.setMinimumSize(280, 158)
        policy = QSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred)
        policy.setHeightForWidth(True)
        self.setSizePolicy(policy)

    def heightForWidth(self, w):
        return w * 9 // 16

    def show_text(self, text: str, hint: str = ""):
        self.text, self.hint = text, hint
        self.update()

    def paintEvent(self, _):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(QColor("#0d131a"))
        p.drawRoundedRect(self.rect(), 8, 8)
        area = self.rect().adjusted(16, 12, -16, -14)
        if not self.text:
            p.setPen(QColor(MUTED))
            p.drawText(area, int(Qt.AlignmentFlag.AlignCenter | Qt.TextFlag.TextWordWrap), self.hint)
            return
        font = QFont("Segoe UI", 1, QFont.Weight.DemiBold)
        font.setPixelSize(max(14, self.height() // 12))
        m = QFontMetricsF(font)
        lines = []
        for raw in self.text.split("\n")[:5]:
            line = ""
            for word in raw.split():
                if line and m.horizontalAdvance(f"{line} {word}") > area.width():
                    lines.append(line)
                    line = word
                else:
                    line = f"{line} {word}".strip()
            lines.append(line)
        path = QPainterPath()
        y = area.bottom() - m.descent() - (len(lines) - 1) * m.height()
        for line in lines:
            path.addText(area.center().x() - m.horizontalAdvance(line) / 2, y, font, line)
            y += m.height()
        p.setPen(QPen(QColor("#000000"), 4, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap, Qt.PenJoinStyle.RoundJoin))
        p.setBrush(Qt.BrushStyle.NoBrush)
        p.drawPath(path)
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(QColor(YELLOW))
        p.drawPath(path)


class ConnectionDialog(QDialog):
    def __init__(self, parent: "Window"):
        super().__init__(parent)
        self.win, s = parent, parent.service.settings
        self.setWindowTitle("Connexion")
        self.setMinimumWidth(520)
        v = QVBoxLayout(self)
        v.setContentsMargins(22, 20, 22, 20)
        v.setSpacing(6)
        mode = parent.mode
        self.tor = QRadioButton("Tor (recommandé)")
        self.proxy = QRadioButton("Proxy SOCKS5")
        self.direct = QRadioButton("Connexion directe")
        {TOR: self.tor, PROXY: self.proxy, DIRECT: self.direct}[mode].setChecked(True)

        def about(text):
            w = label(text, "muted", True)
            w.setContentsMargins(24, 0, 0, 10)
            v.addWidget(w)

        v.addWidget(self.tor)
        about("Les sites ne voient ni ton adresse IP ni ton pays, et chaque source passe par un circuit différent. "
              "L'app vérifie que la sortie est bien Tor avant d'envoyer quoi que ce soit.\n"
              "Pas encore installé ? Ouvre le Navigateur Tor, ou installe Tor avec « scoop install tor », puis reviens ici.")
        v.addWidget(self.proxy)
        about("Les sites voient l'adresse du proxy. Le proxy, lui, connaît la tienne : choisis-en un de confiance.")
        row = QHBoxLayout()
        row.setContentsMargins(24, 0, 0, 12)
        self.host = QLineEdit(s.proxy_host)
        self.port = QSpinBox()
        self.port.setRange(1, 65535)
        self.port.setValue(s.proxy_port)
        self.login = QLineEdit()
        self.login.setEchoMode(QLineEdit.EchoMode.Password)
        self.login.setPlaceholderText("utilisateur:mot de passe (facultatif)")
        self.host.setAccessibleName("Adresse du proxy")
        self.port.setAccessibleName("Port du proxy")
        row.addWidget(self.host, 2)
        row.addWidget(self.port)
        row.addWidget(self.login, 3)
        v.addLayout(row)
        v.addWidget(self.direct)
        about("Aucun anonymat : les sites voient ton adresse IP. Les fichiers restent analysés et nettoyés. "
              "Ce choix n'est jamais mémorisé d'une session à l'autre.")
        self.consent = QCheckBox("Je comprends que mon adresse IP sera visible")
        self.consent.setContentsMargins(24, 0, 0, 0)
        v.addWidget(self.consent)
        v.addSpacing(14)
        row = QHBoxLayout()
        row.addStretch()
        row.addWidget(button("Annuler", self.reject))
        self.ok = button("Se connecter", self.apply, True)
        row.addWidget(self.ok)
        v.addLayout(row)
        for w in (self.tor, self.proxy, self.direct, self.consent):
            w.toggled.connect(self.refresh)
        self.refresh()

    def refresh(self):
        for w in (self.host, self.port, self.login):
            w.setEnabled(self.proxy.isChecked())
        self.consent.setEnabled(self.direct.isChecked())
        self.ok.setEnabled(not self.direct.isChecked() or self.consent.isChecked())

    def apply(self):
        svc = self.win.service
        mode = TOR if self.tor.isChecked() else PROXY if self.proxy.isChecked() else DIRECT
        if mode == PROXY:
            svc.settings.proxy_host, svc.settings.proxy_port = self.host.text().strip() or "127.0.0.1", self.port.value()
            if self.login.text():
                try:
                    svc.vault.set("proxy", self.login.text())
                except ValueError:
                    self.login.clear()
                    self.login.setPlaceholderText("Caractères non acceptés")
                    return
        svc.settings.mode = mode
        svc.settings.save()
        self.accept()
        self.win.connect_route(mode)


class SettingsDialog(QDialog):
    def __init__(self, parent: "Window"):
        super().__init__(parent)
        self.win, self.svc = parent, parent.service
        self.setWindowTitle("Réglages")
        self.setMinimumWidth(640)
        v = QVBoxLayout(self)
        v.setContentsMargins(22, 20, 22, 20)
        v.setSpacing(10)
        v.addWidget(label("Sources", "head"))
        v.addWidget(label("Les clés sont chiffrées par Windows et liées à ta session. Une clé identifie ton compte auprès "
                          "du site, même à travers Tor.", "muted", True))
        grid = QGridLayout()
        grid.setHorizontalSpacing(12)
        grid.setVerticalSpacing(10)
        self.checks: dict[str, QCheckBox] = {}
        self.keys: dict[str, QLineEdit] = {}
        for i, s in enumerate(self.svc.sources.values()):
            c = self.checks[s.id] = QCheckBox(s.name)
            c.setChecked(s.id not in self.svc.settings.disabled)
            grid.addWidget(c, i, 0)
            if not s.key_url:
                grid.addWidget(label(s.about, "muted"), i, 1, 1, 3)
                continue
            k = self.keys[s.id] = QLineEdit()
            k.setEchoMode(QLineEdit.EchoMode.Password)
            k.setAccessibleName(f"Clé API {s.name}")
            k.setPlaceholderText("Clé enregistrée" if s.ready else f"Clé API · {s.about}")
            grid.addWidget(k, i, 1)
            test = button("Tester", lambda s=s: self.test(s))
            test.setObjectName(f"test-{s.id}")
            grid.addWidget(test, i, 2)
            copy = button("Copier l'adresse", lambda s=s: self.copy(s))
            copy.setToolTip("Adresse de la page où créer une clé gratuite")
            grid.addWidget(copy, i, 3)
        grid.setColumnStretch(1, 1)
        v.addLayout(grid)
        self.state = label("", "muted", True)
        v.addWidget(self.state)
        v.addSpacing(8)
        v.addWidget(label("Fichiers", "head"))
        row = QHBoxLayout()
        self.folder = QLineEdit(self.svc.settings.folder)
        self.folder.setAccessibleName("Dossier d'enregistrement")
        row.addWidget(self.folder, 1)
        row.addWidget(button("Parcourir", self.browse))
        v.addLayout(row)
        self.strip = QCheckBox("Retirer les publicités et les liens glissés dans les sous-titres")
        self.strip.setChecked(self.svc.settings.strip_links)
        v.addWidget(self.strip)
        v.addSpacing(10)
        row = QHBoxLayout()
        row.addStretch()
        row.addWidget(button("Annuler", self.reject))
        row.addWidget(button("Enregistrer", self.apply, True))
        v.addLayout(row)

    def store_key(self, sid: str) -> bool:
        text = self.keys[sid].text()
        if text:
            try:
                self.svc.vault.set(sid, text)
            except (ValueError, OSError) as e:
                self.state.setText(str(e) if isinstance(e, ValueError) else "Windows n'a pas pu chiffrer la clé.")
                return False
            self.keys[sid].clear()
            self.keys[sid].setPlaceholderText("Clé enregistrée")
        return True

    def copy(self, s):
        QGuiApplication.clipboard().setText(s.key_url)
        self.state.setText(f"Adresse copiée : {s.key_url}")

    def test(self, s):
        if not self.store_key(s.id):
            return
        if not s.ready:
            self.state.setText(f"{s.name} : saisis d'abord une clé.")
            return
        self.state.setText(f"{s.name} : test en cours…")
        q = Query(Show("Frieren: Beyond Journey's End", "tt22248376", anilist=154587), 1, 1, ("en", "fr", "ja"))
        Job(lambda _: s.search(q), lambda hits: self.state.setText(f"{s.name} : la clé fonctionne ({len(hits)} résultats de test)."),
            lambda e: self.state.setText(f"{s.name} : {e}"))

    def browse(self):
        d = QFileDialog.getExistingDirectory(self, "Dossier d'enregistrement", self.folder.text())
        if d:
            self.folder.setText(d)

    def apply(self):
        if not all([self.store_key(k) for k in self.keys]):
            return
        s = self.svc.settings
        s.disabled = [k for k, c in self.checks.items() if not c.isChecked()]
        s.folder = self.folder.text().strip() or Settings().folder
        s.strip_links = self.strip.isChecked()
        s.save()
        self.accept()
        self.win.refresh_sources()


class Window(QMainWindow):
    def __init__(self, service: Service, autoconnect: bool = True):
        super().__init__()
        self.service = service
        self.mode = service.settings.mode
        self.online = False
        self.show_: Show | None = None
        self.episodes: list[Episode] = []
        self.video: Path | None = None
        self.sub: tuple[Subtitle, Hit, Target | None] | None = None
        self.video_episode = (0, 0)
        self.wanted: Query | None = None
        self.wanted_video: Path | None = None
        self.batching = False
        self.opening = QTimer(self, singleShot=True, interval=250)
        self.opening.timeout.connect(self.open_selected)
        Job.on_blocked = self.route_lost
        self.lines: list[tuple[str, str]] = []
        self.ticket = {"catalog": 0, "episodes": 0, "search": 0, "open": 0, "route": 0}
        self.stop = threading.Event()
        self.last_folder: Path | None = None
        self.setWindowTitle("SubVeil")
        self.setAcceptDrops(True)
        self.resize(1280, 760)
        self.setMinimumSize(1080, 640)
        root = QWidget()
        self.setCentralWidget(root)
        v = QVBoxLayout(root)
        v.setContentsMargins(20, 14, 20, 14)
        v.setSpacing(12)
        v.addLayout(self._header())
        v.addWidget(self._banner())
        body = QHBoxLayout()
        body.setSpacing(12)
        body.addWidget(self._left(), 0)
        body.addWidget(self._center(), 1)
        body.addWidget(self._right(), 0)
        v.addLayout(body, 1)
        v.addLayout(self._footer())
        self.refresh_sources()
        self.refresh_buttons()
        if autoconnect:
            self.connect_route(self.mode)
        Job(lambda _: warm_up(), lambda _: None, self.say)

    # ── construction ──

    def _header(self):
        h = QHBoxLayout()
        h.addWidget(label("SubVeil", "brand"))
        h.addStretch()
        self.pill = button("", lambda: ConnectionDialog(self).exec())
        self.fresh = button("Nouvelle identité", self.new_identity)
        self.fresh.setToolTip("Change de circuits Tor : nouvelle adresse IP pour chaque source")
        h.addWidget(self.fresh)
        h.addWidget(self.pill)
        h.addWidget(button("Réglages", lambda: SettingsDialog(self).exec()))
        return h

    def _banner(self):
        self.banner, v = panel()
        v.setContentsMargins(16, 10, 10, 10)
        row = QHBoxLayout()
        self.banner_text = label("", "", True)
        row.addWidget(self.banner_text, 1)
        row.addWidget(button("Réessayer", lambda: self.connect_route(self.mode)))
        row.addWidget(button("Choisir la connexion", lambda: ConnectionDialog(self).exec(), True))
        v.addLayout(row)
        self.banner.hide()
        return self.banner

    def _left(self):
        f, v = panel()
        f.setFixedWidth(300)
        v.addWidget(label("Série ou animé", "head"))
        self.query = QLineEdit()
        self.query.setPlaceholderText("Titre, puis Entrée")
        self.query.setAccessibleName("Titre de la série")
        self.query.setMaxLength(150)
        self.query.returnPressed.connect(self.find_show)
        v.addWidget(self.query)
        self.shows = QListWidget()
        self.shows.setAccessibleName("Séries trouvées")
        self.shows.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.shows.currentItemChanged.connect(self.pick_show)
        v.addWidget(self.shows, 1)
        self.drop_hint = label("Ou glisse une vidéo, ou tout un dossier, dans la fenêtre.", "muted", True)
        v.addWidget(self.drop_hint)
        row = QHBoxLayout()
        self.season, self.episode = QSpinBox(), QSpinBox()
        for w, name, top in ((self.season, "Saison", 99), (self.episode, "Épisode", 4999)):
            w.setRange(1, top)
            w.setMinimumHeight(32)
            w.setAccessibleName(name)
            w.valueChanged.connect(self.refresh_episode)
            row.addWidget(label(name))
            row.addWidget(w, 1)
        v.addLayout(row)
        self.ep_title = label("", "muted", True)
        v.addWidget(self.ep_title)
        self.lang_button = QPushButton()
        self.lang_menu = QMenu(self)
        for code, lang in LANGS.items():
            a = self.lang_menu.addAction(lang.name)
            a.setCheckable(True)
            a.setChecked(code in self.service.settings.langs)
            a.setData(code)
            a.triggered.connect(self.change_langs)
        self.lang_button.setMenu(self.lang_menu)
        v.addWidget(self.lang_button)
        self.go = button("Chercher les sous-titres", self.search, True)
        v.addWidget(self.go)
        self.all = button("Télécharger toute la saison", self.grab_season)
        v.addWidget(self.all)
        self.refresh_langs()
        return f

    def _tree(self, columns, name):
        t = QTreeWidget()
        t.setHeaderLabels(columns)
        t.setRootIsDecorated(False)
        t.setAlternatingRowColors(True)
        t.setUniformRowHeights(True)
        t.setTextElideMode(Qt.TextElideMode.ElideMiddle)
        t.setAccessibleName(name)
        t.header().setStretchLastSection(False)
        t.header().setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        return t

    def _center(self):
        f, v = panel()
        self.center_title = label("Résultats", "head")
        v.addWidget(self.center_title)
        self.results = self._tree(["Langue", "Version", "Source"], "Sous-titres trouvés")
        self.results.setColumnWidth(0, 92)
        self.results.setColumnWidth(2, 140)
        self.results.currentItemChanged.connect(self.open_hit)
        self.batch = self._tree(["Épisode", "Résultat"], "Téléchargements en série")
        self.batch.setColumnWidth(0, 150)
        self.pages = QStackedWidget()
        self.pages.addWidget(self.results)
        self.pages.addWidget(self.batch)
        v.addWidget(self.pages, 1)
        self.stop_button = button("Arrêter", self.stop.set)
        self.stop_button.hide()
        v.addWidget(self.stop_button)
        self.source_note = label("", "muted", True)
        v.addWidget(self.source_note)
        row = QHBoxLayout()
        self.link = QLineEdit()
        self.link.setPlaceholderText("Coller le lien d'une page ou d'un fichier trouvé ailleurs")
        self.link.setAccessibleName("Lien à analyser")
        self.link.returnPressed.connect(self.open_link)
        row.addWidget(self.link, 1)
        self.link_button = button("Analyser", self.open_link)
        row.addWidget(self.link_button)
        v.addLayout(row)
        return f

    def _right(self):
        f, v = panel()
        f.setFixedWidth(340)
        v.addWidget(label("Aperçu", "head"))
        self.screen_ = Screen()
        v.addWidget(self.screen_)
        row = QHBoxLayout()
        self.code = label("", "code")
        self.code.setMinimumWidth(92)
        self.slider = QSlider(Qt.Orientation.Horizontal)
        self.slider.setAccessibleName("Parcourir les répliques")
        self.slider.valueChanged.connect(self.show_cue)
        row.addWidget(self.slider, 1)
        row.addWidget(self.code)
        v.addLayout(row)
        self.info = label("", "", True)
        v.addWidget(self.info)
        self.safety = label("", "muted", True)
        v.addWidget(self.safety)
        v.addStretch(1)
        self.where = label("", "muted", True)
        v.addWidget(self.where)
        self.save_button = button("Enregistrer", self.save, True)
        v.addWidget(self.save_button)
        return f

    def _footer(self):
        h = QHBoxLayout()
        self.status = label("", "muted")
        self.status.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        h.addWidget(self.status, 1)
        self.open_folder = button("Ouvrir le dossier", lambda: os.startfile(self.last_folder))
        self.open_folder.hide()
        h.addWidget(self.open_folder)
        return h

    # ── etat ──

    def say(self, text: str):
        self.status.setText(text)

    def set_pill(self, text: str, color: str):
        self.pill.setText(f"●  {text}")
        self.pill.setStyleSheet(f"color: {color}; font-weight: 600;")

    def refresh_buttons(self):
        ready = self.online and self.show_ is not None and not self.batching
        self.go.setEnabled(ready)
        self.all.setEnabled(ready and any(e.season == self.season.value() for e in self.episodes))
        self.link_button.setEnabled(self.online)
        self.save_button.setEnabled(self.sub is not None)
        self.fresh.setVisible(self.mode == TOR and self.online)

    def refresh_sources(self):
        on = [s.name for s in self.service.active()]
        waiting = [s.name for s in self.service.sources.values() if not s.ready]
        text = "Sources actives : " + (", ".join(on) or "aucune") + "."
        if waiting:
            text += " Clé à ajouter dans Réglages : " + ", ".join(waiting) + "."
        self.source_note.setText(text)
        self.refresh_where()

    def refresh_langs(self):
        self.lang_button.setText("Langues : " + ", ".join(LANGS[c].name for c in self.service.settings.langs))

    def change_langs(self, *_):
        s = self.service.settings
        chosen = {a.data() for a in self.lang_menu.actions() if a.isChecked()}
        s.langs = [c for c in s.langs if c in chosen] + [c for c in LANGS if c in chosen and c not in s.langs] or ["fr"]
        for a in self.lang_menu.actions():
            a.setChecked(a.data() in s.langs)
        s.save()
        self.refresh_langs()

    def refresh_episode(self, *_):
        s, e = self.season.value(), self.episode.value()
        if self.video and (s, e) != self.video_episode:
            self.video = None  # autre episode : il ne va plus a cote de cette video
            self.refresh_where()
        title = next((x.title for x in self.episodes if (x.season, x.number) == (s, e)), "")
        known = [x.number for x in self.episodes if x.season == s]
        if not title and self.episodes:
            title = f"La saison {s} compte {max(known)} épisodes." if known else f"Pas de saison {s} au catalogue."
        self.ep_title.setText(title)
        self.refresh_buttons()

    def refresh_where(self):
        if self.video:
            self.where.setText(f"À côté de la vidéo : {self.video.name}")
        else:
            self.where.setText("Dans " + " › ".join(Path(self.service.settings.folder).parts[-2:]))

    def take(self, kind: str) -> int:
        self.ticket[kind] += 1
        return self.ticket[kind]

    # ── connexion ──

    def connect_route(self, mode: str):
        self.mode, self.online = mode, False
        self.banner.hide()
        self.set_pill("Connexion à Tor…" if mode == TOR else "Connexion…", MUTED)
        self.refresh_buttons()
        t = self.take("route")

        def done(ip):
            if t != self.ticket["route"]:
                return
            self.online = True
            text, color = {TOR: ("Tor vérifié", GREEN), PROXY: ("Proxy SOCKS5", GREEN), DIRECT: ("Direct : IP visible", ORANGE)}[mode]
            self.set_pill(text, color)
            self.say(f"Les sites te voient depuis {ip}." if ip else "")
            self.refresh_buttons()

        def failed(message):
            if t != self.ticket["route"]:
                return
            self.show_blocked(message)

        def progress(p):
            if t == self.ticket["route"]:
                self.set_pill(f"Connexion à Tor… {p} %", MUTED)

        Job(lambda report: self.service.connect(mode, report), done, failed, progress)

    def show_blocked(self, message: str):
        self.online = False
        self.set_pill("Bloqué", RED)
        self.banner_text.setText(f"{message} Aucune requête ne sort tant que la connexion n'est pas sûre.")
        self.banner.show()
        self.refresh_buttons()

    def route_lost(self, message: str):
        """Le relais est tombe en cours d'usage (et non pendant un changement de connexion)."""
        if self.online:
            self.show_blocked(message)

    def new_identity(self):
        self.connect_route(TOR)

    # ── catalogue ──

    def find_show(self, then=None):
        text = self.query.text().strip()
        if not text:
            return
        if not self.online:
            self.say("La connexion n'est pas prête.")
            return
        if then is None:
            self.video = None
            self.refresh_where()
        t = self.take("catalog")
        self.say("Recherche de la série…")

        def done(shows):
            if t != self.ticket["catalog"]:
                return
            self.shows.clear()
            for s in shows:
                item = QListWidgetItem(f"{s.title}  ({s.year})" if s.year else s.title)
                item.setData(Qt.ItemDataRole.UserRole, s)
                self.shows.addItem(item)
            self.say("" if shows else "Aucune série trouvée. Essaie le titre original ou anglais.")
            if shows:
                self.shows.setCurrentRow(0)
                if then:
                    then()

        Job(lambda _: self.service.catalog.search(text), done, self.say)

    def pick_show(self, item, _=None):
        self.show_ = item.data(Qt.ItemDataRole.UserRole) if item else None
        self.episodes = []
        self.refresh_episode()
        if not self.show_:
            return
        show, t = self.show_, self.take("episodes")

        def done(eps):
            if t == self.ticket["episodes"]:
                self.episodes = eps
                self.refresh_episode()

        Job(lambda _: self.service.catalog.episodes(show), done, lambda _: None)

    # ── recherche et apercu ──

    def current_query(self) -> Query:
        return Query(self.show_, self.season.value(), self.episode.value(), tuple(self.service.settings.langs))

    def fill(self, hits: list[Hit]):
        chosen = self.results.currentItem()
        chosen = chosen.data(0, Qt.ItemDataRole.UserRole) if chosen else None
        self.results.blockSignals(True)
        self.results.clear()
        for h in hits:
            source = self.service.sources.get(h.source, self.service.link).name
            notes = [n for n, on in (("saison entière", h.pack), ("malentendants", h.hearing)) if on]
            item = QTreeWidgetItem([LANGS[h.lang].name if h.lang else "?", h.release + (f"  ({', '.join(notes)})" if notes else ""), source])
            item.setData(0, Qt.ItemDataRole.UserRole, h)
            self.results.addTopLevelItem(item)
            if h == chosen:
                self.results.setCurrentItem(item)
        self.results.blockSignals(False)

    def search(self):
        if not (self.online and self.show_):
            return
        q, t = self.current_query(), self.take("search")
        self.wanted, self.wanted_video = q, self.video
        self.pages.setCurrentIndex(0)
        self.results.clear()
        self.center_title.setText(f"{q.show.title} · S{q.season:02d}E{q.episode:02d}")
        self.say("Interrogation des sources…")
        reference = self.video.name if self.video else ""

        def show(r, final):
            if t != self.ticket["search"]:
                return
            self.fill(r.hits)
            problems = " · ".join(f"{k} : {v}" for k, v in r.errors.items())
            count = f"{len(r.hits)} sous-titre{'s' if len(r.hits) > 1 else ''}" if r.hits else "Aucun sous-titre"
            if final:
                self.say(count + " trouvé" + ("s" if len(r.hits) > 1 else "") + "." + (f"  {problems}" if problems else ""))
            elif r.hits:
                self.say(f"{count}, recherche en cours…")

        Job(lambda report: self.service.search(q, reference, report), lambda r: show(r, True),
            lambda e: self.say(e) if t == self.ticket["search"] else None, lambda r: show(r, False))

    def open_link(self):
        url = self.link.text().strip()
        if not url or not self.online:
            return
        t = self.take("search")
        self.wanted = None
        self.pages.setCurrentIndex(0)
        self.results.clear()
        self.center_title.setText("Lien collé")
        self.say("Lecture de la page…")

        def done(hits):
            if t == self.ticket["search"]:
                self.fill(hits)
                self.say(f"{len(hits)} fichier(s) de sous-titres dans cette page." if hits else "Aucun fichier de sous-titres sur cette page.")

        Job(lambda _: self.service.link.inspect(url), done, lambda e: self.say(e) if t == self.ticket["search"] else None)

    def open_hit(self, item, _=None):
        """Attend que la selection se pose : parcourir la liste au clavier ne telecharge pas tout."""
        self.take("open")
        if item:
            self.clear_preview("Téléchargement et analyse…")
            self.opening.start()

    def open_selected(self):
        item = self.results.currentItem()
        if not item:
            return
        hit: Hit = item.data(0, Qt.ItemDataRole.UserRole)
        season, episode, t = self.season.value(), self.episode.value(), self.take("open")
        # Le nom du fichier se decide ici : changer d'episode ensuite ne renomme pas ce sous-titre.
        target = Target(self.wanted.show.title, self.wanted.season, self.wanted.episode, self.wanted_video) if self.wanted else None
        if self.wanted:
            season, episode = self.wanted.season, self.wanted.episode

        def done(sub):
            if t != self.ticket["open"]:
                return
            self.sub, self.lines = (sub, hit, target), cues(sub)
            self.slider.setRange(0, max(0, len(self.lines) - 1))
            self.slider.setValue(0)
            self.show_cue(0)
            name = re.sub(r"([._-])", "\\1\u200b", hit.release)  # points de coupure pour les noms sans espace
            self.info.setText(f"{name}\n{sub.cues} répliques, format {sub.ext.upper()}")
            removed = f" {sub.removed} élément{'s' if sub.removed > 1 else ''} indésirable{'s' if sub.removed > 1 else ''} retiré{'s' if sub.removed > 1 else ''}." if sub.removed else ""
            self.safety.setText("Analysé dans le bac à sable et réécrit proprement." + removed)
            self.refresh_buttons()

        def failed(message):
            if t == self.ticket["open"]:
                self.clear_preview(message)

        Job(lambda _: self.service.open(hit, season, episode), done, failed)

    def clear_preview(self, hint: str):
        self.sub, self.lines = None, []
        self.slider.setRange(0, 0)
        self.code.setText("")
        self.info.setText("")
        self.safety.setText("")
        self.screen_.show_text("", hint)
        self.refresh_buttons()

    def show_cue(self, i: int):
        if 0 <= i < len(self.lines):
            self.code.setText(self.lines[i][0])
            self.screen_.show_text(self.lines[i][1])

    def save(self):
        if not self.sub:
            return
        sub, hit, target = self.sub
        if target is None:  # lien colle : c'est l'utilisateur qui dit de quel episode il s'agit
            target = Target(self.show_.title if self.show_ else "Sous-titres", self.season.value(), self.episode.value(), self.video)
        Job(lambda _: self.service.save(sub, hit.lang, target), self.saved, self.say)

    def saved(self, path: Path):
        self.last_folder = path.parent
        self.open_folder.show()
        self.say(f"Enregistré : {path.name}")

    # ── telechargements en serie ──

    def grab_season(self):
        season = self.season.value()
        eps = [e for e in self.episodes if e.season == season]
        show, langs = self.show_, tuple(self.service.settings.langs)
        if eps and show:
            self.run_batch(f"{show.title} · saison {season}", [
                (f"S{e.season:02d}E{e.number:02d}", lambda e=e: (Query(show, e.season, e.number, langs), Target(show.title, e.season, e.number)))
                for e in eps])

    def grab_videos(self, files: list[Path]):
        langs, cache = tuple(self.service.settings.langs), {}

        def resolve(f: Path):
            title, season, episode = parse_video(f.stem)
            if not title or episode is None:
                raise NetError("Titre ou numéro d'épisode introuvable dans le nom.")
            if title not in cache:
                cache[title] = next(iter(self.service.catalog.search(title)), None)
            if cache[title] is None:
                raise NetError("Série inconnue.")
            return Query(cache[title], season or 1, episode, langs), Target(title, season or 1, episode, f)

        self.run_batch(f"{len(files)} vidéos", [(f.name, lambda f=f: resolve(f)) for f in files])

    def run_batch(self, title: str, tasks: list):
        self.stop.clear()
        self.batching = True
        self.take("search")
        self.pages.setCurrentIndex(1)
        self.center_title.setText(title)
        self.batch.clear()
        for name, _ in tasks:
            self.batch.addTopLevelItem(QTreeWidgetItem([name, "En attente"]))
        self.stop_button.show()
        self.refresh_buttons()

        def work(report):
            good = 0
            for i, (_, prepare) in enumerate(tasks):
                if self.stop.is_set():
                    break
                report((i, "Recherche…", None))
                try:
                    q, target = prepare()
                    if present := self.service.existing(target, q.langs[0]):
                        report((i, f"Déjà présent · {present.name}", None))
                        continue
                    path, hit = self.service.grab(q, target, target.video.name if target.video else "")
                    good += 1
                    report((i, f"{LANGS[hit.lang].name if hit.lang else '?'} · {path.name}", path))
                except RouteBlocked:
                    raise
                except (NetError, GuardError) as e:
                    report((i, str(e), None))
                self.stop.wait(1.0)  # menager les sites
            return good

        def progress(p):
            i, text, path = p
            item = self.batch.topLevelItem(i)
            if item:
                item.setText(1, text)
                item.setForeground(1, QColor(GREEN if path else TEXT))
                self.batch.scrollToItem(item)
            if path:
                self.saved(path)

        def end(message):
            self.batching = False
            self.stop_button.hide()
            self.refresh_buttons()
            self.say(message)

        Job(work, lambda n: end(f"{n} sous-titre(s) enregistré(s) sur {len(tasks)}."), end, progress)

    # ── glisser-deposer ──

    def dragEnterEvent(self, e):
        if e.mimeData().hasUrls() and any(u.isLocalFile() for u in e.mimeData().urls()):
            e.acceptProposedAction()

    def dropEvent(self, e):
        files: list[Path] = []
        for u in e.mimeData().urls():
            p = Path(u.toLocalFile()) if u.isLocalFile() else None
            if p and p.is_dir():
                files += sorted(f for f in p.iterdir() if f.suffix.lower() in VIDEO)
            elif p and p.suffix.lower() in VIDEO:
                files.append(p)
        self.take_videos(files[:500])

    def take_videos(self, files: list[Path]):
        if not files:
            self.say("Aucune vidéo reconnue.")
        elif not self.online:
            self.say("La connexion n'est pas prête.")
        elif self.batching:
            self.say("Un téléchargement en série est déjà en cours.")
        elif len(files) > 1:
            self.grab_videos(files)
        else:
            title, season, episode = parse_video(files[0].stem)
            self.query.setText(title)
            self.season.setValue(season or 1)
            self.episode.setValue(episode or 1)
            self.video, self.video_episode = files[0], (season or 1, episode or 1)
            self.refresh_where()
            self.find_show(then=self.search)

    def closeEvent(self, e):
        self.stop.set()
        for k in self.ticket:
            self.take(k)
        self.hide()
        self.service.close()
        QThreadPool.globalInstance().waitForDone(3000)
        e.accept()


def make_app() -> QApplication:
    app = QApplication.instance() or QApplication(sys.argv[:1])
    app.setApplicationName("SubVeil")
    app.setStyle("Fusion")
    p = QPalette()
    for role, color in ((QPalette.ColorRole.Window, INK), (QPalette.ColorRole.Base, INK), (QPalette.ColorRole.Button, "#2c3b4c"),
                        (QPalette.ColorRole.AlternateBase, PANEL), (QPalette.ColorRole.ToolTipBase, PANEL),
                        (QPalette.ColorRole.Text, TEXT), (QPalette.ColorRole.WindowText, TEXT), (QPalette.ColorRole.ButtonText, TEXT),
                        (QPalette.ColorRole.ToolTipText, TEXT), (QPalette.ColorRole.PlaceholderText, "#8496a9"),
                        (QPalette.ColorRole.Highlight, YELLOW), (QPalette.ColorRole.HighlightedText, "#1b1b12"),
                        (QPalette.ColorRole.Accent, YELLOW)):
        p.setColor(role, QColor(color))
    app.setPalette(p)
    app.setStyleSheet(STYLE)
    QThreadPool.globalInstance().setMaxThreadCount(8)
    return app


def main() -> int:
    app = make_app()
    window = Window(Service())
    window.show()
    code = app.exec()
    # Tout est enregistre et Tor est arrete : inutile d'attendre une requete encore en vol.
    os._exit(code)
