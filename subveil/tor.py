"""Trouve Tor, ou lance celui qui est installe. Ne telecharge jamais rien."""
from __future__ import annotations

import os
import queue
import re
import shutil
import socket
import subprocess
import threading
import time
from pathlib import Path

from .config import home
from .net import socks_alive

PORTS = (9050, 9150)


def running_port() -> int:
    return next((p for p in PORTS if socks_alive("127.0.0.1", p)), 0)


def find_exe() -> Path | None:
    user = Path.home()
    candidates = [
        user / "scoop/apps/tor/current/tor.exe",
        user / "scoop/apps/tor/current/tor/tor.exe",
        user / "Desktop/Tor Browser/Browser/TorBrowser/Tor/tor.exe",
        user / "OneDrive/Desktop/Tor Browser/Browser/TorBrowser/Tor/tor.exe",
        user / "scoop/apps/tor-browser/current/Browser/TorBrowser/Tor/tor.exe",
        Path("C:/Program Files/Tor Browser/Browser/TorBrowser/Tor/tor.exe"),
        Path("C:/Program Files/Tor/tor.exe"),
    ]
    found = next((c for c in candidates if c.is_file()), None)
    if found:
        return found
    which = shutil.which("tor")
    return Path(which) if which else None


class TorProcess:
    """Tor prive a l'app : port local aleatoire, arrete avec elle."""

    def __init__(self):
        self._proc: subprocess.Popen | None = None
        self.port = 0

    def start(self, exe: Path, progress=lambda pct: None, timeout: float = 90) -> int:
        if self._proc and self._proc.poll() is None:
            return self.port
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        data = home() / "tor"
        data.mkdir(parents=True, exist_ok=True)
        empty = data / "torrc"
        empty.write_text("", "utf-8")
        self._proc = subprocess.Popen(
            [str(exe), "-f", str(empty), "--defaults-torrc", str(empty),
             "--SocksPort", f"127.0.0.1:{port} IsolateSOCKSAuth", "--ControlPort", "0", "--ClientOnly", "1",
             "--DataDirectory", str(data), "--__OwningControllerProcess", str(os.getpid()),
             "--Log", "notice stdout"],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            creationflags=subprocess.CREATE_NO_WINDOW)
        lines: queue.Queue[bytes | None] = queue.Queue()

        def pump(out):
            for line in out:
                lines.put(line)
            lines.put(None)

        threading.Thread(target=pump, args=(self._proc.stdout,), daemon=True).start()
        end = time.monotonic() + timeout
        while (left := end - time.monotonic()) > 0:
            try:
                line = lines.get(timeout=left)
            except queue.Empty:
                break
            if line is None:
                break
            m = re.search(rb"Bootstrapped (\d+)%", line)
            if m:
                progress(int(m[1]))
                if m[1] == b"100":
                    self.port = port
                    return port
        self.stop()
        raise RuntimeError("Tor n'a pas réussi à se connecter.")

    def stop(self) -> None:
        if self._proc and self._proc.poll() is None:
            self._proc.terminate()
            try:
                self._proc.wait(5)
            except subprocess.TimeoutExpired:
                self._proc.kill()
        self._proc, self.port = None, 0
