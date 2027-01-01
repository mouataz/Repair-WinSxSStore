"""Contexte partagé, constantes et exécution des outils Windows."""

from __future__ import annotations

import codecs
import os
import platform
import re
import subprocess
import sys
import threading
from dataclasses import dataclass, field
from datetime import datetime
from typing import Callable, Optional

from . import winapi

INFO, OK, WARN, ERR, STEP, TOOL = "INFO", "OK", "WARN", "ERR", "STEP", "TOOL"

CBS = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing"
SESSIONS_PENDING = CBS + r"\SessionsPending"
DEFAULT_QUARANTINE = r"C:\Temp"
DEFAULT_SESSIONS = ("31296043_473424606", "31296045_1639585401",
                    "31296418_2737855021", "31296420_1172554704")

# Source : Microsoft, « Tip of the Day: CBS Servicing States Chart - Refresher »
CBS_STATES = {
    0x00: "Absent", 0x05: "Uninstall Pending", 0x10: "Resolving", 0x20: "Resolved",
    0x30: "Staging", 0x40: "Staged", 0x50: "Superseded", 0x60: "Install Pending",
    0x65: "Partially Installed", 0x70: "Installed", 0x80: "Permanent"}
CBS_ABNORMAL = {0x05, 0x10, 0x30, 0x60, 0x65}     # Staged / Superseded / Permanent sont normaux

HINTS = {
    "0x800F081F": "Source introuvable (CBS_E_SOURCE_MISSING) : fournir une source dont build ET UBR correspondent.",
    "0x800F0805": "Package invalide ou introuvable (CBS_E_INVALID_PACKAGE).",
    "0x800F0906": "Téléchargement des fichiers source impossible (WU/WSUS inaccessible).",
    "0x800F0907": "Téléchargement bloqué par stratégie de groupe (installation de composants / source de réparation).",
    "0x800F0915": "Contenu de réparation introuvable.",
    "0x800F0954": "Contenu non fourni par WSUS (CBS_E_INVALID_WINDOWS_UPDATE_COUNT_WSUS) : utiliser une source locale.",
    "0x800F0831": "Package prérequis absent du magasin (CBS_E_STORE_CORRUPTION).",
    "0x800F0840": "Session CBS corrompue (CBS_E_SESSION_CORRUPT).",
    "0x800F082F": "Session exclusive en attente (CBS_E_EXCLUSIVE_WOULD_MERGE).",
    "0x80073712": "Magasin endommagé / manifeste manquant (ERROR_SXS_COMPONENT_STORE_CORRUPT).",
    "0x80070BC9": "Redémarrage requis avant toute maintenance (ERROR_FAIL_REBOOT_REQUIRED).",
    "0x80070002": "Fichier introuvable (souvent bénin dans CBS.log, à corréler).",
    "0x8007051D": "Jeton d'emprunt d'identité absent (ERROR_NO_IMPERSONATION_TOKEN).",
    "0x8007000D": "Données non valides (ERROR_INVALID_DATA).",
    "0x80070490": "Élément introuvable (ERROR_NOT_FOUND, souvent bénin dans CBS.log, à corréler).",
    "0xC1900210": "Analyse de compatibilité : aucun problème trouvé.",
    "0xC1900208": "Analyse de compatibilité : problème bloquant (application/pilote incompatible).",
    "0xC1900204": "Le choix de migration demandé n'est pas disponible (édition différente ?).",
}
CRITICAL_HRESULTS = ("0x800F081F", "0x800F0915", "0x800F0831", "0x800F0840", "0x800F082F", "0x80073712")
SESSION_HRESULTS = ("0x800F0840", "0x800F082F")


class RepairError(Exception):
    """Erreur attendue, à montrer telle quelle à l'utilisateur."""


def hexcode(code: int) -> str:
    return f"0x{code & 0xFFFFFFFF:08X}"


def hint(code: str) -> str:
    return HINTS.get("0x" + code[2:].upper(), "") if code else ""


def stamp() -> str:
    return datetime.now().strftime("%Y%m%d_%H%M%S")


@dataclass(frozen=True)
class OsInfo:
    caption: str
    edition: str
    installation: str       # « Server » ou « Server Core »
    major: int
    minor: int
    build: int
    ubr: int

    @property
    def version(self) -> str:
        return f"{self.major}.{self.minor}.{self.build}.{self.ubr}"

    @classmethod
    def detect(cls) -> "OsInfo":
        cv = winapi.values(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion")
        v = sys.getwindowsversion().platform_version
        major, minor = cv.get("CurrentMajorVersionNumber"), cv.get("CurrentMinorVersionNumber")
        if major is None or minor is None:       # valeurs absentes avant Windows Server 2016
            old = re.fullmatch(r"(\d+)\.(\d+)", str(cv.get("CurrentVersion", "")))
            major, minor = (int(old[1]), int(old[2])) if old else v[:2]
        build = int(cv.get("CurrentBuildNumber") or v[2])
        name = cv.get("ProductName", "Windows")
        if build >= 22000:
            name = name.replace("Windows 10", "Windows 11")
        return cls(name, cv.get("EditionID", "?"), cv.get("InstallationType", "?"),
                   major, minor, build, int(cv.get("UBR", 0)))


@dataclass
class Source:
    kind: str                       # WIM, ESD ou Folder
    path: str
    index: Optional[int]
    version: str
    revision: int

    @property
    def argument(self) -> str:
        if self.kind == "Folder":
            return f"/Source:{quote(self.path)}"
        return f'/Source:"{self.kind}:{checked(self.path)}:{self.index}"'

    @property
    def display(self) -> str:
        where = self.path if self.index is None else f"{self.path} : index {self.index}"
        return f"{self.kind} {where} (v{self.version})"


@dataclass
class ToolResult:
    code: int
    log: str = ""
    output: list = field(default_factory=list)

    @property
    def hex(self) -> str:
        return hexcode(self.code)

    @property
    def ok(self) -> bool:
        return self.code in (0, 3010)

    @property
    def reboot(self) -> bool:
        return self.code == 3010

    def __str__(self) -> str:
        return f"{self.hex} {hint(self.hex)}".strip()


def checked(text: str) -> str:
    """Refuse les caractères qui permettraient de sortir d'un argument entre guillemets."""
    if any(c in text for c in '"\r\n\0'):
        raise RepairError(f"Caractère interdit dans : {text!r}")
    return text


def quote(path: str) -> str:
    """Met un chemin entre guillemets ; « D:\\ » ne doit pas échapper le guillemet fermant."""
    p = checked(path)
    if p.endswith("\\"):
        p = p.rstrip("\\") if len(p.rstrip("\\")) > 2 else p + "\\"
    return f'"{p}"'


class Context:
    """État de la session. `emit` et `progress` sont fournis par la console ou l'interface."""

    def __init__(self, quarantine: str = DEFAULT_QUARANTINE, persist_days: int = 30,
                 known_sessions=DEFAULT_SESSIONS, log_root: Optional[str] = None,
                 emit: Optional[Callable[[str, str, str], None]] = None,
                 progress: Optional[Callable[[Optional[float]], None]] = None):
        self.root = os.environ.get("SystemRoot", r"C:\Windows")
        self.drive = os.environ.get("SystemDrive", "C:")
        self.quarantine = quarantine
        self.persist_days = persist_days
        self.known_sessions = list(known_sessions)
        self.emit = emit or (lambda t, level, msg: None)
        self.progress = progress or (lambda pct: None)
        self.log_dir = os.path.join(log_root or self.drive + "\\", f"WinSxS_Repair_Logs_{stamp()}")
        os.makedirs(self.log_dir, exist_ok=True)
        self.session_log = os.path.join(self.log_dir, "Session_Repair.log")
        self._lock = threading.Lock()
        self.computer = platform.node()
        self.os = OsInfo.detect()
        self.sources: list = []
        self.mounted_isos: list = []
        self.mounted_images: list = []
        self.last_audit = None

    # --- chemins
    @property
    def cbs_log(self): return os.path.join(self.root, "Logs", "CBS", "CBS.log")
    @property
    def dism_log(self): return os.path.join(self.root, "Logs", "DISM", "dism.log")
    @property
    def sessions_dir(self): return os.path.join(self.root, "servicing", "Sessions")
    @property
    def packages_dir(self): return os.path.join(self.root, "servicing", "Packages")
    @property
    def pending_xml(self): return os.path.join(self.root, "WinSxS", "pending.xml")
    @property
    def bad_sessions_dir(self): return os.path.join(self.quarantine, "BadSessions")

    def tool(self, name: str) -> str:
        return os.path.join(self.root, "System32", name)

    # --- messages
    def say(self, message: str, level: str = INFO) -> None:
        t = datetime.now().strftime("%H:%M:%S")
        with self._lock:
            try:
                with open(self.session_log, "a", encoding="utf-8-sig") as fh:
                    fh.write(f"[{t}] [{level}] {message}\n")
            except OSError:
                pass
        self.emit(t, level, message)

    # --- exécution
    def run(self, exe: str, args: str = "", echo: bool = True, env: Optional[dict] = None,
            track: bool = True) -> ToolResult:
        """Lance un outil et diffuse sa sortie ; les pourcentages alimentent la progression.

        `args` est la ligne de commande brute : DISM attend /Clef:"valeur", forme que
        subprocess.list2cmdline() ne produit pas.
        """
        path = exe if os.path.isabs(exe) else self.tool(exe)
        if echo:
            self.say(f"{os.path.basename(path)} {args}", INFO)
        flags = subprocess.CREATE_NO_WINDOW if winapi.IS_WINDOWS else 0
        try:
            proc = subprocess.Popen(f'"{path}" {args}'.strip(), stdin=subprocess.DEVNULL,
                                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                    creationflags=flags, env=env)
        except OSError as exc:
            raise RepairError(f"Lancement impossible de {path} : {exc}") from exc
        lines = []
        with proc.stdout:
            for line in decoded_lines(proc.stdout):
                pct = percent(line)
                if pct is not None:
                    if track:
                        self.progress(pct)
                    continue
                lines.append(line)
                if echo:
                    self.say(line, TOOL)
        code = proc.wait()
        if track:
            self.progress(None)
        return ToolResult(code, output=lines)

    def dism(self, args: str, log_name: str, echo: bool = True, track: bool = True) -> ToolResult:
        log = os.path.join(self.log_dir, re.sub(r"[^\w.-]", "_", log_name))
        r = self.run("dism.exe", f"{args} /LogPath:{quote(log)}", echo=echo, track=track)
        r.log = log
        return r

    def powershell(self, script: str, **variables: str) -> ToolResult:
        """Court script PowerShell ; les données passent par l'environnement, jamais dans le code."""
        env = {**os.environ, **{f"WSR_{k.upper()}": v for k, v in variables.items()}}
        exe = os.path.join(self.root, "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
        return self.run(exe, "-NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "
                        f'"{checked(script)}"', echo=False, env=env)


_RX_PCT = re.compile(r"(\d{1,3}(?:[.,]\d+)?)\s?%")
_RX_NOT_PCT = re.compile(r"error|erreur|0x8", re.I)


def percent(line: str) -> Optional[float]:
    if len(line) >= 90 or _RX_NOT_PCT.search(line):
        return None
    m = _RX_PCT.search(line)
    return min(100.0, float(m[1].replace(",", "."))) if m else None


def decoded_lines(stream):
    """Découpe sur CR ou LF. Les octets nuls trahissent l'UTF-16 (cas de sfc.exe redirigé)."""
    decoder, pending = None, ""
    while True:
        data = stream.read1(65536)
        if decoder is None and data:
            enc = "utf-16-le" if b"\0" in data[:64] else ("oem" if winapi.IS_WINDOWS else "utf-8")
            decoder = codecs.getincrementaldecoder(enc)("replace")
        if decoder is not None:
            pending += decoder.decode(data, final=not data)
        *complete, pending = re.split(r"[\r\n]", pending)
        if not data:
            complete.append(pending)
        for part in complete:
            text = part.strip("\ufeff\0 \t\b")
            if text:
                yield text
        if not data:
            return
