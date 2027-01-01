"""Analyse des journaux de maintenance (CBS.log, CbsPersist_*, dism.log).

Python pur, sans appel Windows : testable partout.

Principe : les journaux sont relus dans l'ordre chronologique et le DERNIER contrôle complet du
magasin fait foi. Une corruption ancienne, réparée depuis, n'est donc plus signalée ; une
corruption réapparue après une réparation l'est de nouveau.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Callable, Iterable, Iterator, Optional

BLOCK = 8 * 1024 * 1024

# Jetons recherchés (en minuscules) avant tout découpage en lignes : la très grande majorité des
# lignes est ainsi écartée sans jamais être décodée.
_TOKENS = (
    b"0x8", b"cbs_e_", b"error_sxs_", b"status_sxs_", b"(p)", b"(fix)",
    b"total detected corruption", b"total repaired corruption", b"total operation time",
    b"operation: detect", b"operation result", b"last successful step",
    b"checking system update readiness", b"missing replacement",
    b"[sr] cannot repair", b"[sr] repairing", b"[sr] could not reproject",
    b"[sr] beginning verify", b"[sr] verify complete",
)

_RX_TS = re.compile(r"^(\d{4}-\d\d-\d\d)[ T](\d\d:\d\d:\d\d)")
_RX_TS_B = re.compile(rb"\d{4}-\d\d-\d\d[ T]\d\d:\d\d:\d\d")
# Lignes retenues dans le rapport comme « lignes d'erreur »
_RX_ERROR = re.compile(
    r"\[HRESULT\s*=\s*0x8|CBS_E_[A-Z_]+|ERROR_SXS_[A-Z_]+|STATUS_SXS_[A-Z_]+|\(p\)\s|\(fix\)\s"
    r"|Total (?:Detected|Repaired|Operation)|\[SR\] Cannot repair|\[SR\] Could not reproject"
    r"|Missing replacement|Error:?\s+0x8[0-9a-f]{7}|\bhr:\s*0x8[0-9a-f]{7}", re.I)
_RX_HR = re.compile(r"(?:HRESULT\s*=\s*|Error:?\s+|\bhr:\s*)(0x[0-9a-f]{8})", re.I)
_RX_KB = re.compile(
    r"(Package_(?:\d+_)?for_(?:KB\d+|RollupFix|ServicingStack_\d+|DotNetRollup[^~]*)~[^\s,\]\)]+)", re.I)
_RX_KB_CTX = re.compile(r"fail|error|corrupt|0x8", re.I)
RX_SESSION = re.compile(r"\b(\d{8}_\d{6,10})\b")
RX_SESSION_CTX = re.compile(r"0x800f0840|0x800f082f|SESSION_CORRUPT|EXCLUSIVE_WOULD_MERGE", re.I)
# (p)<tab>CSI Manifest Corrupt<tab>(w)<tab>(Fixed)<tab>composant\fichier : zéro, un ou PLUSIEURS drapeaux
_RX_ITEM = re.compile(
    r"\((?P<tag>p|fix)\)\s+(?P<type>(?:CSI|CBS)[^\t(]*?)(?=\t|\s{2,}|\s*\()"
    r"(?P<flags>(?:\s*\([^)\t]*\))*)\s*(?P<item>[^\s(].*?)\s*$", re.I)
_RX_VER = re.compile(r"(?:_|~)(\d+\.\d+\.\d+\.\d+)(?:_|$)")
_RX_NUM = re.compile(r":\s*(-?\d+)")
_RX_RESULT = re.compile(r"Operation result:\s*(0x[0-9a-f]+)", re.I)
_SR_GAP = timedelta(minutes=30)


@dataclass(frozen=True)
class Item:
    """Élément du magasin signalé corrompu ou réparé."""
    type: str
    component: str
    file: str
    version: str
    log: str
    when: Optional[datetime]

    @property
    def key(self) -> str:
        return f"{self.component}\\{self.file}|{self.type}".lower()


@dataclass
class Seen:
    """Nombre d'occurrences et date de la dernière."""
    count: int = 0
    last: Optional[datetime] = None

    def add(self, when: Optional[datetime]) -> None:
        self.count += 1
        if when and (self.last is None or when > self.last):
            self.last = when


@dataclass
class Scan:
    """Résumé d'un contrôle « Checking System Update Readiness »."""
    start: Optional[datetime]
    log: str
    operation: str = ""
    result: str = ""
    detected: Optional[int] = None
    repaired: Optional[int] = None
    step: str = ""
    items: dict = field(default_factory=dict)

    @property
    def complete(self) -> bool:
        """DISM est allé au bout : résultat 0, ou dernière étape annoncée comme la fin de l'opération.

        Le libellé de cette étape varie selon les versions de Windows : il ne suffit pas à lui seul.
        """
        return self.detected is not None and self.repaired is not None and (
            self.result == "0x00000000" or "entire operation completes" in self.step.lower())

    @property
    def clean(self) -> bool:
        return self.complete and not self.items and self.detected <= self.repaired


@dataclass
class Analysis:
    files: list = field(default_factory=list)
    error_lines: list = field(default_factory=list)
    hresults: dict = field(default_factory=dict)      # "0x800F081F" -> Seen
    kb_packages: dict = field(default_factory=dict)   # nom -> Seen
    sessions: dict = field(default_factory=dict)      # identifiant -> Seen
    problems: dict = field(default_factory=dict)
    fixed: dict = field(default_factory=dict)
    open_items: dict = field(default_factory=dict)
    totals: list = field(default_factory=list)
    scans: list = field(default_factory=list)
    sr_cannot: list = field(default_factory=list)     # dernière exécution de SFC uniquement
    sr_repaired: list = field(default_factory=list)
    unreadable: list = field(default_factory=list)
    bytes_read: int = 0

    @property
    def unresolved(self) -> list:
        return sorted(self.open_items.values(), key=lambda i: (i.version, i.component, i.file))

    @property
    def last_clean_scan(self) -> Optional[datetime]:
        """Date du dernier contrôle complet, s'il n'a rien laissé de corrompu."""
        for s in reversed(self.scans):
            if s.complete:
                return s.start if s.clean else None
        return None


def parse_ts(line: str) -> Optional[datetime]:
    m = _RX_TS.match(line)
    if not m:
        return None
    try:
        return datetime.strptime(f"{m[1]} {m[2]}", "%Y-%m-%d %H:%M:%S")
    except ValueError:
        return None


def decode(raw: bytes) -> str:
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw.decode("cp1252", "replace")


def iter_candidates(path: str, tokens: Iterable[bytes] = _TOKENS) -> Iterator[tuple]:
    """Rend (date, ligne) pour chaque ligne contenant un jeton.

    Une ligne sans horodatage (message sur plusieurs lignes) hérite de celui qui la précède.
    """
    tokens = tuple(tokens)
    carry = b""
    inherited: Optional[datetime] = None
    with open(path, "rb", buffering=0) as fh:
        first = True
        while True:
            data = fh.read(BLOCK)
            if first and data.startswith(b"\xef\xbb\xbf"):
                data = data[3:]
            first = False
            if not data:
                block, carry = carry, b""
                if not block:
                    return
            else:
                cut = data.rfind(b"\n") + 1
                if not cut:
                    carry += data
                    continue
                block, carry = carry + data[:cut], data[cut:]
            low = block.lower()
            starts = set()
            for tok in tokens:
                pos = low.find(tok)
                while pos >= 0:
                    starts.add(low.rfind(b"\n", 0, pos) + 1)
                    nl = low.find(b"\n", pos)
                    if nl < 0:
                        break
                    pos = low.find(tok, nl)
            prev_end = 0
            for s in sorted(starts):
                e = block.find(b"\n", s)
                e = len(block) if e < 0 else e
                raw = block[s:e].rstrip(b"\r")
                line = decode(raw)
                when = parse_ts(line)
                if when is None:
                    when = _previous_ts(block, s, prev_end) or inherited
                if when is not None:
                    inherited = when
                prev_end = e
                yield when, line
            tail = _previous_ts(block, len(block), prev_end)
            if tail is not None:
                inherited = tail
            if not data:
                return


def _previous_ts(block: bytes, pos: int, floor: int) -> Optional[datetime]:
    """Dernier horodatage de début de ligne dans block[floor:pos], en remontant."""
    end = pos
    while end > floor:
        start = block.rfind(b"\n", floor, end - 1) + 1
        if start <= 0 or start < floor:
            start = floor
        if _RX_TS_B.match(block, start) and (start == 0 or block[start - 1:start] == b"\n"):
            return parse_ts(block[start:start + 19].decode("ascii", "replace"))
        if start <= floor:
            return None
        end = start
    return None


def parse_item(line: str, log: str = "", when: Optional[datetime] = None) -> Optional[tuple]:
    """Rend (réparé ?, Item) pour une ligne (p) / (fix), sinon None."""
    m = _RX_ITEM.search(line)
    if not m:
        return None
    text = m["item"]
    comp, _, fname = text.partition("\\")
    v = _RX_VER.search(comp)
    fixed = m["tag"].lower() == "fix" or "(fixed)" in m["flags"].lower()
    return fixed, Item(" ".join(m["type"].split()), comp, fname, v[1] if v else "", log, when)


def analyze(files: Iterable[str], since: Optional[datetime] = None,
            on_file: Optional[Callable[[str], None]] = None) -> Analysis:
    """Analyse complète, sans arrêt à la première erreur. `files` : du plus ancien au plus récent."""
    a = Analysis()
    scan: Optional[Scan] = None
    last_sr: Optional[datetime] = None
    for path in files:
        leaf = os.path.basename(path)
        if on_file:
            on_file(path)
        try:
            a.bytes_read += os.path.getsize(path)
            a.files.append(path)
            scan = None
            for when, line in iter_candidates(path):
                if since and (when is None or when < since):
                    continue
                low = line.lower()

                if "[sr] " in low:
                    if when and last_sr and when - last_sr > _SR_GAP:
                        a.sr_cannot.clear()
                        a.sr_repaired.clear()
                    last_sr = when or last_sr
                    if "[sr] cannot repair" in low:
                        a.sr_cannot.append(line.strip())
                    elif "[sr] repairing corrupted file" in low:
                        a.sr_repaired.append(line.strip())
                    elif "[sr] could not reproject" not in low:
                        continue

                if "checking system update readiness" in low:
                    scan = Scan(when, leaf)
                    a.scans.append(scan)
                    continue
                if scan is not None:
                    if "operation: detect" in low:
                        scan.operation = line.split("peration:", 1)[1].strip()
                    elif "last successful step" in low:
                        scan.step = line[low.index("last successful step"):].partition(":")[2].strip()
                    elif "total detected corruption" in low:
                        m = _RX_NUM.search(line, low.index("total detected"))
                        scan.detected = int(m[1]) if m else None
                    elif "total repaired corruption" in low:
                        m = _RX_NUM.search(line, low.index("total repaired"))
                        scan.repaired = int(m[1]) if m else None
                    m = _RX_RESULT.search(line)
                    if m:
                        scan.result = "0x" + m[1][2:].upper().zfill(8)
                    if scan.complete:           # contrôle complet : il remplace l'état antérieur
                        a.open_items = dict(scan.items)

                if not _RX_ERROR.search(line):
                    continue
                a.error_lines.append(f"[{leaf}] {line}")
                for h in _RX_HR.findall(line):
                    a.hresults.setdefault("0x" + h[2:].upper(), Seen()).add(when)
                mk = _RX_KB.search(line)
                if mk and _RX_KB_CTX.search(line):
                    a.kb_packages.setdefault(mk[1], Seen()).add(when)
                if RX_SESSION_CTX.search(line):
                    for sid in RX_SESSION.findall(line):
                        a.sessions.setdefault(sid, Seen()).add(when)
                if "total detected" in low or "total repaired" in low or "total operation" in low:
                    a.totals.append(f"[{leaf}] {line.strip()}")

                parsed = parse_item(line, leaf, when)
                if parsed:
                    is_fixed, item = parsed
                    if is_fixed:
                        a.fixed[item.key] = item
                        a.open_items.pop(item.key, None)
                        if scan is not None:
                            scan.items.pop(item.key, None)
                    else:
                        a.problems[item.key] = item
                        a.open_items[item.key] = item
                        a.fixed.pop(item.key, None)
                        if scan is not None:
                            scan.items[item.key] = item
        except OSError as exc:
            a.unreadable.append((path, str(exc)))
    return a


def grep(path: str, pattern: re.Pattern, tokens: Iterable[bytes],
         since: Optional[datetime] = None) -> list:
    """Lignes de `path` contenant un jeton et vérifiant `pattern`, depuis `since`."""
    return [line for when, line in iter_candidates(path, tokens)
            if pattern.search(line) and (since is None or (when is not None and when >= since))]


@dataclass
class VersionProfile:
    groups: dict
    max_revision: int


def version_profile(items: Iterable[Item], os_build: int) -> VersionProfile:
    """Répartition par version et révision la plus haute pour la build du serveur."""
    groups: dict = {}
    top = 0
    for i in items:
        if not i.version:
            continue
        groups[i.version] = groups.get(i.version, 0) + 1
        parts = [int(x) for x in i.version.split(".")]
        if parts[2] == os_build:
            top = max(top, parts[3])
    return VersionProfile(dict(sorted(groups.items(), key=lambda kv: [int(x) for x in kv[0].split(".")])), top)
