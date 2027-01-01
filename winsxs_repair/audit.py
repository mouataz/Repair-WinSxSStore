"""Audit global, rapport et plan de remédiation."""

from __future__ import annotations

import csv
import glob
import json
import os
import re
import time
from concurrent.futures import ThreadPoolExecutor, wait
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Optional
from xml.parsers import expat

from . import APP_NAME, __version__, logs, winapi
from .core import (CBS, CBS_ABNORMAL, CBS_STATES, CRITICAL_HRESULTS, ERR, OK, SESSION_HRESULTS,
                   SESSIONS_PENDING, STEP, WARN, Context, hint)

CRITIQUE, ELEVE, MOYEN = "CRITIQUE", "ÉLEVÉ", "MOYEN"
SERVICES = ("TrustedInstaller", "wuauserv", "bits", "cryptsvc")

PLAN = {
    "DISK": "Libérer de l'espace disque sur le volume système (> 15 Go conseillés).",
    "UNLOCK": "Lever le verrou SessionsPending (Exclusive=0) et isoler les sessions XML corrompues, puis REDÉMARRER.",
    "REBOOT": "Redémarrer le serveur pour finaliser les transactions en attente, puis relancer l'audit.",
    "SERVICES": "Réactiver les services de maintenance désactivés (démarrage manuel ; automatique pour cryptsvc).",
    "RESET": "Réinitialiser services et caches Windows Update (SoftwareDistribution / catroot2).",
    "SOURCE": "Configurer une source locale (ISO/WIM/ESD) de MÊME build et MÊME édition.",
    "PATCHSOURCE": "Créer une source patchée (image + SSU/LCU de l'UBR actuel) pour fournir les payloads récents.",
    "REPAIR": "Exécuter la réparation profonde DISM /RestoreHealth + SFC avec diagnostic post-échec.",
    "INPLACE": "Ultime recours : réparation sur place (in-place repair) avec un média de même version/édition.",
}


@dataclass
class Finding:
    severity: str
    category: str
    message: str
    action: str = ""


@dataclass
class Pending:
    pending_xml: bool
    reboot_pending: bool
    packages_pending: bool
    wu_reboot: bool
    file_rename: bool
    key_present: bool
    exclusive: Optional[int]
    values: dict

    @property
    def locked(self) -> bool:
        return bool(self.exclusive)

    @property
    def reboot(self) -> bool:
        return self.pending_xml or self.reboot_pending or self.wu_reboot


@dataclass
class XmlCheck:
    bad: list = field(default_factory=list)      # (nom, raison, date)
    denied: int = 0
    skipped: int = 0
    checked: int = 0


@dataclass
class PackageReport:
    total: int = 0
    abnormal: list = field(default_factory=list)     # (nom, état, libellé)
    missing_mum: list = field(default_factory=list)
    agent_mum: list = field(default_factory=list)    # .mum absents, mais jamais déposés par UpdateAgent


@dataclass
class Audit:
    date: datetime
    boot: datetime
    pending: Pending
    xml: XmlCheck
    packages: Optional[PackageReport]
    logs: logs.Analysis
    health: str
    versions: logs.VersionProfile
    events: list
    findings: list = field(default_factory=list)
    report: str = ""
    seconds: float = 0

    @property
    def plan(self) -> list:
        """Étapes (clé, texte) dans l'ordre d'exécution."""
        wanted = {f.action for f in self.findings if f.action}
        if wanted & {"SOURCE", "PATCHSOURCE"}:
            wanted.add("REPAIR")
        return [(k, t) for k, t in PLAN.items() if k in wanted]

    @property
    def incomplete(self) -> bool:
        """Un contrôle n'a pas abouti : ne jamais conclure à un magasin sain."""
        return any(f.category == "Audit" for f in self.findings)

    @property
    def verdict(self) -> str:
        """Conclusion lorsque le plan est vide."""
        return "Audit INCOMPLET : aucune conclusion possible, voir les constats." if self.incomplete \
            else "Aucun problème bloquant détecté. Magasin a priori sain."

    @property
    def exit_code(self) -> int:
        """0 : sain ; 1 : constats à traiter ou audit incomplet ; 2 : au moins un constat critique."""
        if any(f.severity == CRITIQUE for f in self.findings):
            return 2
        return 1 if self.plan or self.incomplete else 0


# --- Contrôles élémentaires ------------------------------------------------------------------------
def pending_state(ctx: Context) -> Pending:
    vals = winapi.values(SESSIONS_PENDING)
    return Pending(
        pending_xml=os.path.exists(ctx.pending_xml),
        reboot_pending=winapi.key_exists(CBS + r"\RebootPending"),
        packages_pending=winapi.key_has_content(CBS + r"\PackagesPending"),
        wu_reboot=winapi.key_exists(
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired"),
        file_rename=bool(winapi.value(r"SYSTEM\CurrentControlSet\Control\Session Manager",
                                      "PendingFileRenameOperations")),
        key_present=winapi.key_exists(SESSIONS_PENDING),
        exclusive=vals.get("Exclusive"), values=vals)


def check_sessions(ctx: Context, limit: int = 5000) -> XmlCheck:
    """XML de session vides ou non analysables. Un fichier en cours d'écriture n'est pas une corruption."""
    res = XmlCheck()
    try:
        with os.scandir(ctx.sessions_dir) as it:
            files = [(e.name, e.path, e.stat()) for e in it if e.name.lower().endswith(".xml")]
    except FileNotFoundError:
        return res
    except PermissionError:
        res.denied = 1
        return res
    busy = winapi.service_state("TrustedInstaller") == winapi.RUNNING
    files.sort(key=lambda f: f[2].st_mtime, reverse=True)
    for name, path, st in files[:limit]:
        if busy and time.time() - st.st_mtime < 300:
            res.skipped += 1
            continue
        res.checked += 1
        when = datetime.fromtimestamp(st.st_mtime)
        if st.st_size == 0:
            res.bad.append((name, "Fichier vide (0 octet)", when))
            continue
        try:
            with open(path, "rb") as fh:
                expat.ParserCreate().ParseFile(fh)
        except PermissionError:
            res.denied += 1
        except expat.ExpatError as exc:
            if exc.code in (expat.errors.codes[expat.errors.XML_ERROR_UNKNOWN_ENCODING],):
                continue
            res.bad.append((name, f"XML illisible : {exc}", when))
        except OSError as exc:
            res.bad.append((name, f"Lecture impossible : {exc}", when))
    return res


def package_states(ctx: Context) -> Optional[PackageReport]:
    names = winapi.subkeys(CBS + r"\Packages")
    if not names:
        return None
    try:        # un seul listage du dossier au lieu d'un test d'existence par package
        with os.scandir(ctx.packages_dir) as it:
            mums = {e.name[:-4].lower() for e in it if e.name.lower().endswith(".mum")}
    except OSError:
        mums = None
    rep = PackageReport(total=len(names))
    for name in names:
        state = winapi.value(f"{CBS}\\Packages\\{name}", "CurrentState")
        if not isinstance(state, int):
            continue
        label = CBS_STATES.get(state, "Inconnu")
        if state in CBS_ABNORMAL or state not in CBS_STATES:
            rep.abnormal.append((name, f"0x{state:X}", label))
        if state in (0x70, 0x80) and mums is not None and name.lower() not in mums:
            # Windows 11 : les mises à jour installées par UpdateAgent n'y déposent pas de manifeste.
            # Windows Server : les manifestes sont présents, leur absence reste un signal.
            client = str(winapi.value(f"{CBS}\\Packages\\{name}", "InstallClient") or "")
            agent = ctx.os.installation.lower() == "client" and client.lower().startswith("updateagent")
            (rep.agent_mum if agent else rep.missing_mum).append(name)
    return rep


def log_files(ctx: Context, cbs_only: bool = False, days: Optional[int] = None,
              newer_than: Optional[datetime] = None) -> list:
    """Journaux du plus ancien au plus récent : CbsPersist_* (.cab décompressés), CBS.log, dism.log."""
    days = ctx.persist_days if days is None else days
    limit = newer_than or datetime.now() - timedelta(days=days)
    found = []
    folder = os.path.dirname(ctx.cbs_log)
    if days > 0:
        try:
            entries = [e for e in os.scandir(folder) if e.name.lower().startswith("cbspersist_")]
        except OSError:
            entries = []
        for e in entries:
            when = datetime.fromtimestamp(e.stat().st_mtime)
            low = e.name.lower()
            if when < limit:
                continue
            if low.endswith(".log"):
                found.append((when, e.path))
            elif low.endswith(".cab"):
                dest = os.path.join(ctx.log_dir, "CbsPersist_Extraits", e.name[:-4])
                if not os.path.isdir(dest):
                    os.makedirs(dest)
                    r = ctx.run("expand.exe", f'"{e.path}" -F:* "{dest}"', echo=False, track=False)
                    if not r.ok:
                        ctx.say(f"Décompression impossible de {e.name} (code {r.hex}).", WARN)
                inside = os.listdir(dest)
                if not inside:
                    ctx.say(f"Archive sans contenu lisible, ignorée : {e.name}.", WARN)
                found += [(when, os.path.join(dest, f)) for f in inside]
    files = [p for _, p in sorted(found)]
    if os.path.exists(ctx.cbs_log):
        files.append(ctx.cbs_log)
    if not cbs_only and os.path.exists(ctx.dism_log):
        files.append(ctx.dism_log)
    return files


def read_logs(ctx: Context, since: Optional[datetime] = None, **which) -> logs.Analysis:
    """Analyse des journaux, reprise si Windows les a archivés entre leur listage et leur lecture.

    Le démarrage de la maintenance (même par /CheckHealth) peut renommer CBS.log en CbsPersist_* :
    son contenu serait sinon perdu pour l'audit, sans aucune erreur.
    """
    files = log_files(ctx, **which)
    for _ in range(3):
        result = logs.analyze(files, since)
        now = log_files(ctx, **which)
        if now == files:
            break
        files = now
    return result


SCAN_FILE = "Dernier_Controle_DISM.json"


def analyze_since(ctx: Context, since: datetime) -> logs.Analysis:
    """Analyse limitée à une opération, y compris si CBS.log a été archivé pendant celle-ci."""
    post = read_logs(ctx, since.replace(microsecond=0), cbs_only=True, days=1, newer_than=since)
    last = next((s for s in reversed(post.scans) if s.complete and s.start), None)
    if last:
        with open(os.path.join(ctx.log_dir, SCAN_FILE), "w", encoding="utf-8") as fh:
            json.dump({"start": last.start.isoformat(), "operation": last.operation, "result": last.result, "step": last.step,
                       "detected": last.detected, "repaired": last.repaired, "open": list(last.items)}, fh, indent=2)
    return post


def recall_scans(ctx: Context, lg: logs.Analysis) -> None:
    """Ajoute les contrôles DISM lancés par ce programme dont CBS.log n'a plus la trace."""
    limit = datetime.now() - timedelta(days=ctx.persist_days)
    known = {s.start for s in lg.scans}
    root = os.path.dirname(ctx.log_dir)
    for path in glob.glob(os.path.join(glob.escape(root), "WinSxS_Repair_Logs_*", SCAN_FILE)):
        try:
            with open(path, encoding="utf-8") as fh:
                d = json.load(fh)
            start = datetime.fromisoformat(d["start"])
            scan = logs.Scan(start, os.path.basename(os.path.dirname(path)), d["operation"], d["result"],
                             d["detected"], d["repaired"], d["step"], dict.fromkeys(d["open"]))
        except (OSError, ValueError, KeyError, TypeError):
            continue
        if start >= limit and start not in known:
            known.add(start)
            lg.scans.append(scan)
    lg.scans.sort(key=lambda s: s.start or datetime.min)


def check_health(ctx: Context) -> str:
    """Healthy, Repairable, NonRepairable ou Inconnu."""
    r = ctx.dism("/Online /English /Cleanup-Image /CheckHealth", "CheckHealth.log", echo=False, track=False)
    text = " ".join(r.output).lower()
    if "no component store corruption" in text:
        return "Healthy"
    if re.search(r"(cannot|can't|not) be repaired|not repairable|non-?repairable", text):
        return "NonRepairable"
    if "repairable" in text:
        return "Repairable"
    ctx.say(f"CheckHealth : réponse non reconnue (code {r}). {' '.join(r.output[-2:])}", WARN)
    return "Inconnu"


def setup_events(ctx: Context) -> list:
    """Erreurs du journal Setup sur 30 jours : (date, identifiant, message)."""
    query = "*[System[(Level=2) and TimeCreated[timediff(@SystemTime) <= 2592000000]]]"
    r = ctx.run("wevtutil.exe", f'qe Setup "/q:{query}" /c:50 /rd:true /f:RenderedXml /u:true',
                echo=False, track=False)
    if not r.ok:
        return []
    out = []
    for ev in re.findall(r"<Event\b.*?</Event>", "\n".join(r.output), re.S):
        when = re.search(r"SystemTime=['\"]([^'\"]+)", ev)
        eid = re.search(r"<EventID[^>]*>(\d+)", ev)
        msg = re.search(r"<Message>(.*?)</Message>", ev, re.S)
        out.append((when[1][:19].replace("T", " ") if when else "?", eid[1] if eid else "?",
                    " ".join(msg[1].split()) if msg else ""))
    return out


# --- Audit -----------------------------------------------------------------------------------------
def run_audit(ctx: Context, deep: bool = False) -> Audit:
    t0 = time.perf_counter()
    ctx.say(f"AUDIT GLOBAL DU MAGASIN DE COMPOSANTS (v{__version__})", STEP)
    findings: list = []

    def add(sev, cat, msg, action=""):
        findings.append(Finding(sev, cat, msg, action))

    boot = winapi.boot_time()

    # A. Espace disque
    free = winapi.free_gb(ctx.drive + "\\")
    if free is not None:
        low_space = free < 10
        if low_space:
            add(ELEVE, "Disque", f"Espace libre sur {ctx.drive} : {free} Go (< 10 Go). DISM/SFC/LCU peuvent échouer.", "DISK")
        ctx.say(f"Espace libre {ctx.drive} : {free} Go", WARN if low_space else OK)

    # B. Services
    for name in SERVICES:
        svc = winapi.service(name)
        if svc is None:
            add(CRITIQUE, "Services", f"Service {name} introuvable.", "INPLACE")
            ctx.say(f"Service {name} introuvable", ERR)
        elif svc.start == 4:
            add(ELEVE, "Services", f"Service {name} désactivé (Start=4).", "SERVICES")
            ctx.say(f"Service {name} désactivé", WARN)
        else:
            ctx.say(f"Service {name} : Start={svc.start}, {'en cours' if svc.running else 'arrêté'}")

    # C. Verrous et redémarrages en attente
    pend = pending_state(ctx)
    if pend.pending_xml:
        add(ELEVE, "Transactions", "pending.xml présent : transaction CBS en attente de redémarrage.", "REBOOT")
        ctx.say("pending.xml présent", WARN)
    if pend.reboot_pending or pend.wu_reboot:
        add(ELEVE, "Transactions", "Redémarrage en attente (CBS RebootPending / WU RebootRequired).", "REBOOT")
        ctx.say("Redémarrage en attente détecté", WARN)
    if pend.packages_pending:
        add(MOYEN, "Transactions", "Clé CBS PackagesPending non vide.", "REBOOT")
    if pend.file_rename:
        add("INFO", "Transactions", "PendingFileRenameOperations non vide (renommages au prochain démarrage).")
    if pend.locked:
        add(CRITIQUE, "Verrou CBS", f"SessionsPending\\Exclusive = {pend.exclusive} (0x{pend.exclusive:08X}) : verrou exclusif actif.", "UNLOCK")
        ctx.say(f"VERROU : SessionsPending\\Exclusive = {pend.exclusive}", ERR)
    elif pend.key_present:
        ctx.say(f"SessionsPending\\Exclusive = {pend.exclusive} (pas de verrou exclusif)", OK)

    # D. Sessions XML : AVANT DISM, qui démarre TrustedInstaller et crée de nouvelles sessions
    xml = check_sessions(ctx)
    if xml.bad:
        add(CRITIQUE, "Sessions XML", f"{len(xml.bad)} fichier(s) de session vide(s) ou illisible(s) dans servicing\\Sessions.", "UNLOCK")
        ctx.say(f"{len(xml.bad)} session(s) XML corrompue(s)", ERR)
    else:
        ctx.say(f"{xml.checked} session(s) XML contrôlée(s), aucune corrompue "
                f"(accès refusés : {xml.denied}, en cours d'écriture : {xml.skipped})", OK)

    # E-H. Contrôles longs et indépendants : en parallèle
    ctx.say(f"Packages CBS, journaux (<= {ctx.persist_days} j), journal Setup, puis DISM /CheckHealth...")
    with ThreadPoolExecutor(4) as pool:
        jobs = {
            "packages": pool.submit(package_states, ctx),
            "logs": pool.submit(read_logs, ctx),
            "events": pool.submit(setup_events, ctx)}
        wait([jobs["logs"]])                    # DISM peut archiver CBS.log : le lire d'abord
        jobs["health"] = pool.submit(check_health, ctx)
        done = {}
        for name, default in (("packages", None), ("logs", None), ("health", "Inconnu"), ("events", [])):
            try:
                done[name] = jobs[name].result()
            except Exception as exc:        # un contrôle en échec ne doit pas masquer les autres
                ctx.say(f"Contrôle « {name} » impossible : {exc}", WARN)
                add(MOYEN, "Audit", f"Contrôle « {name} » non effectué : {exc}")
                done[name] = default
    pkg, lg, health = done["packages"], done["logs"] or logs.Analysis(), done["health"]
    recall_scans(ctx, lg)
    ctx.say(f"{len(lg.files)} journal(aux) lus ({lg.bytes_read / 2 ** 20:.0f} Mo) ; CheckHealth : {health}",
            OK if health == "Healthy" else WARN)
    for path, why in lg.unreadable:
        add(MOYEN, "Journaux", f"Journal illisible : {path} ({why}).")

    if deep:
        start = datetime.now()
        r = ctx.dism("/Online /Cleanup-Image /ScanHealth", "Audit_ScanHealth.log")
        ctx.say(f"ScanHealth : code {r}", OK if r.ok else WARN)
        post = analyze_since(ctx, start)
        for t in post.totals:
            ctx.say(t)
        if any(s.complete for s in post.scans):       # l'état mesuré à l'instant fait foi
            lg.open_items = post.open_items
            lg.scans += post.scans
        else:
            lg.open_items.update(post.open_items)
        health = check_health(ctx)

    if pkg:
        ctx.say(f"{pkg.total} package(s) CBS enregistrés")
        if pkg.abnormal:
            # Sans transaction en attente, redémarrer ne changerait rien : le plan doit avancer.
            waiting = pend.reboot or pend.packages_pending
            add(ELEVE, "Packages", f"{len(pkg.abnormal)} package(s) en état transitoire/incomplet "
                + ("(transaction en attente)." if waiting else "alors qu'aucun redémarrage n'est en attente."),
                "REBOOT" if waiting else "REPAIR")
        if pkg.missing_mum:
            _mum_finding(add, len(pkg.missing_mum), lg.last_clean_scan, health)
        if pkg.agent_mum:
            add("INFO", "Manifestes", f"{len(pkg.agent_mum)} package(s) sans fichier .mum, installés par le client UpdateAgent de "
                "Windows 11 : absence attendue, sans action.")

    _log_findings(ctx, add, lg, boot, health)

    if health == "NonRepairable":
        add(CRITIQUE, "DISM", "Image déclarée NonRepairable par DISM.", "INPLACE")
    elif health == "Repairable":
        add(ELEVE, "DISM", "Image déclarée Repairable (corruption déjà marquée).", "REPAIR")
    elif health != "Healthy":
        add(MOYEN, "Audit", "État du magasin non fourni par DISM /CheckHealth (voir CheckHealth.log).")

    # I. Source et cohérence de version
    versions = logs.version_profile(lg.unresolved, ctx.os.build)
    if (lg.unresolved or health == "Repairable") and not ctx.sources:
        add(ELEVE, "Source", "Corruption présente et aucune source locale configurée "
            "(facultative si Windows Update est accessible).", "SOURCE")
    if ctx.sources and versions.max_revision:
        best = max(s.revision for s in ctx.sources)
        if best < versions.max_revision:
            add(ELEVE, "Source", f"Les sources (révision max {best}) sont plus anciennes que des composants corrompus "
                f"(révision {versions.max_revision}) : créer une source patchée.", "PATCHSOURCE")

    if done["events"]:
        add(MOYEN, "Événements", f"{len(done['events'])} erreur(s) dans le journal Setup sur 30 jours.")

    order = {CRITIQUE: 0, ELEVE: 1, MOYEN: 2}
    findings.sort(key=lambda f: order.get(f.severity, 3))
    audit = Audit(datetime.now(), boot, pend, xml, pkg, lg, health, versions, done["events"], findings)
    audit.seconds = time.perf_counter() - t0
    audit.report = write_report(ctx, audit)
    ctx.last_audit = audit
    ctx.say(f"Audit terminé en {audit.seconds:.0f} s : {len(findings)} constat(s). Rapport : {audit.report}", OK)
    return audit


def _mum_finding(add, count: int, clean: Optional[datetime], health: str) -> None:
    """DISM recherche lui-même les .mum absents (« CBS MUM Missing ») : son contrôle complet fait foi.

    Le listage de servicing\\Packages est un indice, jamais un motif de réparation sur place à lui seul.
    """
    text = f"{count} package(s) Installed/Permanent sans fichier .mum dans servicing\\Packages"
    if health == "Repairable":
        add(ELEVE, "Manifestes", f"{text} : la réparation DISM dira lesquels manquent réellement.", "REPAIR")
    elif health == "NonRepairable":
        add(ELEVE, "Manifestes", f"{text}.")
    elif health == "Healthy" and clean:
        add("INFO", "Manifestes", f"{text}, mais le contrôle complet de DISM du {clean:%d/%m/%Y %H:%M} "
            "n'a rien laissé de corrompu.")
    else:
        add(MOYEN, "Audit", f"{text}, sans contrôle complet de DISM pour trancher : relancer l'audit avec /ScanHealth.")


def _log_findings(ctx: Context, add, lg: logs.Analysis, boot: datetime, health: str) -> None:
    """Constats issus des journaux ; seul ce qui est encore d'actualité entre dans le plan.

    - 0x800F0840 / 0x800F082F : d'actualité si vus depuis le dernier démarrage. Sinon le plan
      redemanderait un déblocage déjà fait tant que les journaux archivés en gardent la trace.
    - autres codes : d'actualité s'ils sont postérieurs au dernier contrôle complet sans corruption.
    """
    clean = lg.last_clean_scan if health not in ("Repairable", "NonRepairable") else None
    for code in CRITICAL_HRESULTS:
        seen = lg.hresults.get(code)
        if not seen:
            continue
        limit = boot if code in SESSION_HRESULTS else clean
        old = limit is not None and seen.last is not None and seen.last < limit
        text = f"{code} x{seen.count} (dernière fois : {seen.last or 'date inconnue'}) : {hint(code)}"
        if old:
            why = "antérieur au dernier démarrage" if code in SESSION_HRESULTS else "antérieur au dernier contrôle sain"
            add("INFO", "Journaux", f"{text} [{why}]")
        else:
            action = "UNLOCK" if code in SESSION_HRESULTS else \
                "SOURCE" if code in ("0x800F081F", "0x800F0915") and not ctx.sources else "REPAIR"
            add(ELEVE, "Journaux", text, action)
    if lg.unresolved:
        add(CRITIQUE, "Corruption", f"{len(lg.unresolved)} élément(s) corrompu(s) non réparé(s) selon les journaux.", "REPAIR")
    if lg.sr_cannot:
        add(ELEVE, "SFC", f"{len(lg.sr_cannot)} ligne(s) [SR] Cannot repair lors de la dernière exécution de SFC.", "REPAIR")
    recent = [s for s, seen in lg.sessions.items()
              if seen.last is None or seen.last >= boot
              or os.path.exists(os.path.join(ctx.sessions_dir, s + ".xml"))]
    if recent:
        add(CRITIQUE, "Sessions", "Sessions citées avec 0x800f0840/0x800f082f : " + ", ".join(sorted(recent)), "UNLOCK")


# --- Restitution -----------------------------------------------------------------------------------
def summary_lines(a: Audit) -> list:
    rows = [("Lignes d'erreur relevées", len(a.logs.error_lines)),
            ("Éléments corrompus non réparés", len(a.logs.unresolved)),
            ("Packages KB/LCU cités en erreur", len(a.logs.kb_packages)),
            ("Sessions suspectes (journaux)", len(a.logs.sessions)),
            ("Sessions XML corrompues (fichiers)", len(a.xml.bad)),
            ("Packages en état anormal", len(a.packages.abnormal) if a.packages else "?"),
            (".mum absents (hors UpdateAgent)", len(a.packages.missing_mum) if a.packages else "?"),
            ("État DISM (CheckHealth)", a.health),
            ("Dernier contrôle complet sain", a.logs.last_clean_scan or "aucun dans les journaux")]
    return [f"{k:<36}: {v}" for k, v in rows]


_RX_SCAN_LINE = re.compile(r"\((?:p|fix)\)\s|Total (?:Detected|Repaired|Operation)", re.I)


def _digest(lines, limit: int = 300) -> list:
    """Une ligne par message distinct : un message répété 40 000 fois ne doit pas masquer les autres."""
    groups: dict = {}
    for ln in lines:
        key = re.sub(r"0x[0-9a-f]+|\d+", "#", re.sub(r"^(\[[^\]]*\]) \S+ \S+", r"\1", ln), flags=re.I)
        groups[key] = (groups.pop(key, (0, ""))[0] + 1, ln)
    return [f"x{n} {ln}" for n, ln in groups.values()][-limit:]


def write_report(ctx: Context, a: Audit) -> str:
    lines = [f"=== RAPPORT D'AUDIT WINSXS / CBS - {a.date:%d/%m/%Y %H:%M:%S} ===",
             f"Programme : {APP_NAME} {__version__}",
             f"Serveur : {ctx.computer} | {ctx.os.caption} | {ctx.os.edition} / {ctx.os.installation} | {ctx.os.version}",
             f"Dernier démarrage : {a.boot:%d/%m/%Y %H:%M:%S} | Durée de l'audit : {a.seconds:.0f} s"]

    def section(title, items, count=True):
        items = list(items)
        lines.append(f"\n--- {title}{f' ({len(items)})' if count else ''} ---")
        lines.extend(f"  {i}" for i in items)

    section("SYNTHÈSE", summary_lines(a), False)
    section("CONSTATS", (f"[{f.severity}] [{f.category}] {f.message}" + (f"  => {f.action}" if f.action else "") for f in a.findings))
    section("PLAN DE REMÉDIATION", (f"{i}. [{k}] {t}" for i, (k, t) in enumerate(a.plan, 1)))
    section("VERROUS / ATTENTES", (f"{k} = {v}" for k, v in vars(a.pending).items()), False)
    section("JOURNAUX ANALYSÉS", a.logs.files)
    section("CONTRÔLES DU MAGASIN RELEVÉS", (
        f"{s.start} {s.operation or '?'} : résultat {s.result or '?'}, détectées {s.detected}, réparées {s.repaired}"
        + f", étape « {s.step or '?'} »" + ("" if s.complete else " (incomplet)") for s in a.logs.scans))
    section("SESSIONS XML CORROMPUES", (f"{n} [{d:%d/%m/%Y %H:%M}] {r}" for n, r, d in a.xml.bad))
    section("SESSIONS CITÉES EN ERREUR", (f"{k}.xml (dernière fois : {v.last})" for k, v in a.logs.sessions.items()))
    section("PACKAGES KB / LCU CITÉS EN ERREUR", sorted(a.logs.kb_packages))
    if a.packages:
        section("PACKAGES EN ÉTAT ANORMAL", (f"{n} [{s} {lbl}]" for n, s, lbl in a.packages.abnormal))
        section("PACKAGES INSTALLED/PERMANENT SANS .MUM", a.packages.missing_mum)
    section("ÉLÉMENTS CORROMPUS NON RÉPARÉS", (
        f"[{i.type}] {i.component}" + (f"\\{i.file}" if i.file else "") + f" (v{i.version or '?'})" for i in a.logs.unresolved))
    section("RÉPARTITION PAR VERSION", (f"{k:<22} {n}" for k, n in a.versions.groups.items()), False)
    section("HRESULT", (f"{k} x{v.count} (dernière fois : {v.last}) {hint(k)}"
                        for k, v in sorted(a.logs.hresults.items(), key=lambda kv: -kv[1].count)))
    section("ÉVÉNEMENTS SETUP (erreurs, 30 j)", (f"{d} ID {i} : {m}" for d, i, m in a.events[:30]))
    scans = [ln for ln in a.logs.error_lines if _RX_SCAN_LINE.search(ln)]
    section("LIGNES DES CONTRÔLES DU MAGASIN", scans[-3000:])
    section("AUTRES LIGNES D'ERREUR, REGROUPÉES (nombre, dernière occurrence)",
            _digest(ln for ln in a.logs.error_lines if not _RX_SCAN_LINE.search(ln)))

    path = os.path.join(ctx.log_dir, "Audit_Global.txt")
    with open(path, "w", encoding="utf-8-sig") as fh:
        fh.write("\n".join(lines) + "\n")
    write_csv(os.path.join(ctx.log_dir, "Audit_Constats.csv"), ("Severity", "Category", "Message", "Action"),
              ((f.severity, f.category, f.message, f.action) for f in a.findings))
    write_items_csv(os.path.join(ctx.log_dir, "Audit_Composants_Corrompus.csv"), a.logs.unresolved)
    if a.packages and (a.packages.missing_mum or a.packages.agent_mum):
        write_csv(os.path.join(ctx.log_dir, "Audit_Mum_Absents.csv"), ("Package", "Expected"),
                  [(n, "non") for n in a.packages.missing_mum] + [(n, "oui") for n in a.packages.agent_mum])
    with open(os.path.join(ctx.log_dir, "Audit_Global.json"), "w", encoding="utf-8") as fh:
        json.dump({"date": a.date.isoformat(timespec="seconds"), "version": __version__,
                   "computer": ctx.computer, "os": ctx.os.version,
                   "health": a.health, "exit_code": a.exit_code, "findings": [vars(f) for f in a.findings],
                   "plan": [k for k, _ in a.plan], "exclusive": a.pending.exclusive,
                   "unresolved": len(a.logs.unresolved)}, fh, ensure_ascii=False, indent=2)
    return path


def write_csv(path: str, header, rows) -> None:
    with open(path, "w", encoding="utf-8-sig", newline="") as fh:
        out = csv.writer(fh, delimiter=";")
        out.writerow(header)
        out.writerows(rows)


def write_items_csv(path: str, items) -> None:
    write_csv(path, ("Type", "Component", "File", "Version", "Log"),
              ((i.type, i.component, i.file, i.version, i.log) for i in items))
