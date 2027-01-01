"""Actions modifiantes : sources, réparation, services, verrou CBS, packages, réparation sur place.

Aucune fonction ne pose de question : console et interface graphique confirment AVANT d'appeler.
"""

from __future__ import annotations

import csv
import glob
import json
import os
import re
import shutil
import time
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Optional

from . import logs, winapi, wim
from .audit import (SERVICES, analyze_since, check_health, check_sessions, log_files, pending_state,
                    write_csv, write_items_csv)
from .core import (CBS, CBS_STATES, ERR, INFO, OK, SESSIONS_PENDING, STEP, WARN, Context, RepairError,
                   Source, checked, quote, stamp)

_RX_SSU = re.compile(r"ssu|servicingstack", re.I)


# === Sources =======================================================================================
def image_list(ctx: Context, path: str) -> list:
    """Images d'un .wim/.esd : lecture directe, DISM seulement si elle échoue."""
    try:
        return wim.read_images(path)
    except wim.WimError as exc:
        ctx.say(f"Lecture directe impossible ({exc}) : passage par DISM.", WARN)
    r = ctx.dism(f"/English /Get-ImageInfo /ImageFile:{quote(path)}", "ImageInfo.log", echo=False)
    if not r.ok:
        raise RepairError(f"Image illisible : {path} ({r})")
    images = []
    for idx in (int(m[1]) for m in (re.match(r"Index\s*:\s*(\d+)", ln) for ln in r.output) if m):
        d = ctx.dism(f"/English /Get-ImageInfo /ImageFile:{quote(path)} /Index:{idx}", "ImageInfo.log", echo=False)
        info = dict((k.strip().lower(), v.strip()) for k, _, v in (ln.partition(":") for ln in d.output) if v)
        parts = [int(x) for x in re.findall(r"\d+", info.get("version", ""))[:3]] + [0, 0, 0]
        rev = info.get("servicepack build", "0")
        images.append(wim.Image(idx, info.get("name", "?"), info.get("edition", "?"), info.get("installation", "?"),
                                parts[0], parts[1], parts[2], int(rev) if rev.isdigit() else 0))
    return images


def mount_iso(ctx: Context, path: str) -> str:
    """Monte l'ISO si besoin et rend la racine du lecteur (« E:\\ »)."""
    ctx.say(f"Montage de l'ISO {path} ...")
    r = ctx.powershell(
        "$ErrorActionPreference='Stop'; $i=Get-DiskImage -ImagePath $env:WSR_ISO; $n=-not $i.Attached; "
        "if($n){$i=Mount-DiskImage -ImagePath $env:WSR_ISO -PassThru}; "
        "for($k=0;$k -lt 20;$k++){$l=(Get-DiskImage -ImagePath $env:WSR_ISO|Get-Volume).DriveLetter; if($l){break}; "
        "Start-Sleep -Milliseconds 500}; 'RESULTAT='+$l+'='+$n", iso=path)
    m = next((m for m in (re.match(r"RESULTAT=([A-Za-z])=(True|False)", ln) for ln in r.output) if m), None)
    if not m:
        raise RepairError(f"Montage de l'ISO impossible : {' '.join(r.output[:3]) or r}")
    if m[2] == "True":                       # ne démonter en sortie que ce que l'outil a monté
        ctx.mounted_isos.append(path)
    return f"{m[1]}:\\"


def find_image(root: str) -> Optional[str]:
    for name in ("install.wim", "install.esd"):
        p = os.path.join(root, "sources", name)
        if os.path.exists(p):
            return p
    return None


@dataclass
class Media:
    image_path: str
    images: list
    setup: Optional[str] = None


def open_media(ctx: Context, path: str) -> Media:
    ext = os.path.splitext(path)[1].lower()
    if not os.path.isfile(path):
        raise RepairError(f"Introuvable : {path}")
    setup = None
    if ext == ".iso":
        root = mount_iso(ctx, os.path.abspath(path))
        image = find_image(root)
        if not image:
            raise RepairError(r"Ni install.wim ni install.esd dans \sources.")
        setup = root + "setup.exe" if os.path.exists(root + "setup.exe") else None
    elif ext in (".wim", ".esd"):
        image = os.path.abspath(path)
    else:
        raise RepairError(f"Format non pris en charge : {ext or path}")
    images = image_list(ctx, image)
    ctx.say(f"{image} : {len(images)} index", OK)
    return Media(image, images, setup)


def image_source(path: str, image: wim.Image) -> Source:
    kind = "ESD" if path.lower().endswith(".esd") else "WIM"
    return Source(kind, path, image.index, image.version, image.revision)


def image_warnings(ctx: Context, image: wim.Image) -> list:
    out = []
    if image.build and image.build != ctx.os.build:
        out.append(f"Build de l'image ({image.build}) différente de celle du serveur ({ctx.os.build}) : DISM ne trouvera pas les payloads.")
    if image.edition != "?" and (image.edition.lower() != ctx.os.edition.lower()
                                 or image.installation.lower() != ctx.os.installation.lower()):
        out.append("Édition ou mode (Core / Desktop Experience) différent : réparation partielle probable.")
    if image.build == ctx.os.build and image.revision < ctx.os.ubr:
        out.append(f"Révision {image.revision} < UBR {ctx.os.ubr} du serveur : les composants des mises à jour récentes "
                   "ne s'y trouvent pas (voir « source patchée »).")
    return out


def folder_source(ctx: Context, path: str) -> Source:
    path = path.rstrip("\\") if len(path.rstrip("\\")) > 2 else path
    for candidate in (path, os.path.join(path, "Windows")):
        if os.path.isdir(os.path.join(candidate, "WinSxS")):
            break
    else:
        raise RepairError("Ce dossier ne contient pas de WinSxS : ce n'est pas un répertoire Windows.")
    if os.path.normcase(os.path.abspath(candidate)) == os.path.normcase(os.path.abspath(ctx.root)):
        raise RepairError("Ce dossier est le Windows en cours de réparation : il ne peut pas être sa propre source.")
    v = winapi.file_version(os.path.join(candidate, "System32", "ntoskrnl.exe"))
    if v and v[2] != ctx.os.build:
        raise RepairError(f"Build source {v[2]} différente de celle du serveur ({ctx.os.build}) : source inutilisable.")
    return Source("Folder", candidate, None, ".".join(map(str, v)) if v else "inconnue", v[3] if v else 0)


def update_packages(folder: str) -> list:
    """Fichiers .msu/.cab, SSU d'abord puis par numéro de KB."""
    found = [os.path.join(d, f) for d, _, names in os.walk(folder) for f in names
             if f.lower().endswith((".msu", ".cab"))]

    def order(p):
        name = os.path.basename(p)
        m = re.search(r"kb(\d+)", name, re.I)
        return not _RX_SSU.search(name), int(m[1]) if m else float("inf"), name.lower()
    return sorted(found, key=order)


def create_patched_source(ctx: Context, base: Source, folder: str, work: str) -> Source:
    """Exporte l'image, la monte, y applique SSU/LCU hors ligne ; <montage>\\Windows devient la source."""
    ctx.say("CRÉATION D'UNE SOURCE PATCHÉE (même UBR que le serveur)", STEP)
    packages = update_packages(folder)
    if base.kind == "Folder":
        raise RepairError("La base doit être une image WIM ou ESD.")
    if not packages:
        raise RepairError("Aucun .msu/.cab dans ce dossier.")
    image, mount = os.path.join(work, "repair_source.wim"), os.path.join(work, "Mount")
    os.makedirs(mount, exist_ok=True)
    if os.listdir(mount):
        raise RepairError(f"{mount} n'est pas vide (image déjà montée ?). Ajoutez-le comme dossier source, "
                          f"ou démontez-le : dism /Unmount-Image /MountDir:{quote(mount)} /Discard")
    if os.path.exists(image):
        os.remove(image)
    r = ctx.dism(f"/Export-Image /SourceImageFile:{quote(base.path)} /SourceIndex:{base.index} "
                 f"/DestinationImageFile:{quote(image)} /Compress:max /CheckIntegrity", "PatchSource_Export.log")
    if not r.ok:
        raise RepairError(f"Export de l'image en échec : {r}")
    r = ctx.dism(f"/Mount-Image /ImageFile:{quote(image)} /Index:1 /MountDir:{quote(mount)}", "PatchSource_Mount.log")
    if not r.ok:
        raise RepairError(f"Montage de l'image en échec : {r}")
    ctx.mounted_images.append(mount)
    applied = 0
    for p in packages:
        name = os.path.basename(p)
        r = ctx.dism(f"/Image:{quote(mount)} /Add-Package /PackagePath:{quote(p)}", f"PatchSource_{name}.log")
        applied += r.ok
        ctx.say(f"{name} : {'appliqué' if r.ok else f'échec {r}'}", OK if r.ok else WARN)
    if not applied:
        ctx.say("Aucune mise à jour n'a pu être appliquée : la source reste au niveau de l'image d'origine.", ERR)
    src = folder_source(ctx, os.path.join(mount, "Windows"))
    ctx.sources.insert(0, src)
    ctx.say(f"Source prête (version estimée {src.version}) et placée en priorité.", OK)
    return src


def unmount_image(ctx: Context, mount: str) -> bool:
    r = ctx.dism(f"/Unmount-Image /MountDir:{quote(mount)} /Discard", "Unmount.log")
    if r.ok:
        ctx.mounted_images.remove(mount)
        ctx.sources[:] = [s for s in ctx.sources if not s.path.lower().startswith(mount.lower() + "\\")]
    else:
        ctx.say(f"Démontage impossible de {mount} : {r} (essayez dism /Cleanup-Mountpoints)", WARN)
    return r.ok


def dismount_isos(ctx: Context) -> None:
    for iso in list(ctx.mounted_isos):
        r = ctx.powershell("Dismount-DiskImage -ImagePath $env:WSR_ISO -ErrorAction Stop | Out-Null", iso=iso)
        ctx.say(f"Démontage de l'ISO {iso}{'' if r.ok else ' : échec'}", INFO if r.ok else WARN)
        ctx.mounted_isos.remove(iso)


# === Réparation profonde ===========================================================================
@dataclass
class RepairResult:
    summary: dict = field(default_factory=dict)
    success: bool = False
    reboot: bool = False
    unresolved: list = field(default_factory=list)
    recommendations: list = field(default_factory=list)


def _write_repair_details(ctx: Context, post: logs.Analysis) -> None:
    """Conserve le détail des éléments traités : CBS.log est archivé puis purgé par Windows."""
    if post.error_lines:
        with open(os.path.join(ctx.log_dir, "Repair_Extrait_CBS.txt"), "w", encoding="utf-8-sig") as fh:
            fh.write("\n".join(post.error_lines[:50000]) + "\n")
    if post.fixed:
        write_items_csv(os.path.join(ctx.log_dir, "Repair_Elements_Repares.csv"), post.fixed.values())
    ctx.say(f"Éléments identifiés dans CBS.log : réparés={len(post.fixed)}, non réparés={len(post.unresolved)}")
    detected = next((s.detected for s in reversed(post.scans) if s.complete), None)
    known = len(post.fixed) + len(post.unresolved)
    if detected is not None and detected != known:
        ctx.say(f"DISM annonce {detected} corruption(s), {known} identifiée(s) : voir Repair_Extrait_CBS.txt.", WARN)


def repair(ctx: Context, allow_wu: bool = False, scan: bool = False, sfc: bool = True,
           cleanup: bool = True, verify: bool = True) -> RepairResult:
    res = RepairResult()
    ctx.say("RÉPARATION PROFONDE DU MAGASIN DE COMPOSANTS", STEP)

    before = check_health(ctx)
    res.summary["État initial"] = before
    ctx.say(f"CheckHealth avant réparation : {before}", OK if before == "Healthy" else WARN)

    if scan:
        ctx.say("DISM /ScanHealth", STEP)
        res.summary["ScanHealth"] = str(ctx.dism("/Online /Cleanup-Image /ScanHealth", "Repair_ScanHealth.log"))

    ctx.say("DISM /RestoreHealth", STEP)
    args = ["/Online /Cleanup-Image /RestoreHealth", *(s.argument for s in ctx.sources)]
    if ctx.sources and not allow_wu:
        args.append("/LimitAccess")
    if not ctx.sources:
        ctx.say("Aucune source locale : DISM utilisera Windows Update / la stratégie configurée.", WARN)
    start = datetime.now()
    r = ctx.dism(" ".join(args), "Repair_RestoreHealth.log")
    res.reboot = r.reboot
    res.summary["RestoreHealth"] = str(r)
    ctx.say(f"RestoreHealth : {r}", OK if r.ok else ERR)

    post = analyze_since(ctx, start)
    for t in post.totals:
        ctx.say(t)
    res.unresolved = post.unresolved
    res.summary["Éléments"] = f"réparés={len(post.fixed)}, non réparés={len(post.unresolved)}"
    _write_repair_details(ctx, post)
    if post.unresolved:
        path = os.path.join(ctx.log_dir, "Repair_Elements_Non_Repares.csv")
        write_items_csv(path, post.unresolved)
        prof = logs.version_profile(post.unresolved, ctx.os.build)
        ctx.say(f"{len(post.unresolved)} élément(s) non réparé(s), liste complète : {path}", WARN)
        for v, n in prof.groups.items():
            ctx.say(f"   {v:<22} {n} élément(s)")
        best = max((s.revision for s in ctx.sources), default=0)
        if not ctx.sources:
            res.recommendations.append("Configurer une source locale de même build et même édition.")
        elif prof.max_revision > best:
            res.recommendations.append(f"Composants manquants (rév. {prof.max_revision}) plus récents que les sources "
                                       f"(rév. {best}) : créer une source patchée avec la LCU correspondante.")
        else:
            res.recommendations.append(r"Les sources devraient contenir ces versions : vérifier l'édition (Core/Desktop), ou "
                                       r"ajouter un dossier \\SERVEUR_SAIN\C$\Windows de même build/UBR ; sinon réparation sur place.")

    if sfc:
        ctx.say("SFC /SCANNOW", STEP)
        start = datetime.now()
        s = ctx.run("sfc.exe", "/scannow")
        found = analyze_since(ctx, start)
        res.summary["SFC"] = f"code {s.code}, réparés={len(found.sr_repaired)}, non réparables={len(found.sr_cannot)}"
        for line in found.sr_cannot[:25]:
            ctx.say(f"  -> {line}", ERR)
        ctx.say(f"SFC : {res.summary['SFC']}", ERR if found.sr_cannot else OK)

    healthy = r.ok and not post.unresolved
    if cleanup:
        if healthy:
            ctx.say("DISM /StartComponentCleanup", STEP)
            c = ctx.dism("/Online /Cleanup-Image /StartComponentCleanup", "Repair_Cleanup.log")
            res.summary["Nettoyage"] = str(c)
            res.reboot = res.reboot or c.reboot
        else:
            res.summary["Nettoyage"] = "ignoré (ne jamais purger un magasin corrompu)"
            ctx.say("Nettoyage ignoré : le magasin n'est pas sain.", WARN)

    after = check_health(ctx)
    if verify and healthy and after == "Healthy":
        # CheckHealth ne fait que relire la dernière conclusion enregistrée : seul un contrôle complet,
        # après le nettoyage, prouve que le magasin est sain.
        ctx.say("DISM /ScanHealth (contrôle final complet)", STEP)
        start = datetime.now()
        final = ctx.dism("/Online /Cleanup-Image /ScanHealth", "Repair_ScanHealth_Final.log")
        left = analyze_since(ctx, start).unresolved
        res.summary["Contrôle final"] = f"ScanHealth {final}, éléments corrompus={len(left)}"
        healthy = final.ok and not left
        if left:
            res.unresolved = left
            path = os.path.join(ctx.log_dir, "Repair_Elements_Non_Repares.csv")
            write_items_csv(path, left)
            res.recommendations.append(f"Le contrôle final trouve encore {len(left)} élément(s) corrompu(s) ({path}) : "
                                       "relancer la réparation ; si cela persiste, fournir une source locale de même build/UBR.")
        after = check_health(ctx)
    res.summary["État final"] = after
    res.success = healthy and after == "Healthy"
    ctx.say(f"État après réparation : {after}", OK if res.success else WARN)
    if after != "Healthy" and not res.recommendations:
        res.recommendations.append("Redémarrer puis relancer l'audit." if res.reboot else
                                   "Relancer avec /ScanHealth et une source locale de même build/UBR.")
    return res


# === Services et caches ============================================================================
def enable_services(ctx: Context) -> list:
    """Réactive les services de maintenance désactivés. Rend ceux qui ont été modifiés."""
    changed = []
    for name in SERVICES:
        svc = winapi.service(name)
        if svc and svc.start == 4:
            r = ctx.run("sc.exe", f"config {name} start= {'auto' if name == 'cryptsvc' else 'demand'}", echo=False)
            ctx.say(f"{name} : {'réactivé' if r.ok else f'échec {r}'}", OK if r.ok else ERR)
            if r.ok:
                changed.append(name)
    return changed


def reset_caches(ctx: Context) -> bool:
    """Renomme SoftwareDistribution et catroot2 ; les services retrouvent leur état d'origine quoi qu'il arrive."""
    ctx.say("RÉINITIALISATION DES SERVICES ET CACHES WINDOWS UPDATE", STEP)
    saved = [s for s in map(winapi.service, ("wuauserv", "bits", "cryptsvc", "TrustedInstaller")) if s]
    with open(os.path.join(ctx.log_dir, "Services_Config_Avant.json"), "w", encoding="utf-8") as fh:
        json.dump([vars(s) for s in saved], fh, indent=2)
    dependents, ok = [], True
    try:
        for s in saved:
            try:
                stopped, deps = winapi.stop_service(s.name)
                dependents += deps
                ctx.say(f"{s.name} : {'arrêté' if stopped else 'toujours actif après 60 s'}", INFO if stopped else WARN)
            except OSError as exc:
                ctx.say(f"Arrêt de {s.name} impossible : {exc}", WARN)
        suffix = stamp()
        for path in (os.path.join(ctx.root, "SoftwareDistribution"), os.path.join(ctx.root, "System32", "catroot2")):
            if os.path.isdir(path):
                ok = _rename_retry(ctx, path, f"{path}.bak_{suffix}") and ok
    finally:
        for s in saved:
            try:
                if winapi.restore_start_type(s):
                    ctx.say(f"{s.name} : type de démarrage d'origine rétabli.")
                if s.running or s.name == "cryptsvc":
                    winapi.start_service(s.name)
                ctx.say(f"{s.name} : Start={s.start}, "
                        f"{'en cours' if winapi.service_state(s.name) == winapi.RUNNING else 'arrêté'}", OK)
            except OSError as exc:
                ok = False
                ctx.say(f"{s.name} : retour à l'état d'origine impossible : {exc}", ERR)
        for name in reversed(dependents):
            try:
                winapi.start_service(name)
                ctx.say(f"{name} (service dépendant) : redémarré", OK)
            except OSError as exc:
                ctx.say(f"{name} (service dépendant) : redémarrage impossible : {exc}", WARN)
    return ok


def _rename_retry(ctx: Context, src: str, dst: str, attempts: int = 5) -> bool:
    for i in range(attempts):
        try:
            os.rename(src, dst)
            ctx.say(f"{src} renommé en {os.path.basename(dst)}", OK)
            return True
        except OSError as exc:
            if i == attempts - 1:
                ctx.say(f"Impossible de renommer {src} : {exc}", ERR)
            else:
                time.sleep(1)
    return False


# === Verrou CBS et sessions ========================================================================
@dataclass
class Candidate:
    name: str
    present: bool
    origin: str


def bad_session_candidates(ctx: Context) -> list:
    origin: dict = {}
    for sid in ctx.known_sessions:
        origin.setdefault(re.sub(r"\.xml$", "", sid.strip(), flags=re.I) + ".xml", "Liste fournie")
    for name, reason, _ in check_sessions(ctx).bad:
        origin.setdefault(name, reason)
    for sid, seen in logs.analyze(log_files(ctx, cbs_only=True)).sessions.items():
        origin.setdefault(sid + ".xml", f"Journaux (dernière fois : {seen.last})")
    return [Candidate(n, os.path.exists(os.path.join(ctx.sessions_dir, n)), o) for n, o in origin.items()]


@dataclass
class UnlockResult:
    exclusive_ok: bool = False
    method: str = "aucune"
    moved: int = 0
    failed: int = 0
    reg_backup: str = ""
    state_backup: str = ""


def unlock(ctx: Context, sessions: list, force: bool = False) -> UnlockResult:
    """Lève SessionsPending\\Exclusive et met les sessions choisies en quarantaine.

    L'écriture passe d'abord par le privilège de restauration, qui laisse les ACL intactes. En cas de
    refus seulement : propriétaire -> Administrateurs + Contrôle total, après sauvegarde des ACL.
    """
    ctx.say("LEVÉE DU VERROU CBS (SessionsPending) ET QUARANTAINE DES SESSIONS", STEP)
    for name in sessions:
        if not re.fullmatch(r"[\w-]+\.xml", name, re.I):
            raise RepairError(f"Nom de session invalide : {name}")
    res, ts = UnlockResult(), stamp()
    os.makedirs(ctx.bad_sessions_dir, exist_ok=True)

    ctx.say("1. Arrêt de TrustedInstaller...")
    try:
        stopped, _ = winapi.stop_service("TrustedInstaller")
    except OSError as exc:
        ctx.say(f"Arrêt refusé : {exc}", WARN)
        stopped = False
    if not stopped:
        if not force:
            raise RepairError("TrustedInstaller ne s'arrête pas (TiWorker actif ?). Rien n'a été modifié. "
                              "Réessayez plus tard ou cochez « Forcer ».")
        ctx.say("TrustedInstaller toujours actif : poursuite forcée, les modifications peuvent être écrasées.", WARN)

    if winapi.key_exists(SESSIONS_PENDING):
        _clear_exclusive(ctx, res, ts)
    else:
        ctx.say("Clé SessionsPending absente : aucun verrou à lever.", INFO)
        res.exclusive_ok, res.method = True, "clé absente"

    if sessions:
        _quarantine(ctx, res, sessions, ts)
    ctx.say(f"Exclusive : {'levé (' + res.method + ')' if res.exclusive_ok else 'NON MODIFIÉ'} ; "
            f"sessions isolées : {res.moved}, échecs : {res.failed}", OK if res.exclusive_ok and not res.failed else ERR)
    ctx.say("Ensuite : redémarrer, installer SSU puis LCU, puis « Contrôle post-redémarrage ».", WARN)
    return res


def _clear_exclusive(ctx: Context, res: UnlockResult, ts: str) -> None:
    fixed = os.path.join(ctx.quarantine, "SessionsPending.reg")
    res.reg_backup = os.path.join(ctx.quarantine, f"SessionsPending_{ts}.reg")
    r = ctx.run("reg.exe", f'export "HKLM\\{SESSIONS_PENDING}" {quote(fixed)} /y', echo=False)
    if not r.ok or not os.path.exists(fixed):
        raise RepairError(f"Échec de reg export (code {r.hex}). Arrêt par sécurité, rien n'a été modifié.")
    shutil.copyfile(fixed, res.reg_backup)

    before = winapi.value(SESSIONS_PENDING, "Exclusive")
    state = {"key": SESSIONS_PENDING, "exclusive": before, "method": "", "acl": {}}
    for sub in winapi.tree(SESSIONS_PENDING):
        try:
            state["acl"][sub] = winapi.get_key_sddl(sub)
        except OSError as exc:
            ctx.say(f"Lecture des ACL impossible : {sub} ({exc})", WARN)
    res.state_backup = os.path.join(ctx.quarantine, f"SessionsPending_Etat_{ts}.json")

    def save():
        with open(res.state_backup, "w", encoding="utf-8") as fh:
            json.dump(state, fh, indent=2)
    save()
    ctx.say(f"2. Sauvegardes : {res.reg_backup} ; {res.state_backup}", OK)

    if not before:
        ctx.say(f"3. Exclusive = {before} : rien à modifier.", OK)
        res.exclusive_ok, res.method = True, "déjà à 0"
        return
    ctx.say(f"3. Exclusive : {before} -> 0 ...")
    try:
        winapi.set_dword_restore(SESSIONS_PENDING, "Exclusive", 0)
        res.method = state["method"] = "ACL inchangées"
    except OSError as exc:
        ctx.say(f"Écriture directe refusée ({exc}) : prise de possession de la clé.", WARN)
        if SESSIONS_PENDING not in state["acl"]:
            raise RepairError("ACL d'origine non sauvegardées : prise de possession annulée.") from exc
        res.method = state["method"] = "prise de possession"
        save()                               # avant de toucher aux ACL
        winapi.grant_admins_key(SESSIONS_PENDING)
        for sub in winapi.tree(SESSIONS_PENDING)[1:]:
            try:
                if sub not in state["acl"]:      # sous-clé illisible jusqu'ici : ACL d'abord sauvegardées
                    state["acl"][sub] = winapi.get_key_sddl(sub)
                    save()
                winapi.grant_admins_key(sub)
            except OSError as err:
                ctx.say(f"Sous-clé non traitée : {sub} ({err})", WARN)
        winapi.set_dword(SESSIONS_PENDING, "Exclusive", 0)
    save()
    after = winapi.value(SESSIONS_PENDING, "Exclusive")
    res.exclusive_ok = after == 0
    ctx.say(f"VÉRIFICATION : Exclusive = {after} ({res.method})", OK if res.exclusive_ok else ERR)


def _quarantine(ctx: Context, res: UnlockResult, sessions: list, ts: str) -> None:
    ctx.say(f"4. Mise en quarantaine de {len(sessions)} session(s) dans {ctx.bad_sessions_dir} ...")
    rows = []
    for name in sessions:
        src, stored = os.path.join(ctx.sessions_dir, name), name
        if not os.path.exists(src):
            ctx.say(f"   {name} : absent, ignoré")
            continue
        if os.path.exists(os.path.join(ctx.bad_sessions_dir, stored)):
            stored = f"{name[:-4]}_{ts}.xml"          # ne jamais écraser une quarantaine précédente
        dst = os.path.join(ctx.bad_sessions_dir, stored)
        try:
            sddl = winapi.get_file_sddl(src)
        except OSError:
            sddl = ""
        size = os.path.getsize(src)
        take_file(ctx, src)
        try:
            shutil.move(src, dst)
        except OSError as exc:
            ctx.say(f"   {name} : déplacement impossible : {exc}", ERR)
        if not os.path.exists(src) and os.path.exists(dst) and os.path.getsize(dst) == size:
            rows.append((name, src, datetime.now().isoformat(timespec="seconds"), stored, sddl))
            res.moved += 1
            ctx.say(f"   [VÉRIFIÉ] {name}", OK)
        else:
            res.failed += 1
            ctx.say(f"   [ÉCHEC] {name}", ERR)
    if rows:
        path = os.path.join(ctx.bad_sessions_dir, f"Manifest_{ts}.csv")
        write_csv(path, ("Name", "OriginalPath", "Date", "StoredName", "Sddl"), rows)
        ctx.say(f"Manifeste de restauration : {path}", OK)


def take_file(ctx: Context, path: str) -> None:
    for exe, args in (("takeown.exe", f"/f {quote(path)} /a"),
                      ("icacls.exe", f"{quote(path)} /grant *{winapi.SID_ADMINS}:F")):
        try:
            r = ctx.run(exe, args, echo=False)
            if not r.ok:
                ctx.say(f"   {exe} : code {r.hex} {' '.join(r.output[-1:])}", WARN)
        except RepairError as exc:           # le déplacement qui suit dira si c'était indispensable
            ctx.say(f"   {exc}", WARN)


def _latest(folder: str, pattern: str) -> Optional[str]:
    found = glob.glob(os.path.join(glob.escape(folder), pattern))
    return max(found, key=os.path.getmtime) if found else None


@dataclass
class UndoFiles:
    state: Optional[str]        # état JSON (v3) ou .reg (v2)
    manifest: Optional[str]
    acl: Optional[str]          # état JSON (v3) ou .clixml (v2)


def undo_files(ctx: Context) -> UndoFiles:
    newest = _latest(ctx.quarantine, "SessionsPending_Etat_*.json")
    old_reg = _latest(ctx.quarantine, "SessionsPending_[0-9]*.reg")
    old_acl = _latest(ctx.quarantine, "SessionsPending_ACL_*.clixml")
    return UndoFiles(newest or old_reg, _latest(ctx.bad_sessions_dir, "Manifest_*.csv"), newest or old_acl)


def undo_unlock(ctx: Context, registry: bool, sessions: bool, acl: bool) -> bool:
    ctx.say("ANNULATION DU DÉBLOCAGE", STEP)
    files, ok = undo_files(ctx), True
    if registry or acl:
        try:
            winapi.stop_service("TrustedInstaller")
        except OSError as exc:
            ctx.say(f"Arrêt de TrustedInstaller impossible : {exc}", WARN)
    if registry:
        ok = _undo_registry(ctx, files.state) and ok
    if sessions:
        ok = _undo_sessions(ctx, files.manifest) and ok
    if acl:                                    # en dernier : le .reg exige encore les droits accordés
        ok = restore_acl(ctx, files.acl) and ok
    return ok


def _undo_registry(ctx: Context, path: Optional[str]) -> bool:
    if not path:
        ctx.say("Aucune sauvegarde de SessionsPending.", WARN)
        return False
    if path.endswith(".reg"):
        r = ctx.run("reg.exe", f"import {quote(path)}", echo=False)
        ctx.say(f"reg import {path} : code {r.hex}", OK if r.ok else ERR)
        return r.ok
    with open(path, encoding="utf-8") as fh:
        before = json.load(fh)["exclusive"]
    if before is not None:
        winapi.set_dword_restore(SESSIONS_PENDING, "Exclusive", before)
    ctx.say(f"Exclusive remis à {winapi.value(SESSIONS_PENDING, 'Exclusive')} (d'après {path})", OK)
    return True


def _undo_sessions(ctx: Context, path: Optional[str]) -> bool:
    if not path:
        ctx.say("Aucun manifeste de quarantaine.", WARN)
        return False
    ok = True
    with open(path, encoding="utf-8-sig", newline="") as fh:
        rows = list(csv.DictReader(fh, delimiter=";"))
    for row in rows:
        # Le manifeste est un simple fichier : la cible est toujours recalculée dans Sessions.
        name = os.path.basename(row["Name"])
        src = os.path.join(ctx.bad_sessions_dir, os.path.basename(row.get("StoredName") or name))
        dst = os.path.join(ctx.sessions_dir, name)
        try:
            if os.path.exists(dst):
                raise RepairError("un fichier du même nom est déjà en place")
            shutil.move(src, dst)
            if row.get("Sddl"):
                winapi.set_file_sddl(dst, row["Sddl"])
            ctx.say(f"Restauré : {name}", OK)
        except (OSError, RepairError) as exc:
            ok = False
            ctx.say(f"Échec : {name} ({exc})", ERR)
    return ok


def restore_acl(ctx: Context, path: Optional[str] = None) -> bool:
    """Rend à SessionsPending son propriétaire et ses ACL d'origine (sauvegardes v3 et v2)."""
    path = path or undo_files(ctx).acl
    if not path:
        ctx.say("Aucune sauvegarde d'ACL trouvée.", WARN)
        return False
    if path.endswith(".json"):
        with open(path, encoding="utf-8") as fh:
            state = json.load(fh)
        if state["method"] != "prise de possession":
            ctx.say("Les ACL de SessionsPending n'avaient pas été modifiées : rien à restaurer.", OK)
            return True
        acl = state["acl"]
    else:
        ns = "{http://schemas.microsoft.com/powershell/2004/04}"
        acl = {}
        for en in ET.parse(path).iter(ns + "En"):
            pair = {s.get("N"): s.text for s in en.iter(ns + "S")}
            acl[pair["Key"]] = pair["Value"]
    failed = 0
    for sub in sorted(acl, key=len, reverse=True):       # enfants d'abord, racine en dernier
        if not sub.lower().startswith(SESSIONS_PENDING.lower()):
            ctx.say(f"Clé hors de SessionsPending ignorée : {sub}", WARN)
            continue
        try:
            winapi.set_key_sddl(sub, acl[sub])
        except FileNotFoundError:
            continue
        except OSError as exc:
            failed += 1
            ctx.say(f"ACL non restaurées : {sub} ({exc})", WARN)
    ctx.say(f"ACL restaurées depuis {path} (échecs : {failed}).", WARN if failed else OK)
    return not failed


def post_unlock_check(ctx: Context) -> bool:
    boot = winapi.boot_time()
    ctx.say(f"CONTRÔLE DEPUIS LE DÉMARRAGE ({boot:%d/%m/%Y %H:%M:%S})", STEP)
    a = logs.analyze(log_files(ctx, cbs_only=True, days=1, newer_than=boot), boot)
    hits = [ln for ln in a.error_lines if logs.RX_SESSION_CTX.search(ln)]
    if hits:
        ctx.say(f"{len(hits)} occurrence(s) de 0x800f0840 / 0x800f082f :", ERR)
        for ln in hits[-10:]:
            ctx.say("  " + ln, ERR)
    else:
        ctx.say("Aucune occurrence de 0x800f0840 / 0x800f082f.", OK)
    pend = pending_state(ctx)
    ctx.say(f"SessionsPending\\Exclusive = {pend.exclusive}", ERR if pend.locked else OK)
    return not hits and not pend.locked


# === Packages ======================================================================================
def nonstandard_packages(ctx: Context) -> list:
    """Packages visibles dont l'état n'est ni Installed, ni Superseded, ni Permanent : (nom, état, date)."""
    out = []
    for name in winapi.subkeys(CBS + r"\Packages"):
        v = winapi.values(f"{CBS}\\Packages\\{name}")
        state = v.get("CurrentState")
        if not isinstance(state, int) or state in (0x50, 0x70, 0x80) or v.get("Visibility") == 2:
            continue
        ticks = (v.get("InstallTimeHigh", 0) << 32) + v.get("InstallTimeLow", 0)
        when = f"{datetime(1601, 1, 1) + timedelta(microseconds=ticks // 10):%d/%m/%Y %H:%M}" if ticks else ""
        out.append((name, f"{CBS_STATES.get(state, 'Inconnu')} (0x{state:X})", when))
    ctx.say(f"{len(out)} package(s) en état non standard.", OK)
    return sorted(out)


def remove_packages(ctx: Context, names: list) -> bool:
    ok = True
    for n in names:
        if not re.fullmatch(r"[^\s\"/]+", n):
            raise RepairError(f"Nom de package invalide : {n}")
        r = ctx.dism(f"/Online /Remove-Package /PackageName:{checked(n)} /NoRestart", "Remove_Package.log")
        ok = ok and r.ok
        ctx.say(f"{n} : {r}", OK if r.ok else ERR)
    return ok


def install_updates(ctx: Context, folder: str, ignore_check: bool = False) -> bool:
    """Installe SSU puis LCU. Rend True si un redémarrage est requis."""
    ctx.say("INSTALLATION DES PACKAGES SSU / LCU", STEP)
    reboot = False
    for p in update_packages(folder):
        name = os.path.basename(p)
        r = ctx.dism(f"/Online /Add-Package /PackagePath:{quote(p)} /NoRestart"
                     + (" /IgnoreCheck" if ignore_check else ""), f"Add_{name}.log")
        ctx.say(f"{name} : {r}", OK if r.ok else ERR)
        reboot = reboot or r.reboot
        if r.reboot and _RX_SSU.search(name):
            ctx.say("Le SSU demande un redémarrage : redémarrez avant d'installer la LCU.", WARN)
            break
    return reboot


def rename_pending_xml(ctx: Context) -> bool:
    if not os.path.exists(ctx.pending_xml):
        ctx.say("Aucun pending.xml.")
        return False
    os.makedirs(ctx.quarantine, exist_ok=True)
    ts = stamp()
    backup = os.path.join(ctx.quarantine, f"pending.xml.bak_{ts}")
    take_file(ctx, ctx.pending_xml)
    try:
        shutil.copyfile(ctx.pending_xml, backup)            # pas de copie vérifiée, pas de renommage
        if os.path.getsize(backup) != os.path.getsize(ctx.pending_xml):
            raise OSError("copie de sauvegarde incomplète")
        os.rename(ctx.pending_xml, f"{ctx.pending_xml}.old_{ts}")
    except OSError as exc:
        ctx.say(f"Échec : {exc}", ERR)
        return False
    ctx.say(f"pending.xml renommé (copie : {backup}). Redémarrez.", OK)
    return True


# === Réparation sur place ==========================================================================
SETUP_ARGS = "/auto upgrade /dynamicupdate disable /eula accept"


def check_inplace_media(ctx: Context, path: str) -> tuple:
    """Rend (setup.exe, image compatible ou None)."""
    if path.lower().endswith(".iso"):
        media = open_media(ctx, path)
        setup, images = media.setup, media.images
    else:
        setup = os.path.abspath(path)
        image = find_image(os.path.dirname(setup))
        if os.path.basename(setup).lower() != "setup.exe" or not os.path.isfile(setup) or not image:
            raise RepairError(r"Il faut un ISO, ou un setup.exe accompagné de sources\install.wim (ou .esd).")
        images = image_list(ctx, image)
    if not setup:
        raise RepairError("setup.exe introuvable sur ce média.")
    match = next((i for i in images if i.matches(ctx.os)), None)
    if match:
        ctx.say(f"Média compatible : index {match.index} {match.name} ({match.version})", OK)
    else:
        ctx.say("Aucun index de même build / édition / mode sur ce média.", ERR)
    return setup, match


def compat_scan(ctx: Context, setup: str) -> str:
    ctx.say("ANALYSE DE COMPATIBILITÉ (setup.exe /compat scanonly)", STEP)
    r = ctx.run(setup, f"/auto upgrade /quiet /noreboot {SETUP_ARGS.split(' ', 2)[2]} /compat scanonly")
    ctx.say(f"Code de sortie : {r}", OK if r.hex == "0xC1900210" else WARN)
    ctx.say(rf"Détails : {ctx.drive}\$WINDOWS.~BT\Sources\Panther (CompatData*.xml, setupact.log).")
    return r.hex


def launch_inplace(ctx: Context, setup: str) -> None:
    import subprocess
    subprocess.Popen(f"{quote(setup)} {SETUP_ARGS}")
    ctx.mounted_isos.clear()                 # le média doit rester monté après la fermeture de l'outil
    ctx.say("Réparation sur place lancée. Le média reste monté.", WARN)


def reboot(ctx: Context) -> None:
    ctx.say("Redémarrage du serveur dans 10 secondes (annulation : shutdown /a).", WARN)
    r = ctx.run("shutdown.exe", "/r /f /t 10", echo=False)
    if not r.ok:
        raise RepairError(f"Redémarrage refusé : {r}")
