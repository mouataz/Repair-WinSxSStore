"""Interface console : menus et confirmations. Le travail est fait par audit.py et actions.py."""

from __future__ import annotations

import os
import shutil
import sys
from datetime import datetime, timedelta

from . import __version__, actions, winapi
from .audit import Audit, pending_state, run_audit, summary_lines
from .core import ERR, INFO, OK, STEP, TOOL, WARN, Context, RepairError

_COLORS = {INFO: "36", OK: "32", WARN: "33", ERR: "31", STEP: "1;35", TOOL: "90"}


class Console:
    def __init__(self) -> None:
        for stream in (sys.stdout, sys.stderr):
            if hasattr(stream, "reconfigure"):
                stream.reconfigure(encoding="utf-8" if not stream.isatty() else None, errors="replace")
        self.ansi = sys.stdout.isatty() and winapi.enable_ansi()
        self.ctx: Context = None
        self._bar = False

    # --- affichage
    def color(self, text: str, code: str) -> str:
        return f"\x1b[{code}m{text}\x1b[0m" if self.ansi else text

    def emit(self, when: str, level: str, message: str) -> None:
        self._clear_bar()
        if level == STEP:
            print(self.color(f"\n[{when}] ==== {message} ====", _COLORS[level]), flush=True)
        else:
            print(self.color(f"[{when}] [{level:<4}] {message}", _COLORS[level]), flush=True)

    def progress(self, pct) -> None:
        if not sys.stdout.isatty():
            return
        if pct is None:
            self._clear_bar()
            return
        n = int(pct / 2.5)
        print(f"\r  [{'#' * n}{'.' * (40 - n)}] {pct:5.1f} %", end="", flush=True)
        self._bar = True

    def _clear_bar(self) -> None:
        if self._bar:
            print("\r" + " " * 56 + "\r", end="")
            self._bar = False

    def banner(self) -> None:
        os.system("cls")
        c, line = self.ctx, "=" * min(88, shutil.get_terminal_size().columns - 1)
        print(self.color(line, "36"))
        print(self.color(f"  AUDIT & RÉPARATION DU MAGASIN DE COMPOSANTS (WinSxS / CBS)  -  v{__version__}", "1"))
        print(self.color(line, "36"))
        print(f" Serveur  : {c.computer}\n OS       : {c.os.caption} [{c.os.edition} / {c.os.installation}]\n"
              f" Version  : {c.os.version}\n Journaux : {c.log_dir}")
        for s in c.sources:
            print(self.color(f" Source   : {s.display}", "32"))
        if not c.sources:
            print(self.color(" Source   : aucune (Windows Update / WSUS / stratégie par défaut)", "33"))
        if c.last_audit:
            print(f" Audit    : {len(c.last_audit.findings)} constat(s) - {c.last_audit.date:%d/%m/%Y %H:%M}")
        print(self.color(line, "36") + "\n")

    # --- saisie
    def ask(self, question: str) -> str:
        try:
            return input(question + " : ").strip().strip('"').strip("'")
        except EOFError:
            return ""

    def confirm(self, question: str, default: bool = False) -> bool:
        a = self.ask(f"{question} (O/N) [Défaut : {'O' if default else 'N'}]")
        return default if not a else a[0].upper() in "OY"

    def confirm_strong(self, question: str) -> bool:
        print(self.color(question, "31"))
        return self.ask("  -> Tapez OUI (en majuscules) pour confirmer") == "OUI"

    def choose(self, title: str, options: list) -> str:
        print(self.color(title, "1"))
        for key, text in options:
            print(f"  [{key}] {text}")
        print()
        return self.ask("Votre choix").upper()

    def guarded(self, action) -> None:
        """Une erreur est affichée, jamais fatale au menu."""
        try:
            action()
        except RepairError as exc:
            self.ctx.say(str(exc), ERR)
        except KeyboardInterrupt:
            self.ctx.say("Interrompu.", WARN)
        except Exception as exc:
            self.ctx.say(f"Erreur inattendue ({type(exc).__name__}) : {exc}", ERR)

    # --- menus
    def main(self, ctx: Context) -> int:
        self.ctx = ctx
        menu = [("1", "Audit global (journaux, registre, sessions, .mum, DISM) + plan", self.audit),
                ("2", "Réparation guidée (exécute le plan étape par étape)", self.guided),
                ("3", "Sources de réparation (ISO / WIM / ESD / dossier / source patchée)", self.sources),
                ("4", "Réinitialiser services & caches Windows Update", self.reset),
                ("5", "Réparation profonde DISM + SFC (diagnostic post-échec)", self.repair),
                ("6", "Remédiation chirurgicale CBS (verrou, sessions XML, pending.xml, packages)", self.surgical),
                ("7", "Réparation sur place (in-place repair)", self.inplace),
                ("P", "Afficher le dernier plan de remédiation", self.show_plan),
                ("Q", "Quitter", None)]
        while True:
            self.banner()
            try:
                choice = self.choose(" MENU PRINCIPAL", [m[:2] for m in menu])
            except KeyboardInterrupt:
                choice = "Q"
            if choice == "Q":
                break
            action = next((m[2] for m in menu if m[0] == choice), None)
            if action:
                self.guarded(action)
                self.ask("\nAppuyez sur Entrée pour continuer")
        self.guarded(self.cleanup)
        print(f"\nSession terminée. Journaux et rapports : {ctx.log_dir}")
        return 0

    def show_audit(self, a: Audit) -> None:
        print(self.color("\n----------------------- SYNTHÈSE DE L'AUDIT -----------------------", "33"))
        print("\n".join(" " + ln for ln in summary_lines(a)))
        colors = {"CRITIQUE": "31", "ÉLEVÉ": "33"}
        for f in a.findings:
            print(self.color(f" [{f.severity}] {f.category} : {f.message}", colors.get(f.severity, "0")))

    def show_plan(self) -> None:
        a = self.ctx.last_audit
        if not a:
            self.ctx.say("Aucun audit disponible : lancez l'option [1].", WARN)
            return
        print(self.color("\n======================= PLAN DE REMÉDIATION =======================", "32"))
        for i, (key, text) in enumerate(a.plan, 1):
            print(f" {i}. [{key}] {text}")
        if not a.plan:
            print(self.color(" " + a.verdict, "33" if a.incomplete else "32"))

    def audit(self) -> None:
        deep = self.confirm("Inclure DISM /ScanHealth (contrôle complet, 10 à 30 min) ?")
        self.show_audit(run_audit(self.ctx, deep))
        self.show_plan()

    def guided(self) -> None:
        a = self.ctx.last_audit
        if not a or datetime.now() - a.date > timedelta(minutes=30) or \
                self.confirm("Relancer un audit avant de construire le plan ?", True):
            self.audit()
        plan = self.ctx.last_audit.plan
        steps = {"RESET": self.reset, "SOURCE": self.add_source, "PATCHSOURCE": self.patched,
                 "REPAIR": self.repair, "INPLACE": self.inplace, "SERVICES": self.enable_services}
        for key, text in plan:
            print(self.color(f"\n>>> Étape [{key}] : {text}", "35"))
            if not self.confirm("Exécuter cette étape ?", True):
                continue
            if key == "DISK":
                self.ctx.say("Libérez de l'espace manuellement, puis relancez l'audit.", WARN)
            elif key == "UNLOCK":
                if self.unlock():
                    self.ctx.say("Le déblocage EXIGE un redémarrage avant toute autre étape.", WARN)
                    self.reboot()
                return
            elif key == "REBOOT":
                self.reboot()
                return
            else:
                self.guarded(steps[key])
        self.ctx.say("Plan terminé. Relancez l'audit [1] pour valider l'état final." if plan else self.ctx.last_audit.verdict,
                     WARN if self.ctx.last_audit.incomplete else OK)

    def reboot(self) -> None:
        if self.confirm("Redémarrer le serveur maintenant ?"):
            self.cleanup(silent=True)
            actions.reboot(self.ctx)
        else:
            self.ctx.say("Pensez à redémarrer puis à relancer l'audit.", WARN)

    # --- 3. sources
    def sources(self) -> None:
        c = self.choose(" SOURCES DE RÉPARATION", [
            ("1", "Ajouter une source (ISO / WIM / ESD / dossier / UNC)"),
            ("2", "Créer une source patchée (image + SSU/LCU de l'UBR actuel)"),
            ("3", "Vider la liste"), ("4", "Retour")])
        if c == "1":
            self.add_source()
        elif c == "2":
            self.patched()
        elif c == "3":
            self.ctx.sources.clear()
            self.ctx.say("Liste des sources vidée.", OK)

    def add_source(self) -> None:
        o = self.ctx.os
        print(f"Source attendue : build {o.build}, {o.edition} / {o.installation}, UBR >= {o.ubr} de préférence.")
        path = self.ask("Chemin (.iso, .wim, .esd, dossier Windows ou \\\\SERVEUR\\C$\\Windows)")
        if not path:
            return
        if os.path.isdir(path):
            src = actions.folder_source(self.ctx, path)
            if src.revision < o.ubr:
                self.ctx.say(f"Révision source ({src.revision}) < UBR ({o.ubr}) : des payloads récents peuvent manquer.", WARN)
        else:
            media = actions.open_media(self.ctx, path)
            for i in media.images:
                print(f"  {i.index:>2}  {i.name:<48} {i.edition:<22} {i.installation:<12} {i.version}"
                      + ("   <= correspond" if i.matches(o) else ""))
            match = next((i for i in media.images if i.matches(o)), None)
            n = self.ask("Numéro d'index" + (f" [Défaut : {match.index}]" if match else " (vide = annuler)"))
            image = match if not n else next((i for i in media.images if str(i.index) == n), None)
            if not image:
                self.ctx.say("Aucune source ajoutée.", WARN)
                return
            for text in actions.image_warnings(self.ctx, image):
                self.ctx.say(text, WARN)
            if image.build and image.build != o.build and not self.confirm("Ajouter quand même ?"):
                return
            src = actions.image_source(media.image_path, image)
        self.ctx.sources.append(src)
        self.ctx.say(f"Source ajoutée : {src.display}", OK)

    def patched(self) -> None:
        bases = [s for s in self.ctx.sources if s.kind != "Folder"]
        if not bases:
            self.ctx.say("Ajoutez d'abord une source ISO/WIM/ESD de même build.", WARN)
            self.add_source()
            bases = [s for s in self.ctx.sources if s.kind != "Folder"]
            if not bases:
                return
        base = bases[0]
        if len(bases) > 1:
            for i, s in enumerate(bases):
                print(f"  [{i}] {s.display}")
            n = self.ask("Source de base [Défaut : 0]")
            base = bases[int(n)] if n.isdigit() and int(n) < len(bases) else base
        print(f"Placez dans un même dossier le SSU et la LCU de l'UBR {self.ctx.os.ubr} (Catalogue Microsoft Update).")
        folder = self.ask("Dossier des .msu/.cab")
        packages = actions.update_packages(folder) if os.path.isdir(folder) else []
        if not packages:
            raise RepairError("Dossier introuvable ou sans .msu/.cab.")
        default = os.path.join(self.ctx.drive + "\\", "WinSxS_RepairSource")
        work = self.ask(f"Dossier de travail [Défaut : {default}]") or default
        free = winapi.free_gb(work)
        if free is not None and free < 25 and not self.confirm(f"Espace libre : {free} Go (25 Go conseillés). Continuer ?"):
            return
        print("Ordre d'application :\n" + "\n".join("  - " + os.path.basename(p) for p in packages))
        if self.confirm("Créer la source patchée ?", True):
            actions.create_patched_source(self.ctx, base, folder, work)

    # --- 4 et 5
    def reset(self) -> None:
        if pending_state(self.ctx).reboot and not self.confirm(
                "Transaction en attente de redémarrage : la réinitialisation peut aggraver la situation. Continuer ?"):
            return
        if self.confirm("Arrêter les services et renommer SoftwareDistribution et catroot2 ?"):
            actions.reset_caches(self.ctx)

    def enable_services(self) -> None:
        if self.confirm("Réactiver les services désactivés ? (vérifiez qu'il ne s'agit pas d'une stratégie voulue)"):
            actions.enable_services(self.ctx)

    def repair(self) -> None:
        pend = pending_state(self.ctx)
        if pend.reboot and not self.confirm("Redémarrage en attente : DISM risque d'échouer (0x80070BC9 / 0x800F082F). Continuer ?"):
            return
        if pend.locked and not self.confirm(f"Exclusive = {pend.exclusive} : levez d'abord le verrou ([6] > [1]). Continuer malgré tout ?"):
            return
        scan = self.confirm("Exécuter /ScanHealth avant la réparation (diagnostic, plus long) ?")
        wu = bool(self.ctx.sources) and self.confirm("Autoriser aussi Windows Update/WSUS en complément des sources ?")
        clean = self.confirm("Lancer /StartComponentCleanup si le magasin est sain ?", True)
        verify = self.confirm("Terminer par un contrôle complet /ScanHealth (preuve de l'état final) ?", True)
        r = actions.repair(self.ctx, allow_wu=wu, scan=scan, cleanup=clean, verify=verify)
        print(self.color("\n------------------- SYNTHÈSE RÉPARATION -------------------", "33"))
        for k, v in r.summary.items():
            print(f" {k:<14}: {v}")
        for text in r.recommendations:
            print(self.color(f" -> {text}", "33"))
        if r.reboot:
            print(self.color(" Un redémarrage est requis (3010).", "33"))

    # --- 6. CBS
    def surgical(self) -> None:
        items = {"1": self.unlock_and_reboot, "2": lambda: actions.post_unlock_check(self.ctx),
                 "3": self.pending_xml, "4": self.remove_package, "5": self.updates,
                 "6": self.undo, "7": self.restore_acl}
        c = self.choose(" REMÉDIATION CHIRURGICALE CBS", [
            ("1", "Lever le verrou SessionsPending (Exclusive=0) + isoler les sessions XML corrompues"),
            ("2", "Contrôler l'état après redémarrage (0x800f0840 / 0x800f082f / Exclusive)"),
            ("3", "Renommer pending.xml (dernier recours, transaction bloquée)"),
            ("4", "Supprimer un package CBS (DISM /Remove-Package)"),
            ("5", "Installer SSU / LCU depuis un dossier (.msu / .cab)"),
            ("6", "ANNULER le déblocage (Exclusive, sessions, ACL d'origine)"),
            ("7", "Rendre la propriété de SessionsPending à TrustedInstaller"), ("8", "Retour")])
        if c in items:
            items[c]()

    def unlock(self) -> bool:
        print(self.color("ATTENTION : manipulation NON documentée par Microsoft. Prérequis : snapshot/sauvegarde du serveur.", "31"))
        cands = actions.bad_session_candidates(self.ctx)
        for s in cands:
            print(f"  {'présent' if s.present else 'absent ':<8} {s.name:<32} {s.origin}")
        present = [s.name for s in cands if s.present]
        if present and not self.confirm(f"Mettre en quarantaine les {len(present)} fichier(s) présent(s) ?", True):
            present = []
        if not self.confirm_strong(f"Exclusive -> 0 et {len(present)} session(s) déplacée(s) vers {self.ctx.bad_sessions_dir}. "
                                   "Sauvegarde du serveur réalisée ?"):
            return False
        try:
            actions.unlock(self.ctx, present)
        except RepairError as exc:
            self.ctx.say(str(exc), ERR)
            if "ne s'arrête pas" not in str(exc) or not self.confirm("Forcer malgré TrustedInstaller actif ?"):
                return False
            actions.unlock(self.ctx, present, force=True)
        return True

    def unlock_and_reboot(self) -> None:
        if self.unlock():
            self.reboot()

    def pending_xml(self) -> None:
        if not os.path.exists(self.ctx.pending_xml):
            self.ctx.say("Aucun pending.xml.")
        elif self.confirm_strong(PENDING_WARNING):
            actions.rename_pending_xml(self.ctx)

    def remove_package(self) -> None:
        for name, state, when in actions.nonstandard_packages(self.ctx):
            print(f"  {state:<28} {when:<17} {name}")
        name = self.ask("PackageName exact à supprimer (vide = annuler)")
        if name and self.confirm(f"Supprimer {name} ?"):
            actions.remove_packages(self.ctx, [name])

    def updates(self) -> None:
        folder = self.ask("Dossier contenant les .msu/.cab")
        packages = actions.update_packages(folder) if os.path.isdir(folder) else []
        if not packages:
            raise RepairError("Dossier introuvable ou sans .msu/.cab.")
        print("Ordre d'installation :\n" + "\n".join("  - " + os.path.basename(p) for p in packages))
        ignore = self.confirm("Ajouter /IgnoreCheck (déconseillé) ?")
        if self.confirm("Installer ?", True) and actions.install_updates(self.ctx, folder, ignore):
            self.reboot()

    def undo(self) -> None:
        f = actions.undo_files(self.ctx)
        reg = bool(f.state) and self.confirm(f"Rétablir Exclusive d'après {f.state} ?")
        ses = bool(f.manifest) and self.confirm(f"Remettre en place les sessions de {f.manifest} ?")
        acl = bool(f.acl) and self.confirm("Restaurer propriétaire et ACL d'origine ?", True)
        if reg or ses or acl:
            actions.undo_unlock(self.ctx, reg, ses, acl)
        else:
            self.ctx.say("Rien à annuler.")

    def restore_acl(self) -> None:
        if self.confirm("Restaurer propriétaire et ACL d'origine de SessionsPending ?", True):
            actions.undo_unlock(self.ctx, False, False, True)

    # --- 7. réparation sur place
    def inplace(self) -> None:
        print(INPLACE_TEXT)
        path = self.ask("Chemin de l'ISO ou de setup.exe (vide = retour)")
        if not path:
            return
        setup, match = actions.check_inplace_media(self.ctx, path)
        if not match:
            return
        c = self.choose(f" {setup}", [("1", "Analyse de compatibilité seule"),
                                      ("2", "Lancer la réparation sur place"), ("3", "Retour")])
        if c == "1":
            actions.compat_scan(self.ctx, setup)
        elif c == "2" and self.confirm_strong("Le serveur redémarrera plusieurs fois. Sauvegarde complète réalisée ?"):
            actions.launch_inplace(self.ctx, setup)

    def cleanup(self, silent: bool = False) -> None:
        for m in list(self.ctx.mounted_images):
            if silent or not self.confirm(f"Conserver l'image montée {m} (source réutilisable) ?"):
                actions.unmount_image(self.ctx, m)
        actions.dismount_isos(self.ctx)


PENDING_WARNING = (
    "pending.xml décrit des opérations de fichiers/registre à terminer au démarrage. Le renommer peut laisser des "
    "composants à moitié installés.\nEssayez d'abord un redémarrage, puis depuis WinRE : "
    "dism /Image:C:\\ /Cleanup-Image /RevertPendingActions (non pris en charge en ligne).")

INPLACE_TEXT = """Ultime recours quand le magasin est trop endommagé (image déclarée NonRepairable, ou réparations DISM en échec).
setup.exe d'un média de MÊME version, MÊME édition et MÊME mode (Core / Desktop Experience) reconstruit
WinSxS en conservant rôles, applications et données.

Précautions : sauvegarde complète / snapshot avant ; procédure prévue pour des serveurs hors cluster ;
vérifier les prérequis propres aux rôles (AD DS, Exchange, SQL...) ; réappliquer SSU + dernière LCU ensuite.
Analyse de compatibilité : 0xC1900210 = aucun problème ; 0xC1900208 = problème bloquant.
"""


def audit_only(ctx: Context, console: Console, deep: bool) -> int:
    """Mode planifié : aucune question ; le code de sortie résume l'état."""
    console.ctx = ctx
    a = run_audit(ctx, deep)
    console.show_audit(a)
    console.show_plan()
    return a.exit_code
