"""Point d'entrée : interface graphique par défaut, --console ou --audit."""

from __future__ import annotations

import argparse
import sys
import traceback

from winsxs_repair import APP_NAME, __version__, winapi

EXIT_USAGE = 3


def parser() -> argparse.ArgumentParser:
    from winsxs_repair.core import DEFAULT_QUARANTINE, DEFAULT_SESSIONS
    p = argparse.ArgumentParser(
        prog=APP_NAME, description="Audit et réparation du magasin de composants Windows (WinSxS / CBS).",
        epilog="Code de sortie de --audit : 0 = sain, 1 = constats à traiter, 2 = constat critique, "
               "3 = audit impossible.")
    mode = p.add_mutually_exclusive_group()
    mode.add_argument("--console", action="store_true", help="menu en mode texte (Server Core, session distante)")
    mode.add_argument("--audit", "-AuditOnly", action="store_true", help="audit seul, sans question, puis quitte")
    p.add_argument("--deep", action="store_true", help="avec --audit : ajoute DISM /ScanHealth (10 à 30 min)")
    p.add_argument("--known-sessions", "-KnownBadSessionIds", default=",".join(DEFAULT_SESSIONS), metavar="ID,ID",
                   help="sessions CBS connues comme corrompues (séparées par des virgules)")
    p.add_argument("--quarantine", "-QuarantineRoot", default=DEFAULT_QUARANTINE, metavar="DOSSIER",
                   help="sauvegardes et quarantaine (défaut : %(default)s)")
    p.add_argument("--persist-days", "-PersistLogDays", type=int, default=30, choices=range(0, 366), metavar="0-365",
                   help="ancienneté maximale des journaux CbsPersist (défaut : %(default)s)")
    p.add_argument("--version", action="version", version=f"{APP_NAME} {__version__}")
    return p


def main(argv=None) -> int:
    args = parser().parse_args(argv)
    if not winapi.IS_WINDOWS:
        print("Ce programme ne fonctionne que sous Windows.", file=sys.stderr)
        return EXIT_USAGE
    text_mode = args.console or args.audit
    if text_mode:
        winapi.show_console(True)
    if not winapi.is_admin():
        return fail("Droits administrateur requis : relancez en tant qu'administrateur.", text_mode)
    if not winapi.single_instance(APP_NAME):
        return fail("Une autre instance est déjà en cours sur ce serveur.", text_mode)

    from winsxs_repair.core import Context
    try:
        ctx = Context(quarantine=args.quarantine, persist_days=args.persist_days,
                      known_sessions=[s for s in args.known_sessions.replace(";", ",").split(",") if s.strip()])
    except OSError as exc:
        return fail(f"Initialisation impossible : {exc}", text_mode)

    if not text_mode:
        try:
            from winsxs_repair import gui
            app = gui.App(ctx)
        except Exception as exc:          # tkinter absent ou affichage indisponible (Server Core...)
            winapi.show_console(True)
            print(f"Interface graphique indisponible ({exc}) : passage en mode console.", file=sys.stderr)
        else:
            winapi.show_console(False)
            app.mainloop()
            return 0

    from winsxs_repair.console import Console, audit_only
    console = Console()
    ctx.emit, ctx.progress = console.emit, console.progress
    if args.audit:
        try:
            return audit_only(ctx, console, args.deep)
        except Exception:
            traceback.print_exc()
            return EXIT_USAGE
    return console.main(ctx)


def fail(message: str, text_mode: bool) -> int:
    if not text_mode:
        try:
            from tkinter import Tk, messagebox
            root = Tk()
            root.withdraw()
            messagebox.showerror(APP_NAME, message)
            root.destroy()
            return EXIT_USAGE
        except Exception:
            winapi.show_console(True)
    print(message, file=sys.stderr)
    return EXIT_USAGE


if __name__ == "__main__":
    sys.exit(main())
