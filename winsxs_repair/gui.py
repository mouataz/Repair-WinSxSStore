"""Interface graphique (tkinter). Une tâche à la fois, dans un fil d'exécution séparé.

Les confirmations sont toutes posées AVANT le lancement d'une tâche. Le fil de travail ne touche
jamais aux widgets : il dépose ses messages dans une file, relue toutes les 100 ms.
"""

from __future__ import annotations

import os
import queue
import re
import threading
import tkinter as tk
from datetime import datetime
from tkinter import filedialog, messagebox, simpledialog, ttk

from . import __version__, actions, winapi
from .audit import pending_state, run_audit
from .console import INPLACE_TEXT, PENDING_WARNING
from .core import ERR, INFO, OK, STEP, TOOL, WARN, Context, RepairError

RED, GREEN, ORANGE = "#b00020", "#1b6e2e", "#b35c00"
SEVERITY_BG = {"CRITIQUE": "#ffe1e1", "ÉLEVÉ": "#fff6d1", "MOYEN": "#e8f1fb"}
IMAGE_TYPES = [("Images Windows", "*.iso *.wim *.esd"), ("Tous les fichiers", "*.*")]


class App(tk.Tk):
    def __init__(self, ctx: Context):
        try:                                    # texte net sur les écrans à forte densité
            import ctypes
            ctypes.windll.shcore.SetProcessDpiAwareness(1)
        except (AttributeError, OSError):
            pass
        super().__init__()
        self.ctx = ctx
        self.queue: queue.Queue = queue.Queue()
        self.task = None
        self.busy_widgets: list = []
        self.setup_path = None
        ctx.emit = lambda t, level, msg: self.queue.put(("log", (t, level, msg)))
        ctx.progress = lambda pct: self.queue.put(("pct", pct))

        self.title(f"WinSxS / CBS - Audit & réparation v{__version__} - {ctx.computer}")
        scale = self.winfo_fpixels("1i") / 96
        self.geometry(f"{min(int(1240 * scale), self.winfo_screenwidth() - 40)}x"
                      f"{min(int(860 * scale), self.winfo_screenheight() - 90)}")
        self.minsize(int(900 * scale), int(600 * scale))
        ttk.Style(self).configure("Treeview", rowheight=int(22 * scale))
        self._header()
        self._statusbar()
        panes = ttk.PanedWindow(self, orient="vertical")
        panes.pack(fill="both", expand=True, padx=6, pady=4)
        self.tabs = ttk.Notebook(panes)
        panes.add(self.tabs, weight=3)
        panes.add(self._log_panel(panes), weight=2)
        self.tab = {}
        for name, title, build in (
                ("audit", "1. Audit & plan", self._tab_audit), ("src", "2. Sources", self._tab_sources),
                ("repair", "3. Réparation", self._tab_repair), ("lock", "4. Verrou CBS & sessions", self._tab_lock),
                ("pkg", "5. Packages & mises à jour", self._tab_packages),
                ("svc", "6. Services & caches", self._tab_services),
                ("inplace", "7. Réparation sur place", self._tab_inplace)):
            frame = ttk.Frame(self.tabs, padding=8)
            self.tabs.add(frame, text=title)
            self.tab[name] = frame
            build(frame)
        self.protocol("WM_DELETE_WINDOW", self.on_close)
        self.refresh_state()
        o = ctx.os
        ctx.say(f"Prêt. {ctx.computer}, {o.caption} ({o.edition} / {o.installation}), version {o.version}.", OK)
        ctx.say("Commencez par l'onglet 1 : « Lancer l'audit ».")
        self.after(100, self._poll)

    # === Construction ==============================================================================
    def _button(self, parent, text, command, busy=True, **pack):
        b = ttk.Button(parent, text=text, command=command)
        b.pack(**{"side": "left", "padx": 3, "pady": 3, **pack})
        if busy:
            self.busy_widgets.append(b)
        return b

    @staticmethod
    def _row(parent):
        f = ttk.Frame(parent)
        f.pack(fill="x")
        return f

    @staticmethod
    def _text(parent, text, **kw):
        lbl = ttk.Label(parent, text=text, justify="left", **kw)
        lbl.pack(fill="x", pady=3)
        lbl.bind("<Configure>", lambda e: lbl.configure(wraplength=max(200, e.width - 8)))
        return lbl

    @staticmethod
    def _table(parent, columns, **kw):
        """`columns` : (identifiant, titre, largeur, extensible ?)."""
        box = ttk.Frame(parent)
        box.pack(fill="both", expand=True, pady=3)
        t = ttk.Treeview(box, columns=[c[0] for c in columns], show="headings", **kw)
        for cid, title, width, stretch in columns:
            t.heading(cid, text=title, anchor="w")
            t.column(cid, width=width, stretch=stretch, anchor="w")
        bar = ttk.Scrollbar(box, command=t.yview)
        t.configure(yscrollcommand=bar.set)
        bar.pack(side="right", fill="y")
        t.pack(side="left", fill="both", expand=True)
        return t

    @staticmethod
    def _check(parent, text, value=False):
        var = tk.BooleanVar(value=value)
        ttk.Checkbutton(parent, text=text, variable=var).pack(side="left", padx=6)
        return var

    @staticmethod
    def _entry(parent, label, value="", width=50):
        ttk.Label(parent, text=label).pack(side="left", padx=(4, 2))
        var = tk.StringVar(value=value)
        ttk.Entry(parent, textvariable=var, width=width).pack(side="left", padx=3)
        return var

    def _header(self):
        c = self.ctx
        head = tk.Frame(self, bg="#202d40")
        head.pack(fill="x")
        tk.Label(head, bg="#202d40", fg="white", justify="left", anchor="w", padx=10, pady=6,
                 text=f"{c.computer} - {c.os.caption} [{c.os.edition} / {c.os.installation}] - version {c.os.version}\n"
                      f"Journaux : {c.log_dir}").pack(side="left", fill="x", expand=True)
        bar = ttk.Frame(self, padding=(8, 3))
        bar.pack(fill="x")
        self.state_labels = {}
        for key in ("exclusive", "reboot", "pending", "sources"):
            self.state_labels[key] = ttk.Label(bar, font=("Segoe UI", 9, "bold"))
            self.state_labels[key].pack(side="left", padx=8)
        self._button(bar, "Redémarrer le serveur", self.reboot, side="right")
        self._button(bar, "Actualiser", self.refresh_state, busy=False, side="right")

    def _statusbar(self):
        bar = ttk.Frame(self, padding=(8, 3))
        bar.pack(side="bottom", fill="x")
        self.status = ttk.Label(bar, text="Prêt.")
        self.status.pack(side="left", fill="x", expand=True)
        self.progress = ttk.Progressbar(bar, length=320, maximum=100)
        self.progress.pack(side="right")

    def _log_panel(self, parent):
        frame = ttk.Frame(parent)
        bar = self._row(frame)
        self._button(bar, "Effacer la console", self._clear_log, busy=False)
        self._button(bar, "Ouvrir le dossier des journaux", lambda: os.startfile(self.ctx.log_dir), busy=False)
        self._button(bar, "Ouvrir CBS.log", lambda: self._open(self.ctx.cbs_log), busy=False)
        self.log = tk.Text(frame, height=10, bg="#14161c", fg="#dcdcdc", font=("Consolas", 9), wrap="none",
                           state="disabled")
        scroll = ttk.Scrollbar(frame, command=self.log.yview)
        self.log.configure(yscrollcommand=scroll.set)
        scroll.pack(side="right", fill="y")
        self.log.pack(fill="both", expand=True)
        for level, color in ((INFO, "#7fc8f8"), (OK, "#7ddc8a"), (WARN, "#ffd166"), (ERR, "#ff7b7b"),
                             (STEP, "#e0a3ff"), (TOOL, "#9aa0a6")):
            self.log.tag_configure(level, foreground=color)
        return frame

    def _tab_audit(self, f):
        bar = self._row(f)
        self._button(bar, "Lancer l'audit", self.audit)
        self.deep = self._check(bar, "Inclure DISM /ScanHealth (10 à 30 min)")
        ttk.Label(bar, text="Journaux CbsPersist (jours) :").pack(side="left", padx=(10, 2))
        self.days = tk.IntVar(value=self.ctx.persist_days)
        ttk.Spinbox(bar, from_=0, to=365, width=5, textvariable=self.days).pack(side="left")
        self._button(bar, "Ouvrir le rapport", lambda: self._open(self.ctx.last_audit and self.ctx.last_audit.report),
                     busy=False)
        self.audit_summary = self._text(f, "Aucun audit effectué.")
        self.findings = self._table(f, (("sev", "Sévérité", 90, False), ("cat", "Catégorie", 120, False),
                                        ("msg", "Constat", 700, True), ("act", "Action", 110, False)), height=8)
        for sev, color in SEVERITY_BG.items():
            self.findings.tag_configure(sev, background=color)
        self.findings.bind("<Double-1>", self._show_finding)
        bar = self._row(f)
        ttk.Label(bar, text="Plan de remédiation :", font=("Segoe UI", 9, "bold")).pack(side="left", padx=4)
        self._button(bar, "Exécuter l'étape sélectionnée", self.run_step)
        self.plan = tk.Listbox(f, height=5, font=("Segoe UI", 10), activestyle="none", exportselection=False)
        self.plan.pack(fill="x", pady=3)
        self.plan.bind("<Double-1>", lambda e: self.run_step())

    def _tab_sources(self, f):
        bar = self._row(f)
        self._button(bar, "Ajouter ISO / WIM / ESD...", self.add_image)
        self._button(bar, "Ajouter un dossier Windows...", self.browse_folder)
        self._button(bar, "Créer une source patchée...", self.patched_source)
        self._button(bar, "Retirer la sélection", self.remove_source)
        bar = self._row(f)
        self.unc = self._entry(bar, "Chemin réseau :", r"\\SERVEUR_SAIN\C$\Windows", 44)
        self._button(bar, "Ajouter ce chemin", lambda: self.add_folder(self.unc.get().strip().strip('"')))
        o = self.ctx.os
        self._text(f, f"Attendu : build {o.build}, {o.edition} / {o.installation}. Une révision >= UBR {o.ubr} évite les "
                      "payloads manquants. L'ordre de la liste est l'ordre transmis à DISM.")
        self.source_warn = self._text(f, "", foreground=ORANGE)
        self.source_table = self._table(f, (("kind", "Type", 70, False), ("path", "Chemin", 560, True),
                                            ("index", "Index", 60, False), ("version", "Version", 150, False)),
                                        selectmode="browse")

    def _tab_repair(self, f):
        bar = self._row(f)
        self._button(bar, "Lancer la réparation profonde", self.repair)
        self.opt_scan = self._check(bar, "/ScanHealth avant")
        self.opt_wu = self._check(bar, "Windows Update en complément des sources")
        self.opt_sfc = self._check(bar, "SFC /SCANNOW", True)
        self.opt_clean = self._check(bar, "StartComponentCleanup si sain", True)
        self.opt_verify = self._check(bar, "/ScanHealth final", True)
        self._text(f, "CheckHealth -> [ScanHealth] -> RestoreHealth (toutes les sources) -> analyse de tous les éléments -> "
                      "[SFC] -> [nettoyage, uniquement si sain] -> CheckHealth -> [ScanHealth final].")
        self.repair_text = tk.Text(f, font=("Consolas", 10), state="disabled", wrap="word")
        self.repair_text.pack(fill="both", expand=True, pady=3)

    def _tab_lock(self, f):
        bar = self._row(f)
        self.known = self._entry(bar, "Sessions connues :", ", ".join(self.ctx.known_sessions), 78)
        self.quarantine = self._entry(bar, "Sauvegardes :", self.ctx.quarantine, 18)
        bar = self._row(f)
        self._button(bar, "Détecter les sessions", self.detect_sessions)
        self._button(bar, "Lever le verrou + isoler la sélection", self.unlock)
        self.force = self._check(bar, "Forcer si TrustedInstaller ne s'arrête pas")
        bar = self._row(f)
        self._button(bar, "Contrôle post-redémarrage", lambda: self.start("Contrôle post-redémarrage", actions.post_unlock_check))
        self._button(bar, "Annuler le déblocage...", self.undo)
        self._button(bar, "Rendre la propriété à TrustedInstaller", self.restore_acl)
        self.lock_state = self._text(f, "")
        self._text(f, "Cliquez dans la colonne « Isoler » pour choisir les sessions à mettre en quarantaine. Ensuite : redémarrer, "
                      "installer SSU puis LCU, « Contrôle post-redémarrage », puis « Rendre la propriété ».")
        self.sessions = self._table(f, (("sel", "Isoler", 60, False), ("name", "Fichier", 260, False),
                                        ("present", "Présent", 70, False), ("origin", "Origine", 500, True)))
        self.sessions.bind("<Button-1>", self._toggle_session)

    def _tab_packages(self, f):
        bar = self._row(f)
        self._button(bar, "Lister les packages non standard", self.load_packages)
        self._button(bar, "Supprimer la sélection", self.remove_packages)
        self._button(bar, "Renommer pending.xml...", self.rename_pending)
        bar = self._row(f)
        self.pkg_dir = self._entry(bar, "Dossier SSU / LCU :", "", 56)
        self._button(bar, "Parcourir...", lambda: self._browse_into(self.pkg_dir), busy=False)
        self.ignore_check = self._check(bar, "/IgnoreCheck (déconseillé)")
        self._button(bar, "Installer (SSU puis LCU)", self.install_packages)
        self.packages = self._table(f, (("name", "Package", 640, True), ("state", "État", 200, False),
                                        ("date", "Installé le", 130, False)))

    def _tab_services(self, f):
        bar = self._row(f)
        self._button(bar, "Réinitialiser services et caches Windows Update", self.reset_caches)
        self._button(bar, "Réactiver les services désactivés", self.enable_services)
        self._text(f, "Réinitialisation : arrête wuauserv, bits, cryptsvc et TrustedInstaller, renomme SoftwareDistribution et "
                      "catroot2 (horodatés, donc réversibles), puis remet chaque service, dépendants compris, dans son état "
                      "d'origine, même en cas d'erreur.\n\nRéactivation : ne concerne que les services de maintenance dont le "
                      "démarrage est « Désactivé ». Vérifiez d'abord qu'il ne s'agit pas d'une stratégie voulue.\n\n"
                      r"WinSxS\Temp\PendingRenames n'est jamais touché.")

    def _tab_inplace(self, f):
        bar = self._row(f)
        self.media = self._entry(bar, "ISO ou setup.exe :", "", 56)
        self._button(bar, "Parcourir...", self._browse_media, busy=False)
        self._button(bar, "Contrôler le média", self.check_media)
        bar = self._row(f)
        self._button(bar, "Analyse de compatibilité", self.compat_scan)
        self._button(bar, "Lancer la réparation sur place", self.launch_inplace)
        self.media_state = self._text(f, "Média non contrôlé.")
        self._text(f, INPLACE_TEXT)

    # === Tâches ====================================================================================
    def start(self, name, func, *args, done=None, **kwargs):
        """Exécute func(ctx, ...) en arrière-plan puis done(résultat) dans le fil de l'interface."""
        if self.task:
            messagebox.showwarning("Tâche en cours", f"« {self.task} » n'est pas terminée.", parent=self)
            return
        self.task, self.started = name, datetime.now()
        for w in self.busy_widgets:
            w.state(["disabled"])
        self.progress.configure(mode="indeterminate")
        self.progress.start(15)

        def work():
            try:
                self.queue.put(("done", (func(self.ctx, *args, **kwargs), done)))
            except Exception as exc:
                text = str(exc) if isinstance(exc, RepairError) else f"{type(exc).__name__} : {exc}"
                self.ctx.say(f"{name} : {text}", ERR)
                self.queue.put(("failed", (name, text)))
        threading.Thread(target=work, daemon=True).start()

    def _poll(self):
        batch = []
        try:
            while True:
                kind, data = self.queue.get_nowait()
                if kind == "log":
                    batch.append(data)
                    continue
                self._write_log(batch)
                batch = []
                if kind == "pct":
                    self._set_progress(data)
                else:
                    self._finish("échec" if kind == "failed" else "terminé")
                    if kind == "failed":
                        messagebox.showerror(data[0], data[1], parent=self)
                    elif data[1]:
                        data[1](data[0])
        except queue.Empty:
            pass
        finally:
            self._write_log(batch)
            if self.task:
                s = int((datetime.now() - self.started).total_seconds())
                self.status.configure(text=f"{self.task}... {s // 60:02d}:{s % 60:02d}")
            self.after(100, self._poll)

    def _finish(self, outcome):
        self.status.configure(text=f"{self.task} : {outcome}.")
        self.task = None
        self.progress.stop()
        self.progress.configure(mode="determinate", value=0)
        for w in self.busy_widgets:
            w.state(["!disabled"])
        self.refresh_state()

    def _set_progress(self, pct):
        if pct is None:
            if self.task:
                self.progress.configure(mode="indeterminate")
                self.progress.start(15)
        else:
            self.progress.stop()
            self.progress.configure(mode="determinate", value=pct)

    def _write_log(self, batch):
        if not batch:
            return
        self.log.configure(state="normal")
        for when, level, msg in batch:
            self.log.insert("end", f"[{when}] {'==== ' if level == STEP else ''}{msg}\n", level)
        extra = int(self.log.index("end-1c").split(".")[0]) - 5000
        if extra > 0:                           # le journal complet reste dans Session_Repair.log
            self.log.delete("1.0", f"{extra}.0")
        self.log.configure(state="disabled")
        self.log.see("end")

    def _clear_log(self):
        self.log.configure(state="normal")
        self.log.delete("1.0", "end")
        self.log.configure(state="disabled")

    # === Aides =====================================================================================
    def ask(self, text, icon="question"):
        return messagebox.askyesno("Confirmation", text, icon=icon, default="no", parent=self)

    def ask_strong(self, text):
        return simpledialog.askstring("Confirmation renforcée", text + "\n\nTapez OUI (en majuscules) pour confirmer :",
                                      parent=self) == "OUI"

    def info(self, text):
        messagebox.showinfo("Information", text, parent=self)

    def warn(self, text):
        messagebox.showwarning("Attention", text, parent=self)

    def _open(self, path):
        if path and os.path.exists(path):
            import subprocess
            subprocess.Popen(["notepad.exe", path])
        else:
            self.warn("Fichier absent.")

    def _browse_into(self, var):
        d = filedialog.askdirectory(parent=self)
        if d:
            var.set(os.path.normpath(d))

    def _browse_media(self):
        p = filedialog.askopenfilename(parent=self, filetypes=[("ISO ou setup.exe", "*.iso setup.exe")])
        if p:
            self.media.set(os.path.normpath(p))

    def refresh_state(self):
        try:
            p = pending_state(self.ctx)
        except OSError as exc:
            self.state_labels["exclusive"].configure(text=f"Registre illisible : {exc}", foreground=RED)
            return
        self.state_labels["exclusive"].configure(
            text=f"Exclusive : {'absent' if p.exclusive is None else p.exclusive}", foreground=RED if p.locked else GREEN)
        self.state_labels["reboot"].configure(
            text=f"Redémarrage en attente : {'OUI' if p.reboot else 'non'}", foreground=ORANGE if p.reboot else GREEN)
        self.state_labels["pending"].configure(
            text=f"pending.xml : {'présent' if p.pending_xml else 'absent'}", foreground=ORANGE if p.pending_xml else GREEN)
        self.state_labels["sources"].configure(text=f"Sources : {len(self.ctx.sources)}")
        vals = " ; ".join(f"{k}={v}" for k, v in p.values.items()) or "aucune"
        self.lock_state.configure(text=f"État actuel : {'clé SessionsPending présente' if p.key_present else 'clé SessionsPending absente'}"
                                       f" | valeurs : {vals}")
        self.source_table.delete(*self.source_table.get_children())
        for i, s in enumerate(self.ctx.sources):
            self.source_table.insert("", "end", iid=str(i), values=(s.kind, s.path, s.index or "", s.version))
        old = [s for s in self.ctx.sources if s.revision < self.ctx.os.ubr]
        self.source_warn.configure(text=f"{len(old)} source(s) de révision < UBR {self.ctx.os.ubr} : des payloads récents "
                                        "peuvent manquer." if old else "")

    # === 1. Audit ==================================================================================
    def audit(self):
        try:
            self.ctx.persist_days = min(365, max(0, self.days.get()))
        except tk.TclError:
            self.warn("Nombre de jours invalide.")
            return
        self.start("Audit", run_audit, self.deep.get(), done=self.show_audit)

    def show_audit(self, a):
        self.findings.delete(*self.findings.get_children())
        for x in a.findings:
            self.findings.insert("", "end", values=(x.severity, x.category, x.message, x.action), tags=(x.severity,))
        self.plan.delete(0, "end")
        for i, (key, text) in enumerate(a.plan, 1):
            self.plan.insert("end", f"{i}. [{key}] {text}")
        if a.plan:
            self.plan.selection_set(0)
        else:
            self.plan.insert("end", a.verdict)
        self.audit_summary.configure(text=(
            f"Constats : {len(a.findings)} | Non réparés : {len(a.logs.unresolved)} | Sessions XML corrompues : {len(a.xml.bad)} | "
            f".mum absents : {len(a.packages.missing_mum) if a.packages else '?'} | CheckHealth : {a.health} | "
            f"Durée : {a.seconds:.0f} s"))

    def _show_finding(self, _event):
        sel = self.findings.selection()
        if sel:
            v = self.findings.item(sel[0], "values")
            self.info(f"[{v[0]}] {v[1]}\n\n{v[2]}" + (f"\n\nAction : {v[3]}" if v[3] else ""))

    def run_step(self):
        a = self.ctx.last_audit
        if self.task or not a or not a.plan:
            if not self.task:
                self.info("Lancez d'abord un audit." if not a else a.verdict)
            return
        sel = self.plan.curselection()
        key = a.plan[sel[0] if sel else 0][0]
        tab, action = {
            "DISK": ("audit", lambda: self.info("Libérez de l'espace sur le volume système, puis relancez l'audit.")),
            "UNLOCK": ("lock", self.detect_sessions), "REBOOT": ("audit", self.reboot),
            "SERVICES": ("svc", self.enable_services), "RESET": ("svc", self.reset_caches),
            "SOURCE": ("src", self.add_image), "PATCHSOURCE": ("src", self.patched_source),
            "REPAIR": ("repair", self.repair), "INPLACE": ("inplace", lambda: None)}[key]
        self.tabs.select(self.tab[tab])
        action()

    # === 2. Sources ================================================================================
    def add_image(self):
        path = filedialog.askopenfilename(parent=self, title="Source ISO / WIM / ESD", filetypes=IMAGE_TYPES)
        if path:
            self.start("Lecture de la source", actions.open_media, os.path.normpath(path), done=self.pick_image)

    def pick_image(self, media):
        image = ImageDialog(self, media, self.ctx.os).result
        if not image:
            return
        notes = actions.image_warnings(self.ctx, image)
        if notes and not self.ask("\n\n".join(notes) + "\n\nAjouter cette source ?", "warning"):
            return
        self._add_source(actions.image_source(media.image_path, image))

    def _add_source(self, src):
        self.ctx.sources.append(src)
        self.ctx.say(f"Source ajoutée : {src.display}", OK)
        self.refresh_state()

    def browse_folder(self):
        d = filedialog.askdirectory(parent=self, title="Dossier Windows sain")
        if d:
            self.add_folder(os.path.normpath(d))

    def add_folder(self, path):
        if path:
            self.start("Contrôle du dossier", actions.folder_source, path, done=self._add_source)

    def remove_source(self):
        for iid in self.source_table.selection():
            del self.ctx.sources[int(iid)]
        self.refresh_state()

    def patched_source(self):
        bases = [s for s in self.ctx.sources if s.kind != "Folder"]
        if not bases:
            self.warn("Ajoutez d'abord une source ISO / WIM / ESD de même build.")
            return
        sel = self.source_table.selection()
        chosen = self.ctx.sources[int(sel[0])] if sel else bases[0]
        base = chosen if chosen in bases else bases[0]
        self.info(f"Base : {base.display}\n\n1. Choisissez le dossier contenant le SSU et la LCU de l'UBR {self.ctx.os.ubr} "
                  "(Catalogue Microsoft Update).\n2. Choisissez le dossier de travail (25 Go libres conseillés).")
        folder = filedialog.askdirectory(parent=self, title="Dossier des .msu / .cab")
        packages = actions.update_packages(folder) if folder else []
        if not packages:
            if folder:
                self.warn("Aucun .msu/.cab dans ce dossier.")
            return
        parent = filedialog.askdirectory(parent=self, title="Dossier de travail", initialdir=self.ctx.drive + "\\")
        if not parent:
            return
        work = os.path.join(os.path.normpath(parent), "WinSxS_RepairSource")
        free = winapi.free_gb(parent)
        low = f"\n\nATTENTION : {free} Go libres seulement (25 Go conseillés)." if free is not None and free < 25 else ""
        if self.ask("Mises à jour appliquées dans cet ordre :\n - " + "\n - ".join(map(os.path.basename, packages))
                    + low + "\n\nCréer la source patchée ?", "warning" if low else "question"):
            self.start("Création de la source patchée", actions.create_patched_source, base, os.path.normpath(folder), work,
                       done=lambda s: self.info(f"Source prête et placée en priorité :\n{s.display}"))

    # === 3. Réparation =============================================================================
    def repair(self):
        p = pending_state(self.ctx)
        if p.reboot and not self.ask("Un redémarrage est en attente : DISM risque d'échouer (0x80070BC9 / 0x800F082F).\nContinuer ?", "warning"):
            return
        if p.locked and not self.ask(f"Exclusive = {p.exclusive} : levez d'abord le verrou (onglet 4).\nContinuer malgré tout ?", "warning"):
            return
        if not self.ctx.sources and not self.ask("Aucune source locale : DISM utilisera Windows Update / WSUS. Continuer ?"):
            return
        self.start("Réparation profonde", actions.repair, allow_wu=self.opt_wu.get(), scan=self.opt_scan.get(),
                   sfc=self.opt_sfc.get(), cleanup=self.opt_clean.get(), verify=self.opt_verify.get(),
                   done=self.show_repair)

    def show_repair(self, r):
        lines = [f"=== Réparation du {datetime.now():%d/%m/%Y %H:%M} ==="]
        lines += [f"{k:<16}: {v}" for k, v in r.summary.items()]
        lines += ["", "RECOMMANDATIONS :", *(f" -> {x}" for x in r.recommendations)] if r.recommendations else []
        self.repair_text.configure(state="normal")
        self.repair_text.delete("1.0", "end")
        self.repair_text.insert("1.0", "\n".join(lines))
        self.repair_text.configure(state="disabled")
        if r.reboot:
            self.warn("DISM demande un redémarrage (3010).")
        elif r.success:
            self.info("Réparation terminée : " + ("le contrôle complet final ne trouve plus aucune corruption." if "Contrôle final" in r.summary
                                                  else "CheckHealth ne signale plus de corruption."))
        else:
            self.warn("Réparation incomplète : voir la synthèse et les recommandations.")

    # === 4. Verrou =================================================================================
    def _lock_settings(self):
        path = self.quarantine.get().strip().strip('"')
        if not re.match(r"^([A-Za-z]:\\|\\\\)", path):
            self.warn("Le dossier de sauvegarde doit être un chemin complet (ex. C:\\Temp).")
            return False
        self.ctx.quarantine = path
        self.ctx.known_sessions = [s for s in re.split(r"[,;\s]+", self.known.get()) if s]
        return True

    def detect_sessions(self):
        if self._lock_settings():
            self.start("Détection des sessions", actions.bad_session_candidates, done=self.show_sessions)

    def show_sessions(self, items):
        self.sessions.delete(*self.sessions.get_children())
        for c in items:
            self.sessions.insert("", "end", values=("[X]" if c.present else "[  ]", c.name,
                                                    "oui" if c.present else "non", c.origin))

    def _toggle_session(self, event):
        row = self.sessions.identify_row(event.y)
        if row and self.sessions.identify_column(event.x) == "#1" and self.sessions.set(row, "present") == "oui":
            self.sessions.set(row, "sel", "[  ]" if self.sessions.set(row, "sel") == "[X]" else "[X]")

    def unlock(self):
        if not self._lock_settings():
            return
        names = [self.sessions.set(r, "name") for r in self.sessions.get_children() if self.sessions.set(r, "sel") == "[X]"]
        if not names and not self.ask("Aucune session sélectionnée (« Détecter les sessions »).\nAppliquer uniquement Exclusive = 0 ?", "warning"):
            return
        if self.ask_strong(
                "1. Arrêt de TrustedInstaller\n"
                f"2. Sauvegarde de SessionsPending (.reg, valeur, ACL) dans {self.ctx.quarantine}\n"
                "3. Exclusive -> 0 et vérification (ACL inchangées ; prise de possession seulement en cas de refus)\n"
                f"4. Déplacement de {len(names)} session(s) vers {self.ctx.bad_sessions_dir}\n\n"
                "Manipulation NON documentée par Microsoft. Snapshot / sauvegarde du serveur réalisé ?"):
            self.start("Levée du verrou CBS", actions.unlock, names, self.force.get(), done=self.show_unlock)

    def show_unlock(self, r):
        text = (f"Exclusive : {'levé et vérifié (' + r.method + ')' if r.exclusive_ok else 'NON MODIFIÉ'}\n"
                f"Sessions isolées : {r.moved} (échecs : {r.failed})\nSauvegardes : {r.reg_backup or '-'}\n{r.state_backup}")
        self.sessions.delete(*self.sessions.get_children())
        if self.ask(text + "\n\nEnsuite : redémarrer, installer SSU puis LCU, « Contrôle post-redémarrage ».\n\nRedémarrer maintenant ?"):
            self._do_reboot()

    def undo(self):
        if not self._lock_settings():
            return
        f = actions.undo_files(self.ctx)
        reg = bool(f.state) and self.ask(f"Rétablir la valeur d'origine de Exclusive ?\n{f.state}")
        ses = bool(f.manifest) and self.ask(f"Remettre en place les sessions du dernier manifeste ?\n{f.manifest}")
        acl = bool(f.acl) and self.ask("Restaurer le propriétaire et les ACL d'origine de SessionsPending ?")
        if reg or ses or acl:
            self.start("Annulation du déblocage", actions.undo_unlock, reg, ses, acl)
        elif not (f.state or f.manifest or f.acl):
            self.info(f"Aucune sauvegarde dans {self.ctx.quarantine}.")

    def restore_acl(self):
        if self._lock_settings() and self.ask("Rendre la propriété de SessionsPending à TrustedInstaller (ACL sauvegardées) ?"):
            self.start("Restauration des ACL", actions.undo_unlock, False, False, True)

    # === 5. Packages ===============================================================================
    def load_packages(self):
        self.start("Lecture des packages", actions.nonstandard_packages, done=self.show_packages)

    def show_packages(self, items):
        self.packages.delete(*self.packages.get_children())
        for row in items:
            self.packages.insert("", "end", values=row)

    def remove_packages(self):
        names = [self.packages.set(r, "name") for r in self.packages.selection()]
        if not names:
            self.warn("Sélectionnez au moins un package.")
        elif self.ask("Supprimer ces packages ?\n - " + "\n - ".join(names), "warning"):
            self.start("Suppression de packages", actions.remove_packages, names, done=lambda _: self.load_packages())

    def install_packages(self):
        folder = self.pkg_dir.get().strip().strip('"')
        packages = actions.update_packages(folder) if os.path.isdir(folder) else []
        if not packages:
            self.warn("Dossier introuvable ou sans .msu/.cab.")
        elif self.ask("Ordre d'installation :\n - " + "\n - ".join(map(os.path.basename, packages)) + "\n\nInstaller ?"):
            self.start("Installation SSU / LCU", actions.install_updates, folder, self.ignore_check.get(),
                       done=lambda need: need and self.ask("Un redémarrage est requis. Redémarrer maintenant ?") and self._do_reboot())

    def rename_pending(self):
        if not os.path.exists(self.ctx.pending_xml):
            self.info("Aucun pending.xml présent.")
        elif self._lock_settings() and self.ask_strong(PENDING_WARNING):
            self.start("Renommage de pending.xml", actions.rename_pending_xml)

    # === 6. Services ===============================================================================
    def reset_caches(self):
        text = ("Arrêt de wuauserv, bits, cryptsvc et TrustedInstaller ; renommage de SoftwareDistribution et catroot2 ; "
                "retour des services à leur état d'origine.\n\nContinuer ?")
        if pending_state(self.ctx).reboot:
            text = "ATTENTION : une transaction est en attente de redémarrage.\n\n" + text
        if self.ask(text, "warning"):
            self.start("Réinitialisation des caches", actions.reset_caches)

    def enable_services(self):
        if self.ask("Réactiver les services de maintenance désactivés ?\nVérifiez qu'il ne s'agit pas d'une stratégie voulue.", "warning"):
            self.start("Réactivation des services", actions.enable_services)

    # === 7. Réparation sur place ===================================================================
    def check_media(self):
        path = self.media.get().strip().strip('"')
        self.setup_path = None
        self.media_state.configure(text="Média non contrôlé.", foreground="")
        if not os.path.isfile(path):
            self.warn("Indiquez un ISO ou un setup.exe existant.")
            return
        self.start("Contrôle du média", actions.check_inplace_media, path, done=self.show_media)

    def show_media(self, result):
        setup, match = result
        if match:
            self.setup_path = setup
            self.media_state.configure(text=f"Média compatible : {setup} - index {match.index} {match.name} ({match.version})", foreground=GREEN)
        else:
            self.media_state.configure(text="Média NON compatible (build / édition / mode différent).", foreground=RED)

    def compat_scan(self):
        if self.setup_path:
            self.start("Analyse de compatibilité", actions.compat_scan, self.setup_path)
        else:
            self.warn("Contrôlez d'abord le média.")

    def launch_inplace(self):
        if not self.setup_path:
            self.warn("Contrôlez d'abord le média.")
        elif self.ask_strong(f"{self.setup_path} {actions.SETUP_ARGS}\n\nLe serveur redémarrera plusieurs fois. Procédure prévue pour des "
                             "serveurs hors cluster.\nSauvegarde complète réalisée ?"):
            self.start("Réparation sur place", actions.launch_inplace, self.setup_path)

    # === Fin de session ============================================================================
    def reboot(self):
        if self.ask("Redémarrer le serveur maintenant ?", "warning"):
            self._do_reboot()

    def _do_reboot(self):
        def work(ctx):
            for m in list(ctx.mounted_images):
                actions.unmount_image(ctx, m)
            actions.dismount_isos(ctx)
            actions.reboot(ctx)
        self.start("Redémarrage", work)

    def on_close(self):
        if self.task:
            self.warn(f"« {self.task} » est en cours. Interrompre DISM ou SFC peut endommager le magasin : attendez la fin.")
            return
        drop = [m for m in self.ctx.mounted_images
                if not self.ask(f"Conserver l'image montée {m} (source réutilisable) ?")]
        if not drop and not self.ctx.mounted_isos:
            self.destroy()
            return

        def work(ctx):
            for m in drop:
                actions.unmount_image(ctx, m)
            actions.dismount_isos(ctx)
        self.start("Démontage", work, done=lambda _: self.after_idle(self.destroy))


class ImageDialog(simpledialog.Dialog):
    """Choix de l'index ; celui qui correspond au serveur est présélectionné."""

    def __init__(self, parent, media, os_info):
        self.media_info, self.os_info, self.result = media, os_info, None
        super().__init__(parent, "Choix de l'image")

    def body(self, master):
        ttk.Label(master, text=self.media_info.image_path).pack(anchor="w")
        self.table = App._table(master, (("i", "Index", 50, False), ("n", "Nom", 330, True), ("e", "Édition", 160, False),
                                         ("t", "Mode", 100, False), ("v", "Version", 130, False), ("m", "Correspond", 80, False)),
                                height=8, selectmode="browse")
        for i in self.media_info.images:
            ok = i.matches(self.os_info)
            self.table.insert("", "end", iid=str(i.index),
                              values=(i.index, i.name, i.edition, i.installation, i.version, "oui" if ok else ""))
            if ok and not self.table.selection():
                self.table.selection_set(str(i.index))
        return self.table

    def validate(self):
        return bool(self.table.selection())

    def apply(self):
        index = int(self.table.selection()[0])
        self.result = next(i for i in self.media_info.images if i.index == index)
