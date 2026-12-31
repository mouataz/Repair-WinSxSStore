"""Tests de la couche Windows. Ils n'utilisent qu'une clé de registre et des dossiers temporaires."""
import csv
import json
import os
import sys
import tempfile
import unittest
from datetime import datetime, timedelta
from unittest import mock

from winsxs_repair import winapi

if not winapi.IS_WINDOWS or not winapi.is_admin():
    raise unittest.SkipTest("Windows et droits administrateur requis")

import winreg

from winsxs_repair import actions, audit, core

ROOT = r"SOFTWARE\WinSxSRepairTest"
SP = ROOT + r"\SessionsPending"


def delete_tree(sub):
    for name in winapi.subkeys(sub):
        delete_tree(f"{sub}\\{name}")
    try:
        winreg.DeleteKeyEx(winapi.HKLM, sub, winreg.KEY_WOW64_64KEY)
    except FileNotFoundError:
        pass


def create(sub, **vals):
    with winreg.CreateKeyEx(winapi.HKLM, sub, 0, winreg.KEY_ALL_ACCESS | winreg.KEY_WOW64_64KEY) as k:
        for name, v in vals.items():
            winreg.SetValueEx(k, name, 0, winreg.REG_DWORD, v)


class EngineCase(unittest.TestCase):
    """Faux Windows : dossier temporaire, clé CBS temporaire, outils simulés."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(tmp.cleanup)
        delete_tree(ROOT)
        self.addCleanup(delete_tree, ROOT)
        create(SP, Exclusive=4)
        create(SP + r"\Enfant", Total=1)
        self.messages, self.commands, self.health = [], [], "No component store corruption detected."
        self.codes = {}
        for mod, name, val in ((audit, "CBS", ROOT), (audit, "SESSIONS_PENDING", SP), (actions, "CBS", ROOT),
                               (actions, "SESSIONS_PENDING", SP)):
            p = mock.patch.object(mod, name, val)
            p.start()
            self.addCleanup(p.stop)
        self.stop = self.patch(winapi, "stop_service", return_value=(True, []))
        self.patch(winapi, "service_state", return_value=winapi.STOPPED)
        self.boot = datetime.now() - timedelta(hours=1)
        self.patch(winapi, "boot_time", side_effect=lambda: self.boot)
        self.ctx = core.Context(quarantine=os.path.join(tmp.name, "Q"), log_root=tmp.name, known_sessions=[],
                                emit=lambda t, lv, m: self.messages.append((lv, m)))
        self.ctx.root = os.path.join(tmp.name, "Windows")
        for d in (self.ctx.sessions_dir, self.ctx.packages_dir, os.path.dirname(self.ctx.cbs_log),
                  os.path.dirname(self.ctx.dism_log), os.path.join(self.ctx.root, "WinSxS")):
            os.makedirs(d)
        self.real_run = self.ctx.run
        self.ctx.run = self.fake_run

    def patch(self, obj, name, **kw):
        p = mock.patch.object(obj, name, **kw)
        self.addCleanup(p.stop)
        return p.start()

    def fake_run(self, exe, args="", **_):
        self.commands.append(f"{os.path.basename(exe)} {args}")
        if exe == "reg.exe" and args.startswith("export"):
            open(args.split('"')[3], "w").close()
        if "/CheckHealth" in args:
            return core.ToolResult(0, output=[self.health])
        code = next((c for k, c in self.codes.items() if k in args), 0)
        if exe in ("takeown.exe", "icacls.exe"):
            code = 0
        return core.ToolResult(code)

    def log(self, *lines, when=None):
        when = when or datetime.now()
        with open(self.ctx.cbs_log, "a", encoding="utf-8") as fh:
            for ln in lines:
                fh.write(f"{when:%Y-%m-%d %H:%M:%S}, Info                  CBS    {ln}\n")

    def session(self, name, data):
        path = os.path.join(self.ctx.sessions_dir, name)
        with open(path, "wb") as fh:
            fh.write(data)
        return path

    def plan(self):
        return [k for k, _ in audit.run_audit(self.ctx).plan]


class RegistryTest(EngineCase):
    def test_ecriture_sans_toucher_aux_acl(self):
        before = winapi.get_key_sddl(SP)
        winapi.set_dword_restore(SP, "Exclusive", 0)
        self.assertEqual(winapi.value(SP, "Exclusive"), 0)
        self.assertEqual(winapi.get_key_sddl(SP), before)

    def test_cle_absente_jamais_creee(self):
        self.assertRaises(FileNotFoundError, winapi.set_dword_restore, ROOT + r"\Absente", "x", 0)
        self.assertFalse(winapi.key_exists(ROOT + r"\Absente"))

    def test_acl_aller_retour(self):
        before = winapi.get_key_sddl(SP)
        winapi.grant_admins_key(SP)
        self.assertIn("O:BA", winapi.get_key_sddl(SP))
        winapi.set_key_sddl(SP, before)
        self.assertEqual(winapi.get_key_sddl(SP), before)

    def test_casse_ignoree(self):
        self.assertEqual(winapi.values(SP).get("EXCLUSIVE"), 4)
        self.assertEqual(winapi.values(SP).get("Absent", 7), 7)

    def test_arborescence(self):
        self.assertEqual(winapi.tree(SP), [SP, SP + r"\Enfant"])

    def test_version_de_fichier(self):
        self.assertEqual(len(winapi.file_version(os.path.join(os.environ["SystemRoot"], "System32", "kernel32.dll"))), 4)
        self.assertIsNone(winapi.file_version(__file__))


class UnlockTest(EngineCase):
    def test_deblocage_puis_annulation(self):
        data = b"\xef\xbb\xbf<Session"
        path = self.session("30947780_2830801742.xml", data)
        self.log("session: 30947780_2830801742 [HRESULT = 0x800f0840 - CBS_E_SESSION_CORRUPT]")
        cands = actions.bad_session_candidates(self.ctx)
        self.assertEqual([(c.name, c.present) for c in cands], [("30947780_2830801742.xml", True)])

        r = actions.unlock(self.ctx, [cands[0].name])
        self.assertEqual((r.exclusive_ok, r.method, r.moved, r.failed), (True, "ACL inchangées", 1, 0))
        self.assertEqual(winapi.value(SP, "Exclusive"), 0)
        self.assertFalse(os.path.exists(path))
        with open(r.state_backup, encoding="utf-8") as fh:
            self.assertEqual(json.load(fh)["exclusive"], 4)

        self.assertTrue(actions.undo_unlock(self.ctx, True, True, True))
        self.assertEqual(winapi.value(SP, "Exclusive"), 4)
        with open(path, "rb") as fh:
            self.assertEqual(fh.read(), data)

    def test_repli_par_prise_de_possession(self):
        before = winapi.get_key_sddl(SP)
        self.patch(winapi, "set_dword_restore", side_effect=PermissionError(13, "refusé"))
        r = actions.unlock(self.ctx, [])
        self.assertEqual((r.exclusive_ok, r.method), (True, "prise de possession"))
        self.assertTrue(actions.undo_unlock(self.ctx, False, False, True))
        self.assertEqual(winapi.get_key_sddl(SP), before)

    def test_rien_sans_arret_de_trustedinstaller(self):
        self.stop.return_value = (False, [])
        self.assertRaises(core.RepairError, actions.unlock, self.ctx, [])
        self.assertEqual(winapi.value(SP, "Exclusive"), 4)

    def test_takeown_indisponible(self):
        self.session("1_2.xml", b"")
        run = self.ctx.run

        def no_takeown(exe, args="", **kw):
            if exe == "takeown.exe":
                raise core.RepairError("Lancement impossible")
            return run(exe, args, **kw)
        self.ctx.run = no_takeown
        self.assertEqual(actions.unlock(self.ctx, ["1_2.xml"]).moved, 1)

    def test_rien_sans_sauvegarde(self):
        self.codes["export"] = 1
        self.assertRaises(core.RepairError, actions.unlock, self.ctx, [])
        self.assertEqual(winapi.value(SP, "Exclusive"), 4)

    def test_cle_absente_les_sessions_sont_traitees(self):
        delete_tree(SP)
        self.session("1_2.xml", b"")
        r = actions.unlock(self.ctx, ["1_2.xml"])
        self.assertEqual((r.exclusive_ok, r.moved), (True, 1))
        self.assertFalse(winapi.key_exists(SP))

    def test_quarantaine_jamais_ecrasee(self):
        for content in (b"A", b"BB"):
            self.session("1_2.xml", content)
            self.assertEqual(actions.unlock(self.ctx, ["1_2.xml"]).moved, 1)
        kept = [f for f in os.listdir(self.ctx.bad_sessions_dir) if f.endswith(".xml")]
        self.assertEqual(len(kept), 2)

    def test_noms_dangereux_refuses(self):
        for name in ("..\\x.xml", "C:\\x.xml", 'a".xml', "x.txt"):
            self.assertRaises(core.RepairError, actions.unlock, self.ctx, [name])

    def test_manifeste_ne_sort_pas_du_dossier_sessions(self):
        os.makedirs(self.ctx.bad_sessions_dir)
        open(os.path.join(self.ctx.bad_sessions_dir, "x.xml"), "w").close()
        with open(os.path.join(self.ctx.bad_sessions_dir, "Manifest_1.csv"), "w", encoding="utf-8-sig", newline="") as fh:
            csv.writer(fh, delimiter=";").writerows([("Name", "OriginalPath", "Date"), ("..\\..\\x.xml", "C:\\evil.xml", "d")])
        self.assertTrue(actions.undo_unlock(self.ctx, False, True, False))
        self.assertTrue(os.path.exists(os.path.join(self.ctx.sessions_dir, "x.xml")))

    def test_acl_sauvegardees_par_la_version_2(self):
        os.makedirs(self.ctx.quarantine)
        before = winapi.get_key_sddl(SP)
        path = os.path.join(self.ctx.quarantine, "SessionsPending_ACL_20261215_101010.clixml")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write('<Objs Version="1.1.0.1" xmlns="http://schemas.microsoft.com/powershell/2004/04"><Obj RefId="0"><DCT><En>'
                     f'<S N="Key">{SP}</S><S N="Value">{before}</S></En></DCT></Obj></Objs>')
        winapi.grant_admins_key(SP)
        self.assertTrue(actions.restore_acl(self.ctx))
        self.assertEqual(winapi.get_key_sddl(SP), before)


class AuditTest(EngineCase):
    def setUp(self):
        super().setUp()
        winapi.set_dword(SP, "Exclusive", 0)
        self.patch(winapi, "service", side_effect=lambda n: winapi.Service(n, 3, None, False))
        self.patch(winapi, "free_gb", return_value=100.0)

    def package(self, name, state, mum=True, **kw):
        create(f"{ROOT}\\Packages\\{name}", CurrentState=state, **kw)
        if mum:
            open(os.path.join(self.ctx.packages_dir, name + ".mum"), "w").close()

    def test_serveur_sain(self):
        self.package("A~1", 0x70)
        self.package("B~1", 0x50)
        self.package("C~1", 0x80)
        a = audit.run_audit(self.ctx)
        self.assertEqual((a.plan, a.exit_code, a.packages.total), ([], 0, 3))
        self.assertTrue(os.path.exists(a.report))
        with open(os.path.join(self.ctx.log_dir, "Audit_Global.json"), encoding="utf-8") as fh:
            self.assertEqual(json.load(fh)["health"], "Healthy")

    def test_verrou(self):
        winapi.set_dword(SP, "Exclusive", 4)
        a = audit.run_audit(self.ctx)
        self.assertEqual(([k for k, _ in a.plan], a.exit_code), (["UNLOCK"], 2))

    def test_erreurs_de_session_anterieures_au_demarrage(self):
        """Après déblocage et redémarrage, le plan ne doit plus redemander UNLOCK."""
        line = "session: 30947780_2830801742 [HRESULT = 0x800f0840 - CBS_E_SESSION_CORRUPT]"
        self.log(line, when=self.boot - timedelta(days=2))
        self.assertEqual(self.plan(), [])
        self.log(line)
        self.assertEqual(self.plan(), ["UNLOCK"])

    def test_package_bloque_hors_transaction(self):
        self.package("P~1", 0x65)
        self.assertEqual(self.plan(), ["REPAIR"])
        create(ROOT + r"\RebootPending")
        self.assertEqual(self.plan(), ["REBOOT"])

    def test_mum_manquant(self):
        self.package("P~1", 0x70, mum=False)
        self.assertEqual(self.plan(), ["REPAIR"])

    def test_corruption_sans_source(self):
        self.health = "The component store is repairable."
        self.assertEqual(self.plan(), ["SOURCE", "REPAIR"])

    def test_non_reparable(self):
        self.health = "The component store cannot be repaired."
        self.assertEqual(self.plan(), ["INPLACE"])

    def test_service_desactive(self):
        self.patch(winapi, "service", side_effect=lambda n: winapi.Service(n, 4 if n == "bits" else 3, None, False))
        self.assertEqual(self.plan(), ["SERVICES"])

    def test_session_en_cours_d_ecriture(self):
        self.session("1_2.xml", b"<a>")
        self.assertEqual(len(audit.check_sessions(self.ctx).bad), 1)
        self.patch(winapi, "service_state", return_value=winapi.RUNNING)
        r = audit.check_sessions(self.ctx)
        self.assertEqual((len(r.bad), r.skipped), (0, 1))

    def test_un_controle_en_echec_n_interrompt_pas_l_audit(self):
        self.patch(audit, "package_states", side_effect=OSError("panne"))
        a = audit.run_audit(self.ctx)
        self.assertTrue(any("panne" in f.message for f in a.findings))
        self.assertEqual((a.plan, a.exit_code), ([], 1))

    def test_etat_dism_inconnu_n_est_jamais_sain(self):
        self.health = "Réponse inattendue"
        a = audit.run_audit(self.ctx)
        self.assertEqual((a.plan, a.exit_code), ([], 1))
        self.assertIn("INCOMPLET", a.verdict)


class RepairTest(EngineCase):
    def test_magasin_sain(self):
        r = actions.repair(self.ctx)
        self.assertTrue(r.success)
        self.assertTrue(any("/StartComponentCleanup" in c for c in self.commands))
        self.assertFalse(any("/LimitAccess" in c for c in self.commands))

    def test_echec_pas_de_nettoyage(self):
        self.codes["/RestoreHealth"] = -2146498529
        self.health = "The component store is repairable."
        r = actions.repair(self.ctx)
        self.assertFalse(r.success)
        self.assertIn("0x800F081F", r.summary["RestoreHealth"])
        self.assertFalse(any("/StartComponentCleanup" in c for c in self.commands))
        self.assertTrue(r.recommendations)

    def test_sources_et_limitaccess(self):
        self.ctx.sources.append(core.Source("WIM", r"E:\sources\install.wim", 2, "v", 1))
        actions.repair(self.ctx, sfc=False)
        cmd = next(c for c in self.commands if "/RestoreHealth" in c)
        self.assertIn(r'/Source:"WIM:E:\sources\install.wim:2" /LimitAccess', cmd)

    def test_ordre_ssu_puis_lcu(self):
        folder = tempfile.mkdtemp(dir=self.ctx.log_dir)
        for n in ("windows-kb5000002.msu", "windows-kb5000001.msu", "SSU-26100-kb5009999.cab", "lisez.txt"):
            open(os.path.join(folder, n), "w").close()
        names = [os.path.basename(p) for p in actions.update_packages(folder)]
        self.assertEqual(names, ["SSU-26100-kb5009999.cab", "windows-kb5000001.msu", "windows-kb5000002.msu"])
        self.codes["SSU"] = 3010
        self.assertTrue(actions.install_updates(self.ctx, folder))
        self.assertEqual(sum("/Add-Package" in c for c in self.commands), 1)      # arrêt après le SSU

    def test_caches_services_retablis_meme_en_cas_d_erreur(self):
        self.patch(winapi, "service", side_effect=lambda n: winapi.Service(n, 3, None, True))
        start = self.patch(winapi, "start_service", return_value=True)
        self.patch(winapi, "restore_start_type", return_value=False)
        self.patch(actions, "_rename_retry", side_effect=RuntimeError("inattendu"))
        os.makedirs(os.path.join(self.ctx.root, "SoftwareDistribution"))
        self.assertRaises(RuntimeError, actions.reset_caches, self.ctx)
        self.assertEqual({c.args[0] for c in start.call_args_list}, {"wuauserv", "bits", "cryptsvc", "TrustedInstaller"})

    def test_le_windows_actif_n_est_pas_une_source(self):
        self.assertRaises(core.RepairError, actions.folder_source, self.ctx, self.ctx.root)

    def test_packages_non_standard(self):
        for name, state, vis in (("Vu~1", 0x40, 1), ("Cache~1", 0x40, 2), ("Installe~1", 0x70, 1)):
            create(f"{ROOT}\\Packages\\{name}", CurrentState=state, Visibility=vis)
        self.assertEqual([p[0] for p in actions.nonstandard_packages(self.ctx)], ["Vu~1"])
        self.assertRaises(core.RepairError, actions.remove_packages, self.ctx, ["a /b"])


class ToolTest(EngineCase):
    def test_execution_reelle(self):
        r = self.real_run(sys.executable, '-c "print(\'ligne\'); print(\'50.0%\'); raise SystemExit(5)"')
        self.assertEqual((r.code, r.output), (5, ["ligne"]))
        self.assertRaises(core.RepairError, self.real_run, r"C:\absent\outil.exe")


if __name__ == "__main__":
    unittest.main()
