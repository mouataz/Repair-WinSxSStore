import os
import tempfile
import unittest
from datetime import datetime
from unittest import mock

from winsxs_repair import logs

ITEM = "amd64_microsoft-windows-sms-proxy_31bf3856ad364e35_10.0.26100.1911_none_b210e9dfbfc6101b\\r\\Proxy.dll"
FIXED = "wow64_microsoft-windows-audio-mmecore-acm_31bf3856ad364e35_10.0.26100.1_none_a12b40f4b4c7b751"
MUM = "Microsoft-Windows-Client-Features-Package~31bf3856ad364e35~amd64~~10.0.26100.4291"


def scan(day, items=(), detected=0, repaired=0, complete=True, stamped=True, step="Entire operation completes."):
    """Bloc « Checking System Update Readiness », horodaté à chaque ligne ou une seule fois."""
    body = ["=================================", "Checking System Update Readiness.", "", *items, "Summary:",
            "Operation: Detect and Repair ", "Operation result: " + ("0x0" if complete else "0x800f081f"),
            "Last Successful Step: " + (step if complete else "Remove staged packages completes."),
            f"Total Detected Corruption:\t{detected}", f"\tCSI Payload Corruption:\t{detected}",
            f"Total Repaired Corruption:\t{repaired}"]
    head = f"2026-12-{day:02d} 10:00:00, Info                  CBS    "
    return [head + b for b in body] if stamped else [head, *body]


class LogCase(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = tmp.name

    def write(self, lines, name="CBS.log", encoding="utf-8"):
        path = os.path.join(self.dir, name)
        with open(path, "wb") as fh:
            fh.write("\r\n".join(lines).encode(encoding) + b"\r\n")
        return path

    def analyze(self, *groups, **kw):
        return logs.analyze([self.write([ln for g in groups for ln in g])], **kw)


class ItemTest(unittest.TestCase):
    def test_formats_publies_par_microsoft(self):
        for line, fixed, comp in (
                (f"(p)\tCSI Payload Corrupt\t(n)\t\t\t{ITEM}", False, ITEM.split("\\")[0]),
                (f"      (p)      CSI Payload Corrupt              (n)           {ITEM}", False, ITEM.split("\\")[0]),
                (f"(p) CBS MUM Missing (n) {MUM}", False, MUM),
                (f"(p)\tCSI Manifest Corrupt\t(w)\t(Fixed)\t{FIXED}", True, FIXED),
                (f"(p) CBS MUM Missing (w) (Fixed) {MUM}", True, MUM),
                (f"(fix)\tCSI Payload Corrupt\t{ITEM}", True, ITEM.split("\\")[0])):
            with self.subTest(line=line):
                got = logs.parse_item(line)
                self.assertIsNotNone(got)
                self.assertEqual((got[0], got[1].component), (fixed, comp))

    def test_version(self):
        self.assertEqual(logs.parse_item(f"(p)\tCSI Payload Corrupt\t(n)\t{ITEM}")[1].version, "10.0.26100.1911")
        self.assertEqual(logs.parse_item(f"(p)\tCBS MUM Missing\t(n)\t{MUM}")[1].version, "10.0.26100.4291")


class AnalysisTest(LogCase):
    bad = f"(p)\tCSI Payload Corrupt\t(n)\t\t\t{ITEM}"

    def test_repare_n_est_pas_compte_comme_corrompu(self):
        a = self.analyze(scan(1, [self.bad, f"(p)\tCSI Manifest Corrupt\t(w)\t(Fixed)\t{FIXED}"], 2, 1))
        self.assertEqual([i.file for i in a.unresolved], ["r\\Proxy.dll"])
        self.assertEqual(len(a.fixed), 1)
        self.assertIsNone(a.last_clean_scan)

    def test_dernier_controle_complet_fait_foi(self):
        a = self.analyze(scan(1, [self.bad], 1), scan(5))
        self.assertEqual(a.unresolved, [])
        self.assertEqual(a.last_clean_scan, datetime(2026, 12, 5, 10))

    def test_corruption_reapparue(self):
        a = self.analyze(scan(1), scan(5, [self.bad], 1))
        self.assertEqual(len(a.unresolved), 1)
        self.assertIsNone(a.last_clean_scan)

    def test_controle_interrompu_n_efface_rien(self):
        a = self.analyze(scan(1, [self.bad], 1), scan(5, complete=False))
        self.assertEqual(len(a.unresolved), 1)
        self.assertIsNone(a.last_clean_scan)

    def test_controle_complet_quel_que_soit_le_libelle_de_l_etape(self):
        """Libellés relevés sur Windows 11 26200 : ni l'un ni l'autre n'est « Entire operation completes »."""
        for step in ("Remove staged packages completes.", "Stage package detection completes."):
            a = self.analyze(scan(1, [self.bad], 1), scan(5, step=step))
            self.assertEqual((a.unresolved, a.last_clean_scan), ([], datetime(2026, 12, 5, 10)))
            self.assertEqual(a.scans[-1].step, step)

    def test_aucun_element_perdu_dans_un_gros_journal(self):
        """196 éléments noyés dans des messages répétés, avec des blocs de lecture de toutes tailles."""
        noise = "2026-12-05 10:00:00, Info                  CBS    Failed to check membership [HRESULT = 0x8007051d]"
        items = [f"(p)\tCSI Payload Corrupt\t(w)\t(Fixed)\tamd64_x{i}_31bf3856ad364e35_10.0.26100.1150_none_06d213479664ce1c\\a.sys"
                 for i in range(196)]
        path = self.write([noise] * 5000 + scan(5, items, 196, 196) + [noise] * 5000)
        for size in (997, 65536, logs.BLOCK):
            with mock.patch.object(logs, "BLOCK", size):
                a = logs.analyze([path])
            self.assertEqual((len(a.fixed), len(a.unresolved), a.scans[0].clean), (196, 0, True))

    def test_element_releve_sur_un_vrai_poste(self):
        line = ("2027-01-01 00:50:52, Info                  CBS    (p)\tCSI Payload Corrupt\t(n)\t\t\tamd64_microsoft-windows-"
                "professional-config_31bf3856ad364e35_10.0.26100.10253_none_42ea90a42463900f\\r\\Adjustments.json")
        fixed, item = logs.parse_item(line)
        self.assertEqual((fixed, item.type, item.file, item.version),
                         (False, "CSI Payload Corrupt", "r\\Adjustments.json", "10.0.26100.10253"))

    def test_corruption_detectee_sans_detail_n_est_pas_saine(self):
        self.assertIsNone(self.analyze(scan(1, [], 3, 0)).last_clean_scan)

    def test_horodatage_herite(self):
        a = self.analyze(scan(3, [self.bad], 1, stamped=False))
        self.assertEqual(a.unresolved[0].when, datetime(2026, 12, 3, 10))
        self.assertEqual(self.analyze(scan(3, [self.bad], 1, stamped=False), since=datetime(2026, 12, 4)).unresolved, [])

    def test_blocs_de_lecture_minuscules(self):
        """Le résultat ne dépend pas de l'endroit où tombent les frontières de blocs."""
        groups = scan(1, [self.bad], 1, stamped=False), scan(2, [self.bad], 1), scan(3, [self.bad], 1, stamped=False)
        ref = self.analyze(*groups)
        for size in (1, 7, 64, 333):
            with mock.patch.object(logs, "BLOCK", size):
                a = self.analyze(*groups)
            self.assertEqual(a.error_lines, ref.error_lines)
            self.assertEqual([i.when for i in a.unresolved], [i.when for i in ref.unresolved])

    def test_hresult_sessions_et_packages(self):
        p = "2026-12-02 08:00:00, Info                  CBS    "
        a = self.analyze([
            p + "Exec: Processing complete, session: 30947780_2830801742 [HRESULT = 0x800f0840 - CBS_E_SESSION_CORRUPT]",
            p + "Session: 31000000_1234567890 initialized", p + "Info 0x00000000 rien",
            p + "Failed to install Package_for_RollupFix~31bf3856ad364e35~amd64~~26100.1.2 [HRESULT = 0x800F081F - CBS_E_SOURCE_MISSING]",
            "2026-12-02 08:00:01, Error                 DISM   DISM Package Manager: PID=1 Failed (hr:0x800f081f)"])
        self.assertEqual({k: v.count for k, v in a.hresults.items()}, {"0x800F0840": 1, "0x800F081F": 2})
        self.assertEqual(list(a.sessions), ["30947780_2830801742"])
        self.assertEqual(list(a.kb_packages), ["Package_for_RollupFix~31bf3856ad364e35~amd64~~26100.1.2"])

    def test_sfc_derniere_execution_seulement(self):
        def sr(day, text):
            return [f"2026-12-{day:02d} 09:00:00, Info                  CSI    00000001 [SR] {text}"]
        a = self.analyze(sr(1, "Cannot repair member file [l:9]'a.dll'"), sr(2, "Beginning Verify and Repair transaction"),
                         sr(2, "Repairing corrupted file \\??\\C:\\b.dll"))
        self.assertEqual((len(a.sr_cannot), len(a.sr_repaired)), (0, 1))

    def test_encodages_et_fichier_absent(self):
        line = "2026-12-02 08:00:00, Error CBS échec [HRESULT = 0x80073712 - X]"
        for enc in ("utf-8", "utf-8-sig", "cp1252"):
            a = logs.analyze([self.write([line], encoding=enc)])
            self.assertIn("échec", a.error_lines[0])
            self.assertEqual(a.hresults["0x80073712"].last, datetime(2026, 12, 2, 8))
        self.assertEqual(len(logs.analyze([os.path.join(self.dir, "absent.log")]).unreadable), 1)

    def test_profil_de_version(self):
        a = self.analyze(scan(1, [self.bad, f"(p)\tCBS MUM Missing\t(n)\t{MUM}"], 2))
        self.assertEqual(logs.version_profile(a.unresolved, 26100).max_revision, 4291)
        self.assertEqual(logs.version_profile(a.unresolved, 20348).max_revision, 0)
