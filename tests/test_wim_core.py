import io
import os
import struct
import tempfile
import unittest
from types import SimpleNamespace

from winsxs_repair import core, wim

XML = """<WIM><TOTALBYTES>1</TOTALBYTES>
<IMAGE INDEX="2"><WINDOWS><ARCH>9</ARCH><EDITIONID>ServerStandard</EDITIONID><INSTALLATIONTYPE>Server</INSTALLATIONTYPE>
<VERSION><MAJOR>10</MAJOR><MINOR>0</MINOR><BUILD>26100</BUILD><SPBUILD>1742</SPBUILD></VERSION></WINDOWS><NAME>Expérience</NAME></IMAGE>
<IMAGE INDEX="1"><WINDOWS><EDITIONID>ServerStandard</EDITIONID><INSTALLATIONTYPE>Server Core</INSTALLATIONTYPE>
<VERSION><MAJOR>10</MAJOR><MINOR>0</MINOR><BUILD>26100</BUILD><SPBUILD>1742</SPBUILD></VERSION></WINDOWS><NAME>Core</NAME></IMAGE></WIM>"""


def make_wim(path, xml=XML, flags=2, magic=wim.MAGIC, cut=0):
    raw = b"\xff\xfe" + xml.encode("utf-16-le")
    head = bytearray(208)
    head[:8] = magic
    struct.pack_into("<I", head, 8, 208)
    struct.pack_into("<QQQ", head, 72, len(raw) | flags << 56, 208, len(raw))
    with open(path, "wb") as fh:
        fh.write(bytes(head) + raw[:len(raw) - cut])


class WimTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = os.path.join(tmp.name, "install.wim")

    def test_lecture(self):
        make_wim(self.path)
        core_img, desktop = wim.read_images(self.path)
        self.assertEqual((core_img.index, desktop.index, desktop.name, desktop.version), (1, 2, "Expérience", "10.0.26100.1742"))
        srv = SimpleNamespace(edition="ServerStandard", installation="Server", build=26100)
        self.assertEqual([desktop.matches(srv), core_img.matches(srv)], [True, False])

    def test_fichiers_invalides(self):
        for kw in ({"magic": b"NOTAWIM\0"}, {"cut": 10}, {"flags": 4}, {"xml": "<WIM></WIM>"}, {"xml": "<WIM>"}):
            with self.subTest(kw):
                make_wim(self.path, **kw)
                self.assertRaises(wim.WimError, wim.read_images, self.path)


class CoreTest(unittest.TestCase):
    def test_guillemets(self):
        self.assertEqual(core.quote("C:\\a b\\"), '"C:\\a b"')
        self.assertEqual(core.quote("D:\\"), '"D:\\\\"')
        self.assertRaises(core.RepairError, core.quote, 'C:\\x" /Remove')

    def test_arguments_de_source(self):
        self.assertEqual(core.Source("WIM", "E:\\s\\install.wim", 2, "v", 1).argument, '/Source:"WIM:E:\\s\\install.wim:2"')
        self.assertEqual(core.Source("Folder", "\\\\SRV\\C$\\Windows", None, "v", 1).argument, '/Source:"\\\\SRV\\C$\\Windows"')

    def test_codes(self):
        self.assertEqual(core.hexcode(-2146498529), "0x800F081F")
        self.assertIn("Source introuvable", core.hint("0x800f081f"))

    def test_progression(self):
        self.assertEqual(core.percent("[=====      20.5%         ]"), 20.5)
        self.assertEqual(core.percent("Vérification 100 % terminée"), 100)
        self.assertIsNone(core.percent("Erreur 0x800f081f à 20%"))

    def test_sortie_utf16_de_sfc(self):
        class Dribble(io.BytesIO):           # morceaux impairs : caractères coupés en deux
            def read1(self, n=-1):
                return super().read1(7)
        text = "\r\nDébut de l'analyse\r\nVérification 12% terminée.\rVérification 13% terminée.\r\n"
        self.assertEqual(list(core.decoded_lines(Dribble(text.encode("utf-16-le")))),
                         ["Début de l'analyse", "Vérification 12% terminée.", "Vérification 13% terminée."])
