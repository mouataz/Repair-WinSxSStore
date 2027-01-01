# Construction : python -m PyInstaller --noconfirm packaging/Repair-WinSxSStore.spec
import os
import re

from PyInstaller.utils.win32.versioninfo import (
    FixedFileInfo, StringFileInfo, StringStruct, StringTable, VarFileInfo, VarStruct, VSVersionInfo)

ROOT = os.path.dirname(SPECPATH)
with open(os.path.join(ROOT, "winsxs_repair", "__init__.py"), encoding="utf-8") as fh:
    VERSION = re.search(r'__version__ = "([^"]+)"', fh.read())[1]
numbers = tuple(int(x) for x in VERSION.split("-")[0].split(".")) + (0,)

version_info = VSVersionInfo(
    ffi=FixedFileInfo(filevers=numbers, prodvers=numbers),
    kids=[StringFileInfo([StringTable("040C04B0", [
        StringStruct("CompanyName", "EL Mouataz ABDELMOUJIB"),
        StringStruct("FileDescription", "Audit et réparation du magasin de composants Windows (WinSxS / CBS)"),
        StringStruct("FileVersion", VERSION), StringStruct("ProductVersion", VERSION),
        StringStruct("ProductName", "Repair-WinSxSStore"),
        StringStruct("OriginalFilename", "Repair-WinSxSStore.exe"),
        StringStruct("LegalCopyright", "Copyright (c) 2026 EL Mouataz ABDELMOUJIB - licence MIT")])]),
        VarFileInfo([VarStruct("Translation", [0x040C, 1200])])])

a = Analysis([os.path.join(SPECPATH, "launcher.py")], pathex=[ROOT],
             excludes=["unittest", "pydoc", "doctest", "test", "lib2to3", "sqlite3", "ssl", "_ssl", "_hashlib",
                       "multiprocessing", "asyncio", "setuptools", "pip"])
exe = EXE(PYZ(a.pure), a.scripts, a.binaries, a.datas, name="Repair-WinSxSStore", version=version_info,
          console=True, hide_console="hide-early",   # la console ne reste visible qu'en mode texte
          uac_admin=True, upx=False)
