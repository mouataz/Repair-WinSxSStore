"""Appels Windows natifs (ctypes / winreg) : privilèges, ACL, services, versions de fichiers.

Le module s'importe sur tout système ; les fonctions ne sont utilisables que sous Windows.
"""

from __future__ import annotations

import ctypes
import os
import re
import shutil
import sys
import time
from contextlib import contextmanager
from ctypes import POINTER, byref, c_void_p, wintypes as w
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Optional

IS_WINDOWS = sys.platform == "win32"
SID_ADMINS = "S-1-5-32-544"
MAINTENANCE_PRIVILEGES = ("SeTakeOwnershipPrivilege", "SeRestorePrivilege", "SeBackupPrivilege")

if IS_WINDOWS:
    import winreg

    HKLM = winreg.HKEY_LOCAL_MACHINE
    _VIEW = winreg.KEY_WOW64_64KEY

    def _lib(name):
        return ctypes.WinDLL(name, use_last_error=True)

    adv, k32, shell = _lib("advapi32"), _lib("kernel32"), _lib("shell32")
    ver, user = _lib("version"), _lib("user32")

    class LUID(ctypes.Structure):
        _fields_ = [("Low", w.DWORD), ("High", w.LONG)]

    class TOKEN_PRIVILEGES(ctypes.Structure):
        _fields_ = [("Count", w.DWORD), ("Luid", LUID), ("Attributes", w.DWORD)]

    class TRUSTEE(ctypes.Structure):
        _fields_ = [("pMultiple", c_void_p), ("MultipleOp", ctypes.c_int), ("Form", ctypes.c_int),
                    ("Type", ctypes.c_int), ("Name", c_void_p)]

    class EXPLICIT_ACCESS(ctypes.Structure):
        _fields_ = [("Permissions", w.DWORD), ("Mode", ctypes.c_int), ("Inheritance", w.DWORD),
                    ("Trustee", TRUSTEE)]

    class SERVICE_STATUS(ctypes.Structure):
        _fields_ = [(n, w.DWORD) for n in ("Type", "State", "Accepted", "Exit", "SpecificExit",
                                           "CheckPoint", "WaitHint")]

    class ENUM_SERVICE_STATUS(ctypes.Structure):
        _fields_ = [("Name", w.LPWSTR), ("Display", w.LPWSTR), ("Status", SERVICE_STATUS)]

    def _sig(lib, name, res, *args):
        f = getattr(lib, name)
        f.restype, f.argtypes = res, args
        return f

    PPV = POINTER(c_void_p)
    _sig(k32, "GetCurrentProcess", w.HANDLE)
    _sig(k32, "CloseHandle", w.BOOL, w.HANDLE)
    _sig(k32, "LocalFree", c_void_p, c_void_p)
    _sig(k32, "GetTickCount64", ctypes.c_ulonglong)
    _sig(k32, "CreateMutexW", w.HANDLE, c_void_p, w.BOOL, w.LPCWSTR)
    _sig(k32, "GetConsoleWindow", w.HWND)
    _sig(k32, "GetStdHandle", w.HANDLE, w.DWORD)
    _sig(k32, "GetConsoleMode", w.BOOL, w.HANDLE, POINTER(w.DWORD))
    _sig(k32, "SetConsoleMode", w.BOOL, w.HANDLE, w.DWORD)
    _sig(user, "ShowWindow", w.BOOL, w.HWND, ctypes.c_int)
    _sig(adv, "OpenProcessToken", w.BOOL, w.HANDLE, w.DWORD, POINTER(w.HANDLE))
    _sig(adv, "LookupPrivilegeValueW", w.BOOL, w.LPCWSTR, w.LPCWSTR, POINTER(LUID))
    _sig(adv, "AdjustTokenPrivileges", w.BOOL, w.HANDLE, w.BOOL, POINTER(TOKEN_PRIVILEGES),
         w.DWORD, c_void_p, c_void_p)
    _sig(adv, "RegCreateKeyExW", w.LONG, w.HKEY, w.LPCWSTR, w.DWORD, w.LPWSTR, w.DWORD, w.DWORD,
         c_void_p, POINTER(w.HKEY), POINTER(w.DWORD))
    _sig(adv, "RegOpenKeyExW", w.LONG, w.HKEY, w.LPCWSTR, w.DWORD, w.DWORD, POINTER(w.HKEY))
    _sig(adv, "RegSetValueExW", w.LONG, w.HKEY, w.LPCWSTR, w.DWORD, w.DWORD, c_void_p, w.DWORD)
    _sig(adv, "RegFlushKey", w.LONG, w.HKEY)
    _sig(adv, "RegCloseKey", w.LONG, w.HKEY)
    _sig(adv, "GetSecurityInfo", w.DWORD, w.HANDLE, ctypes.c_int, w.DWORD, PPV, PPV, PPV, PPV, PPV)
    _sig(adv, "SetSecurityInfo", w.DWORD, w.HANDLE, ctypes.c_int, w.DWORD, c_void_p, c_void_p,
         c_void_p, c_void_p)
    _sig(adv, "GetNamedSecurityInfoW", w.DWORD, w.LPCWSTR, ctypes.c_int, w.DWORD, PPV, PPV, PPV, PPV, PPV)
    _sig(adv, "SetNamedSecurityInfoW", w.DWORD, w.LPWSTR, ctypes.c_int, w.DWORD, c_void_p,
         c_void_p, c_void_p, c_void_p)
    _sig(adv, "ConvertSecurityDescriptorToStringSecurityDescriptorW", w.BOOL, c_void_p, w.DWORD,
         w.DWORD, PPV, POINTER(w.ULONG))
    _sig(adv, "ConvertStringSecurityDescriptorToSecurityDescriptorW", w.BOOL, w.LPCWSTR, w.DWORD,
         PPV, POINTER(w.ULONG))
    _sig(adv, "ConvertStringSidToSidW", w.BOOL, w.LPCWSTR, PPV)
    _sig(adv, "GetSecurityDescriptorOwner", w.BOOL, c_void_p, PPV, POINTER(w.BOOL))
    _sig(adv, "GetSecurityDescriptorDacl", w.BOOL, c_void_p, POINTER(w.BOOL), PPV, POINTER(w.BOOL))
    _sig(adv, "SetEntriesInAclW", w.DWORD, w.ULONG, POINTER(EXPLICIT_ACCESS), c_void_p, PPV)
    _sig(adv, "OpenSCManagerW", w.HANDLE, w.LPCWSTR, w.LPCWSTR, w.DWORD)
    _sig(adv, "OpenServiceW", w.HANDLE, w.HANDLE, w.LPCWSTR, w.DWORD)
    _sig(adv, "CloseServiceHandle", w.BOOL, w.HANDLE)
    _sig(adv, "ControlService", w.BOOL, w.HANDLE, w.DWORD, POINTER(SERVICE_STATUS))
    _sig(adv, "QueryServiceStatus", w.BOOL, w.HANDLE, POINTER(SERVICE_STATUS))
    _sig(adv, "StartServiceW", w.BOOL, w.HANDLE, w.DWORD, c_void_p)
    _sig(adv, "EnumDependentServicesW", w.BOOL, w.HANDLE, w.DWORD, c_void_p, w.DWORD,
         POINTER(w.DWORD), POINTER(w.DWORD))
    _sig(ver, "GetFileVersionInfoSizeW", w.DWORD, w.LPCWSTR, POINTER(w.DWORD))
    _sig(ver, "GetFileVersionInfoW", w.BOOL, w.LPCWSTR, w.DWORD, w.DWORD, c_void_p)
    _sig(ver, "VerQueryValueW", w.BOOL, c_void_p, w.LPCWSTR, PPV, POINTER(w.UINT))

_OWNER, _DACL = 0x1, 0x4
_DACL_PROTECTED, _DACL_UNPROTECTED = 0x80000000, 0x20000000
_SE_FILE, _SE_KEY = 1, 4
_READ_CONTROL, _WRITE_DAC, _WRITE_OWNER = 0x20000, 0x40000, 0x80000
_WOW64_64 = 0x0100
_REG_OPTION_BACKUP_RESTORE = 4


def _check(code: int) -> None:
    if code:
        raise ctypes.WinError(code)


def _last_error() -> OSError:
    return ctypes.WinError(ctypes.get_last_error())


# --- Système -------------------------------------------------------------------------------------
def is_admin() -> bool:
    try:
        return bool(shell.IsUserAnAdmin())
    except (AttributeError, OSError):
        return False


def boot_time() -> datetime:
    return datetime.now() - timedelta(milliseconds=k32.GetTickCount64())


def free_gb(path: str) -> Optional[float]:
    """Espace libre du volume contenant `path` (qui peut ne pas encore exister)."""
    p = os.path.abspath(path)
    while p and not os.path.exists(p):
        parent = os.path.dirname(p)
        if parent == p:
            return None
        p = parent
    try:
        return round(shutil.disk_usage(p).free / 2 ** 30, 2)
    except OSError:
        return None


def single_instance(name: str) -> bool:
    """False si une autre instance tient déjà le verrou (conservé jusqu'à la fin du processus)."""
    ctypes.set_last_error(0)
    handle = k32.CreateMutexW(None, False, "Global\\" + name)
    if ctypes.get_last_error() == 183:      # ERROR_ALREADY_EXISTS
        if handle:
            k32.CloseHandle(handle)
        return False
    return ctypes.get_last_error() != 5     # ERROR_ACCESS_DENIED : tenu par un autre compte


def show_console(visible: bool) -> None:
    hwnd = k32.GetConsoleWindow()
    if hwnd:
        user.ShowWindow(hwnd, 5 if visible else 0)


def enable_ansi() -> bool:
    """Séquences de couleur : absentes avant Windows Server 2016."""
    handle, mode = k32.GetStdHandle(0xFFFFFFF5), w.DWORD()
    if not k32.GetConsoleMode(handle, byref(mode)):
        return False
    return bool(k32.SetConsoleMode(handle, mode.value | 4))


def file_version(path: str) -> Optional[tuple]:
    size = ver.GetFileVersionInfoSizeW(path, None)
    if not size:
        return None
    buf = ctypes.create_string_buffer(size)
    ptr, length = c_void_p(), w.UINT()
    if not ver.GetFileVersionInfoW(path, 0, size, buf) or \
            not ver.VerQueryValueW(buf, "\\", byref(ptr), byref(length)) or length.value < 52:
        return None
    info = ctypes.cast(ptr, POINTER(w.DWORD * 13)).contents
    ms, ls = info[2], info[3]
    return ms >> 16, ms & 0xFFFF, ls >> 16, ls & 0xFFFF


def enable_privileges(names=MAINTENANCE_PRIVILEGES) -> list:
    """Active les privilèges demandés ; rend ceux qui manquent au jeton."""
    token = w.HANDLE()
    if not adv.OpenProcessToken(k32.GetCurrentProcess(), 0x28, byref(token)):
        raise _last_error()
    missing = []
    try:
        for name in names:
            tp = TOKEN_PRIVILEGES(1, LUID(), 2)
            ok = adv.LookupPrivilegeValueW(None, name, byref(tp.Luid))
            if ok:
                ctypes.set_last_error(0)
                ok = adv.AdjustTokenPrivileges(token, False, byref(tp), 0, None, None) \
                    and ctypes.get_last_error() == 0
            if not ok:
                missing.append(name)
    finally:
        k32.CloseHandle(token)
    return missing


# --- Registre ------------------------------------------------------------------------------------
@contextmanager
def open_key(sub: str):
    key = winreg.OpenKey(HKLM, sub, 0, winreg.KEY_READ | _VIEW)
    try:
        yield key
    finally:
        winreg.CloseKey(key)


def key_exists(sub: str) -> bool:
    try:
        with open_key(sub):
            return True
    except FileNotFoundError:
        return False
    except PermissionError:
        return True


def key_has_content(sub: str) -> bool:
    try:
        with open_key(sub) as k:
            subkeys, values, _ = winreg.QueryInfoKey(k)
            return bool(subkeys or values)
    except FileNotFoundError:
        return False
    except PermissionError:
        return True


class Values(dict):
    """Valeurs d'une clé ; comme dans le registre, la casse des noms est ignorée à la lecture."""

    def get(self, name, default=None):
        return next((v for k, v in self.items() if k.lower() == name.lower()), default)


def values(sub: str) -> Values:
    """Valeurs de la clé ; vide si elle est absente."""
    out = Values()
    try:
        with open_key(sub) as k:
            for i in range(winreg.QueryInfoKey(k)[1]):
                name, data, _ = winreg.EnumValue(k, i)
                out[name] = data
    except FileNotFoundError:
        pass
    return out


def value(sub: str, name: str):
    try:
        with open_key(sub) as k:
            return winreg.QueryValueEx(k, name)[0]
    except FileNotFoundError:
        return None


def subkeys(sub: str) -> list:
    try:
        with open_key(sub) as k:
            return [winreg.EnumKey(k, i) for i in range(winreg.QueryInfoKey(k)[0])]
    except FileNotFoundError:
        return []


def tree(sub: str) -> list:
    """La clé puis toutes ses sous-clés (les clés illisibles sont listées sans être parcourues)."""
    out = [sub]
    try:
        children = subkeys(sub)
    except OSError:
        return out
    for name in children:
        out.extend(tree(f"{sub}\\{name}"))
    return out


def set_dword(sub: str, name: str, data: int) -> None:
    with winreg.OpenKey(HKLM, sub, 0, winreg.KEY_SET_VALUE | _VIEW) as k:
        winreg.SetValueEx(k, name, 0, winreg.REG_DWORD, data)


def set_dword_restore(sub: str, name: str, data: int) -> None:
    """Écrit un DWORD au titre du privilège de restauration, SANS toucher aux ACL de la clé.

    REG_OPTION_BACKUP_RESTORE (documenté pour RegCreateKeyEx) ouvre la clé avec les accès de
    sauvegarde/restauration ; le propriétaire et les droits d'origine restent donc intacts.
    """
    if not key_exists(sub):
        raise FileNotFoundError(sub)
    enable_privileges()
    h = w.HKEY()
    _check(adv.RegCreateKeyExW(HKLM, sub, 0, None, _REG_OPTION_BACKUP_RESTORE,
                               winreg.KEY_SET_VALUE | _VIEW, None, byref(h), None))
    try:
        buf = w.DWORD(data)
        _check(adv.RegSetValueExW(h, name, 0, winreg.REG_DWORD, byref(buf), 4))
        adv.RegFlushKey(h)
    finally:
        adv.RegCloseKey(h)


# --- Descripteurs de sécurité ---------------------------------------------------------------------
@contextmanager
def _open_raw(sub: str, access: int):
    h = w.HKEY()
    _check(adv.RegOpenKeyExW(HKLM, sub, 0, access | _WOW64_64, byref(h)))
    try:
        yield h
    finally:
        adv.RegCloseKey(h)


@contextmanager
def _sid(text: str):
    p = c_void_p()
    if not adv.ConvertStringSidToSidW(text, byref(p)):
        raise _last_error()
    try:
        yield p
    finally:
        k32.LocalFree(p)


def _sddl(sd: c_void_p) -> str:
    out = c_void_p()
    if not adv.ConvertSecurityDescriptorToStringSecurityDescriptorW(sd, 1, _OWNER | _DACL, byref(out), None):
        raise _last_error()
    try:
        return ctypes.wstring_at(out.value)
    finally:
        k32.LocalFree(out)


@contextmanager
def _from_sddl(sddl: str):
    """Rend (indicateurs, propriétaire, DACL) prêts pour Set*SecurityInfo."""
    sd = c_void_p()
    if not adv.ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, 1, byref(sd), None):
        raise _last_error()
    try:
        owner, dacl = c_void_p(), c_void_p()
        present, defaulted = w.BOOL(), w.BOOL()
        if not adv.GetSecurityDescriptorOwner(sd, byref(owner), byref(defaulted)) or \
                not adv.GetSecurityDescriptorDacl(sd, byref(present), byref(dacl), byref(defaulted)):
            raise _last_error()
        flags = 0
        if owner:
            flags |= _OWNER
        if present and dacl:                 # une DACL NULL donnerait accès à tous : jamais écrite
            m = re.search(r"D:([A-Z]*)", sddl)
            protected = bool(m) and "P" in m[1]
            flags |= _DACL | (_DACL_PROTECTED if protected else _DACL_UNPROTECTED)
        yield flags, owner, dacl
    finally:
        k32.LocalFree(sd)


def get_key_sddl(sub: str) -> str:
    sd = c_void_p()
    with _open_raw(sub, _READ_CONTROL) as h:
        _check(adv.GetSecurityInfo(h, _SE_KEY, _OWNER | _DACL, None, None, None, None, byref(sd)))
    try:
        return _sddl(sd)
    finally:
        k32.LocalFree(sd)


def set_key_sddl(sub: str, sddl: str) -> None:
    enable_privileges()
    with _from_sddl(sddl) as (flags, owner, dacl), \
            _open_raw(sub, _READ_CONTROL | _WRITE_DAC | _WRITE_OWNER) as h:
        _check(adv.SetSecurityInfo(h, _SE_KEY, flags, owner, None, dacl, None))


def grant_admins_key(sub: str) -> None:
    """Propriétaire = Administrateurs, puis Contrôle total (hérité) pour ce groupe."""
    enable_privileges()
    with _sid(SID_ADMINS) as sid:
        with _open_raw(sub, _WRITE_OWNER) as h:
            _check(adv.SetSecurityInfo(h, _SE_KEY, _OWNER, sid, None, None, None))
        with _open_raw(sub, _READ_CONTROL | _WRITE_DAC) as h:
            sd, old, new = c_void_p(), c_void_p(), c_void_p()
            _check(adv.GetSecurityInfo(h, _SE_KEY, _DACL, None, None, byref(old), None, byref(sd)))
            try:
                entry = EXPLICIT_ACCESS(0xF003F, 2, 2, TRUSTEE(None, 0, 0, 0, sid))
                _check(adv.SetEntriesInAclW(1, byref(entry), old, byref(new)))
                try:
                    _check(adv.SetSecurityInfo(h, _SE_KEY, _DACL, None, None, new, None))
                finally:
                    k32.LocalFree(new)
            finally:
                k32.LocalFree(sd)


def get_file_sddl(path: str) -> str:
    sd = c_void_p()
    _check(adv.GetNamedSecurityInfoW(path, _SE_FILE, _OWNER | _DACL, None, None, None, None, byref(sd)))
    try:
        return _sddl(sd)
    finally:
        k32.LocalFree(sd)


def set_file_sddl(path: str, sddl: str) -> None:
    enable_privileges()
    with _from_sddl(sddl) as (flags, owner, dacl):
        _check(adv.SetNamedSecurityInfoW(path, _SE_FILE, flags, owner, None, dacl, None))


# --- Services -------------------------------------------------------------------------------------
STOPPED, RUNNING = 1, 4
_SERVICES = "SYSTEM\\CurrentControlSet\\Services\\"


@dataclass
class Service:
    name: str
    start: Optional[int]
    delayed: Optional[int]
    running: bool


@contextmanager
def _service(name: str, access: int):
    scm = adv.OpenSCManagerW(None, None, 1)
    if not scm:
        raise _last_error()
    try:
        h = adv.OpenServiceW(scm, name, access)
        if not h:
            raise _last_error()
        try:
            yield h
        finally:
            adv.CloseServiceHandle(h)
    finally:
        adv.CloseServiceHandle(scm)


def _state(h) -> int:
    st = SERVICE_STATUS()
    if not adv.QueryServiceStatus(h, byref(st)):
        raise _last_error()
    return st.State


def service_state(name: str) -> Optional[int]:
    try:
        with _service(name, 4) as h:
            return _state(h)
    except OSError:
        return None


def service(name: str) -> Optional[Service]:
    if not key_exists(_SERVICES + name):
        return None
    v = values(_SERVICES + name)
    return Service(name, v.get("Start"), v.get("DelayedAutostart"), service_state(name) == RUNNING)


def restore_start_type(svc: Service) -> bool:
    """Remet le type de démarrage d'origine s'il a changé ; True si une écriture a eu lieu."""
    now, changed = values(_SERVICES + svc.name), False
    for name, wanted in (("Start", svc.start), ("DelayedAutostart", svc.delayed)):
        if wanted is not None and now.get(name) != wanted:
            set_dword(_SERVICES + svc.name, name, wanted)
            changed = True
    return changed


def active_dependents(name: str) -> list:
    with _service(name, 8) as h:
        need, count = w.DWORD(), w.DWORD()
        adv.EnumDependentServicesW(h, 1, None, 0, byref(need), byref(count))
        if not need.value:
            return []
        buf = ctypes.create_string_buffer(need.value)
        if not adv.EnumDependentServicesW(h, 1, buf, need.value, byref(need), byref(count)):
            raise _last_error()
        arr = ctypes.cast(buf, POINTER(ENUM_SERVICE_STATUS))
        return [arr[i].Name for i in range(count.value)]


def _wait(h, wanted: int, timeout: float) -> bool:
    end = time.monotonic() + timeout
    while _state(h) != wanted:
        if time.monotonic() > end:
            return False
        time.sleep(0.25)
    return True


def stop_service(name: str, timeout: float = 60) -> tuple:
    """Arrête le service et ses dépendants actifs. Rend (arrêté ?, dépendants arrêtés)."""
    stopped = []
    for dep in active_dependents(name):
        if stop_service(dep, timeout)[0]:
            stopped.append(dep)
    with _service(name, 4 | 0x20) as h:
        if _state(h) == STOPPED:
            return True, stopped
        if not adv.ControlService(h, 1, byref(SERVICE_STATUS())):
            err = ctypes.get_last_error()
            if err == 1062:                  # déjà arrêté
                return True, stopped
            if err != 1061:                  # 1061 : arrêt déjà en cours, on attend
                raise ctypes.WinError(err)
        return _wait(h, STOPPED, timeout), stopped


def start_service(name: str, timeout: float = 30) -> bool:
    with _service(name, 4 | 0x10) as h:
        if not adv.StartServiceW(h, 0, None) and ctypes.get_last_error() != 1056:   # déjà démarré
            raise _last_error()
        return _wait(h, RUNNING, timeout)
