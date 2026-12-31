"""Lecture directe des métadonnées d'un fichier .wim / .esd.

L'en-tête WIM donne la position d'un bloc XML non compressé qui décrit toutes les images. Le lire
évite un appel à DISM par index et ne dépend pas de la langue du système.
"""

from __future__ import annotations

import struct
import xml.etree.ElementTree as ET
from dataclasses import dataclass

MAGIC = b"MSWIM\0\0\0"
_MAX_XML = 64 * 1024 * 1024


class WimError(Exception):
    """Fichier illisible par ce lecteur (l'appelant peut se rabattre sur DISM)."""


@dataclass(frozen=True)
class Image:
    index: int
    name: str
    edition: str
    installation: str
    major: int
    minor: int
    build: int
    revision: int

    @property
    def version(self) -> str:
        return f"{self.major}.{self.minor}.{self.build}.{self.revision}" if self.build else "?"

    def matches(self, os_info) -> bool:
        return (self.edition.lower() == os_info.edition.lower()
                and self.installation.lower() == os_info.installation.lower()
                and self.build == os_info.build)


def read_images(path: str) -> list:
    with open(path, "rb") as fh:
        head = fh.read(208)
        if len(head) < 208 or not head.startswith(MAGIC):
            raise WimError("ce fichier n'a pas d'en-tête WIM/ESD valide")
        size_flags, offset, original = struct.unpack_from("<QQQ", head, 72)
        size, flags = size_flags & 0x00FFFFFFFFFFFFFF, size_flags >> 56
        if flags & 0x04 or size != original or not 0 < size <= _MAX_XML:
            raise WimError("bloc de métadonnées absent ou compressé")
        fh.seek(offset)
        raw = fh.read(size)
    if len(raw) != size:
        raise WimError("fichier tronqué")
    try:
        root = ET.fromstring(raw.decode("utf-16"))
    except (UnicodeDecodeError, ET.ParseError) as exc:
        raise WimError(f"métadonnées illisibles : {exc}") from exc

    def num(node, tag):
        text = node.findtext(tag) if node is not None else None
        return int(text) if text and text.strip().isdigit() else 0

    images = []
    for img in root.iter("IMAGE"):
        win = img.find("WINDOWS")
        ver = win.find("VERSION") if win is not None else None
        images.append(Image(
            index=int(img.get("INDEX", "0")),
            name=(img.findtext("NAME") or img.findtext("DISPLAYNAME") or "?").strip(),
            edition=((win.findtext("EDITIONID") if win is not None else None) or "?").strip(),
            installation=((win.findtext("INSTALLATIONTYPE") if win is not None else None) or "?").strip(),
            major=num(ver, "MAJOR"), minor=num(ver, "MINOR"),
            build=num(ver, "BUILD"), revision=num(ver, "SPBUILD")))
    if not images:
        raise WimError("aucune image décrite dans les métadonnées")
    return sorted(images, key=lambda i: i.index)
