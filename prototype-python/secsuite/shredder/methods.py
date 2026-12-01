"""Méthodes d'effacement : suites de passes de réécriture.

Une passe est soit un MOTIF fixe (séquence d'octets répétée sur tout le fichier), soit `RANDOM` (octets
aléatoires différents à chaque chunk). Les motifs fixes peuvent être vérifiés par relecture ; l'aléatoire non.

Note d'honnêteté (affichée à l'utilisateur) : la réécriture n'efface de façon certaine que sur un disque dur
classique (HDD). Sur SSD, clé USB et systèmes de fichiers à copie sur écriture, le nivellement d'usure peut
laisser des copies des blocs d'origine ailleurs ; seuls le chiffrement intégral du disque ou l'effacement
sécurisé natif du support (ATA Secure Erase) garantissent la destruction. Les passes multiples (Gutmann) datent
des disques MFM/RLL des années 1990 et n'apportent rien sur un disque récent : une passe aléatoire suffit.
"""

from __future__ import annotations

from dataclasses import dataclass

RANDOM = None   # sentinelle : passe aléatoire


@dataclass(frozen=True)
class Method:
    key: str
    label: str
    passes: tuple               # chaque élément : bytes (motif) ou RANDOM
    description: str

    @property
    def count(self) -> int:
        return len(self.passes)


# Motifs fixes de Gutmann (27 passes « ciblées », entre 4+4 passes aléatoires) — motif répété sur tout le fichier.
_GUTMANN_FIXED = [
    b"\x55", b"\xaa", b"\x92\x49\x24", b"\x49\x24\x92", b"\x24\x92\x49", b"\x00", b"\x11", b"\x22", b"\x33",
    b"\x44", b"\x55", b"\x66", b"\x77", b"\x88", b"\x99", b"\xaa", b"\xbb", b"\xcc", b"\xdd", b"\xee", b"\xff",
    b"\x92\x49\x24", b"\x49\x24\x92", b"\x24\x92\x49", b"\x6d\xb6\xdb", b"\xb6\xdb\x6d", b"\xdb\x6d\xb6",
]
_GUTMANN = tuple([RANDOM] * 4 + _GUTMANN_FIXED + [RANDOM] * 4)


METHODS: dict[str, Method] = {
    "zero": Method("zero", "Zéros (1 passe)", (b"\x00",),
                   "Une seule passe de zéros. Rapide ; supprime le fichier et écrase ses blocs actuels."),
    "random": Method("random", "Aléatoire (1 passe)", (RANDOM,),
                     "Une passe d'octets aléatoires. Rapide, et suffisant sur un disque récent."),
    "dod3": Method("dod3", "DoD 5220.22-M (3 passes)", (b"\x00", b"\xff", RANDOM),
                   "Norme du Département de la Défense américain : zéros, puis complément (0xFF), puis aléatoire, "
                   "avec vérification des passes fixes."),
    "dod7": Method("dod7", "DoD 5220.22-M ECE (7 passes)", (b"\x00", b"\xff", RANDOM, b"\x00", b"\xff", RANDOM, RANDOM),
                   "Variante renforcée en 7 passes."),
    "gutmann": Method("gutmann", "Gutmann (35 passes)", _GUTMANN,
                      "35 passes (Peter Gutmann, 1996). Conçu pour d'anciens disques magnétiques ; très lent et "
                      "inutile sur un support récent, proposé par exhaustivité."),
}
DEFAULT = "dod3"


def method_passes(key: str) -> tuple:
    return METHODS[key].passes


def tile(pattern: bytes, size: int) -> bytes:
    """Motif répété pour remplir exactement `size` octets."""
    if not pattern:
        return b"\x00" * size
    reps = size // len(pattern) + 1
    return (pattern * reps)[:size]
