"""Fixtures de compatibilité Python → Rust pour core-engine/scanner-yara (à relancer si le format change)."""
import fnmatch
import json
import os
import sys
from pathlib import Path

proto, out = Path(sys.argv[1]), Path(sys.argv[2])
sys.path.insert(0, str(proto))
from secsuite.scanner.cache import ScanCache            # noqa: E402
from secsuite.scanner.engine import rules_fingerprint   # noqa: E402
from secsuite.scanner.exclusions import Exclusions      # noqa: E402
from secsuite.scanner.whitelist import Whitelist        # noqa: E402

out.mkdir(parents=True, exist_ok=True)

# 1. Whitelist
wl = Whitelist(storage=out / "python_whitelist.json")
wl.add_hash("A" * 64)
wl.add_hash("0123456789abcdef" * 4)
wl.add_path(r"C:\Program Files\Éditeur\App.EXE")
wl.add_path("C:/Outils/../Outils/scan.exe")
wl.save()

# 2. Exclusions + décisions attendues
ex = Exclusions({r"C:\Jeux", r"D:\VMs\\"}, {"*.vhdx", "*\\node_modules\\*", "Thumbs.db", "*.[ch]", "rapport-??.txt"},
                out / "python_exclusions.json")
ex.save()
cases = []
for path, is_dir in [
    (r"C:\Jeux", True), (r"C:\jeux\steam\game.exe", False), (r"C:\Jeux2\a.exe", False), (r"c:\JEUX", True),
    (r"D:\VMs\win.vhdx", False), (r"D:\VMs", True), (r"E:\disque.VHDX", False), (r"E:\proj\node_modules", True),
    (r"E:\proj\node_modules\x\i.js", False), (r"E:\proj\src\node_modules.txt", False), (r"E:\a\THUMBS.DB", False),
    (r"E:\a\main.c", False), (r"E:\a\main.h", False), (r"E:\a\main.cpp", False), (r"E:\r\rapport-01.txt", False),
    (r"E:\r\rapport-1.txt", False), (r"E:\proj", True), (r"C:/Jeux/sub/x.dll", False),
]:
    got = ex.excludes_dir(path) if is_dir else ex.excludes_file(path)
    cases.append([path, is_dir, got])
(out / "exclusion_cases.json").write_text(json.dumps(cases, ensure_ascii=False, indent=1), encoding="utf-8")

# 3. fnmatch (sémantique Windows : normcase des deux côtés)
pats = ["*.exe", "*.EXE", "a?c", "[abc]*", "[!abc]*", "[a-c]x", "[z-a]", "[!z-a]", "[]]x", "[!]]x", "[a-]", "[",
        "[!", "x[", "*", "?", "*\\sub\\*", "*/sub/*", "data[0-9][0-9].bin", "**x", "a*b*c", "[\\]x", "é*", "[é-ë]x"]
names = ["setup.exe", "SETUP.EXE", "abc", "axc", "ac", "bzz", "zzz", "bx", "dx", "]x", "ax", "-", "a", "[", "x[",
         "[!", "c:\\a\\sub\\f", "c:/a/sub/f", "data42.bin", "data4.bin", "x", "aXbYc", "\\x", "été", "êx", ""]
fcases = [[p, n, fnmatch.fnmatch(n, p)] for p in pats for n in names]
(out / "fnmatch_cases.json").write_text(json.dumps(fcases, ensure_ascii=False), encoding="utf-8")

# 4. Normalisation des chemins (entrées absolues uniquement : abspath dépend du dossier courant sinon)
norm = [[p, os.path.normcase(os.path.abspath(p))] for p in [
    r"C:\Program Files\App\A.EXE", "C:/Program Files/App/a.exe", r"C:\a\b\..\c\.\d.txt", r"D:\\double\\\\sep",
    r"C:\Été\Ñandú.TXT", r"\\serveur\partage\Fichier.DOC", "C:\\"]]
(out / "norm_cases.json").write_text(json.dumps(norm, ensure_ascii=False, indent=1), encoding="utf-8")

# 5. Cache (stat factices, horloge figée)
STAMP = 1_790_000_000.0
cache = ScanCache(out / "python_cache.json", clock=lambda: STAMP)
fake = os.stat_result((0o100644, 1234567890123, 0, 1, 0, 0, 4096, 0, 0, 0))
fake = os.stat_result(tuple(fake)[:10] + (0.0, 0.0, 0.0) + (0, 1_700_000_000_123_456_700, 0))
cache.put(r"C:\Users\Test\Downloads\outil.exe", fake, "ab" * 32, "f" * 32)
cache.put(r"C:\Users\Test\Downloads\sans_yara.bin", fake, "cd" * 32, None)
cache.save()
meta = {"stamp": STAMP, "size": fake.st_size, "mtime_ns": fake.st_mtime_ns, "ino": fake.st_ino}
(out / "python_cache_meta.json").write_text(json.dumps(meta), encoding="utf-8")

# 6. Empreinte des règles YARA
rules = out / "rules"
rules.mkdir(exist_ok=True)
(rules / "b_test.yar").write_text('rule B { strings: $a = "MARQUEUR-B" condition: $a }\n', encoding="utf-8")
(rules / "a_test.yara").write_text('rule A { strings: $a = "MARQUEUR-A" condition: $a }\n', encoding="utf-8")
(rules / "ignore.txt").write_text("pas une règle", encoding="utf-8")
(out / "rules_fingerprint.txt").write_text(rules_fingerprint(rules), encoding="utf-8")
print("ok", out)
