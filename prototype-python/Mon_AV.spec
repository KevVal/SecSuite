# PyInstaller — Mon_AV.exe : interface graphique unique de la Security Suite AIO.
# Build : python -m PyInstaller Mon_AV.spec --noconfirm --clean
#
# Un seul fichier, sans console. L'interface tourne sans privilèges et s'élève à la
# demande (bouton « Relancer en administrateur ») ; on ne force donc PAS l'UAC ici.

from PyInstaller.utils.hooks import collect_data_files, collect_submodules

datas = [
    ("rules", "rules"),                                   # règles YARA
    ("secsuite/i18n/locales", "secsuite/i18n/locales"),   # traductions
]
# Données éventuelles des bibliothèques (certificats, etc.)
datas += collect_data_files("certifi")

hiddenimports = [
    "winreg",
    "secsuite.network.macchanger",
]
# Tout le paquet applicatif : certaines pages / modules sont importés de façon trop indirecte pour
# l'analyse statique de PyInstaller (pages UI, scanner.schedule/history, twofa.*, system.idle/drives…).
# On les embarque donc explicitement pour éviter un « No module named secsuite.… » à l'exécution.
hiddenimports += collect_submodules("secsuite")
# psutil, PIL, pystray, yara : modules à extensions — on tire leurs sous-modules si présents.
for pkg in ("psutil", "PIL", "pystray", "yara"):
    try:
        hiddenimports += collect_submodules(pkg)
    except Exception:
        pass

a = Analysis(
    ["run_gui.py"],
    pathex=[],
    binaries=[],
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    runtime_hooks=[],
    excludes=["tkinter.test", "test", "unittest"],
    noarchive=False,
)

pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name="SecSuite",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    runtime_tmpdir=None,
    console=False,
    disable_windowed_traceback=False,
    uac_admin=False,
    icon=None,
)
