# PyInstaller — SecSuite_install.exe : installeur autonome (embarque Mon_AV.exe).
# Build : cd prototype-python && python -m PyInstaller installer/SecSuite_install.spec --noconfirm --clean
# Requiert que dist/Mon_AV.exe existe (build de l'app d'abord).

import os

# Chemins résolus depuis le dossier de ce .spec (prototype-python/installer).
script = os.path.join(SPECPATH, "installer.py")
app_exe = os.path.join(SPECPATH, "..", "dist", "SecSuite.exe")   # exe embarqué (build de l'app d'abord)

a = Analysis(
    [script],
    pathex=[],
    binaries=[],
    datas=[(app_exe, ".")],
    hiddenimports=["winreg"],
    hookspath=[],
    runtime_hooks=[],
    excludes=["test", "unittest"],
    noarchive=False,
)
pyz = PYZ(a.pure)
exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name="SecSuite_install",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    runtime_tmpdir=None,
    console=False,
    disable_windowed_traceback=False,
    uac_admin=True,     # force l'élévation (installation dans Program Files)
    icon=None,
)
