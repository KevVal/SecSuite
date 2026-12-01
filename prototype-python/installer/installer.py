"""Installeur de Security Suite AIO (« SecSuite_install.exe »).

Installe l'application dans C:\\Program Files\\SecSuite (droits administrateur — le manifeste UAC du build force
l'élévation), crée les raccourcis Menu Démarrer / Bureau, enregistre l'entrée « Ajouter/Supprimer des programmes »
et prépare la désinstallation. L'exécutable principal (Mon_AV.exe) est EMBARQUÉ dans cet installeur.

`SecSuite_install.exe /uninstall` désinstalle (appelé par « Ajouter/Supprimer des programmes »).
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tkinter as tk
from tkinter import ttk

APP_NAME = "Security Suite AIO"
EXE_NAME = "SecSuite.exe"
INSTALL_DIR = os.path.join(os.environ.get("ProgramFiles", r"C:\Program Files"), "SecSuite")
UNINSTALL_KEY = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\SecSuite"
PUBLISHER = "Security Suite AIO"
VERSION = "0.16.0"
_NO_WINDOW = 0x08000000


def _resource(name: str) -> str:
    base = getattr(sys, "_MEIPASS", os.path.dirname(os.path.abspath(__file__)))
    return os.path.join(base, name)


def _self_path() -> str:
    return sys.executable if getattr(sys, "frozen", False) else os.path.abspath(__file__)


def _make_shortcut(link_path: str, target: str, workdir: str) -> None:
    ps = (f"$s=(New-Object -ComObject WScript.Shell).CreateShortcut('{link_path}');"
          f"$s.TargetPath='{target}';$s.WorkingDirectory='{workdir}';$s.IconLocation='{target}';$s.Save()")
    try:
        subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", ps],
                       creationflags=_NO_WINDOW, timeout=30)
    except (OSError, subprocess.SubprocessError):
        pass


def _start_menu_link() -> str:
    programs = os.path.join(os.environ.get("ProgramData", r"C:\ProgramData"),
                            "Microsoft", "Windows", "Start Menu", "Programs")
    return os.path.join(programs, f"{APP_NAME}.lnk")


def _desktop_link() -> str:
    return os.path.join(os.environ.get("PUBLIC", r"C:\Users\Public"), "Desktop", f"{APP_NAME}.lnk")


def _write_uninstall_entry(exe: str, uninstaller: str) -> None:
    import winreg
    size = 0
    try:
        size = os.path.getsize(exe) // 1024
    except OSError:
        pass
    with winreg.CreateKeyEx(winreg.HKEY_LOCAL_MACHINE, UNINSTALL_KEY, 0, winreg.KEY_SET_VALUE) as k:
        for name, val in (("DisplayName", APP_NAME), ("DisplayVersion", VERSION), ("Publisher", PUBLISHER),
                          ("InstallLocation", INSTALL_DIR), ("DisplayIcon", exe),
                          ("UninstallString", f'"{uninstaller}" /uninstall')):
            winreg.SetValueEx(k, name, 0, winreg.REG_SZ, val)
        winreg.SetValueEx(k, "NoModify", 0, winreg.REG_DWORD, 1)
        winreg.SetValueEx(k, "EstimatedSize", 0, winreg.REG_DWORD, size)


def install(desktop: bool = True, launch: bool = True) -> None:
    os.makedirs(INSTALL_DIR, exist_ok=True)
    target = os.path.join(INSTALL_DIR, EXE_NAME)
    shutil.copy2(_resource(EXE_NAME), target)
    uninstaller = os.path.join(INSTALL_DIR, "SecSuite_uninstall.exe")
    try:
        shutil.copy2(_self_path(), uninstaller)
    except OSError:
        uninstaller = _self_path()
    _make_shortcut(_start_menu_link(), target, INSTALL_DIR)
    if desktop:
        _make_shortcut(_desktop_link(), target, INSTALL_DIR)
    _write_uninstall_entry(target, uninstaller)
    if launch:
        try:
            subprocess.Popen(["explorer.exe", target])   # lance SANS droits administrateur
        except OSError:
            pass


def _remove_links_and_registry() -> None:
    import winreg
    for link in (_start_menu_link(), _desktop_link()):
        try:
            os.remove(link)
        except OSError:
            pass
    try:
        winreg.DeleteKey(winreg.HKEY_LOCAL_MACHINE, UNINSTALL_KEY)
    except OSError:
        pass


def _schedule_dir_removal() -> None:
    """Le dossier contient l'exe de l'uninstaller en cours : on ne peut pas se supprimer soi-même. On écrit un
    petit .bat dans %TEMP% qui RÉESSAIE `rmdir` en boucle (le dossier se libère dès que ce process se ferme), puis
    se supprime lui-même. Lancé SANS fenêtre (CREATE_NO_WINDOW seul)."""
    import tempfile
    bat = os.path.join(tempfile.gettempdir(), "secsuite_uninstall.bat")
    script = (
        "@echo off\r\n"
        "cd /d \"%SystemRoot%\"\r\n"
        ":retry\r\n"
        "rmdir /s /q \"{d}\" 2>nul\r\n"
        "if exist \"{d}\" (\r\n"
        "  ping -n 2 127.0.0.1 >nul\r\n"
        "  goto retry\r\n"
        ")\r\n"
        "del \"%~f0\"\r\n"
    ).format(d=INSTALL_DIR)
    try:
        with open(bat, "w", encoding="ascii", errors="replace") as f:
            f.write(script)
        subprocess.Popen(["cmd", "/c", bat], creationflags=0x08000000,   # CREATE_NO_WINDOW
                         cwd=os.environ.get("SystemRoot", r"C:\Windows"),
                         stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                         close_fds=True)
    except OSError:
        pass


def uninstall() -> None:
    _remove_links_and_registry()
    _schedule_dir_removal()


def _is_uninstall_mode() -> bool:
    """Désinstallation si l'argument /uninstall est passé OU si l'exe s'appelle « ...uninstall... »
    (double-clic sur SecSuite_uninstall.exe)."""
    if "/uninstall" in sys.argv or "--uninstall" in sys.argv:
        return True
    return "uninstall" in os.path.basename(_self_path()).lower()


# --------------------------------------------------------------------------- interface
class InstallerUI(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title(f"Installation — {APP_NAME}")
        self.geometry("460x260")
        self.resizable(False, False)
        self.configure(bg="#0f1320")
        tk.Label(self, text=APP_NAME, font=("Segoe UI", 15, "bold"), fg="#e6edf7", bg="#0f1320").pack(pady=(22, 2))
        tk.Label(self, text=f"Version {VERSION}", font=("Segoe UI", 9), fg="#8a93a6", bg="#0f1320").pack()
        tk.Label(self, text=f"Dossier d'installation :\n{INSTALL_DIR}", font=("Segoe UI", 9), fg="#c3ccda",
                 bg="#0f1320", justify="center").pack(pady=(14, 8))
        self.desktop = tk.BooleanVar(value=True)
        self.launch = tk.BooleanVar(value=True)
        tk.Checkbutton(self, text="Créer un raccourci sur le Bureau", variable=self.desktop, bg="#0f1320",
                       fg="#c3ccda", selectcolor="#0f1320", activebackground="#0f1320",
                       activeforeground="#c3ccda").pack(anchor="center")
        tk.Checkbutton(self, text="Lancer l'application après l'installation", variable=self.launch, bg="#0f1320",
                       fg="#c3ccda", selectcolor="#0f1320", activebackground="#0f1320",
                       activeforeground="#c3ccda").pack(anchor="center")
        self.status = tk.Label(self, text="", font=("Segoe UI", 9), fg="#8a93a6", bg="#0f1320")
        self.status.pack(pady=(8, 4))
        self.btn = tk.Button(self, text="Installer", font=("Segoe UI", 10, "bold"), bg="#3b82f6", fg="white",
                             relief="flat", padx=24, pady=6, command=self._go)
        self.btn.pack(pady=(4, 10))

    def _go(self):
        self.btn.configure(state="disabled")
        self.status.configure(text="Installation en cours…")
        self.update_idletasks()
        try:
            install(desktop=self.desktop.get(), launch=self.launch.get())
        except Exception as exc:  # noqa: BLE001
            self.status.configure(text=f"Échec : {exc}", fg="#f87171")
            self.btn.configure(state="normal")
            return
        self.status.configure(text="Installation terminée.", fg="#34d399")
        self.after(900, self.destroy)


def main():
    if _is_uninstall_mode():
        from tkinter import messagebox
        root = tk.Tk()
        root.withdraw()
        if messagebox.askyesno(f"Désinstallation — {APP_NAME}",
                               f"Voulez-vous désinstaller {APP_NAME} ?\n\n{INSTALL_DIR}"):
            _remove_links_and_registry()
            messagebox.showinfo(f"Désinstallation — {APP_NAME}", "Désinstallation terminée.")
            _schedule_dir_removal()   # APRÈS la fermeture de la fenêtre, pour pouvoir supprimer l'exe
        root.destroy()
        return
    InstallerUI().mainloop()


if __name__ == "__main__":
    main()
