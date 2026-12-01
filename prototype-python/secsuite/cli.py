"""Interface en ligne de commande : python -m secsuite <commande>."""

from __future__ import annotations

import argparse
import getpass
import sys
from pathlib import Path

from . import config
from .darkweb import HibpError, password_pwned_count
from .scanner import Scanner, Verdict, VirusTotalClient, Whitelist, load_yara_rules
from .vault import Vault, VaultFormatError, WrongPasswordError, generate_password

RULES_DIR = config.rules_dir()


def build_scanner(use_vt: bool = True) -> Scanner:
    return Scanner(
        whitelist=Whitelist.load(config.whitelist_path()),
        yara_rules=load_yara_rules(RULES_DIR),
        vt_client=VirusTotalClient.from_env() if use_vt else None,
    )


def _clean_path(raw: str) -> str:
    """Nettoie un chemin glissé-déposé depuis PowerShell (& '...')."""
    raw = raw.strip()
    if raw.startswith("& "):
        raw = raw[2:]
    return raw.strip("'\"").replace("''", "'")


def cmd_scan(args) -> int:
    scanner = build_scanner(use_vt=not args.offline)
    worst = 0
    for res in scanner.scan_tree(_clean_path(args.path)):
        print(f"[{res.verdict.value.upper():11}] {res.path}  ({res.source})")
        for d in res.details:
            print(f"               {d}")
        if res.verdict in (Verdict.MALICIOUS, Verdict.SUSPICIOUS):
            worst = 2
    return worst


def cmd_whitelist(args) -> int:
    wl = Whitelist.load(config.whitelist_path())
    if args.action == "add-hash":
        wl.add_hash(args.value)
    elif args.action == "add-path":
        wl.add_path(args.value)
    else:
        print("SHA-256 :", *sorted(wl.hashes) or ["(aucun)"], sep="\n  ")
        print("Chemins :", *sorted(wl.paths) or ["(aucun)"], sep="\n  ")
        return 0
    wl.save()
    print("[OK] Whitelist mise à jour.")
    return 0


def _open_or_create_vault() -> Vault:
    path = config.vault_path()
    if path.exists():
        return Vault.open(path, getpass.getpass("Mot de passe maître : "))
    print(f"Aucun coffre-fort trouvé. Création dans {path}")
    pwd = getpass.getpass("Nouveau mot de passe maître : ")
    if pwd != getpass.getpass("Confirmez : "):
        raise SystemExit("Les mots de passe ne correspondent pas.")
    return Vault.create(path, pwd)


def cmd_vault(args) -> int:
    if args.action == "generate":
        from .vault.store import charset_size
        from .vault.strength import crack_report, random_entropy
        opts = dict(lower=not args.no_lower, upper=not args.no_upper, digits=not args.no_digits)
        print(generate_password(args.length, not args.no_symbols, **opts))
        bits = random_entropy(args.length, charset_size(symbols=not args.no_symbols, **opts))
        print(f"\n{bits:.0f} bits d'entropie — temps moyen de cassage par force brute :", file=sys.stderr)
        for name, duration in crack_report(bits):
            print(f"  {name:55} {duration}", file=sys.stderr)
        return 0
    vault = _open_or_create_vault()
    if args.action == "add":
        site = input("Site / application : ")
        user = input("Identifiant / e-mail : ")
        pwd = getpass.getpass("Mot de passe (vide = générer) : ") or generate_password()
        vault.set(site, user, pwd, input("Note (optionnel) : "))
        vault.save()
        print(f"[OK] '{site}' enregistré.")
    elif args.action == "list":
        if not vault.entries:
            print("(coffre-fort vide)")
        for site, e in sorted(vault.entries.items()):
            shown = e.password if args.show else "•" * 8
            print(f"{site:25} {e.user:30} {shown}  {e.note}")
    return 0


def cmd_darkweb(args) -> int:
    count = password_pwned_count(getpass.getpass("Mot de passe à vérifier : "))
    if count:
        print(f"[ALERTE] Ce mot de passe apparaît {count} fois dans des fuites connues. Changez-le.")
        return 2
    print("[OK] Aucune fuite connue pour ce mot de passe.")
    return 0


def cmd_migrate(args) -> int:
    from .vault.legacy import migrate
    dest = config.vault_path()
    if dest.exists():
        raise SystemExit(f"Un coffre-fort v1 existe déjà : {dest}")
    vault, fmt = migrate(Path(args.vault), Path(args.salt), getpass.getpass("Ancien mot de passe maître : "), dest)
    print(f"[OK] {len(vault.entries)} entrée(s) migrée(s) depuis le format '{fmt}' vers {dest}")
    if fmt == "plaintext-base64":
        print("[ATTENTION] L'ancien fichier était stocké EN CLAIR : supprimez-le de façon sécurisée.")
    return 0


def cmd_mac(args) -> int:
    from .network import macchanger as MAC
    adapters = MAC.list_adapters(include_virtual=True)

    def find(q: str):
        for a in adapters:
            if a.instance_id.lower() == q.lower() or a.connection_name.lower() == q.lower():
                return a
        return None

    if args.action == "list":
        store = MAC.MacBackup.load()
        for a in adapters:
            e = store.get(a.instance_id)
            orig = (e or {}).get("original_mac") or "non sauvegardée"
            print(f"{a.connection_name:26} actuelle {a.current_mac}  origine {orig}  usine {a.permanent_mac}  {a.instance_id}")
        return 0
    if args.action == "set":
        a = find(args.target or "")
        if not a:
            print(f"[Erreur] carte introuvable : {args.target}", file=sys.stderr)
            return 1
        mac = MAC.random_mac(MAC.parse_mac(a.permanent_mac or a.current_mac), local=True) \
            if (args.value or "").lower() == "random" else MAC.parse_mac(args.value or "")
        MAC.validate(mac)
        MAC.apply_mac(a, mac, restart=True)
        print(f"[OK] {a.connection_name} : MAC changée en {MAC.fmt_mac(mac)}")
        return 0
    if args.action == "restore":
        a = find(args.target or "")
        e = MAC.MacBackup.load().get(a.instance_id) if a else None
        if not e:
            print(f"[Erreur] aucune sauvegarde pour : {args.target}", file=sys.stderr)
            return 1
        MAC.restore_entry(e, restart=True)
        print(f"[OK] {e['connection_name']} restaurée")
        return 0
    # restore-all
    ok, err = MAC.restore_all()
    for n in ok:
        print(f"[OK] {n} restaurée")
    for e in err:
        print(f"[Erreur] {e}", file=sys.stderr)
    if not ok and not err:
        print("Toutes les cartes sont déjà à leurs valeurs d'origine.")
    return 1 if err else 0


def cmd_gui(_args) -> int:
    from .ui.app import main
    main()
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="secsuite", description="Security Suite AIO — prototype")
    sub = p.add_subparsers(dest="command", required=True)

    s = sub.add_parser("scan", help="Analyser un fichier ou un dossier")
    s.add_argument("path")
    s.add_argument("--offline", action="store_true", help="Ne pas interroger VirusTotal")
    s.set_defaults(func=cmd_scan)

    w = sub.add_parser("whitelist", help="Gérer la liste blanche")
    w.add_argument("action", choices=["list", "add-hash", "add-path"])
    w.add_argument("value", nargs="?")
    w.set_defaults(func=cmd_whitelist)

    v = sub.add_parser("vault", help="Coffre-fort de mots de passe")
    v.add_argument("action", choices=["list", "add", "generate"])
    v.add_argument("--show", action="store_true", help="Afficher les mots de passe en clair")
    v.add_argument("--length", type=int, default=20)
    for flag, what in (("--no-lower", "minuscules"), ("--no-upper", "majuscules"), ("--no-digits", "chiffres"),
                       ("--no-symbols", "symboles")):
        v.add_argument(flag, action="store_true", help=f"Générateur : exclure les {what}")
    v.set_defaults(func=cmd_vault)

    d = sub.add_parser("darkweb", help="Vérifier si un mot de passe a fuité (HIBP)")
    d.set_defaults(func=cmd_darkweb)

    m = sub.add_parser("migrate-legacy", help="Migrer coffre_fort.dat/sel.dat vers le format v1")
    m.add_argument("--vault", default=str(config.REPO_ROOT / "_archive/legacy-data/coffre_fort.dat"))
    m.add_argument("--salt", default=str(config.REPO_ROOT / "_archive/legacy-data/sel.dat"))
    m.set_defaults(func=cmd_migrate)

    mac = sub.add_parser("mac", help="Changeur d'adresse MAC (sauvegarde/restauration)")
    mac.add_argument("action", choices=["list", "set", "restore", "restore-all"])
    mac.add_argument("target", nargs="?", help="nom de connexion ou GUID de la carte")
    mac.add_argument("value", nargs="?", help="MAC (AA-BB-…) ou 'random' pour l'action set")
    mac.set_defaults(func=cmd_mac)

    g = sub.add_parser("gui", help="Lancer l'interface graphique")
    g.set_defaults(func=cmd_gui)

    for stream in (sys.stdout, sys.stderr):  # accents corrects dans la console Windows
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")
    args = p.parse_args(argv)
    if args.command == "whitelist" and args.action != "list" and not args.value:
        p.error("une valeur est requise pour add-hash / add-path")
    try:
        return args.func(args)
    except (WrongPasswordError, VaultFormatError, HibpError, ValueError) as exc:
        print(f"[Erreur] {exc}", file=sys.stderr)
        return 1
