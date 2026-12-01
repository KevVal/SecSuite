"""Sous-fonctionnalités du Réseau, chacune dans son fichier isolé, montées comme onglets de
NetworkPage (`ui/pages/network.py`) :

- `tor.py`       — Réseau Tor (contrôleur partagé `net.tor` ; `tor_exe` porté ici).
- `proxy.py`     — Proxy SOCKS5 multi-saut, chaîne terminée ou non par Tor (contrôleur `net.proxy`).
- `vpn.py`       — Réseau actuel, VPN automatique, profils WireGuard / OpenVPN (contrôleur `net.vpn`).
- `killswitch.py`— Kill switch manuel + automatique (`net.fw` / `net.guard`).
- `dns.py`       — Blocage DNS (sinkhole anti-traceurs / malwares).
- `firewall.py`  — Règles réelles du pare-feu Windows (`net.fw.list_rules`) + pare-feu applicatif de la suite.
- `mac.py`       — Adresse MAC (indépendante du reste).

NetworkPage reste le HUB : elle porte les contrôleurs partagés (lus aussi par app.py / home.py / la
page Menaces) et expose `_selected_profile`, `auto_vpn_connect`, `guard_trip` en façade. Les onglets
opèrent sur ces contrôleurs via `self.net.*`, ce qui garde la fonction de sécurité (kill switch ↔
état du VPN) cohérente sans dupliquer l'état.
"""
