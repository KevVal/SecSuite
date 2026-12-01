# network-gateway

Passerelle réseau (Phase 3) : proxy système (SOCKS5 / HTTP), listes de proxies, réseau Tor,
VPN WireGuard et kill switch (pare-feu Windows). Porté depuis l'outil autonome MacVault ;
équivalent Rust de `prototype-python/secsuite/network/`. Cible actuelle : **Windows**.

## API (crate `network_gateway`)

- **Proxy système** : `read_proxy`, `apply_proxy`, `enable_proxy(host_port, socks)`,
  `restore_proxy`, `backup_proxy_once` (l'état d'origine est sauvegardé avant toute modification).
- **Listes de proxies** : `parse_proxy_list`, `test_proxy`, `find_working` (test parallèle),
  `launch_browser_via_proxy` (navigateur Chromium dédié — méthode fiable, le proxy système ne
  route pas les navigateurs en SOCKS).
- **Tor** : `start_tor`/`TorHandle` (amorçage, `progress`, `stop`), `launch_browser_via_tor`.
  Déposer le « Tor Expert Bundle » dans `%APPDATA%\SecuritySuiteAIO\network\tor\`.
- **WireGuard** : `wg_connect(.conf)`, `wg_disconnect`, `wg_is_running` (via `wireguard.exe`,
  service de tunnel Windows). Kill switch natif WireGuard si la config route `0.0.0.0/0`.
- **Kill switch / verrou** : `lockdown_enable` / `lockdown_disable` / `lockdown_active`
  (règle de pare-feu `SecSuite-Lockdown`, entièrement réversible).
- **Vérification** : `public_ip(via_socks)`.

## Limites connues

- Le **proxy système SOCKS** n'est pas routé par les navigateurs : utiliser
  `launch_browser_via_proxy` / `launch_browser_via_tor` (ou le Tor Browser).
- Seul **WireGuard** route tout le système (niveau réseau). Tor et proxys ne s'appliquent
  qu'aux applications qui respectent le proxy, ou au navigateur dédié lancé par le crate.
- Évolutions prévues : relais SOCKS5 local multi-hop (cf. prototype Python), OpenVPN, WFP natif.

Build/tests : `cargo test -p network_gateway` depuis `core-engine/`.
