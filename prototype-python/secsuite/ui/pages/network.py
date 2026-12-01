"""Page Réseau & confidentialité (phase 3) : coquille qui assemble les sous-fonctionnalités isolées
(Proxy & Tor, VPN, Kill switch & pare-feu, Adresse MAC), chacune dans son propre fichier sous
`ui/modules/net/`.

NetworkPage reste le HUB d'état partagé : elle porte les contrôleurs que plusieurs onglets — et le
reste de l'application (`app.py`, `home.py`, page Menaces) — lisent : `self.tor`, `self.proxy`
(Proxy & Tor), `self.vpn` (VPN, lu aussi par le kill switch et l'auto-VPN), `self.fw` et
`self.guard` (kill switch / surveillance, lus par app.py/home.py/threat). Les onglets opèrent sur
ces contrôleurs via `self.net.*` ; NetworkPage expose `_selected_profile`, `auto_vpn_connect` et
`guard_trip` en façade."""

from __future__ import annotations

import tkinter as tk

from ...network import vpn as V
from ...network.firewall import Firewall
from ...network.socks5 import LocalSocksProxy
from ...network.tor import TorManager
from ...i18n import tr
from .. import theme as T
from ..widgets import Tabs, run_in_background
from ..modules.net.mac import MacTab
from ..modules.net.tor import TorTab
from ..modules.net.proxy import ProxyTab
from ..modules.net.vpn import VpnTab
from ..modules.net.killswitch import KillSwitchTab
from ..modules.net.dns import DnsTab
from ..modules.net.firewall import FirewallTab


class NetworkPage(tk.Frame):
    def __init__(self, master, app):
        super().__init__(master, bg=T.BG)
        self.app = app
        self.tor = TorManager()
        self.proxy: LocalSocksProxy | None = None
        self.vpn = V.VpnController()
        run_in_background(self, self.vpn.detect, lambda r: self.refresh())  # tunnel déjà connecté ?
        self.fw = Firewall()
        self._poll_job = None
        self.guard = None   # kill switch automatique (network/ksguard.py) : porté ici car app.py/home.py/threat le lisent
        # En-tête propre à chaque sous-vue : chaque fonction réseau se présente comme une PAGE distincte
        # (barre d'onglets masquée) ; la barre latérale ouvre directement la bonne sous-vue.
        head = tk.Frame(self, bg=T.BG)
        head.pack(fill="x", pady=(0, 14))
        self._htitle = tk.Label(head, font=T.font(20, "bold"), fg=T.TEXT, bg=T.BG)
        self._htitle.pack(anchor="w")
        self._hsub = tk.Label(head, font=T.font(10), fg=T.MUTED, bg=T.BG)
        self._hsub.pack(anchor="w", pady=(2, 0))
        self.tabs = Tabs(self, on_change=self._on_tab)
        self.tabs.pack(fill="both", expand=True)
        self.tor_tab = TorTab(self.tabs.add("tor", tr("Tor")), self)                     # modules/net/tor.py
        self.tor_tab.pack(fill="both", expand=True)
        self.proxy_tab = ProxyTab(self.tabs.add("proxy", tr("Proxy")), self)             # modules/net/proxy.py
        self.proxy_tab.pack(fill="both", expand=True)
        self.vpn_tab = VpnTab(self.tabs.add("vpn", tr("VPN")), self)                     # modules/net/vpn.py
        self.vpn_tab.pack(fill="both", expand=True)
        self.ks_tab = KillSwitchTab(self.tabs.add("killswitch", tr("Kill switch")), self)  # modules/net/killswitch.py
        self.ks_tab.pack(fill="both", expand=True)
        self.dns_tab = DnsTab(self.tabs.add("dns", tr("DNS")), self)                      # modules/net/dns.py
        self.dns_tab.pack(fill="both", expand=True)
        self.fw_tab = FirewallTab(self.tabs.add("firewall", tr("Pare-feu")), self)        # modules/net/firewall.py
        self.fw_tab.pack(fill="both", expand=True)
        self.mac_tab = MacTab(self.tabs.add("mac", tr("Adresse MAC")), self.app)         # modules/net/mac.py
        self.mac_tab.pack(fill="both", expand=True)
        self.tabs.bar.pack_forget()   # pas de barre d'onglets : on ne saute pas d'une fonction réseau à l'autre
        self._on_tab(self.tabs.current or "tor")   # en-tête initial

    # ------------------------------------------------------------------ en-tête par sous-vue
    HEADERS = {
        "tor": (tr("Tor"), tr("Réseau Tor : routage anonyme via le réseau Onion.")),
        "proxy": (tr("Proxy"), tr("Proxy SOCKS5 multi-saut (chaîne de proxys amont, option Tor en sortie).")),
        "vpn": (tr("VPN"), tr("VPN WireGuard / OpenVPN et connexion automatique sur réseau public.")),
        "killswitch": (tr("Kill switch"), tr("Bloque tout le trafic hors du VPN (manuel et automatique).")),
        "dns": (tr("DNS"), tr("Blocage DNS local des domaines malveillants et des traceurs.")),
        "firewall": (tr("Pare-feu"), tr("Règles du pare-feu Windows et blocage réseau par application.")),
        "mac": (tr("Adresse MAC"), tr("Changer l'adresse MAC des cartes réseau.")),
    }

    def _on_tab(self, key: str) -> None:
        title, sub = self.HEADERS.get(key, (tr("Réseau & confidentialité"), ""))
        self._htitle.configure(text=title)
        self._hsub.configure(text=sub)

    # ------------------------------------------------------------------ façades (état VPN / surveillance partagés)
    def _selected_profile(self):
        return self.vpn_tab._selected_profile()   # le kill switch et la surveillance lisent le profil choisi

    def auto_vpn_connect(self, info) -> None:
        self.vpn_tab.auto_vpn_connect(info)       # appelée par app.py sur réseau public

    def guard_trip(self, reason: str) -> None:
        self.ks_tab.guard_trip(reason)            # appelée par la page Menaces (usurpation ARP)

    # ------------------------------------------------------------------ rafraîchissement / cycle de vie
    def refresh(self):
        self.tor_tab.refresh()
        self.proxy_tab.refresh()
        self.vpn_tab.refresh()
        self.ks_tab.refresh()
        self.dns_tab.refresh()
        self.fw_tab.refresh()

    def _poll(self):
        self.refresh()
        self._poll_job = self.after(1000, self._poll) if self.app.current == "network" else None

    def on_show(self, **_):
        self.tor_tab.on_show()
        self.proxy_tab.on_show()
        self.vpn_tab.on_show()
        self.ks_tab.on_show()
        self.dns_tab.on_show()
        self.fw_tab.on_show()
        self.mac_tab.on_show()
        if self._poll_job:
            self.after_cancel(self._poll_job)
        self.after(50, self._poll)
