//! `network_gateway` — passerelle réseau : proxy système (SOCKS5 / HTTP), listes de
//! proxies, réseau Tor, VPN WireGuard, kill switch (pare-feu) et vérification d'IP.
//!
//! Porté depuis MacVault vers le `core-engine` de la Security Suite AIO. Équivalent Rust
//! de `prototype-python/secsuite/network/`. Cible : Windows. Les fichiers de travail sont
//! stockés sous `%APPDATA%\SecuritySuiteAIO\network\`.
//!
//! Comme pour les autres modules, tout réglage modifié est sauvegardé puis restauré :
//! l'état d'origine du proxy système est capturé avant toute modification, et
//! `restore_proxy()` le remet exactement tel qu'il était.

use std::io::{BufRead, BufReader};
use std::path::PathBuf;
use std::process::Child;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};
use winreg::RegKey;
use winreg::enums::*;

const INET_SETTINGS: &str = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";

// ---------------------------------------------------------------------------
// Proxy système
// ---------------------------------------------------------------------------

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct ProxyState {
    pub enabled: bool,
    pub server: String,
    pub bypass: String,
}

fn settings_key(write: bool) -> Result<RegKey, String> {
    let flags = if write { KEY_READ | KEY_SET_VALUE } else { KEY_READ };
    RegKey::predef(HKEY_CURRENT_USER)
        .open_subkey_with_flags(INET_SETTINGS, flags)
        .map_err(|e| format!("accès aux paramètres Internet impossible : {e}"))
}

/// Lit l'état actuel du proxy système.
pub fn read_proxy() -> Result<ProxyState, String> {
    let k = settings_key(false)?;
    Ok(ProxyState {
        enabled: k.get_value::<u32, _>("ProxyEnable").unwrap_or(0) != 0,
        server: k.get_value("ProxyServer").unwrap_or_default(),
        bypass: k.get_value("ProxyOverride").unwrap_or_default(),
    })
}

/// Applique un état de proxy au système, puis notifie WinINet pour une prise en compte immédiate.
pub fn apply_proxy(state: &ProxyState) -> Result<(), String> {
    let k = settings_key(true)?;
    k.set_value("ProxyEnable", &(state.enabled as u32)).map_err(|e| e.to_string())?;
    k.set_value("ProxyServer", &state.server).map_err(|e| e.to_string())?;
    if state.bypass.is_empty() {
        let _ = k.delete_value("ProxyOverride");
    } else {
        k.set_value("ProxyOverride", &state.bypass).map_err(|e| e.to_string())?;
    }
    refresh_wininet();
    Ok(())
}

fn refresh_wininet() {
    use windows_sys::Win32::Networking::WinInet::{
        INTERNET_OPTION_REFRESH, INTERNET_OPTION_SETTINGS_CHANGED, InternetSetOptionW,
    };
    unsafe {
        InternetSetOptionW(std::ptr::null_mut(), INTERNET_OPTION_SETTINGS_CHANGED, std::ptr::null_mut(), 0);
        InternetSetOptionW(std::ptr::null_mut(), INTERNET_OPTION_REFRESH, std::ptr::null_mut(), 0);
    }
}

// --- sauvegarde / restauration de l'état d'origine du proxy ----------------

fn proxy_backup_path() -> PathBuf {
    platform::network_dir().join("proxy-backup.json")
}

/// Vrai si un proxy a été activé par la suite et pas encore restauré.
pub fn proxy_backup_exists() -> bool {
    proxy_backup_path().exists()
}

/// Sauvegarde l'état du proxy une seule fois (ne l'écrase jamais tant qu'il n'est pas restauré).
pub fn backup_proxy_once() -> Result<(), String> {
    let path = proxy_backup_path();
    if path.exists() {
        return Ok(());
    }
    let state = read_proxy()?;
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    }
    std::fs::write(&path, serde_json::to_string_pretty(&state).map_err(|e| e.to_string())?)
        .map_err(|e| format!("sauvegarde du proxy impossible : {e}"))?;
    platform::log(&format!("PROXY sauvegardé (origine : {})", describe(&state)));
    Ok(())
}

/// Restaure le proxy système à son état d'origine et supprime la sauvegarde.
pub fn restore_proxy() -> Result<ProxyState, String> {
    let path = proxy_backup_path();
    let state: ProxyState = match std::fs::read_to_string(&path) {
        Ok(t) => serde_json::from_str(&t).map_err(|e| format!("sauvegarde proxy illisible : {e}"))?,
        Err(_) => ProxyState::default(), // aucune sauvegarde : on désactive proprement
    };
    apply_proxy(&state)?;
    let _ = std::fs::remove_file(&path);
    platform::log(&format!("PROXY restauré ({})", describe(&state)));
    Ok(state)
}

pub fn describe(s: &ProxyState) -> String {
    if !s.enabled || s.server.is_empty() {
        "désactivé".into()
    } else {
        format!("{} actif", s.server)
    }
}

/// Active un proxy donné après avoir sauvegardé l'état d'origine.
/// `socks` route via SOCKS (`socks=host:port`), sinon proxy HTTP.
pub fn enable_proxy(host_port: &str, socks: bool) -> Result<(), String> {
    backup_proxy_once()?;
    let server = if socks { format!("socks={host_port}") } else { host_port.to_string() };
    apply_proxy(&ProxyState {
        enabled: true,
        server,
        bypass: "localhost;127.*;10.*;172.16.*;192.168.*;<local>".into(),
    })?;
    platform::log(&format!("PROXY activé -> {host_port} (socks={socks})"));
    Ok(())
}

// ---------------------------------------------------------------------------
// Démon Tor
// ---------------------------------------------------------------------------

pub const TOR_SOCKS_PORT: u16 = 9150;

/// État d'avancement du démarrage de Tor (0–100), partagé avec le thread de lecture.
#[derive(Clone)]
pub struct TorHandle {
    child: Arc<Mutex<Child>>,
    pub bootstrap: Arc<AtomicU8>,
}

/// Emplacement attendu de `tor.exe` : `…\network\tor\tor.exe` ou `…\network\tor\tor\tor.exe`
/// (selon la façon dont le « Tor Expert Bundle » a été extrait).
pub fn tor_exe() -> Option<PathBuf> {
    let base = platform::network_dir().join("tor");
    for c in [base.join("tor.exe"), base.join("tor").join("tor.exe")] {
        if c.exists() {
            return Some(c);
        }
    }
    None
}

pub fn tor_available() -> bool {
    tor_exe().is_some()
}

/// Répertoire où placer le Tor Expert Bundle.
pub fn tor_install_dir() -> PathBuf {
    platform::network_dir().join("tor")
}

/// Démarre le démon Tor avec un `torrc` minimal. Le port SOCKS est [`TOR_SOCKS_PORT`].
pub fn start_tor() -> Result<TorHandle, String> {
    let exe = tor_exe().ok_or_else(|| {
        format!(
            "tor.exe introuvable. Placez le « Tor Expert Bundle » dans {}.",
            tor_install_dir().display()
        )
    })?;
    let data = platform::network_dir().join("tor-data");
    std::fs::create_dir_all(&data).map_err(|e| e.to_string())?;
    let torrc = platform::network_dir().join("torrc");
    std::fs::write(
        &torrc,
        format!(
            "SocksPort 127.0.0.1:{TOR_SOCKS_PORT}\nDataDirectory {}\nClientOnly 1\nAvoidDiskWrites 1\n",
            data.display()
        ),
    )
    .map_err(|e| e.to_string())?;

    use std::process::Stdio;
    let mut child = platform::quiet_command(&exe.to_string_lossy())
        .arg("-f")
        .arg(&torrc)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("démarrage de Tor impossible : {e}"))?;

    let bootstrap = Arc::new(AtomicU8::new(0));
    if let Some(out) = child.stdout.take() {
        let b = bootstrap.clone();
        std::thread::spawn(move || {
            for line in BufReader::new(out).lines().map_while(Result::ok) {
                if let Some(pct) = parse_bootstrap(&line) {
                    b.store(pct, Ordering::SeqCst);
                }
            }
        });
    }
    platform::log("TOR démarré");
    Ok(TorHandle { child: Arc::new(Mutex::new(child)), bootstrap })
}

impl TorHandle {
    pub fn progress(&self) -> u8 {
        self.bootstrap.load(Ordering::SeqCst)
    }
    pub fn stop(&self) {
        if let Ok(mut c) = self.child.lock() {
            let _ = c.kill();
            let _ = c.wait();
        }
        platform::log("TOR arrêté");
    }
}

/// Extrait le pourcentage d'une ligne « Bootstrapped NN% ».
fn parse_bootstrap(line: &str) -> Option<u8> {
    let i = line.find("Bootstrapped ")? + "Bootstrapped ".len();
    let rest = &line[i..];
    let end = rest.find('%')?;
    rest[..end].trim().parse().ok()
}

// ---------------------------------------------------------------------------
// Listes de proxies (SOCKS5 / SOCKS4 / HTTP)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Scheme {
    Socks5,
    Socks4,
    Http,
}

impl Scheme {
    fn as_str(self) -> &'static str {
        match self {
            Scheme::Socks5 => "socks5",
            Scheme::Socks4 => "socks4",
            Scheme::Http => "http",
        }
    }
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Proxy {
    pub scheme: Scheme,
    pub host: String,
    pub port: u16,
}

impl Proxy {
    pub fn host_port(&self) -> String {
        format!("{}:{}", self.host, self.port)
    }
    /// URL complète utilisable par `--proxy-server` de Chromium.
    pub fn url(&self) -> String {
        format!("{}://{}:{}", self.scheme.as_str(), self.host, self.port)
    }
}

impl std::fmt::Display for Proxy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.url())
    }
}

/// Analyse une liste texte : une entrée par ligne, formats « scheme://host:port »
/// ou « host:port » (SOCKS5 par défaut). Ignore lignes vides et commentaires (#).
pub fn parse_proxy_list(text: &str) -> Vec<Proxy> {
    let mut out = Vec::new();
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (scheme, rest) = match line.split_once("://") {
            Some(("socks5", r)) | Some(("socks5h", r)) => (Scheme::Socks5, r),
            Some(("socks4", r)) | Some(("socks4a", r)) => (Scheme::Socks4, r),
            Some(("http", r)) | Some(("https", r)) => (Scheme::Http, r),
            Some((_, r)) => (Scheme::Socks5, r), // schéma inconnu → SOCKS5
            None => (Scheme::Socks5, line),
        };
        let rest = rest.split('/').next().unwrap_or(rest); // retire un éventuel chemin
        if let Some((host, port)) = rest.rsplit_once(':') {
            if let Ok(port) = port.trim().parse::<u16>() {
                if !host.is_empty() {
                    out.push(Proxy { scheme, host: host.to_string(), port });
                }
            }
        }
    }
    out
}

/// Teste un proxy en récupérant l'IP publique au travers. Renvoie (ip, latence_ms).
pub fn test_proxy(p: &Proxy) -> Result<(String, u128), String> {
    let hp = p.host_port();
    let mut cmd = platform::quiet_command("curl.exe");
    cmd.args(["-s", "--max-time", "6"]);
    match p.scheme {
        Scheme::Socks5 => cmd.args(["--socks5-hostname", &hp]),
        Scheme::Socks4 => cmd.args(["--socks4a", &hp]),
        Scheme::Http => cmd.args(["-x", &format!("http://{hp}")]),
    };
    cmd.arg("https://api.ipify.org");
    let start = std::time::Instant::now();
    let out = cmd.output().map_err(|e| format!("curl indisponible : {e}"))?;
    let ms = start.elapsed().as_millis();
    let ip = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if !out.status.success() || ip.is_empty() {
        return Err("injoignable ou mort".into());
    }
    Ok((ip, ms))
}

/// Cherche un proxy fonctionnel : teste un sous-ensemble en parallèle, renvoie le premier qui répond.
pub fn find_working(list: &[Proxy], max_attempts: usize) -> Option<(Proxy, String, u128)> {
    use std::sync::mpsc::channel;
    let (tx, rx) = channel();
    let mut spawned = 0;
    for p in list.iter().take(max_attempts).cloned() {
        let tx = tx.clone();
        std::thread::spawn(move || {
            if let Ok((ip, ms)) = test_proxy(&p) {
                let _ = tx.send((p, ip, ms));
            }
        });
        spawned += 1;
    }
    drop(tx);
    if spawned == 0 {
        return None;
    }
    rx.recv().ok()
}

/// Localise un navigateur basé sur Chromium (route fiablement via `--proxy-server`).
pub fn find_chromium_browser() -> Option<(&'static str, PathBuf)> {
    let pf = std::env::var_os("ProgramFiles").map(PathBuf::from);
    let pf86 = std::env::var_os("ProgramFiles(x86)").map(PathBuf::from);
    let local = std::env::var_os("LOCALAPPDATA").map(PathBuf::from);
    let mut c: Vec<(&'static str, PathBuf)> = Vec::new();
    let mut push = |name: &'static str, base: &Option<PathBuf>, rel: &str| {
        if let Some(b) = base {
            c.push((name, b.join(rel)));
        }
    };
    push("Google Chrome", &pf, r"Google\Chrome\Application\chrome.exe");
    push("Google Chrome", &pf86, r"Google\Chrome\Application\chrome.exe");
    push("Google Chrome", &local, r"Google\Chrome\Application\chrome.exe");
    push("Brave", &pf, r"BraveSoftware\Brave-Browser\Application\brave.exe");
    push("Brave", &pf86, r"BraveSoftware\Brave-Browser\Application\brave.exe");
    push("Microsoft Edge", &pf86, r"Microsoft\Edge\Application\msedge.exe");
    push("Microsoft Edge", &pf, r"Microsoft\Edge\Application\msedge.exe");
    c.into_iter().find(|(_, p)| p.exists())
}

/// Lance un navigateur Chromium branché sur un proxy quelconque (SOCKS5/SOCKS4/HTTP),
/// dans un profil isolé jetable. C'est la méthode fiable (le proxy système ne route pas
/// les navigateurs pour SOCKS). Renvoie le nom du navigateur lancé.
pub fn launch_browser_via_proxy(proxy_url: &str, profile_name: &str, start_url: &str) -> Result<String, String> {
    let (name, exe) = find_chromium_browser().ok_or("Aucun navigateur Chrome/Edge/Brave trouvé.")?;
    let profile = platform::network_dir().join(profile_name);
    std::fs::create_dir_all(&profile).map_err(|e| e.to_string())?;
    // Pour socks5:// et http://, Chromium fait déjà la résolution DNS côté proxy (pas de fuite DNS).
    platform::quiet_command(&exe.to_string_lossy())
        .arg(format!("--proxy-server={proxy_url}"))
        .arg(format!("--user-data-dir={}", profile.display()))
        .arg("--no-first-run")
        .arg("--no-default-browser-check")
        .arg("--new-window")
        .arg(start_url)
        .spawn()
        .map_err(|e| format!("lancement du navigateur impossible : {e}"))?;
    platform::log(&format!("NAVIGATEUR {name} lancé via {proxy_url}"));
    Ok(name.to_string())
}

/// Ouvre un navigateur Chromium branché directement sur le SOCKS5 de Tor.
pub fn launch_browser_via_tor() -> Result<String, String> {
    let socks = format!("socks5://127.0.0.1:{TOR_SOCKS_PORT}");
    launch_browser_via_proxy(&socks, "tor-browser-profile", "https://check.torproject.org")
}

// ---------------------------------------------------------------------------
// VPN WireGuard (via wireguard.exe, service de tunnel Windows)
// ---------------------------------------------------------------------------

/// Emplacements possibles de `wireguard.exe` : sous-dossier `…\network\wireguard\`,
/// puis installation standard de « WireGuard pour Windows ».
pub fn wireguard_exe() -> Option<PathBuf> {
    let mut candidates = vec![platform::network_dir().join("wireguard").join("wireguard.exe")];
    for base in ["ProgramFiles", "ProgramW6432", "ProgramFiles(x86)"] {
        if let Some(p) = std::env::var_os(base) {
            candidates.push(PathBuf::from(p).join("WireGuard").join("wireguard.exe"));
        }
    }
    candidates.into_iter().find(|p| p.exists())
}

pub fn wireguard_available() -> bool {
    wireguard_exe().is_some()
}

/// Nom de tunnel sûr déduit du nom de fichier de la config (règles WireGuard : [a-zA-Z0-9_=+.-], ≤ 32).
fn tunnel_name_from(path: &std::path::Path) -> Result<String, String> {
    let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("");
    let name: String = stem.chars().filter(|c| c.is_ascii_alphanumeric() || "_=+.-".contains(*c)).collect();
    let name = name.trim_matches('.').to_string();
    if name.is_empty() || name.len() > 32 {
        return Err("nom de configuration invalide (utilisez un nom simple, ≤ 32 caractères)".into());
    }
    Ok(name)
}

/// État d'un tunnel WireGuard.
#[derive(Clone, Debug)]
pub struct WgInfo {
    pub name: String,
    /// La config route-t-elle tout le trafic (AllowedIPs 0.0.0.0/0) ? → kill switch natif WireGuard actif.
    pub full_tunnel: bool,
}

/// Importe une config `.conf` et démarre le tunnel comme service Windows.
pub fn wg_connect(conf: &std::path::Path) -> Result<WgInfo, String> {
    let exe = wireguard_exe().ok_or(
        "wireguard.exe introuvable. Installez « WireGuard pour Windows » (wireguard.com/install) \
         ou placez wireguard.exe dans le sous-dossier « network\\wireguard ».",
    )?;
    let text = std::fs::read_to_string(conf).map_err(|e| format!("lecture de la config impossible : {e}"))?;
    if !text.contains("[Interface]") || !text.contains("[Peer]") {
        return Err("ce fichier n'est pas une configuration WireGuard valide".into());
    }
    let name = tunnel_name_from(conf)?;
    let full_tunnel = text.contains("0.0.0.0/0");

    // Copie dans un emplacement géré (le nom du fichier = nom du tunnel).
    let dir = platform::network_dir().join("wg");
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let managed = dir.join(format!("{name}.conf"));
    std::fs::copy(conf, &managed).map_err(|e| format!("copie de la config impossible : {e}"))?;

    let out = platform::quiet_command(&exe.to_string_lossy())
        .arg("/installtunnelservice")
        .arg(&managed)
        .output()
        .map_err(|e| format!("démarrage de WireGuard impossible : {e}"))?;
    if !out.status.success() {
        return Err(format!("WireGuard a refusé la config : {}", String::from_utf8_lossy(&out.stderr).trim()));
    }
    platform::log(&format!("WIREGUARD tunnel « {name} » démarré (full_tunnel={full_tunnel})"));
    Ok(WgInfo { name, full_tunnel })
}

/// Arrête et désinstalle le service de tunnel.
pub fn wg_disconnect(name: &str) -> Result<(), String> {
    let exe = wireguard_exe().ok_or("wireguard.exe introuvable")?;
    let _ = platform::quiet_command(&exe.to_string_lossy())
        .arg("/uninstalltunnelservice")
        .arg(name)
        .output()
        .map_err(|e| format!("arrêt de WireGuard impossible : {e}"))?;
    platform::log(&format!("WIREGUARD tunnel « {name} » arrêté"));
    Ok(())
}

/// Vrai si le service de tunnel tourne.
pub fn wg_is_running(name: &str) -> bool {
    let service = format!("WireGuardTunnel${name}");
    match platform::quiet_command("sc.exe").arg("query").arg(&service).output() {
        Ok(o) => String::from_utf8_lossy(&o.stdout).contains("RUNNING"),
        Err(_) => false,
    }
}

// ---------------------------------------------------------------------------
// Kill Switch / Verrou réseau (pare-feu Windows)
// ---------------------------------------------------------------------------
//
// Deux niveaux :
//  1. Kill switch VPN natif : une config WireGuard en 0.0.0.0/0 installe elle-même
//     des filtres WFP qui bloquent toute fuite hors du tunnel (géré par WireGuard).
//  2. Verrou réseau « panic » (ci-dessous) : une règle de pare-feu nommée qui bloque
//     TOUT le trafic sortant immédiatement. Entièrement réversible en supprimant la règle.

const LOCKDOWN_RULE: &str = "SecSuite-Lockdown";

/// Active le verrou réseau : bloque tout le trafic sortant via une règle de pare-feu nommée.
pub fn lockdown_enable() -> Result<(), String> {
    let out = platform::quiet_command("netsh.exe")
        .args(["advfirewall", "firewall", "add", "rule"])
        .arg(format!("name={LOCKDOWN_RULE}"))
        .args(["dir=out", "action=block", "enable=yes", "profile=any"])
        .output()
        .map_err(|e| format!("pare-feu inaccessible : {e}"))?;
    if !out.status.success() {
        return Err(format!("activation du verrou impossible : {}", String::from_utf8_lossy(&out.stderr).trim()));
    }
    platform::log("VERROU réseau activé (tout le trafic sortant bloqué)");
    Ok(())
}

/// Désactive le verrou réseau : supprime la règle de blocage.
pub fn lockdown_disable() -> Result<(), String> {
    let _ = platform::quiet_command("netsh.exe")
        .args(["advfirewall", "firewall", "delete", "rule"])
        .arg(format!("name={LOCKDOWN_RULE}"))
        .output()
        .map_err(|e| format!("pare-feu inaccessible : {e}"))?;
    platform::log("VERROU réseau désactivé");
    Ok(())
}

/// Vrai si la règle de verrou existe actuellement.
pub fn lockdown_active() -> bool {
    match platform::quiet_command("netsh.exe")
        .args(["advfirewall", "firewall", "show", "rule"])
        .arg(format!("name={LOCKDOWN_RULE}"))
        .output()
    {
        Ok(o) => o.status.success() && String::from_utf8_lossy(&o.stdout).contains(LOCKDOWN_RULE),
        Err(_) => false,
    }
}

// ---------------------------------------------------------------------------
// Vérification de l'IP publique
// ---------------------------------------------------------------------------

/// Interroge l'IP publique. Via `curl.exe` (présent sur Windows 10+).
/// `via_socks` route la requête par le proxy SOCKS indiqué (pour vérifier Tor).
pub fn public_ip(via_socks: Option<&str>) -> Result<String, String> {
    let mut cmd = platform::quiet_command("curl.exe");
    cmd.args(["-s", "--max-time", "20"]);
    if let Some(sp) = via_socks {
        cmd.args(["--socks5-hostname", sp]);
    }
    cmd.arg("https://api.ipify.org");
    let out = cmd.output().map_err(|e| format!("curl indisponible : {e}"))?;
    let ip = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if !out.status.success() || ip.is_empty() {
        return Err("impossible d'obtenir l'IP publique (pas de connexion ou proxy injoignable)".into());
    }
    Ok(ip)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bootstrap_parsing() {
        assert_eq!(parse_bootstrap("Nov 27 10:00:00.000 [notice] Bootstrapped 45% (conn): Connecting"), Some(45));
        assert_eq!(parse_bootstrap("Bootstrapped 100% (done): Done"), Some(100));
        assert_eq!(parse_bootstrap("something else"), None);
    }

    #[test]
    fn parses_mixed_proxy_list() {
        let text = "\
            socks5://1.2.3.4:1080\n\
            http://5.6.7.8:3128\n\
            socks4://9.9.9.9:4145\n\
            # commentaire\n\
            \n\
            10.0.0.1:1080\n\
            garbage-line\n\
            socks5://bad:notaport\n";
        let v = parse_proxy_list(text);
        assert_eq!(v.len(), 4);
        assert_eq!(v[0].scheme, Scheme::Socks5);
        assert_eq!(v[0].url(), "socks5://1.2.3.4:1080");
        assert_eq!(v[1].scheme, Scheme::Http);
        assert_eq!(v[2].scheme, Scheme::Socks4);
        assert_eq!(v[3].scheme, Scheme::Socks5); // host:port nu → SOCKS5 par défaut
        assert_eq!(v[3].port, 1080);
    }

    #[test]
    fn tunnel_name_sanitizes() {
        assert_eq!(tunnel_name_from(std::path::Path::new(r"C:\x\ProtonVPN-FR.conf")).unwrap(), "ProtonVPN-FR");
        assert_eq!(tunnel_name_from(std::path::Path::new("my tunnel #1.conf")).unwrap(), "mytunnel1");
        assert!(tunnel_name_from(std::path::Path::new("....conf")).is_err());
    }

    #[test]
    fn describe_states() {
        assert_eq!(describe(&ProxyState::default()), "désactivé");
        let s = ProxyState { enabled: true, server: "socks=127.0.0.1:9150".into(), bypass: String::new() };
        assert_eq!(describe(&s), "socks=127.0.0.1:9150 actif");
    }
}
