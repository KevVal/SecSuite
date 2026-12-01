//! Service core-engine (squelette) : héberge le canal IPC et le scanner.
//!
//!   secsuite-core [--pipe <nom>] [--dev] [--data <dossier>]
//!
//! `--dev` : seul l'utilisateur courant peut se connecter (développement, tests). Sans `--dev` (production,
//! lancé en SYSTEM par le gestionnaire de services) : sessions interactives (S-1-5-4).
//! La ligne « READY <tube> » sur la sortie standard signale que le tube est ouvert.

#[cfg(windows)]
fn main() {
    use std::io::Write;
    use std::path::PathBuf;
    use std::sync::Arc;

    use ipc::actions::Dispatcher;
    use ipc::server::{ClientPolicy, PipeServer, ServerConfig};
    use scanner_yara::{ScanCache, Scanner, Whitelist};

    let mut args = std::env::args().skip(1);
    let (mut pipe, mut dev, mut data) = (ipc::DEFAULT_PIPE.to_owned(), false, platform::data_dir());
    while let Some(a) = args.next() {
        match a.as_str() {
            "--pipe" => pipe = args.next().expect("--pipe <nom>"),
            "--dev" => dev = true,
            "--data" => data = PathBuf::from(args.next().expect("--data <dossier>")),
            other => {
                eprintln!("argument inconnu : {other}");
                std::process::exit(2);
            }
        }
    }
    let policy = if dev {
        ClientPolicy::Sids(vec![ipc::win::current_user_sid().expect("SID de l'utilisateur courant")])
    } else {
        ClientPolicy::Interactive
    };
    let whitelist = Whitelist::load(data.join("whitelist.json")).unwrap_or_else(|e| {
        eprintln!("whitelist illisible ({e}) : whitelist vide");
        Whitelist::default()
    });
    let scanner = Scanner::new(whitelist).with_cache(ScanCache::load(data.join("scan-cache.json")));
    let server = match PipeServer::bind(ServerConfig::new(&pipe, policy)) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("tube {pipe} : {e}");
            std::process::exit(1);
        }
    };
    println!("READY {pipe}");
    let _ = std::io::stdout().flush();
    if let Err(e) = server.serve(Arc::new(Dispatcher::new(scanner))) {
        eprintln!("serveur arrêté : {e}");
        std::process::exit(1);
    }
}

#[cfg(not(windows))]
fn main() {
    eprintln!("secsuite-core : seule la version Windows (Named Pipe) existe pour l'instant.");
    std::process::exit(1);
}
