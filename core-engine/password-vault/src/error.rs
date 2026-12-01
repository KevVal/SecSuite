use thiserror::Error;

#[derive(Debug, Error)]
pub enum VaultError {
    #[error("mot de passe maître incorrect ou coffre-fort altéré")]
    WrongPassword,
    #[error("fichier de coffre-fort invalide : {0}")]
    Format(String),
    #[error("un coffre-fort existe déjà : {0}")]
    AlreadyExists(String),
    #[error("entrée invalide : {0}")]
    InvalidInput(String),
    #[error("générateur aléatoire indisponible : {0}")]
    Rng(String),
    #[error("erreur d'entrée/sortie : {0}")]
    Io(#[from] std::io::Error),
    #[error("erreur JSON : {0}")]
    Json(#[from] serde_json::Error),
}

pub type Result<T> = std::result::Result<T, VaultError>;
