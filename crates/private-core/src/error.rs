use std::fmt;

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug)]
pub enum Error {
    Crypto(String),
    /// Passphrase does not match the vault verifier.
    WrongPassphrase,
    Manifest(String),
    Index(rusqlite::Error),
    Io(std::io::Error),
    Json(serde_json::Error),
    NotFound(String),
    InvalidInput(String),
    #[cfg(feature = "telegram")]
    Telegram(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Crypto(m) => write!(f, "crypto error: {m}"),
            Error::WrongPassphrase => write!(f, "Passphrase tidak cocok dengan header brankas di channel. Periksa lagi, atau reset brankas bila header lama dari percobaan pertama yang mengunci."),
            Error::Manifest(m) => write!(f, "manifest error: {m}"),
            Error::Index(e) => write!(f, "index error: {e}"),
            Error::Io(e) => write!(f, "io error: {e}"),
            Error::Json(e) => write!(f, "json error: {e}"),
            Error::NotFound(m) => write!(f, "not found: {m}"),
            Error::InvalidInput(m) => write!(f, "{m}"),
            #[cfg(feature = "telegram")]
            // Already a plain-language message for the UI.
            Error::Telegram(m) => write!(f, "{m}"),
        }
    }
}

impl std::error::Error for Error {}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Error::Io(e)
    }
}
impl From<serde_json::Error> for Error {
    fn from(e: serde_json::Error) -> Self {
        Error::Json(e)
    }
}
impl From<rusqlite::Error> for Error {
    fn from(e: rusqlite::Error) -> Self {
        Error::Index(e)
    }
}
