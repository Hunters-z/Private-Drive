//! Telegram layer on top of grammers-client 0.7.
//!
//! A vault is one *private broadcast channel* (no public username) owned by
//! the user. All file parts and manifest revisions are documents in it with
//! opaque names/captions; real names exist only inside the encrypted
//! manifest.
//!
//! Login robustness (learned from a real phone: `read error, IO failed:
//! read 0 bytes` on the first OTP request):
//! - grammers' default reconnection policy is `NoReconnect`, so one dead
//!   socket (mobile NAT idle timeout, server closing the connection, stale
//!   auth key) was fatal. We pass `FixedReconnect` instead.
//! - `app_status` connects early; by the time the user taps "Kirim kode"
//!   that socket may be dead. `request_login_code` therefore retries with
//!   a *fresh* connection on network errors, with a per-attempt timeout.
//! - DC migration (`PHONE_MIGRATE_X`, RPC 303) is handled inside grammers'
//!   `request_login_code`; after a successful request we persist the
//!   session so the migrated DC/auth key survives restarts.
//! - A session file that never signed in and whose auth key the server no
//!   longer accepts makes the server close the connection (`read 0
//!   bytes`). Such a stale, unsigned session is discarded and recreated
//!   once. A signed-in session is never discarded automatically.
//! - Raw grammers/RPC errors are translated to plain Indonesian before
//!   they reach the UI.

use crate::error::{Error, Result};
use grammers_client::grammers_tl_types as tl;
use grammers_client::session::Session;
use grammers_client::types::{Chat, Downloadable, LoginToken, PasswordToken};
use grammers_client::{Client, Config, FixedReconnect, InitParams, InputMessage, SignInError};
use std::path::{Path, PathBuf};
use std::time::Duration;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(25);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(25);
const LOGIN_ATTEMPTS: usize = 3;

static RECONNECT: FixedReconnect = FixedReconnect {
    attempts: 5,
    delay: Duration::from_secs(2),
};

/// True when the raw error looks like a dropped/failed connection rather
/// than a definitive answer from Telegram (bad number, flood wait, ...).
/// Only network errors are worth retrying on a fresh connection.
pub fn is_network_error(raw: &str) -> bool {
    let m = raw.to_ascii_lowercase();
    [
        "read 0 bytes",
        "read error",
        "io failed",
        "transport",
        "connection",
        "timed out",
        "timeout",
        "broken pipe",
        "unexpected eof",
        "eof",
        "dns",
        "unreachable",
        "reset by peer",
        "refused",
        "network",
        "-404",
        "auth_key_unregistered",
        "auth key",
    ]
    .iter()
    .any(|needle| m.contains(needle))
}

/// Translate a raw grammers/RPC error into a message a person can act on.
pub fn friendly_telegram_error(raw: &str) -> String {
    let upper = raw.to_ascii_uppercase();
    let has = |needle: &str| upper.contains(needle);
    if has("PHONE_NUMBER_INVALID") {
        return "Nomor telepon tidak dikenali Telegram. Periksa lagi nomornya, sertakan kode negara.".into();
    }
    if has("PHONE_NUMBER_BANNED") {
        return "Nomor ini diblokir Telegram, jadi tidak bisa dipakai masuk.".into();
    }
    if has("PHONE_CODE_INVALID") || has("INVALID CODE") {
        return "Kode masuk salah. Periksa kode di aplikasi Telegram lalu coba lagi.".into();
    }
    if has("PHONE_CODE_EXPIRED") {
        return "Kode masuk sudah kedaluwarsa. Minta kode baru.".into();
    }
    if has("PASSWORD_HASH_INVALID") || has("INVALID PASSWORD") {
        return "Kata sandi dua langkah salah. Coba lagi.".into();
    }
    if has("API_ID_INVALID") || has("API_ID_PUBLISHED_FLOOD") {
        return "api_id/api_hash ditolak Telegram. Salin ulang dari my.telegram.org.".into();
    }
    if has("FLOOD_WAIT") || has("FLOOD") {
        // RpcError display: "rpc error 420: FLOOD_WAIT (value: 123)".
        let secs = raw
            .split("value:")
            .nth(1)
            .and_then(|rest| {
                rest.chars()
                    .skip_while(|c| !c.is_ascii_digit())
                    .take_while(|c| c.is_ascii_digit())
                    .collect::<String>()
                    .parse::<u64>()
                    .ok()
            });
        return match secs {
            Some(s) if s >= 120 => format!(
                "Telegram membatasi permintaan kode. Tunggu sekitar {} menit lalu coba lagi.",
                s.div_ceil(60)
            ),
            Some(s) => format!(
                "Telegram membatasi permintaan kode. Tunggu {s} detik lalu coba lagi."
            ),
            None => "Telegram membatasi permintaan kode. Tunggu sebentar lalu coba lagi.".into(),
        };
    }
    if is_network_error(raw) {
        return "Koneksi ke Telegram terputus. Periksa internet, lalu ketuk Coba lagi.".into();
    }
    format!("Telegram menolak permintaan: {raw}")
}

fn tg<E: std::fmt::Display>(e: E) -> Error {
    Error::Telegram(friendly_telegram_error(&e.to_string()))
}

fn timeout_error() -> Error {
    Error::Telegram(
        "Koneksi ke Telegram terlalu lama. Periksa internet, lalu ketuk Coba lagi.".into(),
    )
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignInOutcome {
    Done,
    /// Account has two-step verification; call `check_password`.
    PasswordRequired {
        hint: Option<String>,
    },
}

#[derive(Debug, Clone)]
pub struct ChannelInfo {
    pub id: i64,
    pub title: String,
}

pub struct TelegramDrive {
    client: Client,
    api_id: i32,
    api_hash: String,
    session_path: PathBuf,
    login_token: Option<LoginToken>,
    password_token: Option<PasswordToken>,
    channel: Option<Chat>,
}

impl TelegramDrive {
    /// Connect (does not log in). `api_id`/`api_hash` come from
    /// my.telegram.org and are embedded by the app; the session file holds
    /// the authorization key and must be stored in app-private storage.
    pub async fn connect(api_id: i32, api_hash: &str, session_path: &Path) -> Result<Self> {
        let client = Self::connect_client(api_id, api_hash, session_path).await?;
        let drive = Self {
            client,
            api_id,
            api_hash: api_hash.to_string(),
            session_path: session_path.to_path_buf(),
            login_token: None,
            password_token: None,
            channel: None,
        };
        // Persist the (possibly newly created / DC-migrated) auth key so a
        // restart does not start from a half-written session.
        let _ = drive.save_session();
        Ok(drive)
    }

    async fn connect_client(api_id: i32, api_hash: &str, session_path: &Path) -> Result<Client> {
        match Self::connect_once(api_id, api_hash, session_path).await {
            Ok(client) => Ok(client),
            Err(e) => {
                // Stale unsigned session: the server no longer accepts its
                // auth key and just closes the socket (`read 0 bytes`).
                // Discard it and create a fresh one, once. Never discard a
                // signed-in session automatically.
                let stale_unsigned = Session::load_file_or_create(session_path)
                    .map(|session| !session.signed_in())
                    .unwrap_or(false);
                if stale_unsigned && is_network_error(&e.to_string()) {
                    let _ = std::fs::remove_file(session_path);
                    return Self::connect_once(api_id, api_hash, session_path).await;
                }
                Err(e)
            }
        }
    }

    async fn connect_once(api_id: i32, api_hash: &str, session_path: &Path) -> Result<Client> {
        let session = Session::load_file_or_create(session_path)?;
        let params = InitParams {
            device_model: "Android".into(),
            system_version: "Android".into(),
            app_version: env!("CARGO_PKG_VERSION").into(),
            system_lang_code: "id".into(),
            lang_code: "id".into(),
            catch_up: false,
            server_addr: None,
            // Surface FLOOD_WAIT as a readable message instead of silently
            // sleeping inside the library while the UI looks frozen.
            flood_sleep_threshold: 0,
            update_queue_limit: Some(100),
            reconnection_policy: &RECONNECT,
        };
        match tokio::time::timeout(
            CONNECT_TIMEOUT,
            Client::connect(Config {
                session,
                api_id,
                api_hash: api_hash.to_string(),
                params,
            }),
        )
        .await
        {
            Ok(Ok(client)) => Ok(client),
            Ok(Err(e)) => Err(tg(e)),
            Err(_) => Err(timeout_error()),
        }
    }

    /// Replace the current client with a fresh connection (the old socket
    /// may be dead after mobile idle). Login/password tokens stay valid:
    /// they are phone_code_hash / SRP state, not tied to the socket.
    async fn reconnect(&mut self) -> Result<()> {
        self.client =
            Self::connect_client(self.api_id, &self.api_hash, &self.session_path).await?;
        let _ = self.save_session();
        Ok(())
    }

    pub async fn is_authorized(&self) -> Result<bool> {
        match tokio::time::timeout(REQUEST_TIMEOUT, self.client.is_authorized()).await {
            Ok(Ok(authorized)) => Ok(authorized),
            Ok(Err(e)) => Err(tg(e)),
            Err(_) => Err(timeout_error()),
        }
    }

    /// Step 1 of login: request the OTP for a phone number in
    /// international format (e.g. `+62812...`).
    ///
    /// Retries on network errors with a fresh connection (the socket from
    /// an earlier `app_status` connect is often dead by tap time).
    /// Definitive Telegram answers (invalid number, flood wait) return
    /// immediately. DC migration is handled inside grammers.
    pub async fn request_login_code(&mut self, phone: &str) -> Result<()> {
        let mut last_error = None;
        for attempt in 0..LOGIN_ATTEMPTS {
            if attempt > 0 {
                tokio::time::sleep(Duration::from_millis(1200 * attempt as u64)).await;
                if let Err(e) = self.reconnect().await {
                    last_error = Some(e);
                    continue;
                }
            }
            match tokio::time::timeout(
                REQUEST_TIMEOUT,
                self.client.request_login_code(phone),
            )
            .await
            {
                Ok(Ok(token)) => {
                    self.login_token = Some(token);
                    // Persist migrated DC + auth key right away.
                    let _ = self.save_session();
                    return Ok(());
                }
                Ok(Err(e)) => {
                    let raw = e.to_string();
                    let error = Error::Telegram(friendly_telegram_error(&raw));
                    if !is_network_error(&raw) {
                        return Err(error);
                    }
                    last_error = Some(error);
                }
                Err(_) => {
                    last_error = Some(timeout_error());
                }
            }
        }
        Err(last_error.unwrap_or_else(timeout_error))
    }

    /// Step 2: submit the OTP. May return `PasswordRequired` for 2FA.
    pub async fn sign_in(&mut self, code: &str) -> Result<SignInOutcome> {
        if self.login_token.is_none() {
            return Err(Error::Telegram(
                "Kode masuk belum diminta. Minta kode dulu.".into(),
            ));
        }
        for attempt in 0..2 {
            if attempt > 0 {
                self.reconnect().await?;
            }
            let token = self.login_token.as_ref().expect("checked above");
            match tokio::time::timeout(REQUEST_TIMEOUT, self.client.sign_in(token, code)).await {
                Ok(Ok(_user)) => {
                    self.login_token = None;
                    self.save_session()?;
                    return Ok(SignInOutcome::Done);
                }
                Ok(Err(SignInError::PasswordRequired(password_token))) => {
                    let hint = password_token.hint().map(|s| s.to_string());
                    self.password_token = Some(password_token);
                    return Ok(SignInOutcome::PasswordRequired { hint });
                }
                Ok(Err(e)) => {
                    let raw = e.to_string();
                    if attempt == 0 && is_network_error(&raw) {
                        continue;
                    }
                    return Err(Error::Telegram(friendly_telegram_error(&raw)));
                }
                Err(_) if attempt == 0 => continue,
                Err(_) => return Err(timeout_error()),
            }
        }
        Err(timeout_error())
    }

    /// Step 3 (only if 2FA): submit the two-step verification password.
    pub async fn check_password(&mut self, password: &str) -> Result<()> {
        let token = self
            .password_token
            .clone()
            .ok_or_else(|| Error::Telegram("Tidak ada langkah 2FA yang menunggu.".into()))?;
        match tokio::time::timeout(
            REQUEST_TIMEOUT,
            self.client.check_password(token, password),
        )
        .await
        {
            Ok(Ok(_)) => {
                self.password_token = None;
                self.login_token = None;
                self.save_session()
            }
            Ok(Err(e)) => Err(tg(e)),
            Err(_) => Err(timeout_error()),
        }
    }

    pub fn save_session(&self) -> Result<()> {
        self.client.session().save_to_file(&self.session_path)?;
        Ok(())
    }

    pub async fn sign_out(&mut self) -> Result<()> {
        self.client.sign_out_disconnect().await.map_err(tg)?;
        let _ = std::fs::remove_file(&self.session_path);
        self.channel = None;
        Ok(())
    }

    /// Find the vault channel by exact title among the user's dialogs
    /// (private channels only: broadcast channel without a public username).
    pub async fn find_private_channel(&mut self, title: &str) -> Result<Option<ChannelInfo>> {
        let mut dialogs = self.client.iter_dialogs();
        while let Some(dialog) = dialogs.next().await.map_err(tg)? {
            if let Chat::Channel(channel) = dialog.chat() {
                if channel.title() == title && channel.username().is_none() {
                    let info = ChannelInfo {
                        id: channel.id(),
                        title: channel.title().to_string(),
                    };
                    self.channel = Some(dialog.chat().clone());
                    return Ok(Some(info));
                }
            }
        }
        Ok(None)
    }

    /// Create a new private broadcast channel (no username => not publicly
    /// discoverable/joinable) and select it as the vault channel.
    pub async fn create_private_channel(
        &mut self,
        title: &str,
        about: &str,
    ) -> Result<ChannelInfo> {
        let updates = self
            .client
            .invoke(&tl::functions::channels::CreateChannel {
                broadcast: true,
                megagroup: false,
                for_import: false,
                forum: false,
                title: title.to_string(),
                about: about.to_string(),
                geo_point: None,
                address: None,
                ttl_period: None,
            })
            .await
            .map_err(tg)?;
        let chats = match updates {
            tl::enums::Updates::Updates(u) => u.chats,
            tl::enums::Updates::Combined(u) => u.chats,
            _ => Vec::new(),
        };
        for raw in chats {
            let chat = Chat::from_raw(raw);
            if let Chat::Channel(channel) = &chat {
                let info = ChannelInfo {
                    id: channel.id(),
                    title: channel.title().to_string(),
                };
                self.channel = Some(chat);
                return Ok(info);
            }
        }
        // Fallback: the channel may only show up via dialogs.
        self.find_private_channel(title).await?.ok_or_else(|| {
            Error::Telegram("Channel vault dibuat tapi belum ditemukan. Coba lagi.".into())
        })
    }

    pub async fn find_or_create_private_channel(&mut self, title: &str) -> Result<ChannelInfo> {
        if let Some(info) = self.find_private_channel(title).await? {
            return Ok(info);
        }
        self.create_private_channel(title, "Private encrypted drive vault. Do not delete.")
            .await
    }

    fn channel(&self) -> Result<&Chat> {
        self.channel
            .as_ref()
            .ok_or_else(|| Error::Telegram("Channel vault belum dipilih.".into()))
    }

    /// Upload a local file as a document to the vault channel.
    /// The document name is the local file's name, so callers name temp files
    /// with `chunk::part_document_name` / `manifest_document_name`.
    /// Returns the Telegram message id.
    pub async fn upload_document(&self, path: &Path, caption: &str) -> Result<i32> {
        let uploaded = self.client.upload_file(path).await?;
        let message = self
            .client
            .send_message(
                self.channel()?,
                InputMessage::text(caption).document(uploaded),
            )
            .await
            .map_err(tg)?;
        Ok(message.id())
    }

    /// Download the document attached to `message_id` into `dest`.
    pub async fn download_document(&self, message_id: i32, dest: &Path) -> Result<()> {
        let messages = self
            .client
            .get_messages_by_id(self.channel()?, &[message_id])
            .await
            .map_err(tg)?;
        let message = messages
            .into_iter()
            .next()
            .flatten()
            .ok_or_else(|| Error::NotFound(format!("telegram message {message_id}")))?;
        let media = message
            .media()
            .ok_or_else(|| Error::Telegram(format!("message {message_id} has no media")))?;
        self.client
            .download_media(&Downloadable::Media(media), dest)
            .await?;
        Ok(())
    }

    /// Delete messages (file parts / old manifests) from the vault channel.
    /// Returns how many were actually deleted.
    pub async fn delete_messages(&self, message_ids: &[i32]) -> Result<usize> {
        if message_ids.is_empty() {
            return Ok(0);
        }
        // Telegram caps bulk deletes; chunk defensively.
        let mut deleted = 0;
        for batch in message_ids.chunks(100) {
            deleted += self
                .client
                .delete_messages(self.channel()?, batch)
                .await
                .map_err(tg)?;
        }
        Ok(deleted)
    }

    /// Scan recent channel messages (newest first) returning
    /// `(message_id, caption)` for messages that carry a document.
    /// Used to discover the newest manifest revision on a fresh device.
    pub async fn list_documents(&self, limit: usize) -> Result<Vec<(i32, String)>> {
        let mut out = Vec::new();
        let mut messages = self.client.iter_messages(self.channel()?);
        while out.len() < limit {
            match messages.next().await.map_err(tg)? {
                Some(message) => {
                    if message.media().is_some() {
                        out.push((message.id(), message.text().to_string()));
                    }
                }
                None => break,
            }
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::{friendly_telegram_error, is_network_error};

    #[test]
    fn read_zero_bytes_is_network_and_friendly() {
        // Exact error from the real phone, 2026-12-14.
        let raw = "request error: read error, IO failed: read 0 bytes";
        assert!(is_network_error(raw));
        let msg = friendly_telegram_error(raw);
        assert!(msg.contains("Koneksi ke Telegram terputus"), "{msg}");
        assert!(msg.contains("Coba lagi"), "{msg}");
        assert!(!msg.contains("read 0 bytes"), "{msg}");
    }

    #[test]
    fn definitive_rpc_errors_are_not_network() {
        for raw in [
            "rpc error 400: PHONE_NUMBER_INVALID caused by auth.sendCode",
            "rpc error 420: FLOOD_WAIT (value: 3600)",
            "rpc error 400: API_ID_INVALID",
        ] {
            assert!(!is_network_error(raw), "{raw}");
        }
    }

    #[test]
    fn rpc_errors_become_plain_indonesian() {
        assert!(friendly_telegram_error("rpc error 400: PHONE_NUMBER_INVALID")
            .contains("Nomor telepon tidak dikenali"));
        assert!(friendly_telegram_error("rpc error 400: PHONE_CODE_INVALID")
            .contains("Kode masuk salah"));
        assert!(friendly_telegram_error("rpc error 400: PHONE_CODE_EXPIRED")
            .contains("kedaluwarsa"));
        assert!(friendly_telegram_error("rpc error 400: API_ID_INVALID")
            .contains("my.telegram.org"));
    }

    #[test]
    fn flood_wait_shows_wait_time() {
        let msg = friendly_telegram_error("rpc error 420: FLOOD_WAIT (value: 3600)");
        assert!(msg.contains("60 menit"), "{msg}");
        let msg = friendly_telegram_error("rpc error 420: FLOOD_WAIT (value: 45)");
        assert!(msg.contains("45 detik"), "{msg}");
    }
}
