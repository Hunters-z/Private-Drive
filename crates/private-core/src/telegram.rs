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
use grammers_client::types::{Chat, Downloadable, LoginToken, Media, PasswordToken};
use grammers_client::{Client, Config, FixedReconnect, InitParams, InputMessage, SignInError};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, ReadBuf};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(25);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(25);
const LOGIN_ATTEMPTS: usize = 3;
const DOWNLOAD_ATTEMPTS: usize = 2;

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
        "connection abort",
        "connection aborted",
        "os error 103",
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

/// Durasi FLOOD_WAIT dari berbagai bentuk error Telegram:
/// `FLOOD_WAIT (value: 123)`, `FLOOD_WAIT_123`, dan format internal
/// aplikasi `FLOOD_WAIT:123: ...` yang dipakai frontend untuk
/// hitung mundur. `None` bila bukan flood wait / durasi tidak ada.
pub fn parse_flood_wait_seconds(raw: &str) -> Option<u64> {
    let upper = raw.to_ascii_uppercase();
    let pos = upper.find("FLOOD_WAIT")?;
    let rest = &upper[pos + "FLOOD_WAIT".len()..];
    // Format internal / nama RPC berdurasi: FLOOD_WAIT:123 / _123.
    let trimmed = rest.trim_start_matches(['_', ':', ' ']);
    if trimmed.chars().next().is_some_and(|c| c.is_ascii_digit()) {
        return trimmed
            .chars()
            .take_while(|c| c.is_ascii_digit())
            .collect::<String>()
            .parse()
            .ok();
    }
    // Bentuk grammers: FLOOD_WAIT (value: 123).
    let value = rest.split("VALUE:").nth(1)?;
    value
        .chars()
        .skip_while(|c| !c.is_ascii_digit())
        .take_while(|c| c.is_ascii_digit())
        .collect::<String>()
        .parse()
        .ok()
}

/// Error flood wait yang wajib dihormati: awalan mesin
/// `FLOOD_WAIT:<detik>:` dibaca frontend untuk hitung mundur dan
/// menonaktifkan Coba lagi, sisanya pesan Indonesia untuk manusia.
/// Selama durasi ini aplikasi tidak boleh mengirim request lagi.
pub fn flood_wait_error(seconds: u64) -> Error {
    let seconds = seconds.max(1);
    let human = if seconds >= 120 {
        format!(
            "Telegram membatasi permintaan. Tunggu sekitar {} menit lalu coba lagi.",
            seconds.div_ceil(60)
        )
    } else {
        format!("Telegram membatasi permintaan. Tunggu {seconds} detik lalu coba lagi.")
    };
    Error::Telegram(format!("FLOOD_WAIT:{seconds}: {human}"))
}

fn is_flood_wait(raw: &str) -> bool {
    raw.to_ascii_uppercase().contains("FLOOD_WAIT") || raw.to_ascii_uppercase().contains("FLOOD")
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
    if has("FIRSTNAME_INVALID") {
        return "Nama depan ditolak Telegram. Isi nama depan yang wajar, maksimal 64 karakter."
            .into();
    }
    if has("LASTNAME_INVALID") {
        return "Nama belakang ditolak Telegram. Maksimal 64 karakter.".into();
    }
    if has("ABOUT_TOO_LONG") {
        return "Bio terlalu panjang untuk akun ini. Pendekkan bio lalu coba lagi.".into();
    }
    if has("PHOTO_INVALID") || has("IMAGE_PROCESS_FAILED") || has("PHOTO_SAVE_FILE_INVALID") {
        return "Foto profil ditolak Telegram. Coba gambar JPG/PNG lain.".into();
    }
    if has("AUTH_KEY_UNREGISTERED") || has("SESSION_REVOKED") || has("USER_DEACTIVATED") {
        return "Sesi Telegram sudah tidak berlaku. Masuk lagi dengan nomor telepon.".into();
    }
    if has("FLOOD_WAIT") || has("FLOOD") {
        return match parse_flood_wait_seconds(raw) {
            Some(secs) => flood_wait_error(secs).to_string(),
            None => "Telegram membatasi permintaan. Tunggu sebentar lalu coba lagi.".into(),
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

/// Channel bagikan B1: channel broadcast privat TERPISAH khusus satu
/// berkas asli. `packed_hex` adalah PackedChat ter-serialisasi
/// (id + access_hash) agar channel yang sama bisa dicabut/dihapus
/// sesudah aplikasi dimulai ulang; disimpan hanya di folder data
/// privat aplikasi, tidak pernah dikirim ke frontend/penerima.
#[derive(Debug, Clone)]
pub struct ShareChannel {
    pub id: i64,
    pub title: String,
    pub packed_hex: String,
}

/// Judul channel bagikan tidak boleh pernah sama dengan judul
/// channel brankas ("Private"): penemuan brankas memilih channel
/// privat berjudul persis itu, jadi channel bagikan berjudul sama
/// bisa terpilih sebagai brankas dan invite-nya membocorkan isi.
/// Sufiks unik juga membuat fallback penemuan sesudah pembuatan
/// tidak salah memilih channel lama.
fn share_channel_title(file_name: &str, suffix: &str) -> String {
    let clean: String = file_name
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let clean = clean.trim();
    let base = if clean.is_empty() { "berkas" } else { clean };
    // Batas judul channel Telegram 128 karakter.
    let budget = 128usize.saturating_sub("Bagikan:  · ".chars().count() + suffix.chars().count());
    let short: String = base.chars().take(budget.max(1)).collect();
    format!("Bagikan: {short} · {suffix}")
}

/// Invite yang sah untuk bagikan: tautan t.me, belum dicabut,
/// kedaluwarsa dan batas pakai persis yang diminta. Bila Telegram
/// mengembalikan invite permanen/tanpa batas, bagikan DITOLAK —
/// akses tanpa batas bukan yang dijanjikan ke pengguna.
fn validate_share_invite(
    link: &str,
    revoked: bool,
    permanent: bool,
    expire_date: Option<i32>,
    usage_limit: Option<i32>,
    wanted_expire: i32,
) -> Result<String> {
    let ok = !revoked
        && !permanent
        && expire_date == Some(wanted_expire)
        && usage_limit == Some(1)
        && (link.starts_with("https://t.me/+") || link.starts_with("https://t.me/joinchat/"));
    if ok {
        Ok(link.to_string())
    } else {
        Err(Error::Telegram(
            "Telegram tidak memberi tautan undangan berkedaluwarsa batas 1 orang, jadi bagikan dibatalkan.".into(),
        ))
    }
}

/// Penjaga cabut/hapus: hanya channel bagikan yang tercatat yang
/// boleh disentuh, dan tidak pernah channel brankas yang sedang
/// terbuka. PackedChat yang id-nya tidak cocok dengan catatan
/// juga ditolak (catatan rusak/diutak-atik tidak boleh menghapus
/// channel lain).
/// Timer hapus-otomatis pesan Telegram (ttl_period channel):
/// server Telegram menghapus pesan berkas sendiri sesudah periode
/// ini, walau aplikasi pemilik tertutup. Telegram hanya menerima
/// kelipatan hari untuk auto-delete channel (minimum 1 hari),
/// jadi durasi 1 jam dibulatkan ke 1 hari sebagai pengaman
/// terakhir; tautan tetap kedaluwarsa 1 jam dan channel tetap
/// dibersihkan aplikasi. Channel kosongnya sendiri tidak bisa
/// dihapus Telegram otomatis — itu butuh pemilik/server.
pub fn share_message_ttl_period(duration_seconds: i64) -> i32 {
    let days = ((duration_seconds.max(1) + 86_399) / 86_400).max(1);
    (days * 86_400) as i32
}

fn ensure_share_channel_target(
    recorded_channel_id: i64,
    packed_channel_id: i64,
    vault_channel_id: Option<i64>,
) -> Result<()> {
    if recorded_channel_id == packed_channel_id && Some(recorded_channel_id) != vault_channel_id {
        Ok(())
    } else {
        Err(Error::Telegram(
            "Catatan bagikan tidak cocok atau menunjuk channel brankas, jadi tidak ada yang dihapus.".into(),
        ))
    }
}

/// Profil akun Telegram sendiri (untuk kustomisasi akun di UI).
/// String kosong dari Telegram dinormalkan menjadi `None` untuk
/// field opsional agar frontend tidak menampilkan nilai hantu.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileInfo {
    pub first_name: String,
    pub last_name: Option<String>,
    pub username: Option<String>,
    pub bio: Option<String>,
    pub phone: Option<String>,
}

/// Channel kandidat vault: judul persis sama dan TANPA username
/// publik apa pun (username utama maupun collectible usernames).
/// Channel publik berjudul sama bukan vault privat dan tidak boleh
/// dipilih/dibuatkan vault di dalamnya.
fn is_vault_channel_candidate(
    title: &str,
    username: Option<&str>,
    has_collectible_usernames: bool,
    wanted_title: &str,
) -> bool {
    title == wanted_title && username.is_none() && !has_collectible_usernames
}

/// Buang duplikat berdasarkan id channel, urutan pertama menang
/// (dialog utama sebelum arsip). Channel yang sama bisa muncul di
/// kedua folder; tanpa dedupe ia diperiksa dua kali dan bisa
/// terpilih ganda saat penggabungan manifest.
fn dedupe_by_channel_id<T>(items: Vec<(i64, T)>) -> Vec<(i64, T)> {
    let mut seen = std::collections::HashSet::new();
    items
        .into_iter()
        .filter(|(id, _)| seen.insert(*id))
        .collect()
}

/// Id channel yang baru muncul sesudah pembuatan, dari daftar
/// sebelum vs sesudah. Dipakai fallback pembuatan channel agar
/// tidak salah memilih channel lama berjudul sama.
fn pick_new_channel_id(existing_ids: &[i64], found_ids: &[i64]) -> Option<i64> {
    found_ids
        .iter()
        .copied()
        .find(|id| !existing_ids.contains(id))
}

fn non_empty(value: Option<String>) -> Option<String> {
    value
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

/// Nomor dari Telegram biasanya digit tanpa `+`; tampilkan format
/// internasional yang dikenali user.
fn normalize_phone(phone: Option<String>) -> Option<String> {
    let phone = non_empty(phone)?;
    if phone.starts_with('+') {
        Some(phone)
    } else if phone.chars().all(|c| c.is_ascii_digit()) {
        Some(format!("+{phone}"))
    } else {
        Some(phone)
    }
}

/// Satu user mentah dari `users.getFullUser`, sudah diratakan agar
/// pemilihan user sendiri bisa dites tanpa membangun tipe TL penuh.
struct RawProfileUser {
    id: i64,
    is_self: bool,
    first_name: Option<String>,
    last_name: Option<String>,
    username: Option<String>,
    phone: Option<String>,
}

/// Pilih user sendiri dari balasan getFullUser: flag `is_self`
/// dulu, lalu id yang sama dengan `full_user.id`. Tidak ketemu =
/// error, bukan profil kosong yang terlihat seperti akun baru.
fn profile_from_parts(
    full_user_id: i64,
    about: Option<String>,
    users: Vec<RawProfileUser>,
) -> Result<ProfileInfo> {
    let mut users = users;
    let position = users
        .iter()
        .position(|u| u.is_self)
        .or_else(|| users.iter().position(|u| u.id == full_user_id));
    let user = position.map(|index| users.swap_remove(index));
    match user {
        Some(user) => Ok(ProfileInfo {
            first_name: non_empty(user.first_name).unwrap_or_default(),
            last_name: non_empty(user.last_name),
            username: non_empty(user.username).map(|u| u.trim_start_matches('@').to_string()),
            bio: non_empty(about),
            phone: normalize_phone(user.phone),
        }),
        None => Err(Error::Telegram(
            "Profil akun tidak ditemukan dari Telegram. Coba lagi.".into(),
        )),
    }
}

/// Validasi + rapikan isian profil sebelum dikirim ke Telegram.
/// Nama depan wajib ada; field kosong untuk nama belakang/bio
/// berarti menghapusnya (dikirim sebagai string kosong, bukan
/// `None` yang berarti "tidak berubah" di TL).
fn validate_profile_update(
    first_name: &str,
    last_name: &str,
    bio: &str,
) -> Result<(String, String, String)> {
    let first_name = first_name.trim().to_string();
    let last_name = last_name.trim().to_string();
    let bio = bio.trim().to_string();
    if first_name.is_empty() {
        return Err(Error::InvalidInput("Nama depan wajib diisi.".into()));
    }
    if first_name.chars().count() > 64 {
        return Err(Error::InvalidInput(
            "Nama depan maksimal 64 karakter.".into(),
        ));
    }
    if last_name.chars().count() > 64 {
        return Err(Error::InvalidInput(
            "Nama belakang maksimal 64 karakter.".into(),
        ));
    }
    // Batas bio non-Premium 70, Premium 140; batas lokal memakai
    // yang longgar, penolakan server diterjemahkan friendly.
    if bio.chars().count() > 140 {
        return Err(Error::InvalidInput("Bio maksimal 140 karakter.".into()));
    }
    Ok((first_name, last_name, bio))
}

/// Ukuran hasil unduhan wajib persis ukuran dokumen di server.
/// 0 byte dari dokumen 274 byte pernah terlihat di HP asli:
/// grammers mengembalikan Ok tapi berkas kosong (koneksi/worker
/// unduhan mati di tengah), jadi Ok saja tidak cukup.
fn verify_download_size(actual: u64, expected: i64) -> Result<()> {
    if expected > 0 && actual != expected as u64 {
        return Err(Error::Telegram(format!(
            "unduhan dokumen tidak lengkap ({actual} dari {expected} byte); periksa internet lalu coba lagi"
        )));
    }
    Ok(())
}

/// Error unduhan yang layak dicoba ulang dengan koneksi segar +
/// pesan diambil ulang (file reference baru): jaringan putus,
/// timeout, hasil tidak lengkap/0 byte, file reference kedaluwarsa.
/// Penolakan pasti (flood wait, pesan tidak ada) tidak di-retry.
fn download_error_is_retryable(error: &Error) -> bool {
    match error {
        Error::Telegram(message) => {
            let m = message.to_ascii_lowercase();
            m.contains("tidak lengkap")
                || m.contains("terputus")
                || m.contains("terlalu lama")
                || is_network_error(message)
                || m.contains("file_reference")
                || m.contains("file reference")
                || m.contains("file_id_invalid")
                || m.contains("file id invalid")
                || m.contains("dc_id_invalid")
                || m.contains("dc id invalid")
        }
        Error::Io(_) => true,
        _ => false,
    }
}

/// Kegagalan satu strategi yang wajib lanjut ke strategi berikutnya
/// (DC utama lalu chunk kecil), bukan menggagalkan seluruh unduhan.
/// `DC_ID_INVALID` termasuk: di HP asli strategi `dc-dokumen` ke
/// DC 5 ditolak begitu (mis. DC dokumen sama dengan DC utama akun,
/// sehingga ekspor otorisasi ke DC itu tidak sah), padahal strategi
/// DC utama berikutnya bisa berhasil.
fn download_strategy_should_fallback(error: &Error) -> bool {
    if download_error_is_retryable(error) {
        return true;
    }
    match error {
        Error::Telegram(message) => {
            let m = message.to_ascii_lowercase();
            m.contains("fileref") || m.contains("cdn") || m.contains("dc_id_invalid")
        }
        _ => false,
    }
}

/// Batas waktu satu percobaan unduhan menurut ukuran dokumen:
/// dokumen kecil (header 274 byte) tidak boleh menggantung lama,
/// part berkas besar diberi waktu sebanding ukurannya.
fn download_timeout(expected: i64) -> Duration {
    let mib = (expected.max(0) as u64).div_ceil(1024 * 1024);
    Duration::from_secs((45 + mib * 4).min(600))
}

/// Target unduhan manual `upload.getFile` untuk satu dokumen:
/// lokasi berkas (id + access hash + file reference), ukuran dari
/// server, dan DC tempat dokumen disimpan.
struct DocumentTarget {
    location: tl::enums::InputFileLocation,
    expected: i64,
    dc_id: i32,
}

fn document_target(media: &Media) -> Option<DocumentTarget> {
    let Media::Document(document) = media else {
        return None;
    };
    match document.raw.document.as_ref()? {
        tl::enums::Document::Document(doc) => Some(DocumentTarget {
            location: tl::types::InputDocumentFileLocation {
                id: doc.id,
                access_hash: doc.access_hash,
                file_reference: doc.file_reference.clone(),
                thumb_size: String::new(),
            }
            .into(),
            expected: doc.size,
            dc_id: doc.dc_id,
        }),
        tl::enums::Document::Empty(_) => None,
    }
}

/// Satu strategi unduhan manual. Di HP asli dokumen kecil (header
/// 274 byte) berulang kali kembali 0 byte lewat jalur bawaan
/// grammers walau sudah retry koneksi segar, jadi jalurnya diganti
/// manual dan dicoba beberapa cara berurutan sampai satu berhasil:
/// langsung ke DC dokumen, DC utama (mengikuti FILE_MIGRATE), lalu
/// chunk kecil 4 KB di kedua DC. Diagnostik error hanya memuat
/// strategi/DC/offset/ukuran — tidak pernah file reference.
#[derive(Clone, Copy)]
struct DownloadStrategy {
    label: &'static str,
    use_document_dc: bool,
    precise: bool,
    limit: i32,
}

fn download_strategies() -> [DownloadStrategy; 4] {
    [
        DownloadStrategy {
            label: "dc-dokumen",
            use_document_dc: true,
            precise: true,
            limit: 512 * 1024,
        },
        DownloadStrategy {
            label: "dc-utama",
            use_document_dc: false,
            precise: true,
            limit: 512 * 1024,
        },
        DownloadStrategy {
            label: "dc-dokumen-4k",
            use_document_dc: true,
            precise: false,
            limit: 4 * 1024,
        },
        DownloadStrategy {
            label: "dc-utama-4k",
            use_document_dc: false,
            precise: false,
            limit: 4 * 1024,
        },
    ]
}

fn empty_chunk_error(
    strategy: &DownloadStrategy,
    dc: Option<i32>,
    offset: i64,
    expected: i64,
) -> Error {
    Error::Telegram(format!(
        "unduhan dokumen tidak lengkap (0 byte pada offset {offset} dari {expected} byte, \
         strategi {}, dc {}); periksa internet lalu coba lagi",
        strategy.label,
        dc.map(|d| d.to_string()).unwrap_or_else(|| "utama".into())
    ))
}

pub struct TelegramDrive {
    client: Client,
    api_id: i32,
    api_hash: String,
    session_path: PathBuf,
    login_token: Option<LoginToken>,
    password_token: Option<PasswordToken>,
    channel: Option<Chat>,
    /// Semua channel privat berjudul sama dari penemuan terakhir;
    /// bisa lebih dari satu bila percobaan lama membuat channel baru.
    channel_candidates: Vec<Chat>,
    /// Cooldown FLOOD_WAIT bersama semua fork koneksi akun ini:
    /// selama belum lewat, unduhan tidak mengirim request apa pun
    /// ke Telegram (thumbnail/pratinjau berikutnya langsung ditolak
    /// lokal dengan sisa waktu), agar batasnya tidak diperpanjang.
    flood_until: Arc<std::sync::Mutex<Option<Instant>>>,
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
            channel_candidates: Vec::new(),
            flood_until: Arc::new(std::sync::Mutex::new(None)),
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
        self.client = Self::connect_client(self.api_id, &self.api_hash, &self.session_path).await?;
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
            match tokio::time::timeout(REQUEST_TIMEOUT, self.client.request_login_code(phone)).await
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
    ///
    /// A dropped socket here (`connection abort (os error 103)`, read 0
    /// bytes, timeout) must not burn the code: the login token
    /// (phone_code_hash) survives reconnects, so we retry the *same* code
    /// on a fresh connection instead of asking Telegram for a new one.
    /// If the first attempt actually reached Telegram and only the reply
    /// was lost, the fresh connection reports the session as authorized
    /// and we finish without resubmitting. Definitive answers (wrong or
    /// expired code) return immediately, in Indonesian.
    pub async fn sign_in(&mut self, code: &str) -> Result<SignInOutcome> {
        if self.login_token.is_none() {
            return Err(Error::Telegram(
                "Kode masuk belum diminta. Minta kode dulu.".into(),
            ));
        }
        let mut last_error = None;
        for attempt in 0..LOGIN_ATTEMPTS {
            if attempt > 0 {
                tokio::time::sleep(Duration::from_millis(1200 * attempt as u64)).await;
                if let Err(e) = self.reconnect().await {
                    last_error = Some(e);
                    continue;
                }
                // The aborted attempt may have signed us in server-side;
                // never resubmit (or re-request) the code in that case.
                if matches!(self.is_authorized().await, Ok(true)) {
                    self.login_token = None;
                    let _ = self.save_session();
                    return Ok(SignInOutcome::Done);
                }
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
                    if !is_network_error(&raw) {
                        return Err(Error::Telegram(friendly_telegram_error(&raw)));
                    }
                    last_error = Some(Error::Telegram(friendly_telegram_error(&raw)));
                }
                Err(_) => {
                    last_error = Some(timeout_error());
                }
            }
        }
        Err(last_error.unwrap_or_else(timeout_error))
    }

    /// Step 3 (only if 2FA): submit the two-step verification password.
    /// Same dropped-socket handling as `sign_in`: retry on a fresh
    /// connection, and finish quietly if the aborted attempt already
    /// authorized the session.
    pub async fn check_password(&mut self, password: &str) -> Result<()> {
        if self.password_token.is_none() {
            return Err(Error::Telegram(
                "Tidak ada langkah 2FA yang menunggu.".into(),
            ));
        }
        let mut last_error = None;
        for attempt in 0..LOGIN_ATTEMPTS {
            if attempt > 0 {
                tokio::time::sleep(Duration::from_millis(1200 * attempt as u64)).await;
                if let Err(e) = self.reconnect().await {
                    last_error = Some(e);
                    continue;
                }
                if matches!(self.is_authorized().await, Ok(true)) {
                    self.password_token = None;
                    self.login_token = None;
                    let _ = self.save_session();
                    return Ok(());
                }
            }
            let token = self.password_token.clone().expect("checked above");
            match tokio::time::timeout(REQUEST_TIMEOUT, self.client.check_password(token, password))
                .await
            {
                Ok(Ok(_)) => {
                    self.password_token = None;
                    self.login_token = None;
                    return self.save_session();
                }
                Ok(Err(e)) => {
                    let raw = e.to_string();
                    if !is_network_error(&raw) {
                        return Err(Error::Telegram(friendly_telegram_error(&raw)));
                    }
                    last_error = Some(Error::Telegram(friendly_telegram_error(&raw)));
                }
                Err(_) => {
                    last_error = Some(timeout_error());
                }
            }
        }
        Err(last_error.unwrap_or_else(timeout_error))
    }

    /// Salinan koneksi untuk mencoba channel kandidat lain tanpa
    /// menghabiskan koneksi utama. Token login tidak ikut (fork hanya
    /// dipakai sesudah login, saat membuka brankas).
    pub fn fork(&self) -> Self {
        Self {
            client: self.client.clone(),
            api_id: self.api_id,
            api_hash: self.api_hash.clone(),
            session_path: self.session_path.clone(),
            login_token: None,
            password_token: self.password_token.clone(),
            channel: self.channel.clone(),
            channel_candidates: self.channel_candidates.clone(),
            flood_until: Arc::clone(&self.flood_until),
        }
    }

    /// Sisa cooldown flood wait (detik, dibulatkan ke atas).
    fn flood_remaining_seconds(&self) -> Option<u64> {
        let guard = self.flood_until.lock().ok()?;
        let until = (*guard)?;
        let remaining = until.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            None
        } else {
            Some(remaining.as_secs().saturating_add(1))
        }
    }

    /// Catat flood wait dari error apa pun; mengembalikan error
    /// flood terstruktur bila memang flood, selain itu error asal.
    fn note_flood_wait(&self, error: Error) -> Error {
        let text = error.to_string();
        if let Some(secs) = parse_flood_wait_seconds(&text) {
            if let Ok(mut guard) = self.flood_until.lock() {
                let until = Instant::now() + Duration::from_secs(secs.max(1));
                if guard.is_none_or(|current| until > current) {
                    *guard = Some(until);
                }
            }
            return flood_wait_error(secs);
        }
        if is_flood_wait(&text) {
            // Tanpa durasi dari server: jeda konservatif 60 detik
            // daripada retry agresif yang memperpanjang batas.
            if let Ok(mut guard) = self.flood_until.lock() {
                *guard = Some(Instant::now() + Duration::from_secs(60));
            }
            return flood_wait_error(60);
        }
        error
    }

    fn flood_gate(&self) -> Result<()> {
        match self.flood_remaining_seconds() {
            Some(secs) => Err(flood_wait_error(secs)),
            None => Ok(()),
        }
    }

    pub fn channel_id(&self) -> Option<i64> {
        match &self.channel {
            Some(Chat::Channel(channel)) => Some(channel.id()),
            _ => None,
        }
    }

    /// Pilih channel kandidat hasil `find_private_channels` berdasarkan id.
    pub fn select_channel(&mut self, channel_id: i64) -> Result<()> {
        for chat in &self.channel_candidates {
            if let Chat::Channel(channel) = chat {
                if channel.id() == channel_id {
                    self.channel = Some(chat.clone());
                    return Ok(());
                }
            }
        }
        Err(Error::NotFound(format!("channel privat {channel_id}")))
    }

    pub fn save_session(&self) -> Result<()> {
        self.client.session().save_to_file(&self.session_path)?;
        Ok(())
    }

    /// Profil akun sendiri lewat `users.getFullUser` (bio hanya ada
    /// di `full_user.about`, nama/username/nomor di daftar `users`).
    /// Tidak mengubah sesi; aman dipanggil saat vault terbuka maupun
    /// belum, selama koneksi ini sudah login.
    pub async fn get_profile(&self) -> Result<ProfileInfo> {
        let response = match tokio::time::timeout(
            REQUEST_TIMEOUT,
            self.client.invoke(&tl::functions::users::GetFullUser {
                id: tl::enums::InputUser::UserSelf,
            }),
        )
        .await
        {
            Ok(Ok(response)) => response,
            Ok(Err(e)) => return Err(tg(e)),
            Err(_) => return Err(timeout_error()),
        };
        let tl::enums::users::UserFull::Full(full) = response;
        let tl::enums::UserFull::Full(full_user) = full.full_user;
        let users = full
            .users
            .into_iter()
            .filter_map(|user| match user {
                tl::enums::User::User(u) => Some(RawProfileUser {
                    id: u.id,
                    is_self: u.is_self,
                    first_name: u.first_name,
                    last_name: u.last_name,
                    username: u.username,
                    phone: u.phone,
                }),
                tl::enums::User::Empty(_) => None,
            })
            .collect();
        profile_from_parts(full_user.id, full_user.about, users)
    }

    /// Ubah nama + bio lewat `account.updateProfile`, lalu baca
    /// profil terbaru dari server (bukan menebak hasil lokal).
    /// Nama belakang/bio kosong menghapusnya di Telegram.
    pub async fn update_profile(
        &self,
        first_name: &str,
        last_name: &str,
        bio: &str,
    ) -> Result<ProfileInfo> {
        let (first_name, last_name, bio) = validate_profile_update(first_name, last_name, bio)?;
        match tokio::time::timeout(
            REQUEST_TIMEOUT,
            self.client.invoke(&tl::functions::account::UpdateProfile {
                first_name: Some(first_name),
                last_name: Some(last_name),
                about: Some(bio),
            }),
        )
        .await
        {
            Ok(Ok(_user)) => {}
            Ok(Err(e)) => return Err(tg(e)),
            Err(_) => return Err(timeout_error()),
        }
        self.get_profile().await
    }

    /// Unduh foto profil akun sendiri ke `dest` agar avatar di
    /// aplikasi mengikuti akun Telegram. `Ok(None)` bila akun
    /// tidak punya foto profil. Unduh ke berkas sementara lalu
    /// rename, agar kegagalan di tengah tidak merusak cache lama.
    pub async fn download_profile_photo(&self, dest: &Path) -> Result<Option<PathBuf>> {
        let me = match tokio::time::timeout(REQUEST_TIMEOUT, self.client.get_me()).await {
            Ok(Ok(me)) => me,
            Ok(Err(e)) => return Err(tg(e)),
            Err(_) => return Err(timeout_error()),
        };
        let Some(downloadable) = Chat::User(me).photo_downloadable(true) else {
            return Ok(None);
        };
        if let Some(parent) = dest.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let tmp = dest.with_extension("jpg.tmp");
        match tokio::time::timeout(
            Duration::from_secs(60),
            self.client.download_media(&downloadable, &tmp),
        )
        .await
        {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                let _ = std::fs::remove_file(&tmp);
                return Err(tg(e));
            }
            Err(_) => {
                let _ = std::fs::remove_file(&tmp);
                return Err(timeout_error());
            }
        }
        if std::fs::metadata(&tmp).map(|m| m.len()).unwrap_or(0) == 0 {
            let _ = std::fs::remove_file(&tmp);
            return Ok(None);
        }
        std::fs::rename(&tmp, dest)?;
        Ok(Some(dest.to_path_buf()))
    }

    /// Pasang foto profil dari berkas lokal biasa lewat
    /// `photos.uploadProfilePhoto`. URI `content://` Android harus
    /// disalin ke cache dulu oleh shell (plugin ContentCopy); di
    /// sini path seperti itu ditolak dengan pesan jelas, bukan
    /// error IO membingungkan.
    pub async fn set_profile_photo(&self, path: &Path) -> Result<()> {
        let path_text = path.to_string_lossy();
        if path_text.contains("://") {
            return Err(Error::InvalidInput(
                "Foto profil harus berkas lokal; URI content:// disalin dulu oleh aplikasi sebelum dikirim ke core."
                    .into(),
            ));
        }
        let metadata = std::fs::metadata(path)
            .map_err(|_| Error::NotFound("berkas foto profil tidak ditemukan".into()))?;
        if !metadata.is_file() || metadata.len() == 0 {
            return Err(Error::InvalidInput(
                "Berkas foto profil kosong atau bukan berkas.".into(),
            ));
        }
        let uploaded = self.client.upload_file(path).await?;
        // Unggahan foto bisa lebih lama dari request biasa di
        // jaringan HP; beri batas longgar tapi tetap terbatas.
        match tokio::time::timeout(
            Duration::from_secs(120),
            self.client
                .invoke(&tl::functions::photos::UploadProfilePhoto {
                    fallback: false,
                    bot: None,
                    file: Some(uploaded.raw),
                    video: None,
                    video_start_ts: None,
                    video_emoji_markup: None,
                }),
        )
        .await
        {
            Ok(Ok(_photo)) => Ok(()),
            Ok(Err(e)) => Err(tg(e)),
            Err(_) => Err(timeout_error()),
        }
    }

    pub async fn sign_out(&mut self) -> Result<()> {
        self.client.sign_out_disconnect().await.map_err(tg)?;
        let _ = std::fs::remove_file(&self.session_path);
        self.channel = None;
        Ok(())
    }

    /// Semua channel privat berjudul persis `title` (broadcast tanpa
    /// username publik), dari dialog utama DAN arsip (`folder_id=1`).
    /// Bisa lebih dari satu: percobaan lama yang gagal menemukan
    /// channel bisa membuat channel kedua berjudul sama, dan
    /// folder/berkas user ada di salah satunya. Memilih yang pertama
    /// ketemu saja — atau melewatkan channel yang diarsipkan —
    /// membuat isi terlihat hilang sesudah install ulang dan
    /// memancing pembuatan vault kosong baru, jadi pemanggil wajib
    /// mencoba semuanya.
    ///
    /// Error penemuan di folder mana pun NAIK ke pemanggil: hasil
    /// sebagian tidak boleh diperlakukan sebagai "vault tidak ada"
    /// lalu membuat channel/vault baru di atasnya.
    pub async fn find_private_channels(&mut self, title: &str) -> Result<Vec<ChannelInfo>> {
        let mut found: Vec<(i64, (ChannelInfo, Chat))> = Vec::new();
        // Dialog utama lewat iterator grammers (folder utama).
        let mut dialogs = self.client.iter_dialogs();
        while let Some(dialog) = dialogs.next().await.map_err(tg)? {
            if let Chat::Channel(channel) = dialog.chat() {
                if is_vault_channel_candidate(
                    channel.title(),
                    channel.username(),
                    !channel.usernames().is_empty(),
                    title,
                ) {
                    found.push((
                        channel.id(),
                        (
                            ChannelInfo {
                                id: channel.id(),
                                title: channel.title().to_string(),
                            },
                            dialog.chat().clone(),
                        ),
                    ));
                }
            }
        }
        // Dialog arsip: iterator grammers tidak menerima folder_id,
        // jadi panggil messages.getDialogs mentah dengan folder_id=1.
        self.find_archived_private_channels(title, &mut found)
            .await?;
        let found = dedupe_by_channel_id(found);
        let (infos, chats): (Vec<ChannelInfo>, Vec<Chat>) =
            found.into_iter().map(|(_, pair)| pair).unzip();
        self.channel_candidates = chats;
        Ok(infos)
    }

    /// Pindai dialog arsip (`folder_id=1`) halaman demi halaman.
    /// Pagination tidak lengkap (offset tidak bisa dihitung, halaman
    /// tidak maju, batas halaman tercapai) adalah error, bukan hasil
    /// sebagian: vault lama bisa ada di halaman berikutnya.
    async fn find_archived_private_channels(
        &self,
        title: &str,
        found: &mut Vec<(i64, (ChannelInfo, Chat))>,
    ) -> Result<()> {
        const PAGE_LIMIT: i32 = 100;
        const MAX_PAGES: usize = 1000; // 100 ribu dialog arsip
        let incomplete = || {
            Error::Telegram(
                "Penemuan channel vault di arsip tidak lengkap. Periksa internet, lalu coba lagi; brankas baru tidak dibuat agar isi lama tidak tertimpa."
                    .into(),
            )
        };
        let mut exclude_pinned = false;
        let mut offset_date = 0;
        let mut offset_id = 0;
        let mut offset_peer = tl::enums::InputPeer::Empty;
        for _page in 0..MAX_PAGES {
            let response = match tokio::time::timeout(
                REQUEST_TIMEOUT,
                self.client.invoke(&tl::functions::messages::GetDialogs {
                    exclude_pinned,
                    folder_id: Some(1),
                    offset_date,
                    offset_id,
                    offset_peer: offset_peer.clone(),
                    limit: PAGE_LIMIT,
                    hash: 0,
                }),
            )
            .await
            {
                Ok(Ok(response)) => response,
                Ok(Err(e)) => return Err(tg(e)),
                Err(_) => return Err(timeout_error()),
            };
            let (dialogs, messages, chats, users, is_slice) = match response {
                tl::enums::messages::Dialogs::Dialogs(d) => {
                    (d.dialogs, d.messages, d.chats, d.users, false)
                }
                tl::enums::messages::Dialogs::Slice(d) => {
                    (d.dialogs, d.messages, d.chats, d.users, true)
                }
                tl::enums::messages::Dialogs::NotModified(_) => return Err(incomplete()),
            };
            if dialogs.is_empty() {
                return Ok(());
            }
            let chats_by_id: std::collections::HashMap<i64, tl::enums::Chat> =
                chats.into_iter().map(|chat| (chat.id(), chat)).collect();
            let user_hashes: std::collections::HashMap<i64, Option<i64>> = users
                .iter()
                .map(|user| {
                    let hash = match user {
                        tl::enums::User::User(u) => u.access_hash,
                        tl::enums::User::Empty(_) => None,
                    };
                    (user.id(), hash)
                })
                .collect();
            for dialog in &dialogs {
                let tl::enums::Dialog::Dialog(dialog) = dialog else {
                    continue;
                };
                let tl::enums::Peer::Channel(peer) = &dialog.peer else {
                    continue;
                };
                let Some(raw_chat) = chats_by_id.get(&peer.channel_id) else {
                    // Dialog menunjuk channel yang datanya tidak ikut
                    // terkirim: tidak bisa memastikan ini bukan vault.
                    return Err(incomplete());
                };
                let chat = Chat::from_raw(raw_chat.clone());
                if let Chat::Channel(channel) = &chat {
                    if is_vault_channel_candidate(
                        channel.title(),
                        channel.username(),
                        !channel.usernames().is_empty(),
                        title,
                    ) {
                        found.push((
                            channel.id(),
                            (
                                ChannelInfo {
                                    id: channel.id(),
                                    title: channel.title().to_string(),
                                },
                                chat.clone(),
                            ),
                        ));
                    }
                }
            }
            if !is_slice || (dialogs.len() as i32) < PAGE_LIMIT {
                return Ok(());
            }
            // Offset halaman berikutnya dari dialog terakhir, pola
            // yang sama dengan iterator dialog grammers.
            let Some(tl::enums::Dialog::Dialog(last)) = dialogs.last() else {
                return Err(incomplete());
            };
            let last_date = messages.iter().find_map(|message| match message {
                tl::enums::Message::Message(m)
                    if m.id == last.top_message && m.peer_id == last.peer =>
                {
                    Some(m.date)
                }
                tl::enums::Message::Service(m)
                    if m.id == last.top_message && m.peer_id == last.peer =>
                {
                    Some(m.date)
                }
                _ => None,
            });
            let next_peer = match &last.peer {
                tl::enums::Peer::Channel(peer) => chats_by_id
                    .get(&peer.channel_id)
                    .and_then(|chat| match chat {
                        tl::enums::Chat::Channel(c) => c.access_hash,
                        tl::enums::Chat::ChannelForbidden(c) => Some(c.access_hash),
                        _ => None,
                    })
                    .map(|access_hash| {
                        tl::enums::InputPeer::Channel(tl::types::InputPeerChannel {
                            channel_id: peer.channel_id,
                            access_hash,
                        })
                    }),
                tl::enums::Peer::User(peer) => user_hashes
                    .get(&peer.user_id)
                    .copied()
                    .flatten()
                    .map(|access_hash| {
                        tl::enums::InputPeer::User(tl::types::InputPeerUser {
                            user_id: peer.user_id,
                            access_hash,
                        })
                    }),
                tl::enums::Peer::Chat(peer) => {
                    Some(tl::enums::InputPeer::Chat(tl::types::InputPeerChat {
                        chat_id: peer.chat_id,
                    }))
                }
            };
            let (Some(next_date), Some(next_peer)) = (last_date, next_peer) else {
                return Err(incomplete());
            };
            if next_date == offset_date && last.top_message == offset_id && next_peer == offset_peer
            {
                return Err(incomplete());
            }
            exclude_pinned = true;
            offset_date = next_date;
            offset_id = last.top_message;
            offset_peer = next_peer;
        }
        Err(incomplete())
    }

    /// Find the vault channel by exact title among the user's dialogs
    /// (private channels only: broadcast channel without a public username).
    /// Memilih kandidat pertama; untuk membuka brankas pakai
    /// `find_private_channels` dan coba semuanya.
    pub async fn find_private_channel(&mut self, title: &str) -> Result<Option<ChannelInfo>> {
        let found = self.find_private_channels(title).await?;
        match found.into_iter().next() {
            Some(info) => {
                self.select_channel(info.id)?;
                Ok(Some(info))
            }
            None => Ok(None),
        }
    }

    /// Pasang foto channel = logo incognito putih di latar biru
    /// aplikasi, otomatis tanpa manual. Best-effort: kegagalan foto
    /// tidak boleh menggagalkan pembuatan channel/brankas.
    pub async fn set_channel_photo(&self) -> Result<()> {
        let chat = self.channel()?.clone();
        let channel = chat
            .pack()
            .try_to_input_channel()
            .ok_or_else(|| Error::Telegram("Channel vault bukan channel broadcast.".into()))?;
        let bytes: &[u8] = include_bytes!("../assets/channel-photo.png");
        let mut cursor = std::io::Cursor::new(bytes.to_vec());
        let uploaded = self
            .client
            .upload_stream(&mut cursor, bytes.len(), "private-logo.png".to_string())
            .await?;
        self.client
            .invoke(&tl::functions::channels::EditPhoto {
                channel,
                photo: tl::types::InputChatUploadedPhoto {
                    file: Some(uploaded.raw),
                    video: None,
                    video_start_ts: None,
                    video_emoji_markup: None,
                }
                .into(),
            })
            .await
            .map_err(tg)?;
        Ok(())
    }

    /// Create a new private broadcast channel (no username => not publicly
    /// discoverable/joinable) and select it as the vault channel.
    ///
    /// Penemuan channel lama (utama + arsip) dijalankan dulu dan
    /// errornya naik: channel baru tidak boleh dibuat bila penemuan
    /// gagal, karena vault lama bisa saja ada tapi tidak terlihat.
    /// Daftar lama juga jadi pembanding fallback di bawah agar
    /// channel lama berjudul sama tidak salah terpilih sebagai yang
    /// baru dibuat.
    pub async fn create_private_channel(
        &mut self,
        title: &str,
        about: &str,
    ) -> Result<ChannelInfo> {
        let existing_ids: Vec<i64> = self
            .find_private_channels(title)
            .await?
            .iter()
            .map(|info| info.id)
            .collect();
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
                self.channel_candidates = vec![chat.clone()];
                self.channel = Some(chat);
                let _ = self.set_channel_photo().await;
                return Ok(info);
            }
        }
        // Fallback: the channel may only show up via dialogs. Hanya
        // channel yang belum ada sebelum pembuatan yang boleh
        // dipilih; memilih kandidat pertama bisa menunjuk channel
        // lama dan membuat vault kosong di tempat yang salah.
        let found = self.find_private_channels(title).await?;
        let found_ids: Vec<i64> = found.iter().map(|info| info.id).collect();
        let new_id = pick_new_channel_id(&existing_ids, &found_ids).ok_or_else(|| {
            Error::Telegram("Channel vault dibuat tapi belum ditemukan. Coba lagi.".into())
        })?;
        self.select_channel(new_id)?;
        let info = found
            .into_iter()
            .find(|info| info.id == new_id)
            .expect("id baru berasal dari daftar ditemukan");
        let _ = self.set_channel_photo().await;
        Ok(info)
    }

    /// Cari dulu (utama + arsip); buat hanya bila penemuan selesai
    /// dan benar-benar tidak ada kandidat. Error penemuan naik dan
    /// tidak pernah berubah menjadi pembuatan channel baru.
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
        self.upload_document_with_progress(path, caption, Arc::new(|_, _| {}))
            .await
    }

    /// Seperti `upload_document`, tapi melaporkan progres nyata:
    /// `on_progress(byte_terkirim_ke_stream_unggah, total_byte)`
    /// dipanggil berkala selama grammers membaca berkas per bagian
    /// 512 KiB untuk dikirim ke server (bukan persen karangan).
    /// Untuk berkas besar grammers membaca beberapa bagian di muka
    /// (worker paralel), jadi angka bisa maju sedikit lebih dulu
    /// dari pengakuan server; pemanggil membatasi tampilan di bawah
    /// 100% sampai unggahan benar-benar selesai.
    pub async fn upload_document_with_progress(
        &self,
        path: &Path,
        caption: &str,
        on_progress: Arc<dyn Fn(u64, u64) + Send + Sync>,
    ) -> Result<i32> {
        let packed = self.channel()?.pack();
        self.upload_document_to(packed, path, caption, on_progress)
            .await
    }

    /// Unggah dokumen ke channel EKSPLISIT (bukan channel brankas
    /// terpilih). Dipakai bagikan B1 agar berkas asli hanya masuk
    /// channel bagikan terpisah; channel brankas tidak disentuh.
    async fn upload_document_to(
        &self,
        packed: grammers_client::session::PackedChat,
        path: &Path,
        caption: &str,
        on_progress: Arc<dyn Fn(u64, u64) + Send + Sync>,
    ) -> Result<i32> {
        let size = std::fs::metadata(path)?.len();
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "berkas".to_string());
        let file = tokio::fs::File::open(path).await?;
        let mut reader = ProgressReader::new(file, size, on_progress);
        let uploaded = self
            .client
            .upload_stream(&mut reader, size as usize, name)
            .await?;
        let message = self
            .client
            .send_message(packed, InputMessage::text(caption).document(uploaded))
            .await
            .map_err(tg)?;
        Ok(message.id())
    }

    /// Buat channel broadcast privat terpisah khusus satu berkas
    /// bagikan. Judulnya tidak pernah "Private" (lihat
    /// `share_channel_title`) dan channel terpilih (brankas) tidak
    /// berubah. Sufiks unik dari waktu + id berkas agar fallback
    /// penemuan dialog tidak salah channel.
    pub async fn create_share_channel(
        &self,
        file_name: &str,
        unique_hint: &str,
        duration_seconds: i64,
    ) -> Result<ShareChannel> {
        self.flood_gate()?;
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let suffix = format!(
            "{:08x}",
            (nanos as u64) ^ (unique_hint.len() as u64).wrapping_mul(0x9e37_79b9)
        );
        let title = share_channel_title(file_name, &suffix);
        let updates = self
            .client
            .invoke(&tl::functions::channels::CreateChannel {
                broadcast: true,
                megagroup: false,
                for_import: false,
                forum: false,
                title: title.clone(),
                about: "Bagikan berkas dari Private. Berkas di channel ini adalah berkas asli (tidak terenkripsi Private). Pesan berkas terhapus otomatis oleh Telegram; channel dihapus saat akses dicabut/kedaluwarsa dibersihkan.".to_string(),
                geo_point: None,
                address: None,
                ttl_period: Some(share_message_ttl_period(duration_seconds)),
            })
            .await
            .map_err(|e| self.note_flood_wait(tg(e)))?;
        let chats = match updates {
            tl::enums::Updates::Updates(u) => u.chats,
            tl::enums::Updates::Combined(u) => u.chats,
            _ => Vec::new(),
        };
        for raw in chats {
            let chat = Chat::from_raw(raw);
            if let Chat::Channel(channel) = &chat {
                if channel.title() == title && channel.username().is_none() {
                    return Ok(ShareChannel {
                        id: channel.id(),
                        title,
                        packed_hex: channel.pack().to_hex(),
                    });
                }
            }
        }
        // Fallback: channel hanya muncul lewat dialog. Judul unik
        // persis, jadi tidak bisa tertukar channel lama/brankas.
        let mut dialogs = self.client.iter_dialogs();
        while let Some(dialog) = dialogs.next().await.map_err(tg)? {
            if let Chat::Channel(channel) = dialog.chat() {
                if channel.title() == title && channel.username().is_none() {
                    return Ok(ShareChannel {
                        id: channel.id(),
                        title,
                        packed_hex: channel.pack().to_hex(),
                    });
                }
            }
        }
        Err(Error::Telegram(
            "Channel bagikan dibuat tapi belum ditemukan. Periksa daftar channel Telegram Anda dan hapus channel \"Bagikan: …\" itu manual, lalu coba lagi.".into(),
        ))
    }

    fn packed_from_hex(packed_hex: &str) -> Result<grammers_client::session::PackedChat> {
        grammers_client::session::PackedChat::from_hex(packed_hex).map_err(|_| {
            Error::Telegram(
                "Catatan bagikan rusak, jadi channel bagikan tidak bisa dijangkau dari aplikasi."
                    .into(),
            )
        })
    }

    /// Unggah berkas ASLI (plaintext) ke channel bagikan terpisah.
    /// Nama dokumen = nama berkas sementara pemanggil, yang wajib
    /// nama asli berkas agar penerima melihat nama yang benar.
    pub async fn upload_share_document(
        &self,
        share: &ShareChannel,
        path: &Path,
        caption: &str,
    ) -> Result<i32> {
        if Some(share.id) == self.channel_id() {
            return Err(Error::Telegram(
                "Channel bagikan sama dengan channel brankas, unggahan dibatalkan.".into(),
            ));
        }
        let packed = Self::packed_from_hex(&share.packed_hex)?;
        ensure_share_channel_target(share.id, packed.id, self.channel_id())?;
        self.upload_document_to(packed, path, caption, Arc::new(|_, _| {}))
            .await
            .map_err(|e| self.note_flood_wait(e))
    }

    /// Buat invite link tambahan channel bagikan: kedaluwarsa
    /// `expire_date` (detik Unix) + batas 1 orang. Invite channel
    /// brankas tidak pernah dibuat di sini (penjaga id di atas).
    pub async fn export_share_invite(
        &self,
        share: &ShareChannel,
        expire_date: i32,
    ) -> Result<String> {
        let packed = Self::packed_from_hex(&share.packed_hex)?;
        ensure_share_channel_target(share.id, packed.id, self.channel_id())?;
        let response = self
            .client
            .invoke(&tl::functions::messages::ExportChatInvite {
                legacy_revoke_permanent: false,
                request_needed: false,
                peer: packed.to_input_peer(),
                expire_date: Some(expire_date),
                usage_limit: Some(1),
                title: Some("Bagikan Private".to_string()),
                subscription_pricing: None,
            })
            .await
            .map_err(|e| self.note_flood_wait(tg(e)))?;
        match response {
            tl::enums::ExportedChatInvite::ChatInviteExported(invite) => validate_share_invite(
                &invite.link,
                invite.revoked,
                invite.permanent,
                invite.expire_date,
                invite.usage_limit,
                expire_date,
            ),
            tl::enums::ExportedChatInvite::ChatInvitePublicJoinRequests => Err(Error::Telegram(
                "Telegram tidak memberi tautan undangan berkedaluwarsa batas 1 orang, jadi bagikan dibatalkan.".into(),
            )),
        }
    }

    /// Cabut akses bagikan: cabut invite, hapus pesan berkas, lalu
    /// hapus channel bagikan. Urutan ini memastikan tautan mati
    /// duluan walau penghapusan channel gagal dan harus dicoba
    /// lagi. Channel brankas tidak pernah disentuh (penjaga).
    pub async fn revoke_share_channel(
        &self,
        recorded_channel_id: i64,
        packed_hex: &str,
        message_id: i32,
        invite_link: &str,
    ) -> Result<()> {
        let packed = Self::packed_from_hex(packed_hex)?;
        ensure_share_channel_target(recorded_channel_id, packed.id, self.channel_id())?;
        // 1) Cabut invite (best-effort: mungkin sudah kedaluwarsa/
        //    terpakai; penghapusan channel di bawah yang menentukan).
        let _ = self
            .client
            .invoke(&tl::functions::messages::EditExportedChatInvite {
                revoked: true,
                peer: packed.to_input_peer(),
                link: invite_link.to_string(),
                expire_date: None,
                usage_limit: None,
                request_needed: None,
                title: None,
            })
            .await;
        // 2) Hapus pesan berkas (best-effort, channel menyusul).
        if message_id > 0 {
            let _ = self.client.delete_messages(packed, &[message_id]).await;
        }
        // 3) Hapus channel bagikan. Ini yang wajib berhasil agar
        //    anggota yang sudah bergabung kehilangan akses.
        let input_channel = packed.try_to_input_channel().ok_or_else(|| {
            Error::Telegram(
                "Catatan bagikan rusak, channel bagikan tidak bisa dihapus dari aplikasi.".into(),
            )
        })?;
        self.client
            .invoke(&tl::functions::channels::DeleteChannel {
                channel: input_channel,
            })
            .await
            .map_err(|e| self.note_flood_wait(tg(e)))?;
        Ok(())
    }

    /// Download the document attached to `message_id` into `dest`.
    ///
    /// Di HP asli unduhan dokumen kecil pernah kembali 0 dari 274
    /// byte padahal grammers mengembalikan Ok (worker/koneksi
    /// unduhan mati diam-diam). Karena itu: unduh ke berkas
    /// sementara, verifikasi ukurannya persis ukuran dokumen di
    /// server, dan bila tidak lengkap/jaringan putus coba ulang
    /// sampai 4 kali — percobaan ulang memakai koneksi segar dan
    /// pesan diambil ulang agar file reference-nya baru. Berkas di
    /// `dest` hanya diganti sesudah ukuran terbukti utuh.
    pub async fn download_document(&mut self, message_id: i32, dest: &Path) -> Result<()> {
        // Hormati FLOOD_WAIT sebelumnya: nol request selama cooldown.
        self.flood_gate()?;
        if let Some(parent) = dest.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let tmp = dest.with_extension("download-tmp");
        let mut last_error: Option<Error> = None;
        for attempt in 0..DOWNLOAD_ATTEMPTS {
            if attempt > 0 {
                tokio::time::sleep(Duration::from_millis(2500 * attempt as u64)).await;
                if let Err(e) = self.reconnect().await {
                    last_error = Some(e);
                    continue;
                }
            }
            match self.download_document_once(message_id, &tmp).await {
                Ok(()) => {
                    if dest.exists() {
                        let _ = std::fs::remove_file(dest);
                    }
                    std::fs::rename(&tmp, dest)?;
                    return Ok(());
                }
                Err(e) => {
                    let _ = std::fs::remove_file(&tmp);
                    let e = self.note_flood_wait(e);
                    if is_flood_wait(&e.to_string()) || !download_error_is_retryable(&e) {
                        return Err(e);
                    }
                    last_error = Some(e);
                }
            }
        }
        Err(last_error.unwrap_or_else(timeout_error))
    }

    async fn fetch_message_media(&self, message_id: i32) -> Result<Media> {
        let messages = match tokio::time::timeout(
            REQUEST_TIMEOUT,
            self.client
                .get_messages_by_id(self.channel()?, &[message_id]),
        )
        .await
        {
            Ok(Ok(messages)) => messages,
            Ok(Err(e)) => return Err(self.note_flood_wait(tg(e))),
            Err(_) => return Err(timeout_error()),
        };
        let message = messages
            .into_iter()
            .next()
            .flatten()
            .ok_or_else(|| Error::NotFound(format!("telegram message {message_id}")))?;
        message
            .media()
            .ok_or_else(|| Error::Telegram(format!("message {message_id} has no media")))
    }

    /// Satu percobaan unduhan manual `upload.getFile` dengan satu
    /// strategi. Mengikuti FILE_MIGRATE (303) ke DC tujuan, dan
    /// chunk kosong sebelum EOF adalah error, bukan akhir berkas.
    async fn download_with_strategy(
        &self,
        target: &DocumentTarget,
        dest: &Path,
        strategy: &DownloadStrategy,
    ) -> Result<()> {
        use std::io::Write as _;
        let mut file = std::fs::File::create(dest)?;
        let mut dc: Option<i32> = if strategy.use_document_dc && (1..=5).contains(&target.dc_id) {
            Some(target.dc_id)
        } else {
            None
        };
        let mut offset: i64 = 0;
        let mut migrations = 0;
        loop {
            if target.expected > 0 && offset >= target.expected {
                break;
            }
            let request = tl::functions::upload::GetFile {
                precise: strategy.precise,
                cdn_supported: false,
                location: target.location.clone(),
                offset,
                limit: strategy.limit,
            };
            let invoked = match dc {
                Some(dc_id) => {
                    tokio::time::timeout(
                        download_timeout(strategy.limit as i64),
                        self.client.invoke_in_dc(&request, dc_id),
                    )
                    .await
                }
                None => {
                    tokio::time::timeout(
                        download_timeout(strategy.limit as i64),
                        self.client.invoke(&request),
                    )
                    .await
                }
            };
            let result = match invoked {
                Ok(result) => result,
                Err(_) => return Err(timeout_error()),
            };
            match result {
                Ok(tl::enums::upload::File::File(chunk)) => {
                    if chunk.bytes.is_empty() {
                        if target.expected == 0 && offset == 0 {
                            break;
                        }
                        return Err(empty_chunk_error(strategy, dc, offset, target.expected));
                    }
                    file.write_all(&chunk.bytes)?;
                    offset += chunk.bytes.len() as i64;
                    if (chunk.bytes.len() as i32) < strategy.limit {
                        break;
                    }
                }
                Ok(tl::enums::upload::File::CdnRedirect(_)) => {
                    return Err(Error::Telegram(format!(
                        "unduhan dokumen tidak lengkap (server meminta CDN, strategi {}, dc {}); \
                         periksa internet lalu coba lagi",
                        strategy.label,
                        dc.map(|d| d.to_string()).unwrap_or_else(|| "utama".into())
                    )));
                }
                Err(grammers_client::InvocationError::Rpc(err))
                    if err.code == 303 && err.value.is_some() && migrations < 3 =>
                {
                    migrations += 1;
                    dc = err.value.map(|v| v as i32);
                    continue;
                }
                Err(grammers_client::InvocationError::Rpc(err)) => {
                    // FLOOD_WAIT: nilai detiknya wajib ikut agar bisa
                    // dihormati + ditampilkan sebagai hitung mundur,
                    // bukan nama RPC mentah seperti sebelumnya.
                    if err.name.to_ascii_uppercase().contains("FLOOD") {
                        return Err(flood_wait_error(
                            err.value.and_then(|v| u64::try_from(v).ok()).unwrap_or(60),
                        ));
                    }
                    return Err(Error::Telegram(format!(
                        "{} (strategi {}, dc {}, offset {offset} dari {} byte)",
                        err.name,
                        strategy.label,
                        dc.map(|d| d.to_string()).unwrap_or_else(|| "utama".into()),
                        target.expected
                    )));
                }
                Err(e) => {
                    let raw = e.to_string();
                    return Err(Error::Telegram(format!(
                        "{} (strategi {}, dc {}, offset {offset} dari {} byte)",
                        friendly_telegram_error(&raw),
                        strategy.label,
                        dc.map(|d| d.to_string()).unwrap_or_else(|| "utama".into()),
                        target.expected
                    )));
                }
            }
        }
        file.flush()?;
        drop(file);
        let actual = std::fs::metadata(dest).map(|m| m.len()).unwrap_or(0);
        verify_download_size(actual, target.expected)
    }

    async fn download_document_once(&self, message_id: i32, dest: &Path) -> Result<()> {
        // Dua putaran: putaran kedua mengambil pesan ulang agar file
        // reference-nya segar (FILE_REFERENCE_EXPIRED /
        // FILEREF_UPGRADE_NEEDED) tanpa menunggu retry luar.
        for round in 0..2 {
            let media = self.fetch_message_media(message_id).await?;
            let Some(target) = document_target(&media) else {
                // Bukan dokumen (mis. foto): jalur bawaan grammers.
                let expected = match &media {
                    Media::Document(document) => document.size(),
                    _ => 0,
                };
                let _ = std::fs::remove_file(dest);
                match tokio::time::timeout(
                    download_timeout(expected),
                    self.client
                        .download_media(&Downloadable::Media(media), dest),
                )
                .await
                {
                    Ok(Ok(())) => {}
                    Ok(Err(e)) => {
                        let raw = e.to_string();
                        return Err(if is_network_error(&raw) {
                            Error::Telegram(friendly_telegram_error(&raw))
                        } else {
                            Error::Io(e)
                        });
                    }
                    Err(_) => return Err(timeout_error()),
                }
                let actual = std::fs::metadata(dest).map(|m| m.len()).unwrap_or(0);
                return verify_download_size(actual, expected);
            };
            let mut last_error: Option<Error> = None;
            for strategy in download_strategies() {
                let _ = std::fs::remove_file(dest);
                match self.download_with_strategy(&target, dest, &strategy).await {
                    Ok(()) => return Ok(()),
                    Err(e) => {
                        let text = e.to_string();
                        if is_flood_wait(&text) {
                            return Err(self.note_flood_wait(e));
                        }
                        // Strategi berikutnya hanya untuk kegagalan
                        // yang mungkin beda hasil per DC/chunk
                        // (kosong/tidak lengkap/jaringan/reference
                        // basi/DC_ID_INVALID). Penolakan pasti
                        // berhenti di sini, tidak mengulang request
                        // 4 kali.
                        if !download_strategy_should_fallback(&e) {
                            return Err(e);
                        }
                        last_error = Some(e);
                    }
                }
            }
            let error = last_error.unwrap_or_else(timeout_error);
            let text = error.to_string().to_ascii_lowercase();
            let stale_reference = text.contains("file_reference")
                || text.contains("fileref")
                || text.contains("file_id_invalid");
            if round == 0 && stale_reference {
                continue;
            }
            return Err(error);
        }
        Err(timeout_error())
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
    /// `(message_id, caption, file_name)` for messages that carry a
    /// document. Used to discover the newest manifest revision on a
    /// fresh device. Caption DAN nama berkas dokumen dikembalikan:
    /// penemuan header/manifest mencocokkan keduanya, jadi caption
    /// yang hilang/berubah tidak membuat dokumen berisi terlewat
    /// lalu brankas terbaca kosong (2026-12-15).
    pub async fn list_documents(&self, limit: usize) -> Result<Vec<(i32, String, String)>> {
        let mut out = Vec::new();
        let mut messages = self.client.iter_messages(self.channel()?);
        while out.len() < limit {
            match messages.next().await.map_err(tg)? {
                Some(message) => {
                    if let Some(media) = message.media() {
                        let file_name = match &media {
                            Media::Document(document) => document.name().to_string(),
                            _ => String::new(),
                        };
                        out.push((message.id(), message.text().to_string(), file_name));
                    }
                }
                None => break,
            }
        }
        Ok(out)
    }
}

/// Pembaca berkas yang menghitung byte yang sudah masuk stream
/// unggah grammers, untuk progres unggah persen + MB yang nyata.
/// Laporan dibatasi: tiap 256 KiB atau saat mencapai total, agar
/// frontend tidak dibanjiri event untuk berkas besar.
struct ProgressReader {
    inner: tokio::fs::File,
    read: u64,
    total: u64,
    last_reported: u64,
    on_progress: Arc<dyn Fn(u64, u64) + Send + Sync>,
}

impl ProgressReader {
    fn new(
        inner: tokio::fs::File,
        total: u64,
        on_progress: Arc<dyn Fn(u64, u64) + Send + Sync>,
    ) -> Self {
        Self {
            inner,
            read: 0,
            total,
            last_reported: 0,
            on_progress,
        }
    }
}

impl AsyncRead for ProgressReader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let result = Pin::new(&mut self.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &result {
            let delta = (buf.filled().len() - before) as u64;
            if delta > 0 {
                self.read = self.read.saturating_add(delta);
                if self.read - self.last_reported >= 256 * 1024 || self.read >= self.total {
                    self.last_reported = self.read;
                    (self.on_progress)(self.read.min(self.total), self.total);
                }
            }
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::{
        dedupe_by_channel_id, download_error_is_retryable, download_strategies,
        download_strategy_should_fallback, download_timeout, empty_chunk_error,
        ensure_share_channel_target, flood_wait_error, friendly_telegram_error, is_network_error,
        is_vault_channel_candidate, parse_flood_wait_seconds, pick_new_channel_id,
        profile_from_parts, share_channel_title, share_message_ttl_period, validate_profile_update, validate_share_invite,
        verify_download_size, ProgressReader, RawProfileUser,
    };
    use std::sync::{Arc, Mutex};
    use tokio::io::AsyncReadExt;

    #[tokio::test]
    async fn progress_reader_reports_bytes_read() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("berkas.bin");
        std::fs::write(&path, vec![7u8; 700 * 1024]).unwrap();
        let reports = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&reports);
        let file = tokio::fs::File::open(&path).await.unwrap();
        let mut reader = ProgressReader::new(
            file,
            700 * 1024,
            Arc::new(move |done, total| sink.lock().unwrap().push((done, total))),
        );
        let mut buf = Vec::new();
        reader.read_to_end(&mut buf).await.unwrap();
        assert_eq!(buf.len(), 700 * 1024);
        let reports = reports.lock().unwrap();
        assert!(!reports.is_empty());
        assert_eq!(*reports.last().unwrap(), (700 * 1024, 700 * 1024));
        assert!(reports.windows(2).all(|w| w[0].0 < w[1].0));
    }

    #[test]
    fn zero_byte_download_of_small_document_is_retryable() {
        // Regresi HP asli 2026-12-15: header 274 byte terunduh 0
        // byte dan membuka brankas gagal total. Ukuran tidak persis
        // = error yang wajib di-retry koneksi segar, bukan diterima.
        let err = verify_download_size(0, 274).unwrap_err();
        assert!(err.to_string().contains("0 dari 274"), "{err}");
        assert!(download_error_is_retryable(&err));
        assert!(verify_download_size(274, 274).is_ok());
        assert!(verify_download_size(0, 0).is_ok());
        assert!(download_error_is_retryable(&crate::error::Error::Telegram(
            "Koneksi ke Telegram terputus. Periksa internet, lalu ketuk Coba lagi.".into()
        )));
        assert!(!download_error_is_retryable(
            &crate::error::Error::NotFound("telegram message 1".into())
        ));
        assert_eq!(download_timeout(274).as_secs(), 49);
        assert!(download_timeout(64 * 1024 * 1024).as_secs() > 49);
    }

    #[test]
    fn manual_download_strategies_cover_dc_and_small_chunks() {
        // Regresi HP asli 2026-12-15: 0 dari 274 byte di semua
        // retry jalur bawaan. Jalur manual wajib mencoba DC
        // dokumen dan DC utama, chunk besar dan 4 KB, dan chunk
        // kosong harus jadi error retryable berdiagnostik aman
        // (strategi/DC/offset, tanpa file reference).
        let strategies = download_strategies();
        assert_eq!(strategies.len(), 4);
        assert!(strategies[0].use_document_dc && strategies[0].precise);
        assert!(!strategies[1].use_document_dc && strategies[1].precise);
        assert!(strategies[2].use_document_dc && strategies[2].limit == 4 * 1024);
        assert!(!strategies[3].use_document_dc && strategies[3].limit == 4 * 1024);
        let err = empty_chunk_error(&strategies[0], Some(5), 0, 274);
        let text = err.to_string();
        assert!(text.contains("0 byte pada offset 0 dari 274"), "{text}");
        assert!(text.contains("dc-dokumen"), "{text}");
        assert!(text.contains("dc 5"), "{text}");
        assert!(download_error_is_retryable(&err));
        // Regresi HP asli 2026-12-15 13:15 WIB: strategi pertama
        // dc-dokumen DC 5 gagal DC_ID_INVALID pada header 274 byte
        // dan seluruh pembukaan brankas ikut gagal. Error itu wajib
        // lanjut ke strategi dc-utama/chunk berikutnya.
        let dc_invalid = crate::error::Error::Telegram(
            "DC_ID_INVALID (strategi dc-dokumen, dc 5, offset 0 dari 274 byte)".into(),
        );
        assert!(download_strategy_should_fallback(&dc_invalid));
        assert!(download_error_is_retryable(&dc_invalid));
        assert!(!download_strategy_should_fallback(&flood_wait_error(45)));
    }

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
    fn connection_abort_is_network_and_friendly() {
        // Exact failure from the real phone while checking the code.
        for raw in [
            "request error: connection abort (os error 103)",
            "IO failed: Connection aborted (os error 103)",
        ] {
            assert!(is_network_error(raw), "{raw}");
            let msg = friendly_telegram_error(raw);
            assert!(msg.contains("Koneksi ke Telegram terputus"), "{msg}");
            assert!(!msg.contains("os error"), "{msg}");
        }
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
        assert!(
            friendly_telegram_error("rpc error 400: PHONE_NUMBER_INVALID")
                .contains("Nomor telepon tidak dikenali")
        );
        assert!(friendly_telegram_error("rpc error 400: PHONE_CODE_INVALID")
            .contains("Kode masuk salah"));
        assert!(
            friendly_telegram_error("rpc error 400: PHONE_CODE_EXPIRED").contains("kedaluwarsa")
        );
        assert!(
            friendly_telegram_error("rpc error 400: API_ID_INVALID").contains("my.telegram.org")
        );
    }

    #[test]
    fn flood_wait_shows_wait_time() {
        let msg = friendly_telegram_error("rpc error 420: FLOOD_WAIT (value: 3600)");
        assert!(msg.contains("60 menit"), "{msg}");
        assert!(msg.starts_with("FLOOD_WAIT:3600:"), "{msg}");
        let msg = friendly_telegram_error("rpc error 420: FLOOD_WAIT (value: 45)");
        assert!(msg.contains("45 detik"), "{msg}");
        // Regresi HP asli 2026-12-15: pratinjau menampilkan
        // "FLOOD_WAIT (strategi dc-dokumen, dc 5, ...)" mentah
        // tanpa durasi. Semua bentuk harus terparse detiknya dan
        // flood tidak pernah layak retry agresif.
        assert_eq!(parse_flood_wait_seconds("FLOOD_WAIT_123"), Some(123));
        assert_eq!(parse_flood_wait_seconds("FLOOD_WAIT:45: tunggu"), Some(45));
        assert_eq!(
            parse_flood_wait_seconds("rpc error 420: FLOOD_WAIT (value: 90)"),
            Some(90)
        );
        assert_eq!(parse_flood_wait_seconds("PHONE_CODE_INVALID"), None);
        assert!(!download_error_is_retryable(&flood_wait_error(45)));
    }

    #[test]
    fn vault_candidate_requires_exact_title_and_no_public_username() {
        assert!(is_vault_channel_candidate(
            "Private", None, false, "Private"
        ));
        // Judul mirip tapi tidak persis bukan vault.
        assert!(!is_vault_channel_candidate(
            "Private ", None, false, "Private"
        ));
        assert!(!is_vault_channel_candidate(
            "private", None, false, "Private"
        ));
        // Username publik (utama atau collectible) = bukan privat.
        assert!(!is_vault_channel_candidate(
            "Private",
            Some("private"),
            false,
            "Private"
        ));
        assert!(!is_vault_channel_candidate(
            "Private", None, true, "Private"
        ));
    }

    #[test]
    fn dedupe_keeps_first_occurrence_main_before_archive() {
        // Channel yang sama muncul di dialog utama dan arsip.
        let deduped = dedupe_by_channel_id(vec![
            (10, "utama-10"),
            (11, "utama-11"),
            (10, "arsip-10"),
            (12, "arsip-12"),
            (11, "arsip-11"),
        ]);
        assert_eq!(
            deduped,
            vec![(10, "utama-10"), (11, "utama-11"), (12, "arsip-12")]
        );
        assert!(dedupe_by_channel_id(Vec::<(i64, &str)>::new()).is_empty());
    }

    #[test]
    fn new_channel_pick_ignores_pre_existing_same_title_channels() {
        assert_eq!(pick_new_channel_id(&[10, 11], &[10, 12, 11]), Some(12));
        assert_eq!(pick_new_channel_id(&[10], &[10]), None);
        assert_eq!(pick_new_channel_id(&[], &[7]), Some(7));
    }

    fn raw_user(id: i64, is_self: bool) -> RawProfileUser {
        RawProfileUser {
            id,
            is_self,
            first_name: Some("Jhon".into()),
            last_name: Some("  ".into()),
            username: Some("@jhon".into()),
            phone: Some("6281234567890".into()),
        }
    }

    #[test]
    fn profile_picks_self_then_full_user_id_and_normalizes() {
        // is_self menang walau bukan urutan pertama / id beda.
        let mut other = raw_user(99, false);
        other.first_name = Some("Orang Lain".into());
        let profile =
            profile_from_parts(42, Some(" halo ".into()), vec![other, raw_user(42, true)]).unwrap();
        assert_eq!(profile.first_name, "Jhon");
        assert_eq!(profile.last_name, None);
        assert_eq!(profile.username.as_deref(), Some("jhon"));
        assert_eq!(profile.bio.as_deref(), Some("halo"));
        assert_eq!(profile.phone.as_deref(), Some("+6281234567890"));

        // Tanpa flag is_self, id full_user yang menentukan.
        let profile =
            profile_from_parts(42, None, vec![raw_user(7, false), raw_user(42, false)]).unwrap();
        assert_eq!(profile.bio, None);

        // Tidak ada user yang cocok: error, bukan profil kosong.
        assert!(profile_from_parts(42, None, vec![raw_user(7, false)]).is_err());
        assert!(profile_from_parts(42, None, Vec::new()).is_err());
    }

    #[test]
    fn profile_update_validation_trims_and_rejects_overlong() {
        assert_eq!(
            validate_profile_update("  Jhon ", " ", " bio ").unwrap(),
            ("Jhon".to_string(), String::new(), "bio".to_string())
        );
        assert!(validate_profile_update("   ", "", "").is_err());
        assert!(validate_profile_update(&"a".repeat(65), "", "").is_err());
        assert!(validate_profile_update("Jhon", &"a".repeat(65), "").is_err());
        assert!(validate_profile_update("Jhon", "", &"a".repeat(141)).is_err());
        // Bio Premium sampai 140 lolos validasi lokal.
        assert!(validate_profile_update("Jhon", "", &"a".repeat(140)).is_ok());
    }

    #[test]
    fn profile_rpc_errors_become_plain_indonesian() {
        assert!(friendly_telegram_error("rpc error 400: FIRSTNAME_INVALID").contains("Nama depan"));
        assert!(friendly_telegram_error("rpc error 400: ABOUT_TOO_LONG").contains("Bio"));
        assert!(friendly_telegram_error("rpc error 400: PHOTO_INVALID").contains("Foto profil"));
    }

    #[test]
    fn share_channel_title_never_vault_title_and_capped() {
        assert_eq!(
            share_channel_title("kontrak.pdf", "abcd1234"),
            "Bagikan: kontrak.pdf · abcd1234"
        );
        // Berkas bernama persis judul brankas pun tidak menghasilkan
        // channel berjudul "Private".
        assert_ne!(share_channel_title("Private", "abcd1234"), "Private");
        let long = share_channel_title(&"a".repeat(300), "abcd1234");
        assert!(long.chars().count() <= 128);
        assert!(long.ends_with("abcd1234"));
    }

    #[test]
    fn share_invite_must_expire_and_limit_one() {
        assert!(validate_share_invite(
            "https://t.me/+abc",
            false,
            false,
            Some(1000),
            Some(1),
            1000
        )
        .is_ok());
        // Permanen / tanpa kedaluwarsa / batas longgar / dicabut /
        // tautan bukan t.me: semua ditolak.
        assert!(validate_share_invite("https://t.me/+abc", false, true, None, None, 1000).is_err());
        assert!(
            validate_share_invite("https://t.me/+abc", false, false, None, Some(1), 1000).is_err()
        );
        assert!(validate_share_invite(
            "https://t.me/+abc",
            false,
            false,
            Some(1000),
            Some(5),
            1000
        )
        .is_err());
        assert!(
            validate_share_invite("https://t.me/+abc", true, false, Some(1000), Some(1), 1000)
                .is_err()
        );
        assert!(validate_share_invite(
            "https://example.com/+abc",
            false,
            false,
            Some(1000),
            Some(1),
            1000
        )
        .is_err());
        assert!(validate_share_invite(
            "https://t.me/+abc",
            false,
            false,
            Some(2000),
            Some(1),
            1000
        )
        .is_err());
    }

    #[test]
    fn share_message_ttl_rounds_up_to_days() {
        assert_eq!(share_message_ttl_period(3600), 86_400);
        assert_eq!(share_message_ttl_period(86_400), 86_400);
        assert_eq!(share_message_ttl_period(604_800), 604_800);
        assert_eq!(share_message_ttl_period(2_592_000), 2_592_000);
    }

    #[test]
    fn share_revoke_never_targets_vault_channel() {
        assert!(ensure_share_channel_target(55, 55, Some(99)).is_ok());
        // Catatan menunjuk channel brankas: tolak.
        assert!(ensure_share_channel_target(99, 99, Some(99)).is_err());
        // PackedChat tidak cocok catatan: tolak.
        assert!(ensure_share_channel_target(55, 56, Some(99)).is_err());
    }
}
