//! Facade satu pintu untuk shell Tauri: [`PrivateCore`].
//!
//! Shell (`src-tauri`) dan frontend hanya bicara lewat tipe di modul ini;
//! detail [`TelegramDrive`] dan [`Vault`] tidak bocor keluar.
//!
//! Alur state:
//! 1. `setup_credentials` — simpan `api_id`/`api_hash` user sendiri ke
//!    `credentials.json` di folder data aplikasi (mode 0600 di Unix;
//!    di Android folder itu internal storage privat aplikasi). Tidak ada
//!    kredensial yang ditanam di binary.
//! 2. `login_start` → `login_code` → (`login_2fa` bila diminta) — login
//!    akun Telegram user sendiri via grammers; sesi tersimpan di
//!    `telegram.session` di folder data yang sama. Bila sesi lama masih
//!    sah, `login_start` langsung mengembalikan [`LoginStep::Done`].
//! 3. `set_passphrase` — cari/buat channel broadcast privat berjudul
//!    persis `Private`, lalu buka vault yang sudah ada di sana atau buat
//!    vault baru bila belum ada header. Passphrase hanya disimpan di
//!    memori selama vault terbuka, tidak pernah ditulis ke disk.
//! 4. `list_files` / `create_folder` / `upload_file` / `download_file` /
//!    `delete_file` — operasi vault; semuanya gagal dengan pesan jelas
//!    bila vault belum terbuka.
//! 5. `lock_vault` — tutup vault (master key + passphrase dibuang dari
//!    state), koneksi Telegram tetap hidup untuk buka lagi.
//!
//! `app_status` dipakai frontend saat startup untuk melompat ke layar
//! yang benar (setup / login / passphrase / manajer) tanpa meminta user
//! mengetik ulang kredensial tiap aplikasi dibuka.
//!
//! Multi akun: registry `accounts.json` + folder `accounts/<id>/` per
//! akun; kredensial, sesi, indeks, dan work dir tiap akun terpisah,
//! begitu pula channel privat + manifest + passphrase-nya (passphrase
//! hanya di memori akun aktif). Menghapus akun hanya menghapus data
//! lokal akun itu, channel di Telegram tidak disentuh.
//!
//! Reset brankas (`reset_vault`, konfirmasi ketik `RESET`) membuat
//! header + manifest baru dan menghapus yang lama; berkas lama tidak
//! bisa dibuka lagi. Ganti passphrase (`change_passphrase`) membungkus
//! ulang kunci berkas + manifest ke master key baru tanpa mengubah
//! isi berkas, lalu menghapus header/manifest lama dari channel.
//! Rename/move berkas+folder dan unduh folder sebagai ZIP diekspos
//! ke shell; pencarian berjalan di frontend atas daftar rekursif
//! yang sudah termuat. Reset total = hapus data aplikasi.

use crate::drive::{Progress, Vault};
use crate::error::{Error, Result};
use crate::manifest::{Entry, EntryKind};
use crate::telegram::{ProfileInfo, SignInOutcome, TelegramDrive};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// Judul channel broadcast privat yang dipakai sebagai vault.
pub const VAULT_CHANNEL_TITLE: &str = "Private";

const CREDENTIALS_FILE: &str = "credentials.json";
const SESSION_FILE: &str = "telegram.session";
const INDEX_FILE: &str = "index.sqlite3";
const WORK_DIR: &str = "work";
const ACCOUNTS_FILE: &str = "accounts.json";
const ACCOUNTS_DIR: &str = "accounts";
const CHANNEL_FILE: &str = "channel.json";
const VAULT_HINT_FILE: &str = "vault-hint.json";
const PREVIEW_DIR: &str = "preview";
const THUMB_DIR: &str = "thumbs";
/// Profil tampilan khusus Private per akun (nama/bio/foto lokal).
/// Awalnya mengikuti Telegram; diubah di Pengaturan hanya mengubah
/// berkas ini di HP, tidak pernah mengubah akun Telegram.
const LOCAL_PROFILE_FILE: &str = "private-profile.json";
/// Catatan bagikan B1 per akun: channel bagikan terpisah, tautan
/// undangan, dan kedaluwarsanya. Berisi PackedChat (access_hash)
/// dan tautan undangan, jadi ditulis mode 0600 di folder privat
/// aplikasi dan tidak pernah dikirim utuh ke frontend.
const SHARES_FILE: &str = "shares.json";
/// Durasi bagikan yang ditawarkan UI (detik): 1 jam, 24 jam,
/// 7 hari, 30 hari. Backend menolak durasi di luar ini.
const SHARE_DURATIONS: [i64; 4] = [3600, 86_400, 604_800, 2_592_000];
const LOCAL_PROFILE_PHOTO_PREFIX: &str = "private-profile-photo";
/// Batas ukuran gambar untuk thumbnail di daftar berkas; gambar
/// lebih besar tetap bisa dibuka preview/unduh seperti biasa.
const THUMB_MAX_BYTES: u64 = 32 * 1024 * 1024;
/// Batas ukuran preview di dalam aplikasi; berkas lebih besar tetap
/// bisa diunduh seperti biasa.
const PREVIEW_MAX_BYTES: u64 = 512 * 1024 * 1024;

/// Berkas lama layak dibuatkan thumbnail otomatis (backfill tanpa
/// membuka pratinjau): gambar/video/audio/PDF yang belum punya
/// thumbnail kecil dan tidak melebihi batas unduh pratinjau.
/// Berkas lain tetap ikon format + label ekstensi.
fn thumbnail_backfill_eligible(mime: &str, size: u64, has_thumbnail: bool) -> bool {
    !has_thumbnail
        && size <= PREVIEW_MAX_BYTES
        && (mime.starts_with("image/")
            || mime.starts_with("video/")
            || mime.starts_with("audio/")
            || mime == "application/pdf")
}

/// Langkah login berikutnya, dikirim ke frontend sebagai JSON bertag:
/// `{"step":"code_required"}`, `{"step":"password_required","hint":...}`,
/// atau `{"step":"done"}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "step", rename_all = "snake_case")]
pub enum LoginStep {
    /// Kode OTP sudah dikirim ke aplikasi Telegram user; minta kodenya.
    CodeRequired,
    /// Akun memakai verifikasi dua langkah; minta kata sandinya.
    PasswordRequired { hint: Option<String> },
    /// Sudah login (baru saja, atau sesi lama masih sah).
    Done,
}

/// Satu entri file/folder untuk frontend (camelCase di JSON).
/// `modifiedAt`/`createdAt` adalah detik Unix.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FileEntry {
    pub id: String,
    pub name: String,
    /// `None` = root. Nama `folderId` mengikuti model frontend.
    pub folder_id: Option<String>,
    /// `"file"` atau `"folder"`.
    pub kind: String,
    pub is_folder: bool,
    /// Ukuran plaintext dalam byte (0 untuk folder).
    pub size: u64,
    pub mime: Option<String>,
    pub created_at: i64,
    pub modified_at: i64,
    /// Selalu `true`: semua isi vault terenkripsi sebelum diunggah.
    pub encrypted: bool,
    /// Punya thumbnail kecil terenkripsi di channel (gambar yang
    /// diunggah sesudah fitur thumbnail ada, atau sudah di-backfill).
    pub has_thumbnail: bool,
}

impl From<&Entry> for FileEntry {
    fn from(e: &Entry) -> Self {
        Self {
            id: e.id.clone(),
            name: e.name.clone(),
            folder_id: e.parent_id.clone(),
            kind: match e.kind {
                EntryKind::File => "file".to_string(),
                EntryKind::Folder => "folder".to_string(),
            },
            is_folder: e.kind == EntryKind::Folder,
            size: e.size,
            mime: e.mime.clone(),
            created_at: e.created_at,
            modified_at: e.modified_at,
            encrypted: true,
            has_thumbnail: e.thumb_part.is_some(),
        }
    }
}

/// Hasil dekripsi sementara untuk preview gambar/suara/video di
/// dalam aplikasi. Berkasnya ada di folder privat aplikasi dan
/// dihapus saat preview ditutup / brankas dikunci.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PreviewFile {
    pub path: String,
    pub name: String,
    pub mime: String,
    /// `"image"` | `"audio"` | `"video"`.
    pub kind: String,
    pub size: u64,
}

/// Ringkasan state untuk layar awal frontend (camelCase di JSON).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AppStatus {
    /// `api_id`/`api_hash` sudah pernah disimpan.
    pub has_credentials: bool,
    /// Sesi Telegram tersimpan masih sah (sudah login).
    pub authorized: bool,
    /// Channel `Private` sudah berisi vault (header ditemukan).
    /// Bila sudah login tapi penemuan gagal, ini `true` (dianggap
    /// ada) agar UI tidak menawarkan pembuatan brankas baru di atas
    /// isi lama yang belum terlihat; `false` hanya bila belum login
    /// atau penemuan selesai dan memang tidak ada header.
    pub vault_exists: bool,
    /// Vault sedang terbuka di memori (passphrase sudah dimasukkan).
    pub vault_open: bool,
}

/// Satu akun Telegram untuk frontend (camelCase di JSON).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountInfo {
    pub id: String,
    pub label: String,
    /// Nomor yang pernah dipakai login (untuk label saja).
    pub phone: Option<String>,
    pub active: bool,
    pub has_credentials: bool,
}

/// Daftar akun + akun aktif untuk frontend.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountsState {
    pub accounts: Vec<AccountInfo>,
    pub active_id: String,
}

/// Profil Telegram akun aktif untuk frontend (camelCase di JSON:
/// `firstName`, `lastName`, `username`, `bio`, `phone`).
/// Field opsional `null` bila memang kosong di Telegram.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UserProfile {
    pub first_name: String,
    pub last_name: Option<String>,
    pub username: Option<String>,
    pub bio: Option<String>,
    pub phone: Option<String>,
    /// Path lokal foto yang ditampilkan di Private: awalnya foto
    /// profil Telegram yang disinkronkan ke folder data aplikasi,
    /// sesudah diganti di Pengaturan menjadi foto lokal Private
    /// saja (`None` bila tidak ada foto). Frontend menampilkannya
    /// lewat asset protocol.
    pub photo_path: Option<String>,
    /// `true` bila nama/bio/foto sudah diubah khusus di Private
    /// (tidak lagi persis mengikuti Telegram).
    pub local_override: bool,
}

/// Penimpa profil khusus Private per akun. Field `None` berarti
/// masih mengikuti Telegram; field terisi hanya berlaku di aplikasi
/// ini dan tidak pernah dikirim ke Telegram.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct LocalProfile {
    first_name: Option<String>,
    last_name: Option<String>,
    bio: Option<String>,
    photo_file: Option<String>,
}

impl LocalProfile {
    fn is_override(&self) -> bool {
        self.first_name.is_some()
            || self.last_name.is_some()
            || self.bio.is_some()
            || self.photo_file.is_some()
    }
}

/// Satu bagikan berkas lewat Telegram (B1) untuk frontend.
/// Tautan undangan memang untuk disalin/dibagikan pemilik;
/// id channel/access_hash tidak ikut.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ShareInfo {
    pub id: String,
    pub file_id: String,
    pub file_name: String,
    pub size: u64,
    pub invite_link: String,
    /// Detik Unix.
    pub created_at: i64,
    /// Detik Unix; sesudah ini tautan tidak bisa dipakai bergabung.
    pub expires_at: i64,
    /// Tautan sudah kedaluwarsa (channel mungkin masih ada sampai
    /// dibersihkan/dicabut; yang sudah bergabung tetap anggota
    /// sampai channel dihapus).
    pub expired: bool,
}

/// Catatan bagikan di disk (per akun). `packed_hex` + `channel_id`
/// + `message_id` hanya untuk cabut/hapus dari aplikasi ini.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ShareRecord {
    id: String,
    file_id: String,
    file_name: String,
    size: u64,
    channel_id: i64,
    packed_hex: String,
    message_id: i32,
    invite_link: String,
    created_at: i64,
    expires_at: i64,
}

impl ShareRecord {
    fn info(&self, now: i64) -> ShareInfo {
        ShareInfo {
            id: self.id.clone(),
            file_id: self.file_id.clone(),
            file_name: self.file_name.clone(),
            size: self.size,
            invite_link: self.invite_link.clone(),
            created_at: self.created_at,
            expires_at: self.expires_at,
            expired: self.expires_at <= now,
        }
    }
}

fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Durasi bagikan wajib salah satu pilihan UI; kedaluwarsa invite
/// dihitung dari sekarang. `None` = durasi tidak sah.
fn share_expires_at(now: i64, duration_seconds: i64) -> Option<i64> {
    if SHARE_DURATIONS.contains(&duration_seconds) {
        Some(now + duration_seconds)
    } else {
        None
    }
}

/// Baca catatan bagikan. Berkas belum ada = belum ada bagikan.
/// Berkas ada tapi rusak TIDAK boleh dibaca sebagai kosong:
/// catatan itu satu-satunya jalan mencabut channel bagikan
/// berisi berkas asli, jadi menimpanya dengan daftar kosong
/// membuat channel yatim yang tidak bisa dicabut dari aplikasi.
fn load_shares_from(path: &Path) -> Result<Vec<ShareRecord>> {
    match std::fs::read(path) {
        Ok(raw) => serde_json::from_slice(&raw).map_err(|_| {
            Error::InvalidInput(
                "catatan bagikan (shares.json) rusak dan tidak ditimpa, agar channel bagikan lama tetap bisa dicabut; perbaiki atau hapus berkas itu manual bila channelnya sudah dihapus di Telegram".into(),
            )
        }),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(Error::Io(e)),
    }
}

fn save_shares_to(dir: &Path, path: &Path, shares: &[ShareRecord]) -> Result<()> {
    std::fs::create_dir_all(dir)?;
    let tmp = dir.join(format!("{SHARES_FILE}.tmp"));
    std::fs::write(&tmp, serde_json::to_vec_pretty(shares)?)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))?;
    }
    std::fs::rename(&tmp, path)?;
    Ok(())
}

impl From<ProfileInfo> for UserProfile {
    fn from(profile: ProfileInfo) -> Self {
        Self {
            first_name: profile.first_name,
            last_name: profile.last_name,
            username: profile.username,
            bio: profile.bio,
            phone: profile.phone,
            photo_path: None,
            local_override: false,
        }
    }
}

/// Kegagalan membuka satu channel kandidat saat `set_passphrase`:
/// passphrase tidak cocok berarti channel itu sisa percobaan lain
/// dan boleh dilewati bila channel lain terbuka; kegagalan lain
/// (jaringan, list_documents, manifest rusak) berarti isi channel
/// itu tidak diketahui — memilih vault lain yang mungkin kosong
/// akan menyembunyikan isinya, jadi errornya wajib naik.
fn candidate_open_failure_is_fatal(error: &Error) -> bool {
    // WrongPassphrase: header ada tapi passphrase beda.
    // NotFound: channel ini memang tidak berisi header brankas.
    // Keduanya bukan kegagalan pemeriksaan; channel lain dicoba,
    // dan brankas baru hanya dibuat bila tidak ada header di mana
    // pun. Error lain (jaringan/manifest) fatal agar isi lama
    // tidak tertimpa brankas kosong.
    !matches!(error, Error::WrongPassphrase | Error::NotFound(_))
}

/// Penanda brankas terakhir yang berhasil dibuka di perangkat ini:
/// channel + vault + revisi/jumlah isi manifest saat terakhir
/// terlihat. Bukan rahasia (tanpa nama berkas/passphrase), disimpan
/// per akun agar kunci -> buka lagi memuat manifest yang SAMA dan
/// tidak diam-diam jatuh ke brankas kosong lain (2026-12-15).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct VaultHint {
    channel_id: i64,
    vault_id: String,
    revision: u64,
    visible_count: usize,
}

/// Penjaga anti-kosong saat membuka lagi: bila penanda ada, vault
/// yang terbuka harus vault yang sama, dan isinya tidak boleh
/// menyusut pada revisi yang sama/lebih lama dari yang terakhir
/// terlihat di perangkat ini. Revisi lebih baru boleh lebih
/// sedikit (penghapusan sah dari perangkat lain). Pelanggaran =
/// error jelas, bukan brankas kosong yang ditampilkan seolah sah.
fn check_vault_hint(
    hint: &VaultHint,
    channel_id: Option<i64>,
    vault_id: &str,
    revision: u64,
    visible_count: usize,
) -> Result<()> {
    if channel_id != Some(hint.channel_id) || vault_id != hint.vault_id {
        return Err(Error::Telegram(
            "Brankas yang ditemukan bukan brankas terakhir yang dibuka di HP ini, jadi tidak dibuka agar isi lama tidak tertimpa brankas kosong. Periksa internet lalu coba lagi; bila memang ingin mulai baru, pakai Reset di bawah field passphrase."
                .into(),
        ));
    }
    if revision <= hint.revision && visible_count < hint.visible_count {
        return Err(Error::Telegram(format!(
            "Isi brankas yang terbaca lebih sedikit ({visible_count}) dari terakhir terlihat di HP ini ({}), jadi tidak ditampilkan sebagai kosong. Periksa internet lalu coba lagi.",
            hint.visible_count
        )));
    }
    Ok(())
}

/// Pilih vault yang dibuka dari kandidat yang sama-sama terbuka
/// dengan passphrase yang sama. Vault penanda dipilih bila isinya
/// masih utuh; bila vault penanda terbaca menyusut/kosong padahal
/// vault lain berisi, vault paling berisi yang dipilih agar isinya
/// dipulihkan (diserap), bukan ditolak sebagai kosong
/// (terbaca 0 dari terakhir 6, 2026-12-15).
/// `stats`: (channel_id, vault_id, revision, visible_count).
fn pick_chosen_vault(hint: Option<&VaultHint>, stats: &[(Option<i64>, &str, u64, usize)]) -> usize {
    let richest = stats
        .iter()
        .enumerate()
        .max_by_key(|(_, (_, _, revision, visible))| (*visible, *revision))
        .map(|(i, _)| i)
        .unwrap_or(0);
    let Some(hint) = hint else {
        return richest;
    };
    let Some(hint_pos) = stats.iter().position(|(channel_id, vault_id, _, _)| {
        *channel_id == Some(hint.channel_id) && *vault_id == hint.vault_id
    }) else {
        return richest;
    };
    let (_, _, revision, visible) = stats[hint_pos];
    if visible >= hint.visible_count || revision > hint.revision {
        hint_pos
    } else {
        richest
    }
}

/// Path foto profil yang diterima core: berkas lokal biasa saja.
/// `content://` Android disalin ke cache oleh shell sebelum sampai
/// sini; bila tetap sampai, tolak dengan pesan yang menunjuk sebab
/// sebenarnya, bukan "berkas tidak ditemukan" yang menyesatkan.
fn normalize_profile_photo_path(path: &str) -> Result<PathBuf> {
    let path = path.trim();
    if path.is_empty() {
        return Err(Error::InvalidInput("Path foto profil kosong.".into()));
    }
    if path.starts_with("content://") {
        return Err(Error::InvalidInput(
            "Foto dari galeri (content://) harus disalin aplikasi ke cache dulu sebelum dipasang sebagai foto profil."
                .into(),
        ));
    }
    if let Some(rest) = path.strip_prefix("file://") {
        return Ok(PathBuf::from(rest));
    }
    if path.contains("://") {
        return Err(Error::InvalidInput(
            "Foto profil harus berkas lokal, bukan URL.".into(),
        ));
    }
    Ok(PathBuf::from(path))
}

/// Path tujuan unduhan yang diterima core: berkas lokal biasa saja.
/// Dialog simpan Android mengembalikan URI `content://`; shell
/// mendekripsi ke berkas sementara cache lalu menyalinnya ke URI
/// itu lewat ContentResolver. Bila URI tetap sampai ke core, tolak
/// dengan pesan jelas, jangan perlakukan sebagai path (di HP itu
/// gagal "Read-only file system (os error 30)").
fn normalize_download_dest_path(path: &str) -> Result<PathBuf> {
    let path = path.trim();
    if path.is_empty() {
        return Err(Error::InvalidInput("Path tujuan unduhan kosong.".into()));
    }
    if path.starts_with("content://") {
        return Err(Error::InvalidInput(
            "Tujuan simpan Android (content://) harus ditulis aplikasi lewat ContentResolver, bukan sebagai path berkas."
                .into(),
        ));
    }
    if let Some(rest) = path.strip_prefix("file://") {
        return Ok(PathBuf::from(rest));
    }
    if path.contains("://") {
        return Err(Error::InvalidInput(
            "Tujuan unduhan harus berkas lokal, bukan URL.".into(),
        ));
    }
    Ok(PathBuf::from(path))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct AccountRecord {
    id: String,
    label: String,
    #[serde(default)]
    phone: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Registry {
    active_id: String,
    accounts: Vec<AccountRecord>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Credentials {
    api_id: i64,
    api_hash: String,
}

/// State aplikasi: satu instance dipakai bersama di balik Mutex shell,
/// jadi semua operasi berjalan serial (disengaja untuk v1).
pub struct PrivateCore {
    data_dir: PathBuf,
    registry: Registry,
    credentials: Option<Credentials>,
    /// Koneksi Telegram saat vault belum terbuka / sedang login.
    /// Saat vault terbuka, koneksi dimiliki [`Vault`].
    tg: Option<TelegramDrive>,
    vault: Option<Vault>,
    /// Hanya di memori selama vault terbuka; tidak pernah ke disk.
    passphrase: Option<String>,
}

impl PrivateCore {
    /// Buat state di `data_dir` (folder data aplikasi dari Tauri).
    /// Memuat kredensial tersimpan bila ada; belum menyentuh jaringan.
    pub fn new(data_dir: PathBuf) -> Result<Self> {
        std::fs::create_dir_all(&data_dir)?;
        let registry = Self::load_or_migrate_registry(&data_dir)?;
        let active_dir = data_dir.join(ACCOUNTS_DIR).join(&registry.active_id);
        std::fs::create_dir_all(&active_dir)?;
        let credentials = Self::load_credentials(&active_dir)?;
        Ok(Self {
            data_dir,
            registry,
            credentials,
            tg: None,
            vault: None,
            passphrase: None,
        })
    }

    fn registry_path(data_dir: &Path) -> PathBuf {
        data_dir.join(ACCOUNTS_FILE)
    }

    fn account_dir(&self, id: &str) -> PathBuf {
        self.data_dir.join(ACCOUNTS_DIR).join(id)
    }

    fn active_dir(&self) -> PathBuf {
        self.account_dir(&self.registry.active_id)
    }

    /// Muat registry; instalasi lama (satu akun di root data_dir)
    /// dimigrasi menjadi akun pertama di `accounts/akun-1/`.
    fn load_or_migrate_registry(data_dir: &Path) -> Result<Registry> {
        let path = Self::registry_path(data_dir);
        if path.exists() {
            let raw = std::fs::read(&path)?;
            let registry: Registry = serde_json::from_slice(&raw)
                .map_err(|e| Error::InvalidInput(format!("registry akun rusak ({e})")))?;
            if registry.accounts.iter().any(|a| a.id == registry.active_id) {
                return Ok(registry);
            }
        }
        let registry = Registry {
            active_id: "akun-1".into(),
            accounts: vec![AccountRecord {
                id: "akun-1".into(),
                label: "Akun 1".into(),
                phone: None,
            }],
        };
        let dir = data_dir.join(ACCOUNTS_DIR).join("akun-1");
        std::fs::create_dir_all(&dir)?;
        for name in [CREDENTIALS_FILE, SESSION_FILE, INDEX_FILE] {
            let from = data_dir.join(name);
            let to = dir.join(name);
            if from.exists() && !to.exists() {
                std::fs::rename(&from, &to)?;
            }
        }
        let work_from = data_dir.join(WORK_DIR);
        let work_to = dir.join(WORK_DIR);
        if work_from.exists() && !work_to.exists() {
            std::fs::rename(&work_from, &work_to)?;
        }
        Self::write_registry(data_dir, &registry)?;
        Ok(registry)
    }

    fn write_registry(data_dir: &Path, registry: &Registry) -> Result<()> {
        let path = Self::registry_path(data_dir);
        let tmp = data_dir.join(format!("{ACCOUNTS_FILE}.tmp"));
        std::fs::write(&tmp, serde_json::to_vec_pretty(registry)?)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))?;
        }
        std::fs::rename(&tmp, &path)?;
        Ok(())
    }

    fn save_registry(&self) -> Result<()> {
        Self::write_registry(&self.data_dir, &self.registry)
    }

    fn accounts_state(&self) -> AccountsState {
        AccountsState {
            active_id: self.registry.active_id.clone(),
            accounts: self
                .registry
                .accounts
                .iter()
                .map(|a| AccountInfo {
                    id: a.id.clone(),
                    label: a.label.clone(),
                    phone: a.phone.clone(),
                    active: a.id == self.registry.active_id,
                    has_credentials: self.account_dir(&a.id).join(CREDENTIALS_FILE).exists(),
                })
                .collect(),
        }
    }

    fn close_session(&mut self) {
        self.wipe_previews_and_thumbs();
        self.vault = None;
        self.tg = None;
        self.passphrase = None;
    }

    fn activate(&mut self, id: &str) -> Result<()> {
        self.close_session();
        self.registry.active_id = id.to_string();
        std::fs::create_dir_all(self.active_dir())?;
        self.credentials = Self::load_credentials(&self.active_dir())?;
        self.save_registry()
    }

    /// Daftar akun + akun aktif.
    pub async fn list_accounts(&mut self) -> Result<AccountsState> {
        Ok(self.accounts_state())
    }

    /// Tambah akun baru (kosong) dan langsung aktifkan; frontend
    /// melanjutkan ke setup kredensial + login untuk akun ini.
    pub async fn add_account(&mut self, label: Option<String>) -> Result<AccountsState> {
        let mut n = self.registry.accounts.len() + 1;
        let mut id = format!("akun-{n}");
        while self.registry.accounts.iter().any(|a| a.id == id) {
            n += 1;
            id = format!("akun-{n}");
        }
        let label = label
            .map(|l| l.trim().to_string())
            .filter(|l| !l.is_empty())
            .unwrap_or_else(|| format!("Akun {n}"));
        self.registry.accounts.push(AccountRecord {
            id: id.clone(),
            label,
            phone: None,
        });
        self.activate(&id)?;
        Ok(self.accounts_state())
    }

    /// Ganti akun aktif; vault akun lama dikunci, passphrase dibuang.
    pub async fn switch_account(&mut self, account_id: String) -> Result<AccountsState> {
        if !self.registry.accounts.iter().any(|a| a.id == account_id) {
            return Err(Error::NotFound(format!("akun {account_id}")));
        }
        if account_id != self.registry.active_id {
            self.activate(&account_id)?;
        }
        Ok(self.accounts_state())
    }

    /// Hapus akun dari perangkat ini: kredensial, sesi, indeks lokal
    /// akun itu dibuang. Channel privat + isi vault di Telegram TIDAK
    /// dihapus. Menghapus akun terakhir membuat akun kosong baru.
    pub async fn remove_account(&mut self, account_id: String) -> Result<AccountsState> {
        if !self.registry.accounts.iter().any(|a| a.id == account_id) {
            return Err(Error::NotFound(format!("akun {account_id}")));
        }
        let was_active = account_id == self.registry.active_id;
        if was_active {
            self.close_session();
        }
        self.registry.accounts.retain(|a| a.id != account_id);
        // Registry disimpan DULU, baru folder data dibuang: bila
        // penghapusan folder gagal, akun tetap hilang dari daftar
        // (dan sesudah aplikasi dibuka lagi), bukan muncul lagi
        // lengkap dengan profilnya seperti sebelumnya.
        if self.registry.accounts.is_empty() {
            // Akun kosong pengganti memakai id BARU, bukan id akun
            // yang baru dihapus: id sama membuat UI/profil lama
            // terlihat seperti akun terhapus masih ada.
            let fresh_id = format!(
                "akun-baru-{}",
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_millis())
                    .unwrap_or(0)
            );
            self.registry.accounts.push(AccountRecord {
                id: fresh_id.clone(),
                label: "Akun baru".into(),
                phone: None,
            });
            self.activate(&fresh_id)?;
        } else if was_active {
            let next = self.registry.accounts[0].id.clone();
            self.activate(&next)?;
        } else {
            self.save_registry()?;
        }
        let dir = self.account_dir(&account_id);
        if dir.exists() {
            std::fs::remove_dir_all(&dir)?;
        }
        Ok(self.accounts_state())
    }

    /// Ganti label lokal satu akun di registry perangkat ini.
    /// Hanya nama tampilan di aplikasi; profil Telegram, sesi, dan
    /// vault akun itu tidak disentuh, termasuk bila akunnya aktif.
    pub async fn rename_account(
        &mut self,
        account_id: String,
        label: String,
    ) -> Result<AccountsState> {
        let label = label.trim().to_string();
        if label.is_empty() {
            return Err(Error::InvalidInput("Nama akun tidak boleh kosong.".into()));
        }
        if label.chars().count() > 64 {
            return Err(Error::InvalidInput(
                "Nama akun maksimal 64 karakter.".into(),
            ));
        }
        let record = self
            .registry
            .accounts
            .iter_mut()
            .find(|a| a.id == account_id)
            .ok_or_else(|| Error::NotFound(format!("akun {account_id}")))?;
        let previous = std::mem::replace(&mut record.label, label);
        if let Err(e) = self.save_registry() {
            // Registry di disk masih label lama; samakan lagi memori
            // agar UI tidak menampilkan nama yang tidak tersimpan.
            if let Some(record) = self
                .registry
                .accounts
                .iter_mut()
                .find(|a| a.id == account_id)
            {
                record.label = previous;
            }
            return Err(e);
        }
        Ok(self.accounts_state())
    }

    fn credentials_path(data_dir: &Path) -> PathBuf {
        data_dir.join(CREDENTIALS_FILE)
    }
    fn session_path(&self) -> PathBuf {
        self.active_dir().join(SESSION_FILE)
    }
    fn index_path(&self) -> PathBuf {
        self.active_dir().join(INDEX_FILE)
    }
    fn work_dir(&self) -> PathBuf {
        self.active_dir().join(WORK_DIR)
    }
    fn preview_dir(&self) -> PathBuf {
        self.work_dir().join(PREVIEW_DIR)
    }
    fn thumb_dir(&self) -> PathBuf {
        self.work_dir().join(THUMB_DIR)
    }
    /// Id channel vault yang terakhir berhasil dibuka akun ini.
    /// Hanya petunjuk urutan coba: penemuan tetap mencoba semua
    /// channel privat berjudul sama dan memilih yang paling berisi,
    /// jadi id basi tidak bisa menyembunyikan isi.
    fn saved_channel_id(&self) -> Option<i64> {
        let raw = std::fs::read(self.active_dir().join(CHANNEL_FILE)).ok()?;
        let value: serde_json::Value = serde_json::from_slice(&raw).ok()?;
        value.get("channelId")?.as_i64()
    }
    fn save_channel_id(&self, channel_id: i64) {
        let dir = self.active_dir();
        let _ = std::fs::create_dir_all(&dir);
        let _ = std::fs::write(
            dir.join(CHANNEL_FILE),
            serde_json::json!({ "channelId": channel_id }).to_string(),
        );
    }
    fn load_vault_hint(&self) -> Option<VaultHint> {
        let raw = std::fs::read(self.active_dir().join(VAULT_HINT_FILE)).ok()?;
        serde_json::from_slice(&raw).ok()
    }
    fn save_vault_hint(&self, hint: &VaultHint) {
        let dir = self.active_dir();
        let _ = std::fs::create_dir_all(&dir);
        if let Ok(raw) = serde_json::to_vec(hint) {
            let _ = std::fs::write(dir.join(VAULT_HINT_FILE), raw);
        }
    }
    /// Catat penanda dari vault yang sedang terbuka (dipanggil
    /// sesudah buka/buat/reset, sesudah mutasi isi, dan saat kunci).
    fn remember_open_vault(&self) {
        if let Some(vault) = &self.vault {
            if let Some(channel_id) = vault.channel_id() {
                self.save_vault_hint(&VaultHint {
                    channel_id,
                    vault_id: vault.vault_id().to_string(),
                    revision: vault.manifest().revision,
                    visible_count: vault.manifest().visible_count(),
                });
                self.save_channel_id(channel_id);
            }
        }
    }
    /// Buang salinan preview saja. Thumbnail TIDAK ikut dibuang di
    /// sini: menutup preview sebelumnya menghapus cache thumbnail
    /// sehingga thumbnail di daftar hilang.
    fn wipe_previews(&self) {
        let _ = std::fs::remove_dir_all(self.preview_dir());
    }

    /// Buang preview + thumbnail (plaintext sementara) saat brankas
    /// dikunci / sesi ditutup / akun diganti.
    fn wipe_previews_and_thumbs(&self) {
        self.wipe_previews();
        let _ = std::fs::remove_dir_all(self.thumb_dir());
    }

    fn shares_path(&self) -> PathBuf {
        self.active_dir().join(SHARES_FILE)
    }
    fn load_shares(&self) -> Result<Vec<ShareRecord>> {
        load_shares_from(&self.shares_path())
    }
    fn save_shares(&self, shares: &[ShareRecord]) -> Result<()> {
        save_shares_to(&self.active_dir(), &self.shares_path(), shares)
    }

    fn local_profile_path(&self) -> PathBuf {
        self.active_dir().join(LOCAL_PROFILE_FILE)
    }
    fn load_local_profile(&self) -> LocalProfile {
        std::fs::read(self.local_profile_path())
            .ok()
            .and_then(|raw| serde_json::from_slice(&raw).ok())
            .unwrap_or_default()
    }
    fn save_local_profile(&self, profile: &LocalProfile) -> Result<()> {
        let dir = self.active_dir();
        std::fs::create_dir_all(&dir)?;
        std::fs::write(self.local_profile_path(), serde_json::to_vec(profile)?)?;
        Ok(())
    }
    /// Terapkan penimpa lokal Private di atas profil Telegram:
    /// nama/bio/foto lokal menang, username/nomor tetap Telegram.
    fn apply_local_profile(&self, mut profile: UserProfile) -> UserProfile {
        let local = self.load_local_profile();
        let is_override = local.is_override();
        if let Some(first) = local.first_name.filter(|v| !v.trim().is_empty()) {
            profile.first_name = first;
        }
        if local.last_name.is_some() {
            profile.last_name = local.last_name.filter(|v| !v.trim().is_empty());
        }
        if local.bio.is_some() {
            profile.bio = local.bio.filter(|v| !v.trim().is_empty());
        }
        if let Some(photo_file) = &local.photo_file {
            let path = self.active_dir().join(photo_file);
            if path.is_file() {
                profile.photo_path = Some(path.to_string_lossy().into_owned());
            }
        }
        profile.local_override = is_override;
        profile
    }

    fn load_credentials(data_dir: &Path) -> Result<Option<Credentials>> {
        let path = Self::credentials_path(data_dir);
        if !path.exists() {
            return Ok(None);
        }
        let raw = std::fs::read(&path)?;
        let creds: Credentials = serde_json::from_slice(&raw).map_err(|e| {
            Error::InvalidInput(format!(
                "file kredensial tersimpan rusak ({e}); hapus data aplikasi lalu setup ulang"
            ))
        })?;
        Ok(Some(creds))
    }

    fn save_credentials(&self, creds: &Credentials) -> Result<()> {
        let dir = self.active_dir();
        std::fs::create_dir_all(&dir)?;
        let path = Self::credentials_path(&dir);
        let tmp = dir.join(format!("{CREDENTIALS_FILE}.tmp"));
        std::fs::write(&tmp, serde_json::to_vec_pretty(creds)?)?;
        // api_hash setara kata sandi aplikasi: batasi ke pemilik saja.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))?;
        }
        std::fs::rename(&tmp, &path)?;
        Ok(())
    }

    /// Simpan kredensial API milik user (dari my.telegram.org).
    /// Mengganti kredensial menutup vault/koneksi yang sedang jalan,
    /// karena sesi lama terikat kredensial lama.
    pub async fn setup_credentials(&mut self, api_id: i64, api_hash: String) -> Result<()> {
        let api_hash = api_hash.trim().to_string();
        if api_id <= 0 || api_id > i64::from(i32::MAX) {
            return Err(Error::InvalidInput(
                "api_id harus angka positif dari my.telegram.org".into(),
            ));
        }
        if api_hash.len() < 16 {
            return Err(Error::InvalidInput(
                "api_hash terlihat terlalu pendek; salin ulang dari my.telegram.org".into(),
            ));
        }
        let creds = Credentials { api_id, api_hash };
        if self.credentials.as_ref() != Some(&creds) {
            self.vault = None;
            self.tg = None;
            self.passphrase = None;
        }
        self.save_credentials(&creds)?;
        self.credentials = Some(creds);
        Ok(())
    }

    /// Pastikan koneksi Telegram ada (belum tentu login).
    async fn ensure_tg(&mut self) -> Result<&mut TelegramDrive> {
        if self.tg.is_none() {
            let creds = self.credentials.clone().ok_or_else(|| {
                Error::InvalidInput(
                    "kredensial API belum disimpan; isi api_id/api_hash dulu".into(),
                )
            })?;
            let tg =
                TelegramDrive::connect(creds.api_id as i32, &creds.api_hash, &self.session_path())
                    .await?;
            self.tg = Some(tg);
        }
        Ok(self.tg.as_mut().expect("tg baru saja diisi"))
    }

    /// Status untuk layar awal. Bila kredensial ada, ini mencoba
    /// menyambung dan memeriksa sesi + keberadaan vault; kegagalan
    /// jaringan dilaporkan sebagai `authorized: false` (frontend jatuh
    /// ke alur login manual yang akan menampilkan error aslinya).
    pub async fn app_status(&mut self) -> Result<AppStatus> {
        if self.vault.is_some() {
            return Ok(AppStatus {
                has_credentials: true,
                authorized: true,
                vault_exists: true,
                vault_open: true,
            });
        }
        if self.credentials.is_none() {
            return Ok(AppStatus {
                has_credentials: false,
                authorized: false,
                vault_exists: false,
                vault_open: false,
            });
        }
        let authorized = match self.ensure_tg().await {
            Ok(tg) => tg.is_authorized().await.unwrap_or(false),
            Err(_) => false,
        };
        // Penanda brankas terakhir di HP ini cukup membuktikan
        // vault ada: lewati pindaian channel penuh agar layar
        // passphrase + prompt sidik jari muncul lebih cepat.
        // Tanpa penanda (install ulang) pindaian tetap jalan.
        let mut vault_exists = authorized && self.load_vault_hint().is_some();
        if authorized && !vault_exists {
            if let Some(tg) = self.tg.as_mut() {
                // Hanya mencari, tidak membuat channel. Semua channel
                // privat berjudul sama (utama + arsip) diperiksa: isi
                // bisa ada di channel sisa percobaan lama mana pun.
                // Error penemuan/header TIDAK dilaporkan sebagai
                // "vault tidak ada" — itu mengarahkan UI ke pembuatan
                // brankas baru padahal isi lama mungkin ada. Anggap
                // ada; set_passphrase akan mengulang penemuan dan
                // menaikkan error aslinya bila memang gagal.
                match tg.find_private_channels(VAULT_CHANNEL_TITLE).await {
                    Ok(candidates) => {
                        for candidate in candidates {
                            let mut probe = tg.fork();
                            if probe.select_channel(candidate.id).is_err() {
                                vault_exists = true;
                                break;
                            }
                            match Vault::header_exists(&probe).await {
                                Ok(true) | Err(_) => {
                                    vault_exists = true;
                                    break;
                                }
                                Ok(false) => {}
                            }
                        }
                    }
                    Err(_) => vault_exists = true,
                }
            }
        }
        Ok(AppStatus {
            has_credentials: true,
            authorized,
            vault_exists,
            vault_open: false,
        })
    }

    /// Mulai login: kirim kode OTP ke aplikasi Telegram user.
    /// Bila sesi tersimpan masih sah, langsung `Done` tanpa OTP.
    pub async fn login_start(&mut self, phone: String) -> Result<LoginStep> {
        if self.vault.is_some() {
            return Ok(LoginStep::Done);
        }
        let phone = phone.trim().replace([' ', '-'], "");
        let digits = phone.strip_prefix('+').unwrap_or(&phone);
        if digits.len() < 9 || digits.len() > 16 || !digits.chars().all(|c| c.is_ascii_digit()) {
            return Err(Error::InvalidInput(
                "Nomor telepon harus format internasional, contoh +6281234567890.".into(),
            ));
        }
        // Any failure drops the connection: the next tap on "Coba lagi"
        // must start from a fresh socket, not reuse a dead one (the
        // `read 0 bytes` failure mode).
        let result = async {
            let tg = self.ensure_tg().await?;
            match tg.is_authorized().await {
                Ok(true) => return Ok(LoginStep::Done),
                Ok(false) => {}
                Err(_) => {
                    // Dead socket from an earlier connect; rebuild once.
                    self.tg = None;
                    let tg = self.ensure_tg().await?;
                    if tg.is_authorized().await? {
                        return Ok(LoginStep::Done);
                    }
                }
            }
            let tg = self.tg.as_mut().expect("tg ada setelah ensure_tg");
            tg.request_login_code(&phone).await?;
            Ok(LoginStep::CodeRequired)
        }
        .await;
        match result {
            Ok(step) => {
                if step == LoginStep::CodeRequired {
                    if let Some(record) = self
                        .registry
                        .accounts
                        .iter_mut()
                        .find(|a| a.id == self.registry.active_id)
                    {
                        record.phone = Some(phone);
                    }
                    let _ = self.save_registry();
                }
                Ok(step)
            }
            Err(e) => {
                self.tg = None;
                Err(e)
            }
        }
    }

    /// Kirim kode OTP; hasil bisa `PasswordRequired` untuk akun 2FA.
    pub async fn login_code(&mut self, code: String) -> Result<LoginStep> {
        if self.vault.is_some() {
            return Ok(LoginStep::Done);
        }
        let tg = self
            .tg
            .as_mut()
            .ok_or_else(|| Error::InvalidInput("belum ada proses login; minta kode dulu".into()))?;
        match tg.sign_in(code.trim()).await? {
            SignInOutcome::Done => Ok(LoginStep::Done),
            SignInOutcome::PasswordRequired { hint } => Ok(LoginStep::PasswordRequired { hint }),
        }
    }

    /// Kirim kata sandi verifikasi dua langkah.
    pub async fn login_2fa(&mut self, password: String) -> Result<LoginStep> {
        if self.vault.is_some() {
            return Ok(LoginStep::Done);
        }
        let tg = self
            .tg
            .as_mut()
            .ok_or_else(|| Error::InvalidInput("belum ada langkah 2FA yang menunggu".into()))?;
        tg.check_password(&password).await?;
        Ok(LoginStep::Done)
    }

    /// Pasang passphrase dan buka/buat vault di channel privat `Private`.
    ///
    /// - Vault sudah terbuka + passphrase sama: tidak ada yang berubah.
    /// - Vault sudah terbuka + passphrase beda: ditolak (ganti passphrase
    ///   vault yang sudah ada belum didukung; jangan sampai user mengira
    ///   passphrase-nya sudah berganti padahal belum).
    /// - Vault belum terbuka: wajib sudah login; channel dicari/dibuat,
    ///   lalu vault dibuka bila header ada, dibuat baru bila belum ada.
    ///   Passphrase salah untuk vault yang ada = error, dan koneksi
    ///   dibangun ulang dari sesi tersimpan pada percobaan berikutnya.
    pub async fn set_passphrase(&mut self, passphrase: String) -> Result<()> {
        // Spasi di ujung dari keyboard HP bukan bagian passphrase:
        // buat dan buka memakai bentuk yang sama persis.
        let passphrase = passphrase.trim().to_string();
        if passphrase.chars().count() < 8 {
            return Err(Error::InvalidInput(
                "passphrase minimal 8 karakter; frasa panjang lebih baik".into(),
            ));
        }
        if self.vault.is_some() {
            if self.passphrase.as_deref() == Some(passphrase.as_str()) {
                return Ok(());
            }
            return Err(Error::InvalidInput(
                "brankas sudah terbuka; ganti passphrase lewat Pengaturan > Brankas".into(),
            ));
        }

        // Sambung ulang dari sesi tersimpan bila perlu (mis. setelah
        // percobaan passphrase salah yang menghabiskan koneksi).
        let authorized = {
            let tg = self.ensure_tg().await?;
            tg.is_authorized().await?
        };
        if !authorized {
            return Err(Error::InvalidInput(
                "belum login ke Telegram; selesaikan login dulu".into(),
            ));
        }

        let mut tg = self.tg.take().expect("tg ada setelah ensure_tg");
        let index_path = self.index_path();
        let work_dir = self.work_dir();
        let hint = self.load_vault_hint();
        let saved_channel = hint
            .as_ref()
            .map(|h| h.channel_id)
            .or_else(|| self.saved_channel_id());
        let opened = async {
            // Coba SEMUA channel privat berjudul "Private": percobaan
            // lama bisa membuat channel kedua berjudul sama, dan
            // folder/berkas user ada di salah satunya. Memilih yang
            // pertama ketemu membuat isi terlihat hilang sesudah
            // install ulang (2026-12-15). Yang dipakai adalah vault
            // yang manifest-nya paling berisi; folder dari vault lain
            // yang se-passphrase digabungkan ke dalamnya.
            let mut candidates = tg.find_private_channels(VAULT_CHANNEL_TITLE).await?;
            if candidates.is_empty() && hint.is_some() {
                // Pernah ada brankas di HP ini tapi channelnya tidak
                // ditemukan: jangan buat channel/brankas kosong baru.
                return Err(Error::Telegram(
                    "Channel brankas terakhir tidak ditemukan, jadi brankas kosong baru tidak dibuat. Periksa internet/akun Telegram lalu coba lagi."
                        .into(),
                ));
            }
            if let Some(hint) = &hint {
                if !candidates.iter().any(|c| c.id == hint.channel_id) {
                    return Err(Error::Telegram(
                        "Channel brankas terakhir tidak ditemukan di daftar channel, jadi brankas lain yang mungkin kosong tidak dibuka. Periksa internet/akun Telegram lalu coba lagi."
                            .into(),
                    ));
                }
            }
            if candidates.is_empty() {
                candidates.push(
                    tg.create_private_channel(
                        VAULT_CHANNEL_TITLE,
                        "Private encrypted drive vault. Do not delete.",
                    )
                    .await?,
                );
            }
            // Channel yang terakhir berhasil dibuka dicoba duluan,
            // tapi tetap bukan satu-satunya yang diperiksa.
            candidates.sort_by_key(|c| Some(c.id) != saved_channel);
            let mut opened_vaults: Vec<Vault> = Vec::new();
            let mut saw_header = false;
            let mut last_error: Option<Error> = None;
            let mut fatal_error: Option<Error> = None;
            for candidate in &candidates {
                let mut probe = tg.fork();
                probe.select_channel(candidate.id)?;
                // Satu channel gagal diperiksa tidak menggagalkan
                // channel lain yang bisa dibuka; errornya hanya
                // naik bila tidak ada vault yang berhasil dibuka,
                // dan tidak pernah berubah jadi vault kosong baru.
                // Tanpa pindaian header terpisah: open_existing
                // memindai channel sekali untuk header+manifest.
                // NotFound berarti channel ini tidak berisi brankas.
                match Vault::open_existing(probe, &passphrase, &index_path, &work_dir).await {
                    Ok(vault) => {
                        saw_header = true;
                        opened_vaults.push(vault);
                    }
                    Err(e) => {
                        if !matches!(e, Error::NotFound(_)) {
                            saw_header = true;
                        }
                        if candidate_open_failure_is_fatal(&e) && fatal_error.is_none() {
                            fatal_error = Some(e);
                        } else if last_error.is_none() {
                            last_error = Some(e);
                        }
                    }
                }
            }
            // Satu channel gagal diperiksa tidak menggagalkan total
            // bila channel lain berhasil dibuka (unduhan 0 byte
            // satu dokumen, 2026-12-15). Penjaga penanda di bawah
            // tetap menolak hasil yang lebih kosong dari terakhir
            // terlihat. Error hanya naik bila tidak ada yang terbuka.
            if opened_vaults.is_empty() {
                if let Some(e) = fatal_error {
                    return Err(Error::Telegram(format!(
                        "Channel brankas tidak bisa diperiksa ({e}). Brankas baru/kosong tidak dibuat agar isi lama tidak tertimpa; periksa internet lalu coba lagi."
                    )));
                }
            }
            if opened_vaults.is_empty() {
                if saw_header || hint.is_some() {
                    return Err(last_error.unwrap_or(Error::WrongPassphrase));
                }
                // Belum ada vault di channel mana pun: buat di channel
                // pertama (yang tersimpan bila ada).
                let mut fresh = tg.fork();
                fresh.select_channel(candidates[0].id)?;
                return Vault::create_new(fresh, &passphrase, &index_path, &work_dir).await;
            }
            // Vault penanda dipilih bila isinya utuh. Bila vault
            // penanda terbaca menyusut/kosong, vault paling berisi
            // yang dipilih dan isi vault lain diserap ke dalamnya:
            // isi dipulihkan, bukan ditolak sebagai kosong
            // (terbaca 0 dari terakhir 6, 2026-12-15).
            let stats: Vec<(Option<i64>, &str, u64, usize)> = opened_vaults
                .iter()
                .map(|v| {
                    (
                        v.channel_id(),
                        v.vault_id(),
                        v.manifest().revision,
                        v.manifest().visible_count(),
                    )
                })
                .collect();
            let chosen_pos = pick_chosen_vault(hint.as_ref(), &stats);
            let mut chosen = opened_vaults.remove(chosen_pos);
            let chosen_revision = chosen.manifest().revision;
            let chosen_is_hint = hint.as_ref().is_some_and(|hint| {
                chosen.channel_id() == Some(hint.channel_id)
                    && chosen.vault_id() == hint.vault_id
            });
            let needs_absorb = hint
                .as_ref()
                .is_some_and(|hint| chosen.manifest().visible_count() < hint.visible_count);
            if needs_absorb {
                // Serap folder + berkas semua vault lain (salin part
                // antar-channel) sampai isi terakhir terlihat kembali.
                for other in opened_vaults {
                    let (other_tg, other_master, other_manifest) = other.into_parts();
                    chosen.absorb(other_tg, other_master, other_manifest).await?;
                }
            } else {
                // Ambil manifest vault lain lalu buang vault-nya
                // sebelum await: Index (RefCell) tidak Sync, future
                // harus Send. Folder saja digabung di jalur normal;
                // berkas channel lain tidak disalin tanpa kebutuhan
                // pemulihan agar membuka brankas tetap cepat.
                let other_manifests: Vec<_> =
                    opened_vaults.iter().map(|v| v.manifest().clone()).collect();
                drop(opened_vaults);
                for other_manifest in &other_manifests {
                    chosen.merge_folders_from(other_manifest).await?;
                }
            }
            if let Some(hint) = &hint {
                if chosen_is_hint {
                    check_vault_hint(
                        hint,
                        chosen.channel_id(),
                        chosen.vault_id(),
                        chosen_revision,
                        chosen.manifest().visible_count(),
                    )?;
                } else if chosen.manifest().visible_count() < hint.visible_count {
                    // Sudah diserap dari semua vault yang terbuka tapi
                    // isi tetap kurang: data memang tidak ditemukan,
                    // jangan tampilkan kosong seolah sah.
                    return Err(Error::Telegram(format!(
                        "Isi brankas yang terbaca ({}) masih lebih sedikit dari terakhir terlihat di HP ini ({}), dan tidak ditemukan di channel brankas lain. Jangan reset dulu; periksa internet/akun Telegram lalu coba lagi.",
                        chosen.manifest().visible_count(),
                        hint.visible_count
                    )));
                }
            }
            Ok(chosen)
        }
        .await;
        match opened {
            Ok(vault) => {
                self.vault = Some(vault);
                self.remember_open_vault();
                self.passphrase = Some(passphrase);
                Ok(())
            }
            Err(e) => {
                // Koneksi ikut terbuang bersama percobaan yang gagal;
                // ensure_tg() akan menyambung ulang dari file sesi.
                self.tg = None;
                Err(e)
            }
        }
    }

    /// Reset brankas akun aktif: header + manifest lama di channel
    /// dihapus, brankas baru dibuat dengan passphrase baru, lalu
    /// langsung terbuka. Wajib konfirmasi ketik persis `RESET` dari UI
    /// karena berkas lama tidak bisa dibuka lagi sesudah ini (part
    /// terenkripsinya tertinggal yatim di channel). Jalan keluar bila
    /// header lama dari percobaan pertama mengunci passphrase yang
    /// benar, atau passphrase memang lupa.
    pub async fn reset_vault(
        &mut self,
        confirmation: String,
        new_passphrase: String,
    ) -> Result<()> {
        if confirmation.trim() != "RESET" {
            return Err(Error::InvalidInput(
                "reset dibatalkan: ketik RESET persis untuk mengonfirmasi".into(),
            ));
        }
        let new_passphrase = new_passphrase.trim().to_string();
        if new_passphrase.chars().count() < 8 {
            return Err(Error::InvalidInput(
                "passphrase baru minimal 8 karakter; frasa panjang lebih baik".into(),
            ));
        }
        let was_open = self.vault.is_some();
        if let Some(vault) = self.vault.take() {
            self.tg = Some(vault.into_telegram());
        }
        self.passphrase = None;
        let authorized = {
            let tg = self.ensure_tg().await?;
            was_open || tg.is_authorized().await?
        };
        if !authorized {
            return Err(Error::InvalidInput(
                "belum login ke Telegram; selesaikan login dulu".into(),
            ));
        }
        let mut tg = self.tg.take().expect("tg ada setelah ensure_tg");
        let index_path = self.index_path();
        let work_dir = self.work_dir();
        let saved_channel = self.saved_channel_id();
        let reset = async {
            // Reset channel yang benar-benar berisi vault bila ada
            // beberapa channel berjudul sama (utama + arsip), yang
            // terakhir berhasil dibuka didahulukan; kalau tidak ada
            // header di mana pun, pakai kandidat pertama / buat baru.
            // Error penemuan/header naik: reset tidak boleh mendarat
            // di channel kosong yang salah hanya karena channel
            // berisi gagal diperiksa.
            let mut candidates = tg.find_private_channels(VAULT_CHANNEL_TITLE).await?;
            candidates.sort_by_key(|c| Some(c.id) != saved_channel);
            let mut target = None;
            for candidate in &candidates {
                let mut probe = tg.fork();
                probe.select_channel(candidate.id)?;
                if Vault::header_exists(&probe).await? {
                    target = Some(candidate.id);
                    break;
                }
            }
            match target.or_else(|| candidates.first().map(|c| c.id)) {
                Some(id) => tg.select_channel(id)?,
                None => {
                    tg.create_private_channel(
                        VAULT_CHANNEL_TITLE,
                        "Private encrypted drive vault. Do not delete.",
                    )
                    .await?;
                }
            }
            Vault::reset(tg, &new_passphrase, &index_path, &work_dir).await
        }
        .await;
        match reset {
            Ok(vault) => {
                self.vault = Some(vault);
                self.remember_open_vault();
                self.passphrase = Some(new_passphrase);
                Ok(())
            }
            Err(e) => {
                self.tg = None;
                Err(e)
            }
        }
    }

    /// Kunci vault: buang vault + passphrase dari state. Koneksi
    /// Telegram dikembalikan ke facade agar buka lagi tidak perlu OTP.
    pub async fn lock_vault(&mut self) -> Result<()> {
        // Kunci hanya mengunci sesi: catat penanda vault ini agar
        // buka lagi memuat manifest yang sama, bukan yang kosong.
        self.remember_open_vault();
        self.wipe_previews_and_thumbs();
        if let Some(vault) = self.vault.take() {
            self.tg = Some(vault.into_telegram());
        }
        self.passphrase = None;
        Ok(())
    }

    /// Koneksi untuk operasi profil: vault terbuka meminjamkan
    /// koneksinya (vault tetap terbuka), selain itu koneksi login
    /// yang ada/dibangun dari sesi tersimpan. Wajib sudah login;
    /// profil tidak pernah mengubah/menghapus sesi.
    async fn profile_telegram(&mut self) -> Result<&TelegramDrive> {
        // is_some + expect disengaja: if-let meminjam self.vault
        // melewati ensure_tg() di bawah dan ditolak borrow checker.
        #[allow(clippy::unnecessary_unwrap)]
        if self.vault.is_some() {
            return Ok(self.vault.as_ref().expect("vault ada").telegram());
        }
        let authorized = {
            let tg = self.ensure_tg().await?;
            tg.is_authorized().await?
        };
        if !authorized {
            return Err(Error::InvalidInput(
                "belum login ke Telegram; selesaikan login dulu untuk melihat profil".into(),
            ));
        }
        Ok(self.tg.as_ref().expect("tg ada setelah ensure_tg"))
    }

    /// Profil akun aktif untuk ditampilkan di Private. Awalnya
    /// disinkronkan dari Telegram (nama/bio/foto); bila pengguna
    /// mengubahnya di Pengaturan, penimpa lokal Private yang menang
    /// dan akun Telegram tidak berubah. Kegagalan unduh foto
    /// Telegram tidak menggagalkan profil: cache lama dipakai.
    pub async fn get_profile(&mut self) -> Result<UserProfile> {
        let profile: UserProfile = self.profile_telegram().await?.get_profile().await?.into();
        let profile = self.with_profile_photo(profile).await;
        Ok(self.apply_local_profile(profile))
    }

    async fn with_profile_photo(&mut self, mut profile: UserProfile) -> UserProfile {
        let dest = self.work_dir().join("profile-photo.jpg");
        let downloaded = match self.profile_telegram().await {
            Ok(tg) => tg.download_profile_photo(&dest).await.ok().flatten(),
            Err(_) => None,
        };
        profile.photo_path = downloaded
            .or_else(|| dest.exists().then(|| dest.clone()))
            .map(|path| path.to_string_lossy().into_owned());
        profile
    }

    /// Ubah nama depan/belakang + bio khusus di Private saja.
    /// Disimpan lokal per akun di HP; akun Telegram TIDAK diubah.
    /// Mengembalikan profil tampilan terbaru (Telegram + penimpa
    /// lokal). Bila Telegram sedang tidak terjangkau tapi penimpa
    /// lokal sudah ada, perubahan lokal tetap disimpan.
    pub async fn update_profile(
        &mut self,
        first_name: String,
        last_name: String,
        bio: String,
    ) -> Result<UserProfile> {
        let first_name = first_name.trim().to_string();
        let last_name = last_name.trim().to_string();
        let bio = bio.trim().to_string();
        if first_name.is_empty() || first_name.chars().count() > 64 {
            return Err(Error::InvalidInput(
                "Nama depan wajib diisi, maksimal 64 karakter.".into(),
            ));
        }
        if last_name.chars().count() > 64 {
            return Err(Error::InvalidInput(
                "Nama belakang maksimal 64 karakter.".into(),
            ));
        }
        if bio.chars().count() > 70 {
            return Err(Error::InvalidInput("Bio maksimal 70 karakter.".into()));
        }
        let mut local = self.load_local_profile();
        local.first_name = Some(first_name);
        local.last_name = Some(last_name);
        local.bio = Some(bio);
        self.save_local_profile(&local)?;
        match self.get_profile().await {
            Ok(profile) => Ok(profile),
            Err(e) => {
                // Perubahan lokal sudah tersimpan; jangan laporkan
                // gagal hanya karena sinkron Telegram sedang putus.
                let _ = e;
                Ok(self.apply_local_profile(UserProfile {
                    first_name: String::new(),
                    last_name: None,
                    username: None,
                    bio: None,
                    phone: None,
                    photo_path: None,
                    local_override: false,
                }))
            }
        }
    }

    /// Hapus penimpa lokal Private: nama/bio/foto kembali mengikuti
    /// akun Telegram persis seperti awal sinkron.
    pub async fn clear_local_profile(&mut self) -> Result<UserProfile> {
        let local = self.load_local_profile();
        if let Some(photo_file) = &local.photo_file {
            let _ = std::fs::remove_file(self.active_dir().join(photo_file));
        }
        let _ = std::fs::remove_file(self.local_profile_path());
        self.get_profile().await
    }

    /// Pasang foto akun khusus di Private saja: berkas disalin ke
    /// folder data akun ini di HP, foto profil Telegram TIDAK
    /// diubah. Path `content://` Android harus sudah disalin shell
    /// ke cache; core menolaknya dengan pesan jelas (lihat
    /// `normalize_profile_photo_path`).
    pub async fn set_profile_photo(&mut self, path: String) -> Result<()> {
        let path = normalize_profile_photo_path(&path)?;
        let metadata = std::fs::metadata(&path)
            .map_err(|_| Error::NotFound("berkas foto tidak ditemukan".into()))?;
        if !metadata.is_file() || metadata.len() == 0 {
            return Err(Error::InvalidInput(
                "Berkas foto kosong atau bukan berkas.".into(),
            ));
        }
        let ext = path
            .extension()
            .map(|e| e.to_string_lossy().to_ascii_lowercase())
            .filter(|e| ["jpg", "jpeg", "png", "webp"].contains(&e.as_str()))
            .ok_or_else(|| Error::InvalidInput("Foto harus gambar JPG, PNG, atau WebP.".into()))?;
        let dir = self.active_dir();
        std::fs::create_dir_all(&dir)?;
        let photo_file = format!("{LOCAL_PROFILE_PHOTO_PREFIX}.{ext}");
        let dest = dir.join(&photo_file);
        // Salin ke sementara lalu rename agar foto lama tidak rusak
        // bila penyalinan terputus di tengah.
        let tmp = dir.join(format!("{LOCAL_PROFILE_PHOTO_PREFIX}.tmp"));
        std::fs::copy(&path, &tmp)?;
        std::fs::rename(&tmp, &dest)?;
        let mut local = self.load_local_profile();
        if let Some(old) = &local.photo_file {
            if *old != photo_file {
                let _ = std::fs::remove_file(dir.join(old));
            }
        }
        local.photo_file = Some(photo_file);
        self.save_local_profile(&local)
    }

    fn vault_mut(&mut self) -> Result<&mut Vault> {
        self.vault.as_mut().ok_or_else(|| {
            Error::InvalidInput("vault belum terbuka; login lalu masukkan passphrase dulu".into())
        })
    }

    fn entry_or_err(vault: &Vault, id: &str) -> Result<FileEntry> {
        vault
            .manifest()
            .get(id)
            .map(FileEntry::from)
            .ok_or_else(|| Error::NotFound(id.to_string()))
    }

    /// Isi satu folder (`None` = root), folder dulu lalu nama.
    /// Frontend berjalan rekursif dari root untuk membangun pohonnya.
    pub async fn list_files(&mut self, folder_id: Option<String>) -> Result<Vec<FileEntry>> {
        let vault = self.vault_mut()?;
        Ok(vault
            .list(folder_id.as_deref())?
            .iter()
            .map(FileEntry::from)
            .collect())
    }

    pub async fn create_folder(
        &mut self,
        name: String,
        parent_id: Option<String>,
    ) -> Result<FileEntry> {
        let vault = self.vault_mut()?;
        let id = vault.create_folder(name.trim(), parent_id).await?;
        let entry = Self::entry_or_err(vault, &id);
        self.remember_open_vault();
        entry
    }

    /// Unggah file lokal (path dari dialog file) ke folder tujuan.
    /// Nama file diambil dari nama file lokalnya.
    pub async fn upload_file(
        &mut self,
        local_path: String,
        folder_id: Option<String>,
    ) -> Result<FileEntry> {
        self.upload_file_with_progress(local_path, folder_id, None, Arc::new(|_| {}))
            .await
    }

    /// Seperti `upload_file`, tapi `on_progress` dipanggil berkala
    /// dengan byte plaintext yang sudah terunggah dari totalnya,
    /// agar UI menampilkan persen + MB selama unggah berjalan.
    pub async fn upload_file_with_progress(
        &mut self,
        local_path: String,
        folder_id: Option<String>,
        thumb_path: Option<String>,
        on_progress: Arc<dyn Fn(Progress) + Send + Sync>,
    ) -> Result<FileEntry> {
        let path = PathBuf::from(&local_path);
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .filter(|n| !n.trim().is_empty())
            .ok_or_else(|| Error::InvalidInput("path berkas tidak valid".into()))?;
        if !path.is_file() {
            return Err(Error::NotFound(format!("berkas lokal {name}")));
        }
        let mime = guess_mime(&name).map(str::to_string);
        // Thumbnail kecil dari shell (Android BitmapFactory); gagal
        // baca thumbnail tidak menggagalkan unggahan berkasnya.
        let thumb = thumb_path.and_then(|thumb_path| {
            let bytes = std::fs::read(&thumb_path).ok()?;
            if bytes.is_empty() || bytes.len() > 1024 * 1024 {
                return None;
            }
            Some((bytes, "image/jpeg".to_string()))
        });
        let vault = self.vault_mut()?;
        let id = vault
            .upload_file(&path, folder_id, &name, mime, thumb, &on_progress)
            .await?;
        let entry = Self::entry_or_err(vault, &id);
        self.remember_open_vault();
        entry
    }

    /// Unduh + dekripsi file ke `dest_path` (path dari dialog simpan).
    /// Bila `dest_path` adalah folder yang ada, nama file aslinya
    /// dipakai di dalam folder itu. Mengembalikan path akhir.
    pub async fn download_file(&mut self, file_id: String, dest_path: String) -> Result<String> {
        let vault = self.vault_mut()?;
        let entry = Self::entry_or_err(vault, &file_id)?;
        if entry.is_folder {
            return Err(Error::InvalidInput(
                "folder tidak bisa diunduh sebagai satu file".into(),
            ));
        }
        let mut dest = normalize_download_dest_path(&dest_path)?;
        if dest.is_dir() {
            dest.push(&entry.name);
        }
        if let Some(parent) = dest.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        vault.download_file(&file_id, &dest, &|_| {}).await?;
        Ok(dest.to_string_lossy().into_owned())
    }

    /// Dekripsi berkas gambar/suara/video ke salinan sementara di
    /// folder privat aplikasi untuk diputar/dilihat di dalam aplikasi.
    /// Salinan di-cache per berkas selama brankas terbuka (geser
    /// bolak-balik antar gambar tidak mengunduh ulang dan tidak
    /// memicu FLOOD_WAIT), lalu dibuang saat brankas dikunci /
    /// akun diganti / `clear_previews` — plaintext tidak tertinggal
    /// di penyimpanan bersama HP.
    pub async fn preview_file(&mut self, file_id: String) -> Result<PreviewFile> {
        let preview_dir = self.preview_dir();
        let vault = self.vault_mut()?;
        let entry = Self::entry_or_err(vault, &file_id)?;
        if entry.is_folder {
            return Err(Error::InvalidInput("folder tidak bisa dipratinjau".into()));
        }
        let mime = entry
            .mime
            .clone()
            .or_else(|| guess_mime(&entry.name).map(str::to_string))
            .ok_or_else(|| {
                Error::InvalidInput(
                    "format berkas ini belum bisa dipratinjau; unduh untuk membukanya".into(),
                )
            })?;
        let kind = if mime.starts_with("image/") {
            "image"
        } else if mime.starts_with("audio/") {
            "audio"
        } else if mime.starts_with("video/") {
            "video"
        } else {
            return Err(Error::InvalidInput(
                "pratinjau hanya untuk gambar, suara, dan video; unduh untuk membukanya".into(),
            ));
        };
        if entry.size > PREVIEW_MAX_BYTES {
            return Err(Error::InvalidInput(format!(
                "berkas ini {} MB, terlalu besar untuk pratinjau di dalam aplikasi; unduh untuk membukanya",
                entry.size / (1024 * 1024)
            )));
        }
        let dir = preview_dir.join(&entry.id);
        std::fs::create_dir_all(&dir)?;
        let dest = dir.join(safe_preview_name(&entry.name));
        // Cache pratinjau: salinan utuh (ukuran persis) dipakai lagi
        // tanpa request ke Telegram sama sekali.
        let cached = std::fs::metadata(&dest)
            .map(|m| m.is_file() && m.len() == entry.size)
            .unwrap_or(false);
        if !cached {
            vault.download_file(&file_id, &dest, &|_| {}).await?;
        }
        Ok(PreviewFile {
            path: dest.to_string_lossy().into_owned(),
            name: entry.name,
            mime,
            kind: kind.to_string(),
            size: entry.size,
        })
    }

    /// Thumbnail untuk daftar berkas (gambar/video/audio/PDF):
    /// salinan sementara di folder privat aplikasi (di-cache per
    /// berkas selama brankas terbuka, dibuang saat dikunci) agar
    /// gambar terlihat di daftar tanpa harus dibuka dulu.
    /// `Ok(None)` untuk bukan gambar / gambar terlalu besar:
    /// frontend menampilkan ikon berkas seperti biasa.
    pub async fn thumbnail_file(&mut self, file_id: String) -> Result<Option<String>> {
        let thumb_dir = self.thumb_dir();
        let vault = self.vault_mut()?;
        let entry = Self::entry_or_err(vault, &file_id)?;
        if entry.is_folder {
            return Ok(None);
        }
        let mime = entry
            .mime
            .clone()
            .or_else(|| guess_mime(&entry.name).map(str::to_string));
        let mime = mime.as_deref().unwrap_or("");
        let is_image = mime.starts_with("image/");
        // Gambar, video (frame), audio (sampul), PDF (halaman pertama)
        // punya thumbnail kecil terenkripsi sejak unggah.
        if !(is_image
            || mime.starts_with("video/")
            || mime.starts_with("audio/")
            || mime == "application/pdf")
        {
            return Ok(None);
        }
        let ext = entry
            .name
            .rsplit('.')
            .next()
            .map(|e| e.to_ascii_lowercase())
            .filter(|e| ["jpg", "jpeg", "png", "gif", "webp", "bmp", "svg"].contains(&e.as_str()))
            .unwrap_or_else(|| "jpg".to_string());
        std::fs::create_dir_all(&thumb_dir)?;
        let dest = thumb_dir.join(format!("{}.{ext}", entry.id));
        if dest.is_file() && std::fs::metadata(&dest).map(|m| m.len()).unwrap_or(0) > 0 {
            return Ok(Some(dest.to_string_lossy().into_owned()));
        }
        // Jalur cepat: thumbnail kecil terenkripsi di channel,
        // diunduh+dekripsi saja (puluhan KB), bukan berkas asli.
        let thumb_dest = thumb_dir.join(format!("{}.jpg", entry.id));
        if vault.download_thumbnail(&file_id, &thumb_dest).await? {
            return Ok(Some(thumb_dest.to_string_lossy().into_owned()));
        }
        // Berkas lama belum punya thumbnail: gambar diunduh asli
        // sekali ini lalu frontend menyimpan thumbnail kecilnya
        // (backfill). Video/audio/PDF/gambar besar dibuatkan
        // thumbnail otomatis oleh `backfill_thumbnail` di shell
        // (antre satu-satu di frontend, hormati FLOOD_WAIT),
        // tanpa harus membuka pratinjau dulu.
        if !is_image || entry.size > THUMB_MAX_BYTES {
            return Ok(None);
        }
        vault.download_file(&file_id, &dest, &|_| {}).await?;
        Ok(Some(dest.to_string_lossy().into_owned()))
    }

    /// Unduh berkas asli lama ke salinan sementara khusus sumber
    /// thumbnail (gambar/video/audio/PDF belum ber-thumbnail),
    /// agar shell bisa membuat thumbnail kecilnya otomatis tanpa
    /// pengguna membuka pratinjau. `Ok(None)` bila tidak layak
    /// (sudah punya thumbnail / format lain / terlalu besar).
    /// Pemanggil wajib menghapus salinan itu sesudah selesai.
    pub async fn thumbnail_source_file(&mut self, file_id: String) -> Result<Option<String>> {
        let thumb_dir = self.thumb_dir();
        let vault = self.vault_mut()?;
        let entry = Self::entry_or_err(vault, &file_id)?;
        if entry.is_folder {
            return Ok(None);
        }
        let mime = entry
            .mime
            .clone()
            .or_else(|| guess_mime(&entry.name).map(str::to_string))
            .unwrap_or_default();
        if !thumbnail_backfill_eligible(&mime, entry.size, entry.has_thumbnail) {
            return Ok(None);
        }
        let dir = thumb_dir.join("source").join(&entry.id);
        std::fs::create_dir_all(&dir)?;
        let dest = dir.join(safe_preview_name(&entry.name));
        let cached = std::fs::metadata(&dest)
            .map(|m| m.is_file() && m.len() == entry.size)
            .unwrap_or(false);
        if !cached {
            vault.download_file(&file_id, &dest, &|_| {}).await?;
        }
        Ok(Some(dest.to_string_lossy().into_owned()))
    }

    /// Simpan thumbnail kecil dari byte JPEG/PNG (backfill otomatis
    /// di shell), terenkripsi di channel.
    pub async fn store_thumbnail_bytes(&mut self, file_id: String, bytes: Vec<u8>) -> Result<()> {
        let mime = if bytes.starts_with(&[0xff, 0xd8]) {
            "image/jpeg"
        } else if bytes.starts_with(b"\x89PNG") {
            "image/png"
        } else {
            return Err(Error::InvalidInput("thumbnail harus JPEG atau PNG".into()));
        };
        let vault = self.vault_mut()?;
        vault.store_thumbnail(&file_id, &bytes, mime).await?;
        self.remember_open_vault();
        Ok(())
    }

    /// Simpan thumbnail kecil (base64 JPEG/PNG dari frontend) untuk
    /// berkas lama yang belum punya thumbnail, terenkripsi di
    /// channel. Sesudah ini `thumbnail_file` memakai jalur cepat.
    pub async fn store_thumbnail(&mut self, file_id: String, data_base64: String) -> Result<()> {
        use base64::Engine;
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(data_base64.trim())
            .map_err(|_| Error::InvalidInput("data thumbnail tidak valid".into()))?;
        self.store_thumbnail_bytes(file_id, bytes).await
    }

    /// Hapus salinan preview sementara (preview ditutup di UI).
    pub async fn clear_previews(&mut self) -> Result<()> {
        self.wipe_previews();
        Ok(())
    }

    /// Ganti passphrase brankas yang sedang terbuka. Passphrase
    /// sekarang wajib cocok; isi berkas tidak dienkripsi ulang,
    /// hanya kunci berkas + manifest dibungkus ulang. Mengembalikan
    /// peringatan pembersihan dokumen lama bila ada. Passphrase
    /// tersimpan sidik jari/PIN dan cadangan lama tidak ikut
    /// berubah — frontend wajib memperbaruinya/menonaktifkannya.
    pub async fn change_passphrase(
        &mut self,
        current_passphrase: String,
        new_passphrase: String,
    ) -> Result<Option<String>> {
        let current = current_passphrase.trim().to_string();
        let new_passphrase = new_passphrase.trim().to_string();
        if new_passphrase.chars().count() < 8 {
            return Err(Error::InvalidInput(
                "passphrase baru minimal 8 karakter; frasa panjang lebih baik".into(),
            ));
        }
        if self.passphrase.as_deref() != Some(current.as_str()) {
            return Err(Error::WrongPassphrase);
        }
        let vault = self.vault_mut()?;
        let warning = vault.change_passphrase(&current, &new_passphrase).await?;
        self.passphrase = Some(new_passphrase);
        self.remember_open_vault();
        Ok(warning)
    }

    /// Ganti nama berkas/folder. Nama bentrok di folder yang sama
    /// ditolak; isi dan kunci berkas tidak berubah.
    pub async fn rename_entry(&mut self, entry_id: String, new_name: String) -> Result<FileEntry> {
        let vault = self.vault_mut()?;
        vault.rename(&entry_id, new_name.trim()).await?;
        let entry = Self::entry_or_err(vault, &entry_id);
        self.remember_open_vault();
        entry
    }

    /// Pindah berkas/folder ke folder lain (`None` = root). Folder
    /// tidak bisa dipindah ke dirinya/subfoldernya, nama bentrok di
    /// tujuan ditolak.
    pub async fn move_entry(
        &mut self,
        entry_id: String,
        new_parent_id: Option<String>,
    ) -> Result<FileEntry> {
        let vault = self.vault_mut()?;
        vault.move_to(&entry_id, new_parent_id).await?;
        let entry = Self::entry_or_err(vault, &entry_id);
        self.remember_open_vault();
        entry
    }

    /// Pindah banyak berkas/folder sekaligus ke folder yang sama
    /// (`None` = root), atomik dan satu unggahan manifest.
    /// Mengembalikan jumlah entri yang dipindah.
    pub async fn move_entries(
        &mut self,
        entry_ids: Vec<String>,
        new_parent_id: Option<String>,
    ) -> Result<usize> {
        let vault = self.vault_mut()?;
        let count = vault.move_many(&entry_ids, new_parent_id).await?;
        self.remember_open_vault();
        Ok(count)
    }

    /// Unduh folder beserta subfoldernya sebagai satu berkas ZIP
    /// ke `dest_path` (path dari dialog simpan). Mengembalikan
    /// path akhir.
    pub async fn download_folder(
        &mut self,
        folder_id: String,
        dest_path: String,
    ) -> Result<String> {
        let vault = self.vault_mut()?;
        let entry = Self::entry_or_err(vault, &folder_id)?;
        if !entry.is_folder {
            return Err(Error::InvalidInput(
                "hanya folder yang bisa diunduh sebagai ZIP".into(),
            ));
        }
        let mut dest = normalize_download_dest_path(&dest_path)?;
        if dest.is_dir() {
            dest.push(format!("{}.zip", entry.name));
        }
        if let Some(parent) = dest.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        vault.download_folder_zip(&folder_id, &dest).await?;
        Ok(dest.to_string_lossy().into_owned())
    }

    /// Hapus file, atau folder beserta seluruh isinya (tombstone di
    /// manifest dulu, lalu dokumen Telegram-nya dihapus).
    pub async fn delete_file(&mut self, file_id: String) -> Result<()> {
        let vault = self.vault_mut()?;
        vault.delete(&file_id).await?;
        self.remember_open_vault();
        Ok(())
    }

    /// Bagikan satu berkas lewat Telegram langsung (B1 pilihan
    /// paduka): berkas ASLI diunggah ke channel privat TERPISAH
    /// khusus berkas ini, invite link kedaluwarsa + batas 1 orang.
    /// Channel brankas tidak pernah di-invite/diunggahi plaintext.
    /// Konsekuensi yang wajib ditampilkan UI: berkas tidak
    /// terenkripsi Private di server Telegram selama channel
    /// bagikan hidup; yang sudah mengunduh tidak bisa ditarik.
    pub async fn share_file(
        &mut self,
        file_id: String,
        duration_seconds: i64,
    ) -> Result<ShareInfo> {
        let now = now_unix();
        let expires_at = share_expires_at(now, duration_seconds).ok_or_else(|| {
            Error::InvalidInput("durasi bagikan harus 1 jam, 24 jam, 7 hari, atau 30 hari".into())
        })?;
        let work_dir = self.work_dir();
        let active_dir = self.active_dir();
        let shares_path = self.shares_path();
        // Catatan bagikan dibaca SEBELUM channel dibuat: bila
        // rusak, berhenti di sini, bukan sesudah berkas asli
        // terunggah ke channel yang catatannya gagal disimpan.
        let mut shares = load_shares_from(&shares_path)?;
        let vault = self.vault_mut()?;
        let entry = Self::entry_or_err(vault, &file_id)?;
        if entry.is_folder {
            return Err(Error::InvalidInput(
                "folder tidak bisa dibagikan sebagai satu berkas; bagikan berkas di dalamnya satu per satu".into(),
            ));
        }
        // Dekripsi ke salinan sementara bernama asli (nama dokumen
        // Telegram = nama berkas sementara), dihapus sesudahnya
        // berhasil maupun gagal.
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let tmp_dir = work_dir.join("share-tmp").join(format!("{stamp:x}"));
        std::fs::create_dir_all(&tmp_dir)?;
        let tmp_file = tmp_dir.join(safe_preview_name(&entry.name));
        let result = async {
            vault.download_file(&file_id, &tmp_file, &|_| {}).await?;
            let tg = vault.telegram();
            let share = tg.create_share_channel(&entry.name, &entry.id, duration_seconds).await?;
            // Sesudah channel ada, kegagalan apa pun wajib mencoba
            // menghapusnya: channel yatim berisi berkas asli tanpa
            // catatan = akses yang tidak bisa dicabut dari aplikasi.
            let created = async {
                let message_id = tg
                    .upload_share_document(
                        &share,
                        &tmp_file,
                        "Berkas dibagikan dari Private. Tautan channel ini berkedaluwarsa dan hanya untuk 1 orang.",
                    )
                    .await?;
                let invite_link = tg
                    .export_share_invite(&share, expires_at as i32)
                    .await?;
                Ok::<(i32, String), Error>((message_id, invite_link))
            }
            .await;
            let (message_id, invite_link) = match created {
                Ok(pair) => pair,
                Err(e) => {
                    let _ = tg
                        .revoke_share_channel(share.id, &share.packed_hex, 0, "")
                        .await;
                    return Err(e);
                }
            };
            let record = ShareRecord {
                id: format!("share-{stamp:x}-{}", share.id),
                file_id: entry.id.clone(),
                file_name: entry.name.clone(),
                size: entry.size,
                channel_id: share.id,
                packed_hex: share.packed_hex.clone(),
                message_id,
                invite_link,
                created_at: now,
                expires_at,
            };
            shares.push(record.clone());
            if let Err(e) = save_shares_to(&active_dir, &shares_path, &shares) {
                let _ = tg
                    .revoke_share_channel(
                        record.channel_id,
                        &record.packed_hex,
                        record.message_id,
                        &record.invite_link,
                    )
                    .await;
                return Err(e);
            }
            Ok(record.info(now_unix()))
        }
        .await;
        let _ = std::fs::remove_dir_all(&tmp_dir);
        result
    }

    /// Daftar bagikan akun aktif, terbaru dulu. Bagikan yang
    /// tautannya sudah kedaluwarsa dicoba dibersihkan sekalian
    /// (cabut invite + hapus pesan + hapus channel) karena tanpa
    /// server tidak ada yang menghapus tepat waktu; yang gagal
    /// dibersihkan tetap tampil berstatus kedaluwarsa agar bisa
    /// dicabut manual. Kedaluwarsa tautan saja hanya menghentikan
    /// orang bergabung — anggota yang sudah masuk baru kehilangan
    /// akses sesudah channel terhapus.
    pub async fn list_shares(&mut self) -> Result<Vec<ShareInfo>> {
        let now = now_unix();
        let mut shares = self.load_shares()?;
        let expired: Vec<ShareRecord> = shares
            .iter()
            .filter(|s| s.expires_at <= now)
            .cloned()
            .collect();
        if !expired.is_empty() {
            if let Some(vault) = self.vault.as_ref() {
                let tg = vault.telegram();
                let mut cleaned: Vec<String> = Vec::new();
                for record in &expired {
                    if tg
                        .revoke_share_channel(
                            record.channel_id,
                            &record.packed_hex,
                            record.message_id,
                            &record.invite_link,
                        )
                        .await
                        .is_ok()
                    {
                        cleaned.push(record.id.clone());
                    }
                }
                if !cleaned.is_empty() {
                    shares.retain(|s| !cleaned.contains(&s.id));
                    let _ = self.save_shares(&shares);
                }
            }
        }
        shares.sort_by_key(|s| std::cmp::Reverse(s.created_at));
        Ok(shares.iter().map(|s| s.info(now)).collect())
    }

    /// Cabut satu bagikan sekarang: invite dicabut, pesan berkas
    /// dihapus, channel bagikan dihapus, catatan dibuang. Yang
    /// sudah diunduh penerima tidak bisa ditarik kembali.
    pub async fn revoke_share(&mut self, share_id: String) -> Result<()> {
        let mut shares = self.load_shares()?;
        let record = shares
            .iter()
            .find(|s| s.id == share_id)
            .cloned()
            .ok_or_else(|| Error::NotFound(format!("bagikan {share_id}")))?;
        let vault = self.vault_mut()?;
        vault
            .telegram()
            .revoke_share_channel(
                record.channel_id,
                &record.packed_hex,
                record.message_id,
                &record.invite_link,
            )
            .await?;
        shares.retain(|s| s.id != share_id);
        self.save_shares(&shares)
    }
}

/// Nama berkas preview yang aman dipakai sebagai path lokal.
fn safe_preview_name(name: &str) -> String {
    let cleaned: String = name
        .chars()
        .map(|c| {
            if c.is_alphanumeric() || matches!(c, '.' | '-' | '_' | ' ') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let cleaned = cleaned.trim().trim_matches('.').to_string();
    if cleaned.is_empty() {
        "pratinjau".to_string()
    } else {
        cleaned
    }
}

/// Tebakan MIME sederhana dari ekstensi; hanya metadata tampilan,
/// isi file tetap buram bagi Telegram.
fn guess_mime(name: &str) -> Option<&'static str> {
    let ext = name.rsplit('.').next()?.to_ascii_lowercase();
    Some(match ext.as_str() {
        "jpg" | "jpeg" => "image/jpeg",
        "png" => "image/png",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "bmp" => "image/bmp",
        "svg" => "image/svg+xml",
        "heic" | "heif" => "image/heic",
        "pdf" => "application/pdf",
        "txt" => "text/plain",
        "mp3" => "audio/mpeg",
        "m4a" => "audio/mp4",
        "wav" => "audio/wav",
        "ogg" | "oga" => "audio/ogg",
        "flac" => "audio/flac",
        "aac" => "audio/aac",
        "mp4" | "m4v" => "video/mp4",
        "mov" => "video/quicktime",
        "webm" => "video/webm",
        "mkv" => "video/x-matroska",
        "avi" => "video/x-msvideo",
        "zip" => "application/zip",
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn thumbnail_backfill_eligible_covers_old_media_only() {
        assert!(thumbnail_backfill_eligible("video/mp4", 10_000_000, false));
        assert!(thumbnail_backfill_eligible("audio/mpeg", 5_000_000, false));
        assert!(thumbnail_backfill_eligible(
            "application/pdf",
            5_000_000,
            false
        ));
        assert!(thumbnail_backfill_eligible("image/jpeg", 50_000_000, false));
        assert!(!thumbnail_backfill_eligible("video/mp4", 10_000_000, true));
        assert!(!thumbnail_backfill_eligible(
            "application/zip",
            10_000_000,
            false
        ));
        assert!(!thumbnail_backfill_eligible(
            "video/mp4",
            PREVIEW_MAX_BYTES + 1,
            false
        ));
    }

    #[tokio::test]
    async fn credentials_persist_privately_and_reload() {
        let dir = tempfile::tempdir().unwrap();
        let mut core = PrivateCore::new(dir.path().to_path_buf()).unwrap();
        assert_eq!(
            core.app_status().await.unwrap(),
            AppStatus {
                has_credentials: false,
                authorized: false,
                vault_exists: false,
                vault_open: false,
            }
        );

        core.setup_credentials(12345678, "0123456789abcdef0123456789abcdef".into())
            .await
            .unwrap();
        let path = dir
            .path()
            .join(ACCOUNTS_DIR)
            .join("akun-1")
            .join(CREDENTIALS_FILE);
        assert!(path.exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }

        // Instance baru (simulasi aplikasi dibuka lagi) memuat kredensial.
        let core2 = PrivateCore::new(dir.path().to_path_buf()).unwrap();
        assert_eq!(
            core2.credentials,
            Some(Credentials {
                api_id: 12345678,
                api_hash: "0123456789abcdef0123456789abcdef".into(),
            })
        );
    }

    #[tokio::test]
    async fn invalid_credentials_and_locked_vault_are_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let mut core = PrivateCore::new(dir.path().to_path_buf()).unwrap();
        assert!(core.setup_credentials(0, "x".repeat(32)).await.is_err());
        assert!(core.setup_credentials(123, "pendek".into()).await.is_err());
        assert!(core.credentials.is_none());

        // Operasi file sebelum vault terbuka: error jelas, bukan panik.
        assert!(core.list_files(None).await.is_err());
        assert!(core.create_folder("Dokumen".into(), None).await.is_err());
        assert!(core.delete_file("apa-saja".into()).await.is_err());
        assert!(core
            .download_file("apa-saja".into(), "/tmp/x".into())
            .await
            .is_err());
        assert!(core
            .upload_file("/tidak/ada/file.txt".into(), None)
            .await
            .is_err());

        // Login/passphrase tanpa kredensial / terlalu pendek ditolak
        // sebelum menyentuh jaringan.
        assert!(core.login_start("+6281234567890".into()).await.is_err());
        assert!(core.login_code("12345".into()).await.is_err());
        assert!(core.login_2fa("rahasia".into()).await.is_err());
        assert!(core.set_passphrase("pendek".into()).await.is_err());
        assert!(core
            .set_passphrase("frasa-yang-cukup-panjang".into())
            .await
            .is_err());

        // Reset tanpa konfirmasi ketik persis RESET ditolak sebelum
        // menyentuh jaringan, begitu pula passphrase baru pendek.
        assert!(core
            .reset_vault("reset".into(), "frasa-baru-yang-panjang".into())
            .await
            .is_err());
        assert!(core
            .reset_vault("".into(), "frasa-baru-yang-panjang".into())
            .await
            .is_err());
        assert!(core
            .reset_vault("RESET".into(), "pendek".into())
            .await
            .is_err());
        // Konfirmasi benar tapi belum ada kredensial/login: tetap
        // ditolak, bukan panik dan bukan reset diam-diam.
        assert!(core
            .reset_vault("RESET".into(), "frasa-baru-yang-panjang".into())
            .await
            .is_err());
    }

    #[test]
    fn preview_mime_and_safe_name() {
        assert_eq!(guess_mime("foto.JPG"), Some("image/jpeg"));
        assert_eq!(guess_mime("rekaman.m4a"), Some("audio/mp4"));
        assert_eq!(guess_mime("lagu.flac"), Some("audio/flac"));
        assert_eq!(guess_mime("video.mp4"), Some("video/mp4"));
        assert_eq!(guess_mime("klip.webm"), Some("video/webm"));
        assert_eq!(guess_mime("arsip.zip"), Some("application/zip"));
        assert_eq!(safe_preview_name("../../etc/passwd"), "_.._etc_passwd");
        assert_eq!(safe_preview_name("foto liburan.jpg"), "foto liburan.jpg");
        assert_eq!(safe_preview_name("..."), "pratinjau");
    }

    #[test]
    fn login_step_and_file_entry_json_shape() {
        assert_eq!(
            serde_json::to_value(LoginStep::CodeRequired).unwrap(),
            serde_json::json!({"step": "code_required"})
        );
        assert_eq!(
            serde_json::to_value(LoginStep::PasswordRequired {
                hint: Some("kucing".into())
            })
            .unwrap(),
            serde_json::json!({"step": "password_required", "hint": "kucing"})
        );
        assert_eq!(
            serde_json::to_value(LoginStep::Done).unwrap(),
            serde_json::json!({"step": "done"})
        );

        let entry = Entry::new_file("rahasia.pdf", Some("folder-1".into()), 1234, None);
        let json = serde_json::to_value(FileEntry::from(&entry)).unwrap();
        assert_eq!(json["name"], "rahasia.pdf");
        assert_eq!(json["folderId"], "folder-1");
        assert_eq!(json["kind"], "file");
        assert_eq!(json["isFolder"], false);
        assert_eq!(json["size"], 1234);
        assert_eq!(json["encrypted"], true);
        assert!(json["modifiedAt"].as_i64().unwrap() > 0);
        // Kunci file tidak boleh bocor ke frontend.
        assert!(json.get("wrappedKeyB64").is_none());
        assert!(json.get("parts").is_none());
    }

    #[tokio::test]
    async fn multi_account_isolated_switch_and_remove() {
        let dir = tempfile::tempdir().unwrap();
        let mut core = PrivateCore::new(dir.path().to_path_buf()).unwrap();
        core.setup_credentials(11111111, "a".repeat(32))
            .await
            .unwrap();

        let state = core.add_account(Some("Akun kedua".into())).await.unwrap();
        assert_eq!(state.accounts.len(), 2);
        assert_eq!(state.active_id, "akun-2");
        // Akun baru kosong: kredensial akun pertama tidak ikut.
        assert!(core.credentials.is_none());
        assert!(!state.accounts[1].has_credentials);
        assert!(state.accounts[0].has_credentials);
        core.setup_credentials(22222222, "b".repeat(32))
            .await
            .unwrap();

        // Ganti balik: kredensial akun pertama utuh terpisah.
        let state = core.switch_account("akun-1".into()).await.unwrap();
        assert!(state.accounts[0].active);
        assert_eq!(core.credentials.as_ref().unwrap().api_id, 11111111);
        assert!(core.switch_account("tidak-ada".into()).await.is_err());

        // Hapus akun nonaktif: folder datanya hilang, akun aktif tetap.
        let state = core.remove_account("akun-2".into()).await.unwrap();
        assert_eq!(state.accounts.len(), 1);
        assert!(!dir.path().join(ACCOUNTS_DIR).join("akun-2").exists());

        // Hapus akun terakhir: dibuat akun kosong baru dengan id
        // berbeda (id sama membuat profil lama terlihat masih ada)
        // dan folder data akun terhapus benar-benar hilang.
        let state = core.remove_account("akun-1".into()).await.unwrap();
        assert_eq!(state.accounts.len(), 1);
        assert_ne!(state.accounts[0].id, "akun-1");
        assert_eq!(state.active_id, state.accounts[0].id);
        assert!(!dir.path().join(ACCOUNTS_DIR).join("akun-1").exists());
        assert!(core.credentials.is_none());

        // Registry bertahan sesudah dibuka lagi.
        let mut core2 = PrivateCore::new(dir.path().to_path_buf()).unwrap();
        assert_eq!(core2.list_accounts().await.unwrap().accounts.len(), 1);
    }

    #[test]
    fn vault_hint_rejects_other_or_shrunken_vault() {
        // Regresi 2026-12-15: kunci lalu buka lagi isi hilang
        // kosong. Vault lain / isi menyusut di revisi sama ditolak;
        // revisi lebih baru (hapus sah perangkat lain) diterima.
        let hint = VaultHint {
            channel_id: 10,
            vault_id: "vault-isi".into(),
            revision: 3,
            visible_count: 2,
        };
        assert!(check_vault_hint(&hint, Some(10), "vault-isi", 3, 2).is_ok());
        assert!(check_vault_hint(&hint, Some(10), "vault-isi", 4, 0).is_ok());
        assert!(check_vault_hint(&hint, Some(11), "vault-isi", 3, 2).is_err());
        assert!(check_vault_hint(&hint, Some(10), "vault-kosong", 3, 0).is_err());
        assert!(check_vault_hint(&hint, Some(10), "vault-isi", 3, 0).is_err());
        assert!(check_vault_hint(&hint, Some(10), "vault-isi", 2, 1).is_err());
    }

    #[test]
    fn pick_chosen_vault_recovers_when_hint_vault_reads_empty() {
        // Regresi 2026-12-15: isi terbaca 0 dari terakhir 6.
        // Vault penanda kosong, vault lain berisi 6: yang berisi
        // dipilih untuk pemulihan, bukan ditolak.
        let hint = VaultHint {
            channel_id: 10,
            vault_id: "vault-penanda".into(),
            revision: 5,
            visible_count: 6,
        };
        let stats = vec![
            (Some(10), "vault-penanda", 5, 0),
            (Some(11), "vault-isi", 3, 6),
        ];
        assert_eq!(pick_chosen_vault(Some(&hint), &stats), 1);
        // Vault penanda utuh: tetap dipilih walau vault lain sama isi.
        let stats = vec![
            (Some(10), "vault-penanda", 5, 6),
            (Some(11), "vault-isi", 3, 6),
        ];
        assert_eq!(pick_chosen_vault(Some(&hint), &stats), 0);
        // Revisi penanda lebih baru dengan isi lebih sedikit
        // (hapus sah perangkat lain): penanda tetap dipilih.
        let stats = vec![
            (Some(10), "vault-penanda", 6, 2),
            (Some(11), "vault-isi", 3, 6),
        ];
        assert_eq!(pick_chosen_vault(Some(&hint), &stats), 0);
        // Tanpa penanda: paling berisi.
        assert_eq!(pick_chosen_vault(None, &stats), 1);
    }

    #[tokio::test]
    async fn rename_account_persists_and_validates() {
        let dir = tempfile::tempdir().unwrap();
        let mut core = PrivateCore::new(dir.path().to_path_buf()).unwrap();
        core.add_account(Some("Kedua".into())).await.unwrap();

        // Rename akun nonaktif maupun aktif hanya label lokal.
        let state = core
            .rename_account("akun-1".into(), "  Utama  ".into())
            .await
            .unwrap();
        assert_eq!(state.accounts[0].label, "Utama");
        assert_eq!(state.active_id, "akun-2");
        let state = core
            .rename_account("akun-2".into(), "Kerja".into())
            .await
            .unwrap();
        assert_eq!(state.accounts[1].label, "Kerja");

        assert!(core
            .rename_account("akun-1".into(), "   ".into())
            .await
            .is_err());
        assert!(core
            .rename_account("akun-1".into(), "a".repeat(65))
            .await
            .is_err());
        assert!(core
            .rename_account("tidak-ada".into(), "Baru".into())
            .await
            .is_err());
        // Label lama tidak berubah oleh rename yang ditolak.
        assert_eq!(
            core.list_accounts().await.unwrap().accounts[0].label,
            "Utama"
        );

        // Bertahan sesudah aplikasi dibuka lagi.
        let mut core2 = PrivateCore::new(dir.path().to_path_buf()).unwrap();
        let state = core2.list_accounts().await.unwrap();
        assert_eq!(state.accounts[0].label, "Utama");
        assert_eq!(state.accounts[1].label, "Kerja");
    }

    #[test]
    fn user_profile_json_shape_is_camel_case() {
        let profile = UserProfile::from(ProfileInfo {
            first_name: "Jhon".into(),
            last_name: None,
            username: Some("jhon".into()),
            bio: Some("halo".into()),
            phone: Some("+6281234567890".into()),
        });
        assert_eq!(
            serde_json::to_value(&profile).unwrap(),
            serde_json::json!({
                "firstName": "Jhon",
                "lastName": null,
                "username": "jhon",
                "bio": "halo",
                "photoPath": null,
                "localOverride": false,
                "phone": "+6281234567890",
            })
        );
    }

    #[test]
    fn profile_photo_path_normalization() {
        assert_eq!(
            normalize_profile_photo_path("/tmp/foto.jpg").unwrap(),
            PathBuf::from("/tmp/foto.jpg")
        );
        assert_eq!(
            normalize_profile_photo_path("file:///tmp/foto.jpg").unwrap(),
            PathBuf::from("/tmp/foto.jpg")
        );
        // content:// tanpa salinan cache shell: error jelas.
        let err = normalize_profile_photo_path("content://media/external/images/1")
            .unwrap_err()
            .to_string();
        assert!(err.contains("content://"), "{err}");
        assert!(normalize_profile_photo_path("https://contoh/foto.jpg").is_err());
        assert!(normalize_profile_photo_path("  ").is_err());
    }

    #[test]
    fn download_dest_path_normalization() {
        assert_eq!(
            normalize_download_dest_path("/tmp/hasil.png").unwrap(),
            PathBuf::from("/tmp/hasil.png")
        );
        assert_eq!(
            normalize_download_dest_path("file:///tmp/hasil.png").unwrap(),
            PathBuf::from("/tmp/hasil.png")
        );
        // Tujuan dialog simpan Android content:// tanpa penulisan
        // ContentResolver di shell: error jelas, bukan os error 30.
        let err = normalize_download_dest_path(
            "content://com.android.externalstorage.documents/document/primary%3ADownload%2Fhasil.png",
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("content://"), "{err}");
        assert!(normalize_download_dest_path("https://contoh/hasil.png").is_err());
        assert!(normalize_download_dest_path("  ").is_err());
    }

    #[test]
    fn candidate_open_failure_fatal_except_wrong_passphrase() {
        assert!(!candidate_open_failure_is_fatal(&Error::WrongPassphrase));
        assert!(candidate_open_failure_is_fatal(&Error::Telegram(
            "koneksi terputus".into()
        )));
        assert!(candidate_open_failure_is_fatal(&Error::Manifest(
            "rusak".into()
        )));
        assert!(!candidate_open_failure_is_fatal(&Error::NotFound(
            "header".into()
        )));
    }

    #[tokio::test]
    async fn profile_without_credentials_is_clear_error_not_panic() {
        let dir = tempfile::tempdir().unwrap();
        let mut core = PrivateCore::new(dir.path().to_path_buf()).unwrap();
        assert!(core.get_profile().await.is_err());
        // Nama/bio khusus Private disimpan lokal saja, tidak perlu
        // jaringan dan tidak mengubah Telegram.
        let local = core
            .update_profile("Nama Private".into(), "".into(), "bio lokal".into())
            .await
            .unwrap();
        assert_eq!(local.first_name, "Nama Private");
        assert!(local.local_override);
        // Foto khusus Private disalin lokal saja, tanpa jaringan
        // dan tanpa mengubah foto profil Telegram.
        let photo = dir.path().join("foto-pilihan.jpg");
        std::fs::write(&photo, b"jpeg-contoh").unwrap();
        core.set_profile_photo(photo.to_string_lossy().into_owned())
            .await
            .unwrap();
        let local = core.load_local_profile();
        assert!(local.is_override());
        let copied = dir
            .path()
            .join(ACCOUNTS_DIR)
            .join("akun-1")
            .join(local.photo_file.as_deref().unwrap());
        assert_eq!(std::fs::read(&copied).unwrap(), b"jpeg-contoh");
        // Nama lokal menang di atas profil Telegram pada apply.
        let applied = core.apply_local_profile(UserProfile::from(ProfileInfo {
            first_name: "Nama Telegram".into(),
            last_name: None,
            username: Some("pengguna".into()),
            bio: None,
            phone: None,
        }));
        assert_eq!(applied.first_name, "Nama Private");
        assert_eq!(applied.username.as_deref(), Some("pengguna"));
        assert!(applied.photo_path.unwrap().ends_with(".jpg"));

        // content:// ditolak sebelum menyentuh jaringan/sesi.
        let err = core
            .set_profile_photo("content://media/external/images/1".into())
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("content://"), "{err}");
    }

    #[test]
    fn share_duration_and_info_never_leak_channel_secrets() {
        assert_eq!(share_expires_at(1000, 3600), Some(4600));
        assert_eq!(share_expires_at(1000, 86_400), Some(87_400));
        assert_eq!(share_expires_at(1000, 123), None);
        assert_eq!(share_expires_at(1000, 0), None);
        let record = ShareRecord {
            id: "share-1".into(),
            file_id: "file-1".into(),
            file_name: "kontrak.pdf".into(),
            size: 10,
            channel_id: 424242,
            packed_hex: "rahasia-packed".into(),
            message_id: 7,
            invite_link: "https://t.me/+abc".into(),
            created_at: 1000,
            expires_at: 4600,
        };
        assert!(!record.info(2000).expired);
        assert!(record.info(4600).expired);
        let json = serde_json::to_string(&record.info(2000)).unwrap();
        assert!(json.contains("inviteLink"));
        assert!(!json.contains("packed"));
        assert!(!json.contains("424242"));
        assert!(!json.contains("messageId"));
    }

    #[test]
    fn corrupt_shares_file_is_error_not_empty_list() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(SHARES_FILE);
        // Belum ada berkas = belum ada bagikan.
        assert_eq!(load_shares_from(&path).unwrap().len(), 0);
        // Rusak = error dan berkas tidak ditimpa, agar channel
        // bagikan lama tidak jadi yatim tanpa jalan cabut.
        std::fs::write(&path, b"{bukan json").unwrap();
        assert!(load_shares_from(&path).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), b"{bukan json");
    }
}
