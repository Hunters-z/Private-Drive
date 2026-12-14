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
//! Belum ada: ganti passphrase vault yang sudah ada,
//! rename/move/search dari shell (core vault mendukung rename/move,
//! belum diekspos). Reset total = hapus data aplikasi.

use crate::drive::Vault;
use crate::error::{Error, Result};
use crate::manifest::{Entry, EntryKind};
use crate::telegram::{SignInOutcome, TelegramDrive};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// Judul channel broadcast privat yang dipakai sebagai vault.
pub const VAULT_CHANNEL_TITLE: &str = "Private";

const CREDENTIALS_FILE: &str = "credentials.json";
const SESSION_FILE: &str = "telegram.session";
const INDEX_FILE: &str = "index.sqlite3";
const WORK_DIR: &str = "work";
const ACCOUNTS_FILE: &str = "accounts.json";
const ACCOUNTS_DIR: &str = "accounts";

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
        }
    }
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
    /// `false` juga bila belum bisa diperiksa (belum login/offline).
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
            let registry: Registry = serde_json::from_slice(&raw).map_err(|e| {
                Error::InvalidInput(format!("registry akun rusak ({e})"))
            })?;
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
                    has_credentials: self
                        .account_dir(&a.id)
                        .join(CREDENTIALS_FILE)
                        .exists(),
                })
                .collect(),
        }
    }

    fn close_session(&mut self) {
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
        self.registry.accounts.push(AccountRecord { id: id.clone(), label, phone: None });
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
        let dir = self.account_dir(&account_id);
        if dir.exists() {
            std::fs::remove_dir_all(&dir)?;
        }
        if self.registry.accounts.is_empty() {
            self.registry.accounts.push(AccountRecord {
                id: "akun-1".into(),
                label: "Akun 1".into(),
                phone: None,
            });
            self.activate("akun-1")?;
        } else if was_active {
            let next = self.registry.accounts[0].id.clone();
            self.activate(&next)?;
        } else {
            self.save_registry()?;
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
        let mut vault_exists = false;
        if authorized {
            if let Some(tg) = self.tg.as_mut() {
                // Hanya mencari, tidak membuat channel.
                if let Ok(Some(_)) = tg.find_private_channel(VAULT_CHANNEL_TITLE).await {
                    vault_exists = Vault::header_exists(tg).await.unwrap_or(false);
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
                "vault sudah terbuka dan ganti passphrase belum didukung".into(),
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
        let opened = async {
            tg.find_or_create_private_channel(VAULT_CHANNEL_TITLE)
                .await?;
            if Vault::header_exists(&tg).await? {
                Vault::open_existing(tg, &passphrase, &index_path, &work_dir).await
            } else {
                Vault::create_new(tg, &passphrase, &index_path, &work_dir).await
            }
        }
        .await;
        match opened {
            Ok(vault) => {
                self.vault = Some(vault);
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

    /// Kunci vault: buang vault + passphrase dari state. Koneksi
    /// Telegram dikembalikan ke facade agar buka lagi tidak perlu OTP.
    pub async fn lock_vault(&mut self) -> Result<()> {
        if let Some(vault) = self.vault.take() {
            self.tg = Some(vault.into_telegram());
        }
        self.passphrase = None;
        Ok(())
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
        Self::entry_or_err(vault, &id)
    }

    /// Unggah file lokal (path dari dialog file) ke folder tujuan.
    /// Nama file diambil dari nama file lokalnya.
    pub async fn upload_file(
        &mut self,
        local_path: String,
        folder_id: Option<String>,
    ) -> Result<FileEntry> {
        let path = PathBuf::from(&local_path);
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .filter(|n| !n.trim().is_empty())
            .ok_or_else(|| Error::InvalidInput(format!("path file tidak valid: {local_path}")))?;
        if !path.is_file() {
            return Err(Error::NotFound(format!("file lokal {local_path}")));
        }
        let mime = guess_mime(&name).map(str::to_string);
        let vault = self.vault_mut()?;
        let id = vault
            .upload_file(&path, folder_id, &name, mime, &|_| {})
            .await?;
        Self::entry_or_err(vault, &id)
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
        let mut dest = PathBuf::from(&dest_path);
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

    /// Hapus file, atau folder beserta seluruh isinya (tombstone di
    /// manifest dulu, lalu dokumen Telegram-nya dihapus).
    pub async fn delete_file(&mut self, file_id: String) -> Result<()> {
        let vault = self.vault_mut()?;
        vault.delete(&file_id).await?;
        Ok(())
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
        "pdf" => "application/pdf",
        "txt" => "text/plain",
        "mp3" => "audio/mpeg",
        "m4a" => "audio/mp4",
        "mp4" => "video/mp4",
        "mov" => "video/quicktime",
        "zip" => "application/zip",
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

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
        let path = dir.path().join(ACCOUNTS_DIR).join("akun-1").join(CREDENTIALS_FILE);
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
        core.setup_credentials(11111111, "a".repeat(32)).await.unwrap();

        let state = core.add_account(Some("Akun kedua".into())).await.unwrap();
        assert_eq!(state.accounts.len(), 2);
        assert_eq!(state.active_id, "akun-2");
        // Akun baru kosong: kredensial akun pertama tidak ikut.
        assert!(core.credentials.is_none());
        assert!(!state.accounts[1].has_credentials);
        assert!(state.accounts[0].has_credentials);
        core.setup_credentials(22222222, "b".repeat(32)).await.unwrap();

        // Ganti balik: kredensial akun pertama utuh terpisah.
        let state = core.switch_account("akun-1".into()).await.unwrap();
        assert!(state.accounts[0].active);
        assert_eq!(core.credentials.as_ref().unwrap().api_id, 11111111);
        assert!(core.switch_account("tidak-ada".into()).await.is_err());

        // Hapus akun nonaktif: folder datanya hilang, akun aktif tetap.
        let state = core.remove_account("akun-2".into()).await.unwrap();
        assert_eq!(state.accounts.len(), 1);
        assert!(!dir.path().join(ACCOUNTS_DIR).join("akun-2").exists());

        // Hapus akun terakhir: dibuat akun kosong baru.
        let state = core.remove_account("akun-1".into()).await.unwrap();
        assert_eq!(state.accounts.len(), 1);
        assert!(core.credentials.is_none());

        // Registry bertahan sesudah dibuka lagi.
        let mut core2 = PrivateCore::new(dir.path().to_path_buf()).unwrap();
        assert_eq!(core2.list_accounts().await.unwrap().accounts.len(), 1);
    }
}
