//! Shell Tauri 2 untuk aplikasi **Private** (`id.private.drive`).
//!
//! Shell ini sengaja tipis: semua logika (auth, storage, enkripsi) ada di
//! crate `private-core` (`../crates/private-core`). Di sini hanya ada
//! state bersama + command `invoke` untuk frontend.
//!
//! Kontrak dari `private-core` (facade `PrivateCore`, lihat README.md di
//! folder ini untuk daftar lengkapnya):
//!
//! ```ignore
//! pub struct PrivateCore { /* ... */ }
//! pub enum LoginStep { /* Serialize */ }
//! pub struct FileEntry { /* Serialize */ }
//! pub struct Error(/* Display */);
//!
//! impl PrivateCore {
//!     pub fn new(data_dir: PathBuf) -> Result<Self, Error>;
//!     pub async fn setup_credentials(&mut self, api_id: i64, api_hash: String)
//!         -> Result<(), Error>;
//!     pub async fn login_start(&mut self, phone: String)
//!         -> Result<LoginStep, Error>;
//!     pub async fn login_code(&mut self, code: String)
//!         -> Result<LoginStep, Error>;
//!     pub async fn login_2fa(&mut self, password: String)
//!         -> Result<LoginStep, Error>;
//!     pub async fn list_files(&mut self, folder_id: Option<String>)
//!         -> Result<Vec<FileEntry>, Error>;
//!     pub async fn create_folder(&mut self, name: String, parent_id: Option<String>)
//!         -> Result<FileEntry, Error>;
//!     pub async fn upload_file(&mut self, local_path: String, folder_id: Option<String>)
//!         -> Result<FileEntry, Error>;
//!     pub async fn download_file(&mut self, file_id: String, dest_path: String)
//!         -> Result<String, Error>; // path tujuan akhir
//!     pub async fn delete_file(&mut self, file_id: String)
//!         -> Result<(), Error>;
//!     pub async fn set_passphrase(&mut self, passphrase: String)
//!         -> Result<(), Error>;
//! }
//! ```

use private_core::{AccountsState, AppStatus, FileEntry, LoginStep, PrivateCore};
use tauri::{Manager, State};
use tokio::sync::Mutex;

/// State bersama aplikasi. `PrivateCore` dibuat sekali saat startup
/// (di folder data aplikasi) dan dipakai semua command.
///
/// `Mutex` tokio (bukan std) karena guard dipegang melewati `.await`
/// selama operasi jaringan/file di dalam core berjalan.
struct AppState {
    core: Mutex<PrivateCore>,
}

/// Ubah error core menjadi string agar bisa dikirim ke frontend.
fn err<E: std::fmt::Display>(e: E) -> String {
    e.to_string()
}

// ---------------------------------------------------------------------------
// Setup & login
// ---------------------------------------------------------------------------

/// Status awal (kredensial tersimpan? sesi sah? vault ada/terbuka?)
/// agar frontend membuka layar yang benar tanpa ketik ulang.
#[tauri::command]
async fn app_status(state: State<'_, AppState>) -> Result<AppStatus, String> {
    state.core.lock().await.app_status().await.map_err(err)
}

/// Simpan kredensial API (api_id + api_hash) sebelum login pertama.
#[tauri::command]
async fn setup_credentials(
    state: State<'_, AppState>,
    api_id: i64,
    api_hash: String,
) -> Result<(), String> {
    state
        .core
        .lock()
        .await
        .setup_credentials(api_id, api_hash)
        .await
        .map_err(err)
}

/// Mulai login dengan nomor telepon; core mengirim kode verifikasi.
/// Hasilnya `LoginStep` (mis. menunggu kode / 2FA / selesai).
#[tauri::command]
async fn login_start(state: State<'_, AppState>, phone: String) -> Result<LoginStep, String> {
    state
        .core
        .lock()
        .await
        .login_start(phone)
        .await
        .map_err(err)
}

/// Kirim kode verifikasi yang diterima pengguna.
#[tauri::command]
async fn login_code(state: State<'_, AppState>, code: String) -> Result<LoginStep, String> {
    state.core.lock().await.login_code(code).await.map_err(err)
}

/// Kirim kata sandi verifikasi dua langkah (2FA), bila diminta.
#[tauri::command]
async fn login_2fa(state: State<'_, AppState>, password: String) -> Result<LoginStep, String> {
    state
        .core
        .lock()
        .await
        .login_2fa(password)
        .await
        .map_err(err)
}

// ---------------------------------------------------------------------------
// File
// ---------------------------------------------------------------------------

/// Daftar isi folder (`folder_id = None` untuk root).
#[tauri::command]
async fn list_files(
    state: State<'_, AppState>,
    folder_id: Option<String>,
) -> Result<Vec<FileEntry>, String> {
    state
        .core
        .lock()
        .await
        .list_files(folder_id)
        .await
        .map_err(err)
}

/// Buat folder baru di dalam `parent_id` (`None` = root).
#[tauri::command]
async fn create_folder(
    state: State<'_, AppState>,
    name: String,
    parent_id: Option<String>,
) -> Result<FileEntry, String> {
    state
        .core
        .lock()
        .await
        .create_folder(name, parent_id)
        .await
        .map_err(err)
}

/// Unggah file lokal `local_path` ke folder tujuan (`None` = root).
/// Enkripsi (bila passphrase terpasang) urusan core.
#[tauri::command]
async fn upload_file(
    state: State<'_, AppState>,
    local_path: String,
    folder_id: Option<String>,
) -> Result<FileEntry, String> {
    state
        .core
        .lock()
        .await
        .upload_file(local_path, folder_id)
        .await
        .map_err(err)
}

/// Unduh file ke `dest_path`; mengembalikan path akhir file hasil unduhan.
#[tauri::command]
async fn download_file(
    state: State<'_, AppState>,
    file_id: String,
    dest_path: String,
) -> Result<String, String> {
    state
        .core
        .lock()
        .await
        .download_file(file_id, dest_path)
        .await
        .map_err(err)
}

/// Hapus file/folder berdasarkan id.
#[tauri::command]
async fn delete_file(state: State<'_, AppState>, file_id: String) -> Result<(), String> {
    state
        .core
        .lock()
        .await
        .delete_file(file_id)
        .await
        .map_err(err)
}

// ---------------------------------------------------------------------------
// Enkripsi
// ---------------------------------------------------------------------------

/// Pasang/ganti passphrase enkripsi sisi klien.
#[tauri::command]
async fn set_passphrase(state: State<'_, AppState>, passphrase: String) -> Result<(), String> {
    state
        .core
        .lock()
        .await
        .set_passphrase(passphrase)
        .await
        .map_err(err)
}

// ---------------------------------------------------------------------------
// Multi akun
// ---------------------------------------------------------------------------

/// Daftar akun Telegram + akun aktif.
#[tauri::command]
async fn list_accounts(state: State<'_, AppState>) -> Result<AccountsState, String> {
    state.core.lock().await.list_accounts().await.map_err(err)
}

/// Tambah akun kosong dan aktifkan (lanjut setup + login).
#[tauri::command]
async fn add_account(
    state: State<'_, AppState>,
    label: Option<String>,
) -> Result<AccountsState, String> {
    state.core.lock().await.add_account(label).await.map_err(err)
}

/// Ganti akun aktif (vault akun lama dikunci).
#[tauri::command]
async fn switch_account(
    state: State<'_, AppState>,
    account_id: String,
) -> Result<AccountsState, String> {
    state
        .core
        .lock()
        .await
        .switch_account(account_id)
        .await
        .map_err(err)
}

/// Hapus akun dari perangkat ini (channel Telegram tidak dihapus).
#[tauri::command]
async fn remove_account(
    state: State<'_, AppState>,
    account_id: String,
) -> Result<AccountsState, String> {
    state
        .core
        .lock()
        .await
        .remove_account(account_id)
        .await
        .map_err(err)
}

/// Kunci vault: buang passphrase + master key dari memori core.
/// Sesi Telegram tetap hidup, buka lagi cukup passphrase.
#[tauri::command]
async fn lock_vault(state: State<'_, AppState>) -> Result<(), String> {
    state.core.lock().await.lock_vault().await.map_err(err)
}

// ---------------------------------------------------------------------------
// Entry point
// ---------------------------------------------------------------------------

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_fs::init())
        .plugin(tauri_plugin_opener::init())
        .setup(|app| {
            // Folder data per-aplikasi: sesi, kredensial, dan metadata
            // core disimpan di sini (di Android: internal storage app).
            let data_dir = app.path().app_data_dir()?;
            std::fs::create_dir_all(&data_dir)?;
            let core = PrivateCore::new(data_dir)
                .map_err(|e| -> Box<dyn std::error::Error> { e.to_string().into() })?;
            app.manage(AppState {
                core: Mutex::new(core),
            });
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            app_status,
            setup_credentials,
            login_start,
            login_code,
            login_2fa,
            list_files,
            create_folder,
            upload_file,
            download_file,
            delete_file,
            set_passphrase,
            lock_vault,
            list_accounts,
            add_account,
            switch_account,
            remove_account,
        ])
        .run(tauri::generate_context!())
        .expect("gagal menjalankan aplikasi Private");
}
