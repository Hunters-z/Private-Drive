//! Shell Tauri 2 untuk aplikasi **Private** (`id.privdrive.app`).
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

use private_core::{
    AccountsState, AppStatus, FileEntry, LoginStep, PreviewFile, PrivateCore, ShareInfo,
    UserProfile,
};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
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

/// Salinan cache hasil plugin Android untuk URI `content://`.
#[cfg(target_os = "android")]
#[derive(serde::Deserialize)]
struct CopiedFile {
    path: String,
    #[allow(dead_code)]
    #[serde(default)]
    name: String,
    #[allow(dead_code)]
    #[serde(default)]
    size: u64,
}

/// Handle plugin Kotlin `ContentCopyPlugin` (Android saja).
#[cfg(target_os = "android")]
struct ContentCopy(tauri::plugin::PluginHandle<tauri::Wry>);

#[cfg(target_os = "android")]
fn content_copy_plugin() -> tauri::plugin::TauriPlugin<tauri::Wry> {
    tauri::plugin::Builder::new("content-copy")
        .setup(|app, api| {
            let handle = api.register_android_plugin("id.privdrive.app", "ContentCopyPlugin")?;
            app.manage(ContentCopy(handle));
            Ok(())
        })
        .build()
}

/// Handle plugin Kotlin `SecurePassphrasePlugin` (Android saja):
/// passphrase terenkripsi Android Keystore, dibuka sidik jari/PIN.
#[cfg(target_os = "android")]
struct SecurePassphrase(tauri::plugin::PluginHandle<tauri::Wry>);

#[cfg(target_os = "android")]
fn secure_passphrase_plugin() -> tauri::plugin::TauriPlugin<tauri::Wry> {
    tauri::plugin::Builder::new("secure-passphrase")
        .setup(|app, api| {
            let handle =
                api.register_android_plugin("id.privdrive.app", "SecurePassphrasePlugin")?;
            app.manage(SecurePassphrase(handle));
            Ok(())
        })
        .build()
}

/// Status opsi ingat passphrase akun ini di HP ini.
#[derive(Clone, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct PassphraseRememberStatus {
    available: bool,
    stored: bool,
}

#[cfg(target_os = "android")]
#[derive(serde::Deserialize)]
struct UnlockedPassphrase {
    passphrase: String,
}

/// Status ingat passphrase: tersedia (kunci layar + Android 9+)
/// dan sudah tersimpan terenkripsi untuk akun ini atau belum.
#[tauri::command]
async fn passphrase_remember_status(
    app: tauri::AppHandle,
    account_id: String,
) -> Result<PassphraseRememberStatus, String> {
    #[cfg(target_os = "android")]
    {
        return app
            .state::<SecurePassphrase>()
            .0
            .run_mobile_plugin_async(
                "passphraseStatus",
                serde_json::json!({ "accountId": account_id }),
            )
            .await
            .map_err(|_| "status ingat passphrase tidak bisa dibaca".to_string());
    }
    #[cfg(not(target_os = "android"))]
    {
        let _ = (&app, &account_id);
        Ok(PassphraseRememberStatus {
            available: false,
            stored: false,
        })
    }
}

/// Simpan passphrase terenkripsi Android Keystore (konfirmasi
/// sidik jari/PIN). Hanya dipanggil sesudah passphrase terbukti
/// membuka brankas, atau dari Pengaturan sesudah diverifikasi.
#[tauri::command]
async fn passphrase_remember_store(
    app: tauri::AppHandle,
    account_id: String,
    passphrase: String,
) -> Result<(), String> {
    #[cfg(target_os = "android")]
    {
        let _: serde_json::Value = app
            .state::<SecurePassphrase>()
            .0
            .run_mobile_plugin_async(
                "storePassphrase",
                serde_json::json!({ "accountId": account_id, "passphrase": passphrase }),
            )
            .await
            .map_err(|e| e.to_string())?;
        return Ok(());
    }
    #[cfg(not(target_os = "android"))]
    {
        let _ = (&app, &account_id, &passphrase);
        Err("Ingat passphrase hanya tersedia di Android dengan kunci layar.".into())
    }
}

/// Buka passphrase tersimpan dengan sidik jari/PIN; hasilnya hanya
/// dipakai frontend untuk membuka brankas, tidak disimpan lagi.
#[tauri::command]
async fn passphrase_remember_unlock(
    app: tauri::AppHandle,
    account_id: String,
) -> Result<String, String> {
    #[cfg(target_os = "android")]
    {
        let unlocked: UnlockedPassphrase = app
            .state::<SecurePassphrase>()
            .0
            .run_mobile_plugin_async(
                "unlockPassphrase",
                serde_json::json!({ "accountId": account_id }),
            )
            .await
            .map_err(|e| e.to_string())?;
        return Ok(unlocked.passphrase);
    }
    #[cfg(not(target_os = "android"))]
    {
        let _ = (&app, &account_id);
        Err("Ingat passphrase hanya tersedia di Android dengan kunci layar.".into())
    }
}

/// Matikan ingat passphrase akun ini: kunci Keystore + ciphertext
/// dihapus dari HP ini.
#[tauri::command]
async fn passphrase_remember_clear(
    app: tauri::AppHandle,
    account_id: String,
) -> Result<(), String> {
    #[cfg(target_os = "android")]
    {
        let _: serde_json::Value = app
            .state::<SecurePassphrase>()
            .0
            .run_mobile_plugin_async(
                "clearPassphrase",
                serde_json::json!({ "accountId": account_id }),
            )
            .await
            .map_err(|e| e.to_string())?;
        return Ok(());
    }
    #[cfg(not(target_os = "android"))]
    {
        let _ = (&app, &account_id);
        Ok(())
    }
}

/// Berkas sementara di cache aplikasi untuk tujuan simpan Android
/// `content://`: hasil dekripsi ditulis ke sini dulu, lalu disalin
/// plugin Kotlin ke URI tujuan pilihan pengguna dan dihapus.
/// Mengembalikan path berkas sementaranya (folder unik per panggilan).
#[cfg(target_os = "android")]
fn temp_download_file(app: &tauri::AppHandle) -> Result<std::path::PathBuf, String> {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = app
        .path()
        .app_cache_dir()
        .map_err(|e| e.to_string())?
        .join("downloads")
        .join(format!("{nanos}"));
    std::fs::create_dir_all(&dir).map_err(|e| format!("gagal menyiapkan unduhan: {e}"))?;
    Ok(dir.join("unduhan.bin"))
}

/// Salin berkas sementara hasil dekripsi ke URI `content://` tujuan
/// dialog simpan Android lewat plugin Kotlin (ContentResolver);
/// mengembalikan nama tampilan berkas tujuan. Tanpa ini URI tujuan
/// diperlakukan sebagai path biasa dan penulisan gagal
/// "Read-only file system (os error 30)" di HP. `desired_name` adalah
/// nama berkas yang diminta ("foto.png"): bila di folder tujuan sudah
/// ada nama yang sama, Android membuat "foto.png1" (angka di belakang
/// ekstensi, tidak bisa dibuka); plugin memperbaikinya otomatis
/// menjadi "foto1.png" (angka di depan ekstensi).
#[cfg(target_os = "android")]
async fn copy_cache_to_content(
    app: &tauri::AppHandle,
    cache_file: &std::path::Path,
    uri: &str,
    desired_name: &str,
) -> Result<String, String> {
    let copied: CopiedFile = app
        .state::<ContentCopy>()
        .0
        .run_mobile_plugin_async(
            "copyToContent",
            serde_json::json!({
                "uri": uri,
                "path": cache_file.to_string_lossy(),
                "name": desired_name,
            }),
        )
        .await
        .map_err(|_| {
            "berkas tidak bisa disimpan ke tujuan pilihan di penyimpanan HP".to_string()
        })?;
    Ok(if copied.name.is_empty() {
        uri.to_string()
    } else {
        copied.name
    })
}

/// Tulis berkas cadangan passphrase yang SUDAH terenkripsi frontend
/// (AES-256-GCM, kata sandi cadangan terpisah) ke path pilihan
/// pengguna dari dialog simpan. Backend tidak menerima passphrase
/// polos di perintah ini. Di Android dialog simpan mengembalikan
/// URI `content://`: isi ditulis ke berkas sementara cache dulu,
/// lalu disalin plugin Kotlin ke URI tujuan (path biasa gagal
/// "Read-only file system" di HP).
#[tauri::command]
async fn write_passphrase_backup(
    app: tauri::AppHandle,
    dest_path: String,
    contents: String,
) -> Result<(), String> {
    if contents.len() > 64 * 1024 || !contents.contains("private-passphrase-backup-v1") {
        return Err("isi cadangan tidak valid".into());
    }
    #[cfg(target_os = "android")]
    if dest_path.starts_with("content://") {
        let cache_file = temp_download_file(&app)?;
        let result = match std::fs::write(&cache_file, &contents) {
            Ok(()) => copy_cache_to_content(
                &app,
                &cache_file,
                &dest_path,
                "private-cadangan-passphrase.json",
            )
            .await
            .map(|_| ()),
            Err(e) => Err(format!("gagal menyimpan cadangan: {e}")),
        };
        remove_copied_cache(&cache_file);
        return result;
    }
    #[cfg(not(target_os = "android"))]
    let _ = &app;
    let dest_path = dest_path
        .strip_prefix("file://")
        .map(str::to_string)
        .unwrap_or(dest_path);
    std::fs::write(&dest_path, contents).map_err(|e| format!("gagal menyimpan cadangan: {e}"))
}

/// Salin URI `content://` Android ke cache aplikasi lewat plugin
/// Kotlin (ContentResolver); mengembalikan path berkas salinannya.
/// Pemanggil wajib menghapus salinan itu sesudah selesai/gagal
/// (`remove_copied_cache`).
#[cfg(target_os = "android")]
async fn copy_content_to_cache(
    app: &tauri::AppHandle,
    uri: &str,
) -> Result<std::path::PathBuf, String> {
    let copied: CopiedFile = app
        .state::<ContentCopy>()
        .0
        .run_mobile_plugin_async("copyToCache", serde_json::json!({ "uri": uri }))
        .await
        .map_err(|_| "berkas pilihan tidak bisa dibaca dari penyimpanan HP".to_string())?;
    Ok(std::path::PathBuf::from(copied.path))
}

/// Hapus salinan cache hasil `copy_content_to_cache` beserta folder
/// sementaranya; tidak boleh tertinggal, berhasil atau gagal.
#[cfg(target_os = "android")]
fn remove_copied_cache(cache_file: &std::path::Path) {
    let _ = std::fs::remove_file(cache_file);
    if let Some(dir) = cache_file.parent() {
        let _ = std::fs::remove_dir(dir);
    }
}

/// Buat thumbnail JPEG kecil dari berkas lokal lewat plugin Android
/// (gambar/video frame/sampul audio/PDF, maks 320px). `None` bila tidak bisa /
/// gagal: unggahan tetap jalan tanpa thumbnail.
#[cfg(target_os = "android")]
async fn make_thumbnail(
    app: &tauri::AppHandle,
    path: &std::path::Path,
) -> Option<std::path::PathBuf> {
    let ext = path
        .extension()
        .map(|e| e.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    if ![
        "jpg", "jpeg", "png", "webp", "bmp", "gif", "heic", "heif", "mp4", "mov", "mkv", "webm",
        "avi", "m4v", "3gp", "mp3", "m4a", "aac", "ogg", "flac", "wav", "pdf",
    ]
    .contains(&ext.as_str())
    {
        return None;
    }
    let made: CopiedFile = app
        .state::<ContentCopy>()
        .0
        .run_mobile_plugin_async(
            "makeThumbnail",
            serde_json::json!({ "path": path.to_string_lossy() }),
        )
        .await
        .ok()?;
    Some(std::path::PathBuf::from(made.path))
}

/// Event progres unggah ke frontend lewat Channel Tauri:
/// persen + byte terunggah dari total, dikirim berkala selama
/// unggah berjalan (bukan tiba-tiba selesai).
#[derive(Clone, serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct UploadProgress {
    done_bytes: u64,
    total_bytes: u64,
    percent: u32,
}

fn progress_channel(
    channel: tauri::ipc::Channel<UploadProgress>,
) -> Arc<dyn Fn(private_core::drive::Progress) + Send + Sync> {
    // Batasi event: kirim hanya saat persen berubah atau tiap
    // 1 MB, agar berkas besar tidak membanjiri frontend.
    let last_percent = Arc::new(AtomicU64::new(u64::MAX));
    let last_done = Arc::new(AtomicU64::new(0));
    Arc::new(move |progress| {
        let percent = if progress.total_bytes == 0 {
            100
        } else {
            ((progress.done_bytes as f64 / progress.total_bytes as f64) * 100.0)
                .floor()
                .clamp(0.0, 99.0) as u64
        };
        let prev_percent = last_percent.swap(percent, Ordering::Relaxed);
        let prev_done = last_done.swap(progress.done_bytes, Ordering::Relaxed);
        if percent != prev_percent || progress.done_bytes.saturating_sub(prev_done) >= 1024 * 1024 {
            let _ = channel.send(UploadProgress {
                done_bytes: progress.done_bytes,
                total_bytes: progress.total_bytes,
                percent: percent as u32,
            });
        }
    })
}

/// Unggah file lokal `local_path` ke folder tujuan (`None` = root).
/// Di Android dialog pilih berkas mengembalikan URI `content://` yang
/// tidak bisa dibuka sebagai path: isinya disalin dulu lewat
/// ContentResolver ke cache aplikasi (plugin Kotlin), nama asli berkas
/// dipertahankan, salinan cache dihapus sesudah unggah selesai/gagal.
/// Enkripsi (bila passphrase terpasang) urusan core.
#[tauri::command]
async fn upload_file(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    local_path: String,
    folder_id: Option<String>,
    on_progress: tauri::ipc::Channel<UploadProgress>,
) -> Result<FileEntry, String> {
    let on_progress = progress_channel(on_progress);
    #[cfg(target_os = "android")]
    if local_path.starts_with("content://") {
        let cache_file = copy_content_to_cache(&app, &local_path).await?;
        // Thumbnail kecil dibuat dari salinan cache sebelum unggah,
        // dienkripsi core bersama berkasnya.
        let thumb_file = make_thumbnail(&app, &cache_file).await;
        let result = state
            .core
            .lock()
            .await
            .upload_file_with_progress(
                cache_file.to_string_lossy().into_owned(),
                folder_id,
                thumb_file
                    .as_ref()
                    .map(|p| p.to_string_lossy().into_owned()),
                on_progress,
            )
            .await
            .map_err(err);
        if let Some(thumb_file) = &thumb_file {
            remove_copied_cache(thumb_file);
        }
        remove_copied_cache(&cache_file);
        return result;
    }
    // Dialog desktop kadang memberi URI file://; core butuh path biasa.
    let local_path = local_path
        .strip_prefix("file://")
        .map(str::to_string)
        .unwrap_or(local_path);
    #[cfg(target_os = "android")]
    let thumb_file = make_thumbnail(&app, std::path::Path::new(&local_path)).await;
    #[cfg(not(target_os = "android"))]
    let thumb_file: Option<std::path::PathBuf> = None;
    #[cfg(not(target_os = "android"))]
    let _ = &app;
    let result = state
        .core
        .lock()
        .await
        .upload_file_with_progress(
            local_path,
            folder_id,
            thumb_file
                .as_ref()
                .map(|p| p.to_string_lossy().into_owned()),
            on_progress,
        )
        .await
        .map_err(err);
    #[cfg(target_os = "android")]
    if let Some(thumb_file) = &thumb_file {
        remove_copied_cache(thumb_file);
    }
    result
}

/// Unduh file ke `dest_path`; mengembalikan path/nama akhir hasil
/// unduhan. Di Android dialog simpan mengembalikan URI
/// `content://` (bukan path): berkas didekripsi ke berkas sementara
/// cache aplikasi dulu, lalu disalin plugin Kotlin lewat
/// ContentResolver ke URI tujuan pilihan pengguna dan berkas
/// sementaranya dihapus. Menulis URI itu sebagai path biasa gagal
/// "Read-only file system (os error 30)" di HP.
#[tauri::command]
async fn download_file(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    file_id: String,
    dest_path: String,
    dest_name: Option<String>,
) -> Result<String, String> {
    #[cfg(target_os = "android")]
    if dest_path.starts_with("content://") {
        let cache_file = temp_download_file(&app)?;
        let result = match state
            .core
            .lock()
            .await
            .download_file(file_id, cache_file.to_string_lossy().into_owned())
            .await
            .map_err(err)
        {
            Ok(_) => {
                copy_cache_to_content(
                    &app,
                    &cache_file,
                    &dest_path,
                    dest_name.as_deref().unwrap_or(""),
                )
                .await
            }
            Err(e) => Err(e),
        };
        remove_copied_cache(&cache_file);
        return result;
    }
    let _ = &dest_name;
    #[cfg(not(target_os = "android"))]
    let _ = &app;
    let dest_path = dest_path
        .strip_prefix("file://")
        .map(str::to_string)
        .unwrap_or(dest_path);
    state
        .core
        .lock()
        .await
        .download_file(file_id, dest_path)
        .await
        .map_err(err)
}

/// Dekripsi sementara berkas gambar/suara/video untuk preview di
/// dalam aplikasi. Salinannya di folder privat aplikasi.
#[tauri::command]
async fn preview_file(state: State<'_, AppState>, file_id: String) -> Result<PreviewFile, String> {
    state
        .core
        .lock()
        .await
        .preview_file(file_id)
        .await
        .map_err(err)
}

/// Thumbnail di daftar berkas (gambar/video/audio/PDF), `null`
/// bila belum ada thumbnail kecilnya (ikon format ditampilkan).
#[tauri::command]
async fn thumbnail_file(
    state: State<'_, AppState>,
    file_id: String,
) -> Result<Option<String>, String> {
    state
        .core
        .lock()
        .await
        .thumbnail_file(file_id)
        .await
        .map_err(err)
}

/// Simpan thumbnail kecil untuk berkas lama (backfill dari
/// frontend sesudah gambarnya termuat sekali), terenkripsi di
/// channel agar berikutnya thumbnail cepat.
#[tauri::command]
async fn store_thumbnail(
    state: State<'_, AppState>,
    file_id: String,
    data_base64: String,
) -> Result<(), String> {
    state
        .core
        .lock()
        .await
        .store_thumbnail(file_id, data_base64)
        .await
        .map_err(err)
}

/// Buat thumbnail berkas lama otomatis (video/audio/PDF/gambar
/// besar belum ber-thumbnail) tanpa pengguna membuka pratinjau:
/// unduh aslinya ke salinan sementara, buat thumbnail kecil lewat
/// plugin Android, simpan terenkripsi di channel, hapus salinan.
/// `false` bila tidak layak / thumbnail tidak bisa dibuat (mis.
/// audio tanpa sampul): frontend menampilkan ikon format.
/// Frontend mengantrenya satu-satu dan menghormati FLOOD_WAIT.
#[tauri::command]
async fn backfill_thumbnail(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    file_id: String,
) -> Result<bool, String> {
    #[cfg(not(target_os = "android"))]
    {
        let _ = (&app, &state, &file_id);
        return Ok(false);
    }
    #[cfg(target_os = "android")]
    {
        let source = {
            let mut core = state.core.lock().await;
            core.thumbnail_source_file(file_id.clone())
                .await
                .map_err(err)?
        };
        let Some(source) = source else {
            return Ok(false);
        };
        let source_path = std::path::PathBuf::from(&source);
        let thumb_file = make_thumbnail(&app, &source_path).await;
        let result = match &thumb_file {
            Some(thumb_path) => match std::fs::read(thumb_path) {
                Ok(bytes) => {
                    let mut core = state.core.lock().await;
                    core.store_thumbnail_bytes(file_id, bytes)
                        .await
                        .map(|()| true)
                        .map_err(err)
                }
                Err(_) => Ok(false),
            },
            None => Ok(false),
        };
        if let Some(thumb_path) = &thumb_file {
            remove_copied_cache(thumb_path);
        }
        let _ = std::fs::remove_file(&source_path);
        if let Some(dir) = source_path.parent() {
            let _ = std::fs::remove_dir(dir);
        }
        result
    }
}

/// Hapus salinan preview sementara (preview ditutup di UI).
#[tauri::command]
async fn clear_previews(state: State<'_, AppState>) -> Result<(), String> {
    state.core.lock().await.clear_previews().await.map_err(err)
}

/// Ganti nama berkas/folder.
/// Kontrak: `rename_entry {entryId, newName}` -> `FileEntry`.
#[tauri::command]
async fn rename_entry(
    state: State<'_, AppState>,
    entry_id: String,
    new_name: String,
) -> Result<FileEntry, String> {
    state
        .core
        .lock()
        .await
        .rename_entry(entry_id, new_name)
        .await
        .map_err(err)
}

/// Pindah berkas/folder ke folder lain (`newParentId = null` = root).
/// Kontrak: `move_entry {entryId, newParentId}` -> `FileEntry`.
#[tauri::command]
async fn move_entry(
    state: State<'_, AppState>,
    entry_id: String,
    new_parent_id: Option<String>,
) -> Result<FileEntry, String> {
    state
        .core
        .lock()
        .await
        .move_entry(entry_id, new_parent_id)
        .await
        .map_err(err)
}

/// Pindah banyak berkas/folder sekaligus ke folder yang sama.
/// Kontrak: `move_entries {entryIds, newParentId}` -> jumlah entri.
#[tauri::command]
async fn move_entries(
    state: State<'_, AppState>,
    entry_ids: Vec<String>,
    new_parent_id: Option<String>,
) -> Result<usize, String> {
    state
        .core
        .lock()
        .await
        .move_entries(entry_ids, new_parent_id)
        .await
        .map_err(err)
}

/// Unduh folder beserta subfoldernya sebagai satu berkas ZIP.
/// Kontrak: `download_folder {folderId, destPath, destName}` -> path/nama akhir.
/// Tujuan `content://` Android ditangani sama seperti
/// `download_file`: ZIP dibuat di berkas sementara cache, lalu
/// disalin plugin Kotlin ke URI tujuan pilihan pengguna.
#[tauri::command]
async fn download_folder(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    folder_id: String,
    dest_path: String,
    dest_name: Option<String>,
) -> Result<String, String> {
    #[cfg(target_os = "android")]
    if dest_path.starts_with("content://") {
        let cache_file = temp_download_file(&app)?;
        let result = match state
            .core
            .lock()
            .await
            .download_folder(folder_id, cache_file.to_string_lossy().into_owned())
            .await
            .map_err(err)
        {
            Ok(_) => {
                copy_cache_to_content(
                    &app,
                    &cache_file,
                    &dest_path,
                    dest_name.as_deref().unwrap_or(""),
                )
                .await
            }
            Err(e) => Err(e),
        };
        remove_copied_cache(&cache_file);
        return result;
    }
    let _ = &dest_name;
    #[cfg(not(target_os = "android"))]
    let _ = &app;
    let dest_path = dest_path
        .strip_prefix("file://")
        .map(str::to_string)
        .unwrap_or(dest_path);
    state
        .core
        .lock()
        .await
        .download_folder(folder_id, dest_path)
        .await
        .map_err(err)
}

/// Ganti passphrase brankas yang sedang terbuka; isi berkas tidak
/// dienkripsi ulang. Hasil `null` = bersih, string = peringatan
/// pembersihan dokumen lama di channel.
/// Kontrak: `change_passphrase {currentPassphrase, newPassphrase}`.
#[tauri::command]
async fn change_passphrase(
    state: State<'_, AppState>,
    current_passphrase: String,
    new_passphrase: String,
) -> Result<Option<String>, String> {
    state
        .core
        .lock()
        .await
        .change_passphrase(current_passphrase, new_passphrase)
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

/// Bagikan satu berkas lewat Telegram langsung (B1): berkas asli
/// di channel privat terpisah, invite kedaluwarsa batas 1 orang.
/// Kontrak: `share_file {fileId, durationSeconds}` -> `ShareInfo`.
#[tauri::command]
async fn share_file(
    state: State<'_, AppState>,
    file_id: String,
    duration_seconds: i64,
) -> Result<ShareInfo, String> {
    state
        .core
        .lock()
        .await
        .share_file(file_id, duration_seconds)
        .await
        .map_err(err)
}

/// Daftar bagikan akun aktif (yang kedaluwarsa dicoba dibersihkan).
/// Kontrak: `list_shares {}` -> `ShareInfo[]`.
#[tauri::command]
async fn list_shares(state: State<'_, AppState>) -> Result<Vec<ShareInfo>, String> {
    state.core.lock().await.list_shares().await.map_err(err)
}

/// Cabut bagikan: invite dicabut, pesan + channel bagikan dihapus.
/// Kontrak: `revoke_share {shareId}`.
#[tauri::command]
async fn revoke_share(state: State<'_, AppState>, share_id: String) -> Result<(), String> {
    state
        .core
        .lock()
        .await
        .revoke_share(share_id)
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
    state
        .core
        .lock()
        .await
        .add_account(label)
        .await
        .map_err(err)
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

/// Ganti label lokal akun di registry perangkat ini.
/// Kontrak: `rename_account {accountId, label}` -> `AccountsState`.
#[tauri::command]
async fn rename_account(
    state: State<'_, AppState>,
    account_id: String,
    label: String,
) -> Result<AccountsState, String> {
    state
        .core
        .lock()
        .await
        .rename_account(account_id, label)
        .await
        .map_err(err)
}

// ---------------------------------------------------------------------------
// Profil Telegram akun aktif
// ---------------------------------------------------------------------------

/// Profil Telegram akun aktif.
/// Kontrak: `get_profile {}` -> `{firstName,lastName,username,bio,phone}`.
#[tauri::command]
async fn get_profile(state: State<'_, AppState>) -> Result<UserProfile, String> {
    state.core.lock().await.get_profile().await.map_err(err)
}

/// Ubah nama + bio khusus di Private saja (lokal HP, akun Telegram
/// tidak diubah); hasil profil tampilan terbaru.
/// Kontrak: `update_profile {firstName,lastName,bio}` -> profil.
#[tauri::command]
async fn update_profile(
    state: State<'_, AppState>,
    first_name: String,
    last_name: String,
    bio: String,
) -> Result<UserProfile, String> {
    state
        .core
        .lock()
        .await
        .update_profile(first_name, last_name, bio)
        .await
        .map_err(err)
}

/// Pasang foto akun khusus di Private saja (lokal HP, foto profil
/// Telegram tidak diubah).
/// Kontrak: `set_profile_photo {path}` -> `()`.
/// Path dari dialog di Android bisa `content://`: disalin dulu ke
/// cache lewat plugin yang sama dengan unggah berkas, salinannya
/// dihapus sesudah selesai/gagal. Di luar Android `content://`
/// ditolak core dengan pesan jelas.
#[tauri::command]
async fn set_profile_photo(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    path: String,
) -> Result<(), String> {
    #[cfg(target_os = "android")]
    if path.starts_with("content://") {
        let cache_file = copy_content_to_cache(&app, &path).await?;
        let result = state
            .core
            .lock()
            .await
            .set_profile_photo(cache_file.to_string_lossy().into_owned())
            .await
            .map_err(err);
        remove_copied_cache(&cache_file);
        return result;
    }
    #[cfg(not(target_os = "android"))]
    let _ = &app;
    state
        .core
        .lock()
        .await
        .set_profile_photo(path)
        .await
        .map_err(err)
}

/// Hapus kustomisasi lokal Private: nama/bio/foto kembali
/// mengikuti akun Telegram.
#[tauri::command]
async fn clear_local_profile(state: State<'_, AppState>) -> Result<UserProfile, String> {
    state
        .core
        .lock()
        .await
        .clear_local_profile()
        .await
        .map_err(err)
}

/// Reset brankas: hapus header + manifest lama di channel, buat
/// brankas baru dengan passphrase baru. Konfirmasi ketik `RESET`
/// divalidasi di core; berkas lama tidak bisa dibuka lagi.
#[tauri::command]
async fn reset_vault(
    state: State<'_, AppState>,
    confirmation: String,
    new_passphrase: String,
) -> Result<(), String> {
    state
        .core
        .lock()
        .await
        .reset_vault(confirmation, new_passphrase)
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
    let builder = tauri::Builder::default();
    #[cfg(target_os = "android")]
    let builder = builder
        .plugin(content_copy_plugin())
        .plugin(secure_passphrase_plugin());
    builder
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
            preview_file,
            thumbnail_file,
            store_thumbnail,
            backfill_thumbnail,
            clear_previews,
            rename_entry,
            move_entry,
            move_entries,
            download_folder,
            change_passphrase,
            delete_file,
            share_file,
            list_shares,
            revoke_share,
            set_passphrase,
            passphrase_remember_status,
            passphrase_remember_store,
            passphrase_remember_unlock,
            passphrase_remember_clear,
            write_passphrase_backup,
            reset_vault,
            lock_vault,
            list_accounts,
            add_account,
            switch_account,
            remove_account,
            rename_account,
            get_profile,
            update_profile,
            set_profile_photo,
            clear_local_profile,
        ])
        .run(tauri::generate_context!())
        .expect("gagal menjalankan aplikasi Private");
}
