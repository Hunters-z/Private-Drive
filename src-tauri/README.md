# Private — shell Tauri 2 (`src-tauri/`)

Shell tipis aplikasi **Private** (identifier `id.privdrive.app`, target
utama Android, desktop tetap jalan). Semua logika ada di crate
`private-core` di `../crates/private-core`; folder ini hanya jembatan
`invoke` frontend ↔ core.

## Isi

| File | Fungsi |
|---|---|
| `Cargo.toml` | Paket `private`, lib `private_lib` (staticlib/cdylib/rlib untuk mobile), Tauri 2 + plugin dialog/fs/opener, `private-core` via path |
| `tauri.conf.json` | productName `Private`, identifier `id.privdrive.app`, Android `minSdkVersion` 24, CSP ketat |
| `build.rs` | `tauri_build::build()` |
| `src/main.rs` | Entry desktop, memanggil `private_lib::run()` |
| `src/lib.rs` | State (`Mutex<PrivateCore>` di folder data app) + 39 command invoke |
| `capabilities/default.json` | Permission jendela `main`: core/dialog/fs/opener default |
| `icons/` | Ikon incognito putih di biru solid: 32/128/256 PNG + ICO |
| `gen/android/` | Project Android hasil `tauri android init` yang disesuaikan: `MainActivity` (tombol kembali native), plugin Kotlin `ContentCopyPlugin` (salin URI `content://`) dan `SecurePassphrasePlugin` (Keystore + sidik jari/PIN), splash putih, backup data aplikasi dimatikan (`allowBackup=false`) |

## Command untuk frontend

Argumen dikirim camelCase dari JS (`apiId`, `folderId`, dst.),
error selalu `string`.

| Command | Argumen | Hasil |
|---|---|---|
| `app_status` | — | `{ hasCredentials, authorized, vaultExists, vaultOpen }` |
| `setup_credentials` | `apiId: number, apiHash: string` | `null` |
| `login_start` | `phone: string` | `LoginStep` |
| `login_code` | `code: string` | `LoginStep` |
| `login_2fa` | `password: string` | `LoginStep` |
| `list_files` | `folderId: string \| null` | `FileEntry[]` |
| `create_folder` | `name: string, parentId: string \| null` | `FileEntry` |
| `upload_file` | `localPath: string, folderId: string \| null` | `FileEntry` |
| `download_file` | `fileId: string, destPath: string` | `string` (path akhir) |
| `delete_file` | `fileId: string` | `null` |
| `set_passphrase` | `passphrase: string` | `null` |
| `lock_vault` | — | `null` |
| `preview_file` / `thumbnail_file` / `store_thumbnail` / `backfill_thumbnail` / `clear_previews` | id berkas (+ data thumbnail) | path salinan sementara / `null` |
| `rename_entry` / `move_entry` / `move_entries` / `download_folder` | id entri + nama/tujuan | `FileEntry` / `null` / path ZIP |
| `change_passphrase` / `reset_vault` | passphrase (reset wajib konfirmasi `RESET`) | `null` |
| `share_file` / `list_shares` / `revoke_share` | id berkas + durasi / — / id bagikan | `ShareInfo` / `ShareInfo[]` / `null` |
| `list_accounts` / `add_account` / `switch_account` / `remove_account` / `rename_account` | id/label akun | `AccountsState` |
| `get_profile` / `update_profile` / `set_profile_photo` / `clear_local_profile` | field profil lokal | `UserProfile` |
| `passphrase_remember_status` / `_store` / `_unlock` / `_clear` | passphrase (store) | status / passphrase hasil sidik jari |
| `write_passphrase_backup` | isi cadangan terenkripsi + tujuan | path akhir |

Contoh: `await invoke("list_files", { folderId: null })`.

## Kontrak dari `private-core`

Facade `PrivateCore` di `crates/private-core/src/facade.rs` memenuhi
API berikut (dibuktikan test compile-time `tests/facade_contract.rs`
di core):

```rust
pub struct PrivateCore { /* ... */ }
pub enum LoginStep { /* harus Serialize */ }
pub struct FileEntry { /* harus Serialize */ }
// Error core harus Display (diubah jadi String untuk frontend).

impl PrivateCore {
    pub fn new(data_dir: PathBuf) -> Result<Self, Error>;
    pub async fn setup_credentials(&mut self, api_id: i64, api_hash: String) -> Result<(), Error>;
    pub async fn login_start(&mut self, phone: String) -> Result<LoginStep, Error>;
    pub async fn login_code(&mut self, code: String) -> Result<LoginStep, Error>;
    pub async fn login_2fa(&mut self, password: String) -> Result<LoginStep, Error>;
    pub async fn list_files(&mut self, folder_id: Option<String>) -> Result<Vec<FileEntry>, Error>;
    pub async fn create_folder(&mut self, name: String, parent_id: Option<String>) -> Result<FileEntry, Error>;
    pub async fn upload_file(&mut self, local_path: String, folder_id: Option<String>) -> Result<FileEntry, Error>;
    pub async fn download_file(&mut self, file_id: String, dest_path: String) -> Result<String, Error>;
    pub async fn delete_file(&mut self, file_id: String) -> Result<(), Error>;
    pub async fn set_passphrase(&mut self, passphrase: String) -> Result<(), Error>;
    pub async fn app_status(&mut self) -> Result<AppStatus, Error>;
    pub async fn lock_vault(&mut self) -> Result<(), Error>;
}
```

Catatan:

- Semua command berbagi satu `PrivateCore` di balik `tokio::sync::Mutex`,
  jadi operasi berjalan serial (satu per satu). Itu disengaja untuk v1:
  aman untuk sesi login, tapi upload besar akan memblokir command lain.
- `PrivateCore::new` menerima folder data aplikasi Tauri
  (`app_data_dir`); di Android itu internal storage aplikasi.

## Asumsi frontend

`tauri.conf.json` mengasumsikan frontend Vite di root project:
`npm run dev` di `http://127.0.0.1:5173`, hasil build di `../dist`.
Sesuaikan `build.*` bila layout frontend berbeda.

## Build

Prasyarat di luar sandbox ini:

- Desktop Linux: `webkit2gtk-4.1`, `gtk+-3.0`, `libsoup-3.0`, dll.
  (lihat dokumentasi prasyarat Tauri 2).
- Android: JDK 17+, Android SDK + NDK, target Rust
  `aarch64-linux-android` (dan kawan-kawan), lalu
  `npm run tauri android init` sekali (membuat `gen/android/`),
  baru `npm run tauri android build`.

APK produksi sudah dibangun dari project ini dan dipasang di HP
asli (install menimpa dengan keystore stabil lokal di `signing/`,
di luar version control). Di sandbox tanpa Android SDK/NDK dan
library sistem Tauri, `cargo check` shell bisa gagal di library
sistem yang hilang; core tetap bisa dites penuh terpisah
(`cargo test --manifest-path crates/private-core/Cargo.toml`).

## Kontrak frontend

Frontend `../src/App.jsx` sudah disamakan ke command di atas:
unggah/unduh memakai dialog file Tauri (`@tauri-apps/plugin-dialog`)
dan mengirim path, bukan byte array; URI `content://` Android
disalin lewat `ContentCopyPlugin`. Mode demo lokal tetap ada bila
backend Tauri tidak terdeteksi dan diberi label jelas. Login,
membuka brankas, dan unggah sudah terbukti di HP asli; bagikan
berkas dan timer hapus-otomatisnya belum dites di Telegram/HP asli.
