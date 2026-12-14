# Private — shell Tauri 2 (`src-tauri/`)

Shell tipis aplikasi **Private** (identifier `id.private.drive`, target
utama Android, desktop tetap jalan). Semua logika ada di crate
`private-core` di `../crates/private-core`; folder ini hanya jembatan
`invoke` frontend ↔ core.

## Isi

| File | Fungsi |
|---|---|
| `Cargo.toml` | Paket `private`, lib `private_lib` (staticlib/cdylib/rlib untuk mobile), Tauri 2 + plugin dialog/fs/opener, `private-core` via path |
| `tauri.conf.json` | productName `Private`, identifier `id.private.drive`, Android `minSdkVersion` 24, CSP ketat |
| `build.rs` | `tauri_build::build()` |
| `src/main.rs` | Entry desktop, memanggil `private_lib::run()` |
| `src/lib.rs` | State (`Mutex<PrivateCore>` di folder data app) + 12 command invoke |
| `capabilities/default.json` | Permission jendela `main`: core/dialog/fs/opener default |
| `icons/` | Ikon placeholder (gembok teal di latar gelap): 32/128/256/512 PNG + ICO. Ganti dengan `tauri icon icons/icon.png` bila desain final ada |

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

Status sandbox terakhir: cargo/rustc 1.100.0 ada di `~/.cargo/bin`
(target hanya `x86_64-unknown-linux-gnu`), tetapi Java, Android
SDK/NDK, dan library sistem webkit/gtk tidak ada — `cargo check`
gagal di `gdk-3.0` yang tidak ditemukan (exit 101), jadi shell belum
terbukti tercompile penuh dan APK belum bisa dibangun dari sini.

## Kontrak frontend

Frontend `../src/App.jsx` sudah disamakan ke command di atas:
unggah/unduh memakai dialog file Tauri (`@tauri-apps/plugin-dialog`)
dan mengirim path, bukan byte array. Mode demo lokal tetap ada bila
backend Tauri tidak terdeteksi. Belum terverifikasi: path hasil dialog
di Android (filesystem path vs URI `content://`) dan seluruh alur
login/vault ke akun Telegram asli.
