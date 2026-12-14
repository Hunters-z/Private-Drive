# Private — drive pribadi terenkripsi di channel Telegram sendiri

Private adalah aplikasi Tauri 2 + React (target utama Android) yang
menyimpan berkas sebagai dokumen **terenkripsi di perangkat** di dalam
satu channel broadcast privat Telegram milik pengguna sendiri. Tidak ada
server Private, tidak ada akun Private, dan tidak ada `api_id`/`api_hash`
yang ditanam di aplikasi — pengguna memakai kredensial API Telegram-nya
sendiri dan login dengan nomornya sendiri.

> **Status jujur saat ini: APK debug sudah dibangun dan dipasang di HP
> asli, login Telegram asli sudah tembus sampai layar passphrase.**
> Di HP asli ditemukan lalu diperbaiki: koneksi login putus
> (`read 0 bytes`) dan manifest kosong saat buka brankas pertama
> (`json error: EOF`); perbaikan manifest belum terverifikasi ulang
> di HP. Unggah/unduh/hapus dokumen sungguhan dan persistensi sesi
> belum terbukti. Anggap ini fondasi yang sedang dites di HP, bukan
> aplikasi jadi.

## Cara kerja

```
React (src/App.jsx)
  │  invoke(command, args)          dialog file: @tauri-apps/plugin-dialog
  ▼
Shell Tauri (src-tauri/src/lib.rs)  — tipis, hanya jembatan invoke
  │  Mutex<PrivateCore> (operasi serial, satu per satu)
  ▼
Facade PrivateCore (crates/private-core/src/facade.rs)
  │  state: data_dir, kredensial tersimpan, TelegramDrive,
  │         Vault (opsional), passphrase (hanya di memori)
  ├── telegram.rs — grammers-client 0.7: login nomor + OTP + 2FA,
  │                 cari/buat channel privat, dokumen naik/turun/hapus
  └── drive.rs (Vault) — header + manifest terenkripsi + part berkas
        ├── crypto.rs   AES-256-GCM; master key dari passphrase
        │               (Argon2id 64 MiB, t=3); kunci per berkas
        │               di-wrap master key; nonce acak + AAD per chunk
        ├── manifest.rs pohon folder virtual + metadata:
        │               JSON → gzip → AES-GCM, revisi tertinggi menang
        ├── index.rs    SQLite lokal, cache manifest (bisa dibangun ulang)
        └── chunk.rs    berkas > 1,9 GB dipecah per 1,9 GB
```

Alur pengguna:

1. **Setup kredensial** — isi `api_id` + `api_hash` sendiri (cara buat di
   bawah). Disimpan ke `credentials.json` di folder data aplikasi
   (mode `0600` di Unix; di Android itu internal storage privat
   aplikasi). Isinya teks biasa di dalam sandbox aplikasi — tidak ada
   enkripsi tambahan di atasnya.
2. **Login Telegram** — nomor telepon → kode OTP yang masuk ke aplikasi
   Telegram → kata sandi 2FA bila akun memakainya. Sesi tersimpan di
   `telegram.session` di folder data yang sama; berkas ini setara kunci
   akun, jangan dibagikan/di-backup sembarangan. Bila sesi lama masih
   sah, langkah ini dilewati otomatis (`app_status` di startup).
3. **Passphrase** — aplikasi mencari channel broadcast privat berjudul
   persis **`Private`** (membuatnya bila belum ada), lalu membuka vault
   di dalamnya, atau membuat vault baru bila channel belum berisi
   header vault. Header/manifest kosong atau manifest yang belum ada
   (unggahan pertama terputus) juga diperlakukan sebagai brankas baru:
   manifest terenkripsi kosong dibuat dan diunggah. Passphrase hanya hidup di memori selama vault terbuka.
4. **Manajer berkas** — pola file manager HP mengikuti referensi,
   dengan identitas Private sendiri: beranda sapaan + avatar ikon
   pengguna, kartu total tersimpan biru solid bermotif incognito
   (bukan kuota), folder kartu dua kolom ikon biru, chip
   kategori teks tenang, berkas terbaru; breadcrumb folder, tampilan daftar/kisi
   dengan ikon tipe berkas berwarna, pencarian, urutan, menu titik
   tiga per berkas, seleksi banyak berkas, tombol + biru di tengah
   navigasi bawah Berkas/Transfer/Pengaturan/Kunci untuk
   unggah/buat folder. Search bar kotak beradius ada di bawah kartu
   Total tersimpan; tombol filternya memilih format berkas
   (Semua/Gambar/Video/Audio/Dokumen/Arsip/Aplikasi, sinkron dengan chip
   kategori), sedangkan urutan (Terbaru/Nama A–Z/Terbesar) ada di
   toolbar daftar berkas. Warna satu aksen biru solid tanpa gradien;
   mode tampilan Sistem/Terang/Gelap dipilih di Pengaturan (Sistem
   mengikuti HP, pilihan tersimpan lokal), atau sekali ketuk ikon
   matahari/bulan di pojok kanan header untuk ganti terang/gelap. Unggah memakai dialog pilih berkas →
   path dikirim ke Rust (isi berkas tidak melewati frontend), unduh
   memakai dialog simpan → dekripsi ke path tujuan, hapus, kunci vault.

Di channel, semua dokumen bernama buram (`private_<id>_part-0000.bin`,
`private_<vault>_manifest-<revisi>.bin`, `private_vault_header.json`).
Nama berkas/folder asli hanya ada di dalam manifest terenkripsi.
Header hanya berisi salt + verifier, bukan kunci.

Command shell yang dipakai frontend (argumen camelCase dari JS, error
selalu string): `app_status`, `setup_credentials`, `login_start`,
`login_code`, `login_2fa`, `set_passphrase`, `lock_vault`,
`list_files`, `create_folder`, `upload_file`, `download_file`,
`delete_file`. `login_*` mengembalikan
`{step: "code_required" | "password_required" | "done"}`.

Bila frontend dibuka di browser biasa (tanpa backend Tauri), aplikasi
masuk **mode demo lokal berlabel jelas**: data contoh di memori, tidak
ada koneksi ke Telegram. Berguna untuk melihat tampilan saja.

## Membuat api_id / api_hash sendiri

1. Buka <https://my.telegram.org> dan masuk dengan nomor Telegram Anda
   (kode konfirmasi dikirim ke aplikasi Telegram).
2. Pilih **API development tools**.
3. Isi formulir aplikasi (judul dan nama pendek bebas, platform bisa
   "Android" / "Other"), lalu buat.
4. Salin **App api_id** (angka) dan **App api_hash** (32 karakter
   heksadesimal) ke layar setup Private.

Perlakukan `api_hash` seperti kata sandi: jangan dibagikan, jangan
ditaruh di repo publik, jangan dipakai orang lain. Satu akun Telegram
hanya bisa punya satu pasang kredensial API; membuat ulang/mencabutnya
di my.telegram.org akan mematikan sesi aplikasi yang memakainya.

## Peringatan penting

- **Passphrase hilang = data hilang.** Tidak ada pemulihan, tidak ada
  "lupa passphrase", dan pengembang tidak bisa membantu. Itu konsekuensi
  enkripsi ujung-ke-ujung: yang bisa membuka berkas hanya passphrase
  Anda. Simpan passphrase di tempat aman terpisah sebelum mengunggah
  berkas penting.
- **Risiko pembatasan/ban akun.** Private adalah klien Telegram tidak
  resmi yang memakai API akun pribadi sebagai penyimpanan. Itu bukan
  penggunaan yang Telegram sediakan; akun yang mengunggah sangat banyak
  / sangat cepat, atau yang terlihat seperti bot/spam, bisa kena
  rate-limit, pembatasan, sampai ban permanen oleh Telegram. Pakai
  wajar untuk berkas pribadi, jangan jadikan tempat distribusi, dan
  jangan simpan satu-satunya salinan berkas penting di sini — akun atau
  channel yang hilang berarti vault ikut hilang.
- **Channel `Private` jangan diutak-atik manual.** Bila Anda sudah
  punya channel privat lain berjudul persis `Private`, aplikasi akan
  memakainya sebagai vault — ganti nama channel lama itu dulu. Jangan
  menghapus dokumen `private_*` dari channel, jangan menambahkan anggota,
  dan jangan mengubahnya jadi publik.
- **Multi akun.** Tab Pengaturan berisi daftar akun Telegram: tambah,
  ganti (Gunakan), dan hapus akun, dengan badge Aktif pada akun yang
  sedang dipakai. Tiap akun terpisah penuh — registry `accounts.json`
  + folder `accounts/<id>/` berisi kredensial, sesi, indeks lokal, dan
  work dir sendiri; channel privat, manifest, dan passphrase-nya pun
  sendiri. Instalasi satu akun lama dimigrasi otomatis jadi akun
  pertama. Menghapus akun hanya menghapus data lokal akun itu; channel
  dan berkas terenkripsi di Telegram tidak dihapus dan bisa dibuka
  lagi bila akun ditambahkan kembali dengan passphrase yang sama.
- **Belum ada ganti passphrase.** Ganti passphrase vault yang sudah ada
  ditolak terang-terangan oleh aplikasi, bukan diam-diam gagal.

## Batas yang diketahui

- **Belum terbukti penuh di HP** (lihat status di atas). Layer Telegram
  memakai grammers-client yang dipin `=0.7.0` mengikuti API
  terdokumentasinya; versi 0.11/0.12 mengubah API besar-besaran dan
  migrasi adalah pekerjaan terpisah.
- **Path dialog di Android belum terverifikasi.** Unggah/unduh
  mengasumsikan dialog file mengembalikan path filesystem yang bisa
  dibuka Rust. Bila di HP yang kembali adalah URI `content://`,
  unggah/unduh akan gagal dan perlu penanganan salin khusus — ini hal
  pertama yang harus dicek saat tes HP.
- **Memori berkas besar:** satu part (sampai 1,9 GB) dienkripsi/
  didekripsi utuh di RAM, jadi part mendekati batas butuh RAM ±2×
  ukurannya. Berkas ratusan MB aman; berkas GB-an di HP RAM kecil
  berisiko. Perbaikannya AEAD streaming per segmen, belum dikerjakan.
- **Multi-perangkat:** manifest last-writer-wins per revisi; dua
  perangkat mengubah vault bersamaan bisa saling menimpa. Belum ada
  merge.
- **Operasi serial:** satu `Mutex` untuk semua command; unggahan besar
  memblokir command lain selama berjalan. Belum ada persen progres asli
  dari backend — panel transfer menampilkan status berjalan tak-tentu,
  bukan angka karangan.
- **Belum ada di UI:** rename/move/search backend (core vault mendukung
  rename/move, belum diekspos ke shell), unduh folder sebagai satu
  berkas, pratinjau berkas. Sidebar folder menampilkan semua folder
  secara datar, termasuk subfolder.
- Penemuan vault memindai caption dokumen channel (sampai 100.000
  dokumen terbaru) setiap membuka vault/status; vault yang sangat besar
  akan terasa lambat dibuka.

## Menjalankan & membangun

Prasyarat umum: Node.js + npm, Rust (rustup) untuk core/shell.

```bash
npm install
npm run dev          # frontend saja di browser = mode demo lokal
npm run build        # build frontend ke dist/
cargo test --manifest-path crates/private-core/Cargo.toml
```

Desktop (Tauri): butuh library sistem Tauri 2 (Linux: `webkit2gtk-4.1`,
`gtk+-3.0`, `libsoup-3.0`, dll. — lihat prasyarat resmi Tauri) dan
Tauri CLI (sudah ada di `devDependencies` `package.json`):

```bash
npx tauri dev
```

### Android (APK/AAB)

APK debug arm64 sudah pernah dibangun dari repo ini
(`src-tauri/gen/android/` sudah ada, identifier `id.privdrive.app`,
minSdk 24, sekitar 30 MB). Prasyarat di mesin build:

- JDK 17+ (`JAVA_HOME` terpasang).
- Android SDK (platform-tools, build-tools, platform sesuai target)
  dan **NDK**, dengan `ANDROID_HOME` dan `NDK_HOME` terpasang.
- Target Rust Android:
  `rustup target add aarch64-linux-android armv7-linux-androideabi i686-linux-android x86_64-linux-android`
- Tauri CLI (di atas).

Lalu:

```bash
npx tauri android init     # sekali: membuat src-tauri/gen/android/
npx tauri android build --apk    # atau --aab untuk Play Store
```

APK rilis perlu signing keystore sendiri (konfigurasi di
`gen/android`); APK debug bisa langsung dipasang untuk tes
(`adb install`). Identifier aplikasi `id.privdrive.app`, minSdk 24.

## Verifikasi yang sudah dilakukan

Di sandbox pengembangan (cargo/rustc 1.100, Node 24), tanpa akun/token
Telegram apa pun:

- `cargo test` di `crates/private-core`: **25/25 lulus** (crypto/manifest/chunk/index + telegram: klasifikasi
  error jaringan vs RPC dan pesan error bahasa Indonesia + facade:
  kredensial tersimpan privat & termuat ulang, penolakan input/vault
  terkunci, bentuk JSON `LoginStep`/`FileEntry`, isolasi/ganti/hapus
  multi akun, header/manifest kosong saat buka brankas pertama
  diperlakukan sebagai brankas baru). Ditambah test compile-time
  `tests/facade_contract.rs` yang membuktikan tanda tangan facade cocok
  dengan yang diasumsikan shell.
- `npm run build`: **lulus** (Vite, dist ~191 KB JS).
- `cargo check` di `src-tauri`: **gagal di sandbox ini** karena library
  sistem `gdk-3.0` tidak ada (`pkg-config`: "Package gdk-3.0 was not
  found", exit 101) — bukan error yang terlihat dari kode shell, tapi
  artinya shell **belum terbukti tercompile penuh**. Buktikan di mesin
  dengan prasyarat Tauri lengkap atau lewat build Android.
- Login: koneksi memakai kebijakan reconnect, permintaan kode OTP
  dicoba ulang otomatis dengan koneksi segar bila jaringan putus
  (mis. error `read 0 bytes` di HP asli), ada batas waktu 25 detik,
  sesi lama yang belum login dan ditolak server dibuang lalu dibuat
  ulang, dan pesan error ditampilkan dalam bahasa Indonesia dengan
  tombol **Coba lagi**. Migrasi DC ditangani grammers dan sesi
  disimpan setelah kode diminta.
- Logo incognito putih penuh tanpa abu dan tanpa hidung, transparan,
  digambar ulang sebagai vektor bersih (`src/assets/incognito.svg`
  master, PNG 1024
  untuk aplikasi, semua ukuran ikon Tauri/Android dan splash dirender
  dari geometri yang sama); di header dan ikon aplikasi tampil di
  latar biru `#364fc7` agar terbaca.
- Splash Android: incognito putih transparan besar di latar biru aplikasi
  `#364fc7` + nama **Private** (`res/drawable/splash.xml`, tema
  `values`/`values-night`/`values-v31`); splash awal WebView sama.
  Resource terverifikasi `aapt2 compile`.
- Di HP asli: APK debug terpasang, login Telegram asli tembus sampai
  passphrase; error manifest kosong sesudahnya sudah diperbaiki di
  kode (tes regresi lulus) tapi belum terverifikasi ulang di HP.
- Belum diuji: unggah/unduh/hapus sungguhan, dialog file di Android,
  dan persistensi sesi antar-restart.

## Struktur

| Path | Isi |
|---|---|
| `src/App.jsx` | Frontend React: setup → login → OTP/2FA → passphrase → manajer berkas + mode demo |
| `src-tauri/` | Shell Tauri 2 (lihat `src-tauri/README.md`) |
| `crates/private-core/` | Core Rust: facade, Telegram, vault, crypto (lihat README-nya) |
| `index.html`, `vite.config.js` | Entri + konfigurasi Vite untuk Tauri |
