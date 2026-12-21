# Private — drive pribadi terenkripsi di channel Telegram sendiri

Private adalah aplikasi Tauri 2 + React (target utama Android) yang
menyimpan berkas sebagai dokumen **terenkripsi di perangkat** di dalam
satu channel broadcast privat Telegram milik pengguna sendiri. Tidak ada
server Private, tidak ada akun Private, dan tidak ada `api_id`/`api_hash`
yang ditanam di aplikasi — pengguna memakai kredensial API Telegram-nya
sendiri dan login dengan nomornya sendiri.

> **Status jujur saat ini: APK sudah dibangun dan dipasang di HP
> asli; login Telegram, buka brankas, unggah gambar, thumbnail,
> dan pemulihan isi brankas sudah terbukti di HP asli.** Masih
> dalam pengetesan: thumbnail video/berkas lama terisi bertahap,
> batas kecepatan Telegram (FLOOD_WAIT) dapat menunda
> unduhan/thumbnail, dan multi-akun asli belum tuntas dites.
> APK tidak ikut snapshot teks repo ini; rilis APK perlu diunggah
> sebagai release asset terpisah.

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
   navigasi bawah Berkas/Transfer/Kunci/Pengaturan untuk
   unggah/buat folder. Tombol kembali Android mundur selangkah:
   preview/modal/panel ditutup, tab Pengaturan/Transfer kembali ke
   Berkas, di dalam folder kembali ke beranda/root (bukan keluar
   aplikasi); di beranda root back berperilaku bawaan (keluar).
   Mekanismenya satu entri history penjaga + `popstate`, memakai
   perilaku back bawaan WebView Tauri. Ketuk gambar membuka preview
   layar penuh gelap: geser/swipe ke gambar lain di folder yang
   sama, zoom hanya cubit (pinch) tanpa tombol manual, nama + info
   + penghitung, tutup, unduh; audio/video diputar di viewer yang
   sama. Gambar, video, audio, dan PDF tampil sebagai
   **thumbnail** di daftar/kisi berkas (video dengan lencana putar):
   saat unggah, aplikasi membuat thumbnail JPEG kecil maks 320px
   (gambar BitmapFactory + orientasi EXIF, video frame
   MediaMetadataRetriever, audio sampul tertanam bila ada, PDF
   halaman pertama PdfRenderer), mengenkripsinya dengan kunci
   berkas yang sama, dan
   mengunggahnya sebagai dokumen terpisah di channel
   (`private_<id>_thumb.bin`), jadi thumbnail dimuat cepat tanpa
   mengunduh berkas asli. Gambar lama yang belum punya thumbnail
   diunduh asli sekali lalu thumbnail kecilnya disimpan
   terenkripsi (backfill); video/audio/PDF lama juga dibuatkan
   thumbnail otomatis saat daftar tampil (antre satu-satu,
   menghormati FLOOD_WAIT Telegram), tanpa harus membuka
   pratinjau dulu. Berkas format apa pun selalu punya thumbnail: isi berkas bila bisa (gambar/video/audio/PDF), selain itu ikon format berwarna + label ekstensi. Salinan dekripsi
   thumbnail di folder privat aplikasi di-cache selama brankas
   terbuka dan dibuang saat dikunci; gambar lama di atas 32 MB
   tanpa thumbnail memakai ikon format; menutup preview tidak
   menghapus cache thumbnail, dan thumbnail yang gagal dimuat
   dicoba lagi otomatis. Tampilan daftar/kisi Folder dan Berkas
   terbaru terpisah (mengubah satu tidak mengubah yang lain;
   tampilan berkas juga berlaku di dalam folder), pilihannya
   tersimpan, dan ikon folder selalu biru aksen di semua mode. Tab Pengaturan juga berisi
   **Kustomisasi akun**: ringkasan profil dengan tombol Edit
   profil; field label akun lokal, nama depan/belakang + bio
   (maks 70 karakter), dan ganti foto hanya tampil saat edit.
   Awalnya nama/bio/foto disinkronkan dari Telegram; diubah di
   Pengaturan hanya berlaku khusus di Private pada HP ini dan
   **tidak mengubah akun Telegram**, dengan tombol untuk kembali
   mengikuti Telegram. Username/nomor tampil hanya-baca. Search bar kotak beradius ada di bawah kartu
   Total tersimpan; tombol filternya memilih format berkas
   (Semua/Gambar/Video/Audio/Dokumen/Arsip/Aplikasi, sinkron dengan chip
   kategori), sedangkan urutan (Terbaru/Nama A–Z/Terbesar) ada di
   toolbar daftar berkas. Warna satu aksen biru solid tanpa gradien;
   mode tampilan Sistem/Terang/Gelap dipilih di Pengaturan (Sistem
   mengikuti HP, pilihan tersimpan lokal), atau sekali ketuk ikon
   matahari/bulan di pojok kanan header untuk ganti terang/gelap. Unggah memakai dialog pilih berkas →
   path dikirim ke Rust (isi berkas tidak melewati frontend); di
   Android dialog mengembalikan URI `content://`, jadi isinya disalin
   dulu lewat ContentResolver ke cache aplikasi dengan nama asli
   berkas (plugin Kotlin `ContentCopyPlugin`), lalu dienkripsi dari
   salinan itu dan salinannya dihapus sesudahnya. Selama unggah
   berjalan tab Transfer menampilkan progres nyata dari backend:
   persen + MB terunggah dari total. Unduh memakai dialog simpan →
   dekripsi ke path tujuan, hapus, kunci vault.

Di channel, semua dokumen bernama buram (`private_<id>_part-0000.bin`,
`private_<vault>_manifest-<revisi>.bin`, `private_<id>_thumb.bin`,
`private_vault_header.json`).
Nama berkas/folder asli hanya ada di dalam manifest terenkripsi.
Header hanya berisi salt + verifier, bukan kunci.

Command shell yang dipakai frontend (argumen camelCase dari JS, error
selalu string): `app_status`, `setup_credentials`, `login_start`,
`login_code`, `login_2fa`, `set_passphrase`, `reset_vault`, `lock_vault`,
`list_files`, `create_folder`, `upload_file`, `download_file`,
`preview_file`, `thumbnail_file`, `store_thumbnail`, `backfill_thumbnail`, `clear_previews`, `delete_file`, `list_accounts`,
`passphrase_remember_status`, `passphrase_remember_store`,
`passphrase_remember_unlock`, `passphrase_remember_clear`,
`write_passphrase_backup`,
`add_account`, `switch_account`, `remove_account`, `get_profile`,
`update_profile`, `set_profile_photo`, `clear_local_profile`, `rename_account`.
`login_*` mengembalikan
`{step: "code_required" | "password_required" | "done"}`.
`get_profile` mengembalikan
`{firstName, lastName, username, bio, phone, photoPath, localOverride}`.
Nama/bio/foto awalnya disinkronkan dari Telegram (foto diunduh ke
folder data aplikasi sebagai `photoPath`, `null` bila akun tidak
punya foto) dan tampil sebagai avatar beranda + Pengaturan.
`update_profile`/`set_profile_photo` hanya menyimpan penimpa lokal
Private per akun di HP (`localOverride: true`); akun Telegram tidak
diubah. `clear_local_profile` menghapus penimpa itu sehingga
tampilan kembali mengikuti Telegram. `upload_file` menerima
`onProgress` Channel Tauri yang menerima `{doneBytes, totalBytes,
percent}` berkala selama unggah berjalan.

Bila frontend dibuka di browser biasa (tanpa backend Tauri), aplikasi
masuk **mode demo lokal berlabel jelas**: data contoh di memori, tidak
ada koneksi ke Telegram. Berguna untuk melihat tampilan saja. Di demo,
kustomisasi akun berfungsi lokal berlabel contoh (foto pilihan tampil
sebagai pratinjau object URL, tidak dikirim ke Telegram) dan gambar
contoh preview adalah SVG berlabel "CONTOH DEMO", bukan foto asli.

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

- **Passphrase hilang tanpa cadangan = data hilang.** Pengembang tidak
  bisa membantu; itu konsekuensi enkripsi ujung-ke-ujung. Buat
  **cadangan passphrase terenkripsi** di Pengaturan → Brankas sesudah
  mengaktifkan Ingat passphrase: sidik jari/PIN membuka passphrase di
  HP, lalu passphrase dienkripsi lagi dengan kata sandi cadangan
  terpisah sebelum berkas diunduh (berkas tidak berisi passphrase
  polos). Lupa passphrase: di layar buka brankas pilih **Pulihkan dari
  cadangan**, pilih berkas itu, isi kata sandi cadangannya. Simpan
  berkas dan kata sandi cadangan terpisah; lupa keduanya, cadangan
  tidak bisa dipakai. Sidik jari/PIN saja tidak bisa mereset
  passphrase sambil menyelamatkan berkas lama.
- **Risiko pembatasan/ban akun.** Private adalah klien Telegram tidak
  resmi yang memakai API akun pribadi sebagai penyimpanan. Itu bukan
  penggunaan yang Telegram sediakan; akun yang mengunggah sangat banyak
  / sangat cepat, atau yang terlihat seperti bot/spam, bisa kena
  rate-limit, pembatasan, sampai ban permanen oleh Telegram. Pakai
  wajar untuk berkas pribadi, jangan jadikan tempat distribusi, dan
  jangan simpan satu-satunya salinan berkas penting di sini — akun atau
  channel yang hilang berarti vault ikut hilang.
- **Channel `Private` jangan diutak-atik manual.** Channel privat baru
  yang dibuat aplikasi langsung dipasang foto logo incognito otomatis.
  Bila ada beberapa channel privat berjudul persis `Private` (mis. sisa
  percobaan lama), pembukaan brankas mencoba semuanya dan memakai
  vault yang manifest-nya paling berisi; folder dari vault lain yang
  se-passphrase digabungkan agar tidak terlihat hilang sesudah install
  ulang. Jangan
  menghapus dokumen `private_*` dari channel, jangan menambahkan anggota,
  dan jangan mengubahnya jadi publik.
- **Multi akun.** Tab Pengaturan berisi daftar akun Telegram: tambah,
  ganti (Gunakan), dan hapus akun, dengan badge Aktif pada akun yang
  sedang dipakai. Penambahan akun yang belum selesai bisa
  dibatalkan dari layar kredensial API/login/passphrase (tombol
  Batal tambah akun atau tombol kembali HP): akun barunya dibuang
  dan kembali ke akun sebelumnya. Tiap akun terpisah penuh — registry `accounts.json`
  + folder `accounts/<id>/` berisi kredensial, sesi, indeks lokal, dan
  work dir sendiri; channel privat, manifest, dan passphrase-nya pun
  sendiri. Instalasi satu akun lama dimigrasi otomatis jadi akun
  pertama. Menghapus akun hanya menghapus data lokal akun itu; channel
  dan berkas terenkripsi di Telegram tidak dihapus dan bisa dibuka
  lagi bila akun ditambahkan kembali dengan passphrase yang sama.
  Sesudah konfirmasi, akun langsung hilang dari daftar beserta
  tampilan profilnya (registry disimpan sebelum folder datanya
  dibuang; menghapus akun terakhir membuat akun kosong ber-id baru,
  bukan memakai id akun terhapus).
- **Belum ada ganti passphrase.** Ganti passphrase vault yang sudah ada
  ditolak terang-terangan oleh aplikasi, bukan diam-diam gagal.
- **Reset brankas.** Bila passphrase yang benar tetap ditolak (mis.
  header lama sisa percobaan pertama mengunci channel) atau passphrase
  lupa, layar buka brankas punya tombol teks **Reset** persis di
  bawah field passphrase; tombol itu membuka form reset: wajib ketik
  `RESET`,
  header + manifest lama di channel dihapus dan brankas baru dibuat
  dengan passphrase baru. Berkas lama tidak bisa dibuka lagi sesudah
  reset. Pembukaan normal mencoba semua header di channel, jadi header
  lama di samping header yang benar tidak lagi mengunci.
- **Kunci hanya mengunci sesi.** Perangkat mencatat penanda brankas
  terakhir (channel + vault + revisi/jumlah isi manifest, tanpa nama
  berkas/passphrase) per akun. Semua revisi manifest diperiksa dan
  dokumen manifest lama tidak dihapus saat revisi baru diunggah
  (riwayatnya jalan pemulihan); penemuan mencocokkan caption dan
  nama berkas dokumen, dan unduhan yang ukurannya tidak sama dengan
  dokumen di server ditolak, bukan dibaca sebagai kosong: unduhan
  di-retry sampai 2 kali dengan koneksi segar dan pesan diambil
  ulang (file reference baru); kegagalan satu strategi unduhan
  (termasuk `DC_ID_INVALID` dari DC dokumen) lanjut ke strategi DC
  utama/chunk kecil berikutnya, bukan gagal total; dan satu
  dokumen/header/manifest/
  channel yang gagal tidak menggagalkan total bila vault lain
  berhasil dibuka. Manifest
  kosong terbaru tidak menyembunyikan isi revisi sebelumnya (isi
  dipulihkan dan diunggah ulang sebagai revisi baru), sedangkan
  manifest tombstone hasil hapus yang sah tetap menang. Bila vault
  penanda terbaca menyusut/kosong, isi dipulihkan dari snapshot
  indeks lokal terakhir dan/atau vault lain se-passphrase (folder +
  berkas digabung, part disalin antar-channel, kunci dibungkus
  ulang), bukan sekadar ditolak; penolakan hanya bila isi memang
  tidak ditemukan di mana pun.
- **Ingat passphrase (opsional).** Di layar passphrase ada pilihan
  "Ingat passphrase di HP ini": passphrase disimpan terenkripsi
  AES-256-GCM dengan kunci Android Keystore yang wajib sidik jari
  kuat/PIN layar setiap kali dipakai (plugin Kotlin
  `SecurePassphrasePlugin`, Android 9+ dan kunci layar wajib).
  Buka berikutnya cukup sidik jari/PIN tanpa mengetik; bisa
  dimatikan di Pengaturan → Brankas (kunci + ciphertext dihapus).
  Kunci batal otomatis bila sidik jari baru didaftarkan di HP.
  Tanpa opsi ini passphrase hanya hidup di memori selama vault
  terbuka, seperti sebelumnya.
- **FLOOD_WAIT dihormati.** Bila Telegram membatasi permintaan
  (terlihat di HP asli pada pratinjau/thumbnail), durasi tunggu dari
  server dicatat sebagai cooldown: selama masa itu aplikasi tidak
  mengirim request unduhan/thumbnail baru, pratinjau menampilkan
  hitung mundur bahasa Indonesia dan tombol Coba lagi nonaktif
  sampai waktunya lewat. Thumbnail dimuat antre satu-satu dengan
  jeda antar request (backfill thumbnail berkas lama juga antre
  dengan jeda lebih panjang), dan salinan pratinjau/thumbnail
  di-cache selama brankas terbuka agar geser bolak-balik antar
  gambar tidak mengunduh ulang; cache dibuang saat brankas dikunci
  atau akun diganti/dihapus.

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
  memblokir command lain selama berjalan (thumbnail gambar ikut
  antre di belakangnya). Progres unggah dihitung dari byte yang
  masuk stream unggah per bagian 512 KiB; untuk berkas besar
  beberapa bagian dibaca di muka oleh worker paralel, jadi angka
  bisa maju sedikit lebih dulu dari pengakuan server dan tampilan
  dibatasi di bawah 100% sampai unggah benar-benar selesai.
- **Belum ada di UI:** rename/move/search backend (core vault mendukung
  rename/move, belum diekspos ke shell), unduh folder sebagai satu
  berkas. Sidebar folder menampilkan semua folder
  secara datar, termasuk subfolder.
- Penemuan vault memindai caption + nama berkas dokumen channel
  setiap membuka vault/status; vault yang sangat besar akan terasa
  lambat dibuka. Riwayat dokumen manifest lama sengaja disimpan di
  channel sebagai jalan pemulihan (manifest kecil per mutasi);
  reset brankas membersihkan semuanya.
- **Tombol kembali + kustomisasi akun belum terverifikasi di HP
  asli.** Back mengandalkan perilaku bawaan WebView Tauri (munduri
  history bila ada, keluar bila tidak) + entri penjaga frontend;
  di browser demo sudah teruji lewat back browser, di Android asli
  belum. Kustomisasi akun bersifat lokal Private (tidak mengubah
  Telegram); sinkron awal nama/bio/foto dari akun asli dan
  thumbnail/progres unggah di HP asli belum terbukti.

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

APK yang dibagikan harus hasil build produksi Tauri di atas agar
frontend tertanam di aplikasi. Jangan membagikan APK hasil
`assembleArm64Debug` langsung dari Gradle tanpa build Rust
produksi: varian debug menunjuk dev server lokal
(`127.0.0.1:5173`) dan akan error di HP.

Tanda tangan APK lokal memakai keystore stabil di `signing/`
(`private-stable.jks` + `keystore.properties`, keduanya di luar
version control lewat `.gitignore`): build debug dan release lokal
memakai sertifikat yang sama, jadi APK baru bisa dipasang menimpa
APK sebelumnya tanpa uninstall. Tanpa folder `signing/` (clone
baru), build kembali ke kunci debug bawaan. Identifier aplikasi
`id.privdrive.app`, minSdk 24.

## Verifikasi yang sudah dilakukan

Di sandbox pengembangan (cargo/rustc 1.100, Node 24), tanpa akun/token
Telegram apa pun:

- `cargo test` di `crates/private-core`: **51/51 lulus** (crypto/manifest/chunk/index + telegram: klasifikasi
  error jaringan vs RPC dan pesan error bahasa Indonesia + facade:
  kredensial tersimpan privat & termuat ulang, penolakan input/vault
  terkunci, bentuk JSON `LoginStep`/`FileEntry`, isolasi/ganti/hapus
  multi akun, header/manifest kosong saat buka brankas pertama
  diperlakukan sebagai brankas baru, header lama tidak mengunci
  passphrase yang benar, reset hanya memilih dokumen header/manifest). Ditambah test compile-time
  `tests/facade_contract.rs` yang membuktikan tanda tangan facade cocok
  dengan yang diasumsikan shell.
- `npm run build`: **lulus** (Vite, dist ~217 KB JS).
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
- Splash shared element saat aplikasi dibuka, mengikuti pola
  video referensi dengan latar putih (layar putih polos, logo
  membesar di tengah, nama mengetik huruf demi huruf, lalu logo +
  nama yang sama terbang menyusut ke header layar pertama):
  splash native Android putih polos (`res/drawable/splash.xml`,
  tema `values`/`values-night`/`values-v31`/`values-night-v31`,
  ikon splash Android 12+ biru di latar putih yang sama, ikon
  status bar gelap) menyambung ke splash awal WebView putih polos
  di `index.html` (logo + cincin hanya muncul bila React lama
  termuat), lalu animasi React: logo incognito di kotak biru
  membulat membesar di tengah layar putih `#ffffff`, nama
  **Private** gelap mengetik huruf demi huruf di bawahnya +
  tagline kecil, kemudian logo + nama terbang (FLIP terukur dari
  rect splash ke rect brand header, WAAPI) mendarat persis di
  logo + nama header layar pertama sementara latar putih memudar
  dan layar pertama memudar masuk. Sekali
  saat aplikasi dibuka, bukan tiap pindah layar; mati bila
  reduced motion aktif. Bila cek awal backend lebih lama dari
  animasinya, cincin berputar mengelilingi logo jadi penanda
  loading sampai layar pertama siap. Tanpa library animasi
  tambahan. Tombol titik tiga berkas 18×26 px duduk
  8 px dari tepi kanan kartu kisi agar tidak menempel pojok.
  Tombol memantul halus saat ditekan lalu dilepas dan
  modal/bottom-sheet membesar lembut saat dibuka, CSS murni tanpa
  library animasi tambahan; keduanya mati bila reduced motion
  aktif di perangkat. Animasi lainnya juga dibuat menarik dengan
  pola yang sama: isi halaman/tab dan daftar berkas/folder/
  kategori/pengaturan/transfer/notifikasi masuk berurutan
  (stagger) saat dibuka atau folder berganti, ikon tab aktif di
  navigasi bawah melompat kecil dengan titik penanda, tombol +
  menyusut saat di-tap, ikonnya berputar membesar jadi x
  dengan cincin denyut sekali, dan aksinya (Folder baru/Unggah berkas sama
  lebar dan tinggi, ikon dan teks sejajar) naik berurutan, thumbnail/centang/
  badge memudar-memantul masuk, ikon keadaan kosong melayang
  pelan, motif kartu total tersimpan bergeser sangat pelan,
  pemberitahuan turun memudar, langkah login terisi membesar,
  dan viewer membesar lembut dari tengah (zoom cubit tidak
  berubah). Semua hanya opacity/transform/scale, durasi singkat,
  mati bila reduced motion aktif, dan loading tetap hanya cincin
  berputar di logo.
- Di HP asli: APK debug terpasang, login Telegram asli tembus sampai
  passphrase; error manifest kosong sesudahnya sudah diperbaiki di
  kode (tes regresi lulus) tapi belum terverifikasi ulang di HP.
  Percobaan berikutnya passphrase yang benar ditolak `wrong
  passphrase`; pembukaan sekarang mencoba semua header di channel dan
  ada reset brankas berkonfirmasi ketik `RESET`, belum terverifikasi
  ulang di HP.
- Pratinjau gambar/suara/video layar penuh gelap di dalam aplikasi:
  berkas didekripsi ke salinan sementara di folder privat aplikasi
  (maks 512 MB), diputar pemutar bawaan WebView, salinan dihapus
  saat pratinjau ditutup atau brankas dikunci; gambar bisa
  di-swipe antar gambar sefolder dan di-zoom hanya dengan cubit
  (pinch), tanpa tombol zoom manual. Thumbnail gambar tampil di
  daftar/kisi berkas. Pusat notifikasi (ikon lonceng + badge belum
  dibaca, riwayat, tandai dibaca/semua dibaca) menyimpan
  pemberitahuan; toast hanya tampil sekali sebentar.
- Render demo mobile 390px (Chromium headless, mode demo lokal):
  tombol **Reset** di bawah field passphrase mode unlock, urutan
  navigasi bawah Berkas/Transfer/+/Kunci/Pengaturan, kustomisasi
  akun contoh (termasuk pratinjau foto pilihan dan simpan berlabel
  demo), dan preview gambar layar penuh ter-screenshot; uji
  perilaku 19/19 lulus, termasuk back browser dari folder ke
  beranda, back menutup preview/modal/form reset, back dari
  Pengaturan ke Berkas, dan swipe gambar berikutnya.
  Ini bukti demo browser, bukan HP Android asli.
- Belum diuji: unggah/unduh/hapus sungguhan, dialog file di Android,
  dan persistensi sesi antar-restart.

## Struktur

| Path | Isi |
|---|---|
| `src/App.jsx` | Frontend React: setup → login → OTP/2FA → passphrase → manajer berkas + mode demo |
| `src-tauri/` | Shell Tauri 2 (lihat `src-tauri/README.md`) |
| `crates/private-core/` | Core Rust: facade, Telegram, vault, crypto (lihat README-nya) |
| `index.html`, `vite.config.js` | Entri + konfigurasi Vite untuk Tauri |
