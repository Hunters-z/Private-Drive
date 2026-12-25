# Private: drive pribadi terenkripsi di channel Telegram sendiri

Private adalah aplikasi Tauri 2 + React, dengan target utama Android.
Berkas dienkripsi di perangkat, lalu disimpan sebagai dokumen di satu
channel broadcast privat Telegram milik pengguna. Aplikasi ini tidak
punya server dan tidak punya akun sendiri. Kredensial API Telegram
juga tidak ditanam di aplikasi: pengguna memakai `api_id` dan
`api_hash` miliknya, lalu masuk dengan nomornya sendiri.

Status saat ini: APK sudah dibangun dan dipasang di HP asli. Login
Telegram, membuka brankas, unggah gambar, thumbnail, dan pemulihan
isi brankas sudah terbukti di HP asli. Yang masih dalam pengetesan:
thumbnail video dan berkas lama yang terisi bertahap, batas
kecepatan Telegram (FLOOD_WAIT) yang dapat menunda unduhan dan
thumbnail, multi-akun asli yang belum tuntas dites, serta bagikan
berkas lewat Telegram (channel terpisah, timer hapus-otomatis, dan
penghapusan channel kedaluwarsa) yang belum dites di Telegram/HP
asli. APK tidak
ikut di repo ini. Rilis APK diunggah terpisah sebagai release asset.

## Cara kerja

```
React (src/App.jsx)
  │  invoke(command, args)          dialog file: @tauri-apps/plugin-dialog
  ▼
Shell Tauri (src-tauri/src/lib.rs): tipis, hanya jembatan invoke
  │  Mutex<PrivateCore> (operasi serial, satu per satu)
  ▼
Facade PrivateCore (crates/private-core/src/facade.rs)
  │  state: data_dir, kredensial tersimpan, TelegramDrive,
  │         Vault (opsional), passphrase (hanya di memori)
  ├── telegram.rs: grammers-client 0.7: login nomor + OTP + 2FA,
  │                 cari/buat channel privat, dokumen naik/turun/hapus
  └── drive.rs (Vault): header + manifest terenkripsi + part berkas
        ├── crypto.rs   AES-256-GCM; master key dari passphrase
        │               (Argon2id 64 MiB, t=3); kunci per berkas
        │               di-wrap master key; nonce acak + AAD per chunk
        ├── manifest.rs pohon folder virtual + metadata:
        │               JSON → gzip → AES-GCM, revisi tertinggi menang
        ├── index.rs    SQLite lokal, cache manifest (bisa dibangun ulang)
        └── chunk.rs    berkas > 1,9 GB dipecah per 1,9 GB
```

Di channel, semua dokumen bernama buram, misalnya
`private_<id>_part-0000.bin`, `private_<vault>_manifest-<revisi>.bin`,
`private_<id>_thumb.bin`, dan `private_vault_header.json`. Nama
berkas dan folder asli hanya ada di dalam manifest terenkripsi.
Header hanya berisi salt dan verifier, bukan kunci.

## Alur pakai

1. Isi kredensial. Masukkan `api_id` dan `api_hash` sendiri (cara
   membuatnya ada di bawah). Keduanya disimpan di `credentials.json`
   di folder data aplikasi, dengan mode `0600` di Unix. Di Android,
   folder itu adalah internal storage privat aplikasi. Isinya teks
   biasa di dalam sandbox aplikasi, tanpa enkripsi tambahan.
2. Masuk ke Telegram. Nomor telepon, lalu kode OTP yang masuk ke
   aplikasi Telegram, lalu kata sandi 2FA bila akun memakainya. Sesi
   tersimpan di `telegram.session` di folder yang sama. Berkas ini
   setara kunci akun, jadi jangan dibagikan atau di-backup
   sembarangan. Data aplikasi dimatikan dari backup cloud dan
   transfer antar perangkat Android (`allowBackup=false` beserta
   aturan ekstraksi data), jadi sesi dan kredensial tidak ikut
   ter-backup ke Google; pindah HP berarti login ulang dan brankas
   dipulihkan dari channel Telegram dengan passphrase yang sama. Bila sesi lama masih sah, langkah ini dilewati
   otomatis saat aplikasi dibuka.
3. Isi passphrase. Aplikasi mencari channel broadcast privat berjudul
   persis `Private` dan membuatnya bila belum ada. Brankas di channel
   itu dibuka, atau brankas baru dibuat bila channel belum berisi
   header vault. Header atau manifest kosong, termasuk manifest yang
   belum ada karena unggahan pertama terputus, diperlakukan sebagai
   brankas baru: manifest terenkripsi kosong dibuat dan diunggah.
   Passphrase hanya hidup di memori selama brankas terbuka, kecuali
   opsi Ingat passphrase diaktifkan.
4. Kelola berkas. Beranda menampilkan kartu Total tersimpan, kartu
   folder dua kolom, chip kategori, dan berkas terbaru. Di dalam
   folder ada breadcrumb, pilihan tampilan daftar atau kisi, dan
   ikon tipe berkas berwarna. Pencarian menjangkau semua folder.
   Search bar di bawah kartu Total tersimpan punya tombol filter
   format (Semua, Gambar, Video, Audio, Dokumen, Arsip, Aplikasi)
   yang sinkron dengan chip kategori. Urutan berkas (Terbaru, Nama
   A–Z, Terbesar) dipilih di toolbar daftar berkas. Tampilan
   daftar/kisi untuk Folder dan Berkas terbaru terpisah, pilihannya
   tersimpan, dan tampilan berkas juga berlaku di dalam folder. Ikon
   folder selalu biru aksen di semua mode.

Menu titik tiga tiap berkas dan folder berisi: lihat,
ganti nama, pindah ke folder lain, pilih, bagikan (berkas saja),
info, dan hapus.
Ganti nama berkas hanya mengubah nama dasarnya; ekstensinya
terkunci dan tidak berubah (folder bebas). Info menampilkan
nama, jenis, ekstensi, ukuran, lokasi folder, tanggal, dan
status enkripsi berkas; untuk folder: isi, ukuran isi, dan
lokasinya.

Bagikan berkas lewat Telegram langsung: berkas asli diunggah ke
channel privat terpisah khusus berkas itu (bukan channel brankas,
yang tidak pernah diundang), lalu dibuat tautan undangan
berkedaluwarsa (1 jam, 24 jam, 7 hari, atau 30 hari) dengan batas
1 orang. Penerima membuka tautan di Telegram untuk melihat dan
mengunduh berkas; tautan bisa disalin, dibagikan, atau dibuka di
Telegram dari aplikasi. Selama channel bagikan hidup, berkas itu
tidak terenkripsi Private di server Telegram. Daftar bagikan
aktif ada di Pengaturan, bagian Bagikan berkas (catatan bagikan
`shares.json` di HP mode `0600`; bila berkas itu rusak aplikasi
berhenti dengan pesan jelas dan tidak menimpanya, agar channel
bagikan lama tidak jadi yatim tanpa jalan cabut): cabut akses
mencabut tautan, menghapus pesan berkas, dan menghapus channel
bagikannya. Kedaluwarsa tautan hanya menghentikan orang bergabung;
yang sudah bergabung baru kehilangan akses sesudah channel
dihapus. Pesan berkas di channel bagikan memakai timer
hapus-otomatis Telegram sesuai durasi pilihan, jadi Telegram
menghapusnya sendiri walau aplikasi tertutup (pilihan 1 jam:
timer Telegram minimum 1 hari sebagai pengaman terakhir, tautan
tetap kedaluwarsa 1 jam). Channel bagikan yang kedaluwarsa
terhapus otomatis saat aplikasi dibuka, selama aplikasi berjalan
(dicek tiap menit), dan saat aplikasi kembali terlihat, tanpa
perlu membuka daftar bagikan; menghapus channel kosong tepat pada
detik kedaluwarsa selagi aplikasi tertutup/HP mati butuh server,
yang tidak dipakai aplikasi ini. Berkas yang sudah diunduh
penerima tidak bisa ditarik
kembali. Titik
tiganya selalu menurun, di tampilan kisi maupun daftar. Di
kisi titik tiga sejajar nama berkas di bawah thumbnail, jadi
thumbnail tidak tertimpa. Berkas diunduh sebagai
berkas biasa. Folder diunduh sebagai satu ZIP beserta
subfoldernya. Tekan lama
berkas atau folder untuk masuk mode pilih tanpa titik tiga, ketuk
item lain untuk menambah pilihan, lalu pindah, unduh, atau hapus
semuanya sekaligus dari bar pilihan dua baris: jumlah terpilih
dan Batal di baris atas, tiga aksi sama lebar di baris bawah. Pindah banyak item berjalan
atomik dalam satu unggahan manifest. Satu nama bentrok di folder
tujuan membatalkan semuanya. Tombol + biru di tengah
navigasi bawah (Berkas, Transfer, +, Kunci, Pengaturan) hanya untuk
unggah berkas dan buat folder baru.

Animasi splash (logo membesar, nama mengetik, logo + nama
terbang ke header) tidak langsung jalan saat aplikasi dibuka.
Selama sidik jari/PIN ditunggu, layar putih statis dengan logo
diam. Animasi baru jalan sesudah sidik jari/PIN berhasil
terbaca. Bila tidak ada passphrase tersimpan, atau sidik jari
batal/gagal, animasi jalan menuju layar berikutnya seperti
biasa.

Tombol kembali Android mundur selangkah. Preview, modal, dan panel
ditutup dulu. Tab Pengaturan dan Transfer kembali ke Berkas. Di
dalam folder, tombol kembali menuju beranda. Di beranda, tombol
kembali berperilaku bawaan, yaitu keluar. Ketuk Berkas di navigasi
bawah juga selalu pulang ke halaman awal, termasuk dari dalam
folder. Mekanismenya callback back native di `MainActivity` yang
memanggil `window.__privateHandleBack()` di frontend, karena
TauriActivity mematikan penanganan back bawaan Wry sehingga
penjaga history WebView saja membuat back langsung menutup
aplikasi. Penjaga history tetap dipakai untuk back browser di
demo.

Ketuk gambar untuk membuka preview layar penuh gelap. Gambar bisa
digeser ke gambar lain di folder yang sama dan di-zoom dengan cubit
(pinch), tanpa tombol zoom manual. Preview menampilkan nama, info,
dan penghitung, serta tombol tutup dan unduh. Audio dan video
diputar di viewer yang sama. Berkas yang dipratinjau didekripsi ke
salinan sementara di folder privat aplikasi, maks 512 MB, lalu
salinannya dihapus saat pratinjau ditutup atau brankas dikunci.

Gambar, video, audio, dan PDF tampil sebagai thumbnail di daftar
dan kisi berkas, video dengan lencana putar. Saat unggah, aplikasi
membuat thumbnail JPEG kecil maks 320px: gambar lewat BitmapFactory
dengan orientasi EXIF, video dari frame MediaMetadataRetriever,
audio dari sampul tertanam bila ada, PDF dari halaman pertama
PdfRenderer. Thumbnail dienkripsi dengan kunci berkas yang sama dan
diunggah sebagai dokumen terpisah di channel, jadi daftar berkas
tidak perlu mengunduh berkas asli. Gambar lama yang belum punya
thumbnail diunduh asli sekali, lalu thumbnail kecilnya disimpan
terenkripsi. Video, audio, dan PDF lama juga dibuatkan thumbnail
otomatis saat daftar tampil, antre satu-satu dan menghormati
FLOOD_WAIT, tanpa harus membuka pratinjau dulu. Berkas format apa
pun selalu punya thumbnail: isi berkas bila bisa, selain itu ikon
format berwarna dan label ekstensi. Salinan dekripsi thumbnail
di-cache di folder privat aplikasi selama brankas terbuka dan
dibuang saat brankas dikunci. Gambar lama di atas 32 MB tanpa
thumbnail memakai ikon format. Menutup preview tidak menghapus
cache thumbnail, dan thumbnail yang gagal dimuat dicoba lagi
otomatis.

Tab Pengaturan berisi Kustomisasi akun: ringkasan profil dengan
tombol Edit profil. Field label akun lokal, nama depan dan belakang,
bio (maks 70 karakter), dan ganti foto hanya tampil saat edit.
Awalnya nama, bio, dan foto disinkronkan dari Telegram. Perubahan
di Pengaturan hanya berlaku di Private pada HP ini dan tidak
mengubah akun Telegram. Ada tombol untuk kembali mengikuti
Telegram. Username dan nomor tampil hanya-baca.

Warna aplikasi satu aksen biru solid tanpa gradien. Mode tampilan
Sistem, Terang, atau Gelap dipilih di Pengaturan dan tersimpan
lokal. Sistem mengikuti HP. Ikon matahari atau bulan di pojok kanan
header mengganti terang dan gelap sekali ketuk. Pergantian tema
tampil sebagai circular reveal: tema baru menyebar sebagai lingkaran
dari tombol yang diketuk (toggle header maupun pilihan di
Pengaturan), memakai View Transitions API. Bila WebView tidak
mendukungnya atau reduced-motion aktif, tema berganti langsung
tanpa animasi. Lingkaran temanya menyebar 550ms ease-out dari
tengah tombol yang diketuk. Selama lingkaran menyebar, transisi
warna elemen lain dibekukan dan animasi elemen dijeda (cincin
loading tetap berputar) agar daftar berkas tidak repaint di
tengah animasi dan geraknya mulus di WebView Android. Ketukan
cepat saat lingkaran masih menyebar diantrekan sesudahnya, tidak
memotong animasi yang sedang berjalan.

Unggah memakai dialog pilih berkas. Path dikirim ke Rust, isi
berkas tidak melewati frontend. Di Android, dialog mengembalikan
URI `content://`, jadi isinya disalin dulu lewat ContentResolver ke
cache aplikasi dengan nama asli berkas (plugin Kotlin
`ContentCopyPlugin`), dienkripsi dari salinan itu, lalu salinannya
dihapus. Selama unggah berjalan, tab Transfer menampilkan progres
dari backend: persen dan MB terunggah dari total. Unduh memakai
dialog simpan. Di Android dialog itu mengembalikan URI
`content://`, bukan path, jadi berkas didekripsi dulu ke berkas
sementara di cache aplikasi, lalu disalin lewat ContentResolver
(plugin Kotlin yang sama) ke tujuan pilihan pengguna dan berkas
sementaranya dihapus. Jalur yang sama dipakai unduh ZIP folder
dan unduh berkas cadangan passphrase. Bila di folder tujuan sudah
ada berkas bernama sama, Android membuat nama dengan angka di
belakang ekstensi (misalnya `foto.png1`) yang tidak bisa dibuka;
nama itu diperbaiki otomatis menjadi angka di depan ekstensi
(`foto1.png`, lalu `foto2.png` dan seterusnya bila masih bentrok),
jadi ekstensinya tetap benar dan berkas langsung bisa dibuka.

Pusat notifikasi dibuka dari ikon lonceng dengan badge belum
dibaca. Riwayat pemberitahuan tersimpan di sana dan bisa ditandai
dibaca, satu-satu atau semuanya. Toast hanya tampil sekali
sebentar.

Saat aplikasi dibuka, splash putih menampilkan logo membesar dan
nama Private mengetik huruf demi huruf. Sesudah itu logo dan nama
yang sama terbang menyusut ke header layar pertama. Splash native
Android dan splash awal WebView juga putih polos, jadi tidak ada
kilatan warna lain sebelum animasi. Bila cek awal backend lebih
lama dari animasinya, cincin berputar mengelilingi logo sampai
layar pertama siap. Animasi lain di aplikasi memakai motion
premium yang sama di semua layar: elemen masuk 200 sampai 300ms
ease-out, daftar dan isi halaman masuk berurutan dengan jeda
50ms antaritem (jeda dibatasi 300ms agar daftar panjang tidak
terasa lambat), dan tidak ada gerak yang berjalan terus-menerus.
Semua tombol menyusut ke skala 0,96 saat ditekan lalu kembali
dengan spring halus saat dilepas, termasuk tombol lebar, kartu
folder, titik tiga kecil, dan tombol + yang berputar jadi x saat
di-tap. Modal, menu titik tiga, panel notifikasi, menu filter,
aksi tombol +, dan bar pilihan membesar dari tombol yang
memicunya, bukan dari tengah layar. Ikon tab aktif melompat
kecil dan viewer membesar lembut. Semua animasi itu mati bila
reduced motion aktif, termasuk circular reveal tema, dan loading
tetap hanya cincin berputar di logo. Tempo animasi splash tidak
berubah.

Command shell yang dipakai frontend, dengan argumen camelCase dari
JS dan error selalu string: `app_status`, `setup_credentials`,
`login_start`, `login_code`, `login_2fa`, `set_passphrase`,
`reset_vault`, `lock_vault`, `list_files`, `create_folder`,
`upload_file`, `download_file`, `preview_file`, `thumbnail_file`,
`store_thumbnail`, `backfill_thumbnail`, `clear_previews`,
`delete_file`, `list_accounts`, `passphrase_remember_status`,
`passphrase_remember_store`, `passphrase_remember_unlock`,
`passphrase_remember_clear`, `write_passphrase_backup`,
`change_passphrase`, `rename_entry`, `move_entry`,
`move_entries`, `download_folder`, `share_file`, `list_shares`,
`revoke_share`, `add_account`, `switch_account`,
`remove_account`, `get_profile`, `update_profile`,
`set_profile_photo`, `clear_local_profile`, `rename_account`.
`login_*` mengembalikan
`{step: "code_required" | "password_required" | "done"}`.
`get_profile` mengembalikan
`{firstName, lastName, username, bio, phone, photoPath, localOverride}`.
Nama, bio, dan foto awalnya disinkronkan dari Telegram. Foto
diunduh ke folder data aplikasi sebagai `photoPath`, atau `null`
bila akun tidak punya foto, dan tampil sebagai avatar beranda dan
Pengaturan. `update_profile` dan `set_profile_photo` hanya
menyimpan penimpa lokal Private per akun di HP
(`localOverride: true`). Akun Telegram tidak diubah.
`clear_local_profile` menghapus penimpa itu sehingga tampilan
kembali mengikuti Telegram. `upload_file` menerima `onProgress`
Channel Tauri yang menerima `{doneBytes, totalBytes, percent}`
berkala selama unggah berjalan.

Bila frontend dibuka di browser biasa tanpa backend Tauri, aplikasi
masuk mode demo lokal. Datanya contoh di memori dan
tidak ada koneksi ke Telegram. Mode ini hanya untuk melihat
tampilan. Kustomisasi akun berfungsi lokal berlabel contoh, foto
pilihan tampil sebagai pratinjau object URL dan tidak dikirim ke
Telegram. Gambar contoh preview adalah SVG berlabel "CONTOH DEMO",
bukan foto asli.

## Membuat api_id dan api_hash sendiri

1. Buka <https://my.telegram.org> dan masuk dengan nomor Telegram
   Anda. Kode konfirmasi dikirim ke aplikasi Telegram.
2. Pilih API development tools.
3. Isi formulir aplikasi. Judul dan nama pendek bebas, platform bisa
   "Android" atau "Other". Lalu buat.
4. Salin App api_id (angka) dan App api_hash (32 karakter
   heksadesimal) ke layar setup Private.

Perlakukan `api_hash` seperti kata sandi. Jangan dibagikan, jangan
ditaruh di repo publik, jangan dipakai orang lain. Satu akun
Telegram hanya bisa punya satu pasang kredensial API. Membuat ulang
atau mencabutnya di my.telegram.org akan mematikan sesi aplikasi
yang memakainya.

## Peringatan penting

Passphrase hilang tanpa cadangan berarti data hilang. Pengembang
tidak bisa membantu, karena tidak ada salinan kunci di server. Buat
cadangan passphrase terenkripsi di Pengaturan, bagian Brankas,
sesudah mengaktifkan Ingat passphrase. Kata sandi cadangan dibuat
sendiri di modal unduh cadangan itu, bukan diatur di tempat lain.
PIN dan sidik jari adalah kunci layar HP yang diatur di
Pengaturan Android, bukan di Private, dan hanya dipakai untuk
verifikasi. Sesudah verifikasi, passphrase dienkripsi lagi dengan
kata sandi cadangan itu sebelum berkas diunduh. Berkas cadangan tidak
berisi passphrase polos. Bila lupa passphrase, di layar buka
brankas pilih Pulihkan dari cadangan, pilih berkas itu, lalu isi
kata sandi cadangannya. Simpan berkas dan kata sandi cadangan
terpisah. Lupa keduanya, cadangan tidak bisa dipakai. Sidik jari
atau PIN saja tidak bisa mereset passphrase sambil menyelamatkan
berkas lama.

Private adalah klien Telegram tidak resmi yang memakai API akun
pribadi sebagai penyimpanan. Itu bukan penggunaan yang Telegram
sediakan. Akun yang mengunggah sangat banyak atau sangat cepat,
atau yang terlihat seperti bot atau spam, bisa kena rate-limit,
pembatasan, sampai ban permanen. Pakai wajar untuk berkas pribadi.
Jangan jadikan tempat distribusi, dan jangan simpan satu-satunya
salinan berkas penting di sini. Akun atau channel yang hilang
berarti brankas ikut hilang.

Channel `Private` jangan diutak-atik manual. Channel privat baru
yang dibuat aplikasi langsung dipasang foto logo incognito otomatis.
Bila ada beberapa channel privat berjudul persis `Private`, misalnya
sisa percobaan lama, pembukaan brankas mencoba semuanya dan memakai
brankas yang manifest-nya paling berisi. Folder dari brankas lain
dengan passphrase yang sama digabungkan agar tidak terlihat hilang
sesudah install ulang. Jangan menghapus dokumen `private_*` dari
channel, jangan menambahkan anggota, dan jangan mengubahnya jadi
publik.

Multi-akun ada di tab Pengaturan: tambah, ganti (Gunakan), dan
hapus akun, dengan badge Aktif pada akun yang sedang dipakai.
Penambahan akun yang belum selesai bisa dibatalkan dari layar
kredensial API, login, atau passphrase, lewat tombol Batal tambah
akun atau tombol kembali HP. Akun barunya dibuang dan aplikasi
kembali ke akun sebelumnya. Tiap akun terpisah penuh: registry
`accounts.json` dan folder `accounts/<id>/` berisi kredensial,
sesi, indeks lokal, dan work dir sendiri. Channel privat, manifest,
dan passphrase-nya pun sendiri. Instalasi satu akun lama dimigrasi
otomatis jadi akun pertama. Menghapus akun hanya menghapus data
lokal akun itu. Channel dan berkas terenkripsi di Telegram tidak
dihapus dan bisa dibuka lagi bila akun ditambahkan kembali dengan
passphrase yang sama. Sesudah konfirmasi, akun langsung hilang dari
daftar beserta tampilan profilnya. Registry disimpan sebelum folder
datanya dibuang. Menghapus akun terakhir membuat akun kosong ber-id
baru, bukan memakai id akun terhapus.

Ganti passphrase ada di Pengaturan, bagian Brankas. Isi passphrase
sekarang dan passphrase baru. Isi berkas tidak dienkripsi ulang.
Kunci berkas dan manifest dibungkus ulang ke master key baru, lalu
header dan revisi manifest lama dihapus dari channel agar
passphrase lama tidak bisa membuka lagi. Cadangan passphrase lama
tidak berlaku lagi sesudah diganti, jadi buat cadangan baru. Ingat
passphrase di HP diperbarui sesudahnya dengan sidik jari atau PIN
bila sedang aktif. Bila gagal diperbarui, opsi itu dimatikan agar
tidak membuka dengan passphrase lama. Salinan header dan manifest
lama di luar channel, misalnya cadangan lama, tetap bisa membuka
salinan lama itu sendiri. Perlakukan cadangan lama seperti
passphrase lama.

Reset brankas ada di layar buka brankas, tombol teks Reset di bawah
field passphrase. Pakai bila passphrase yang benar tetap ditolak,
misalnya header lama sisa percobaan pertama mengunci channel, atau
bila passphrase lupa dan tidak ada cadangan. Form reset wajib ketik
`RESET`. Header dan manifest lama di channel dihapus, lalu brankas
baru dibuat dengan passphrase baru. Berkas lama tidak bisa dibuka
lagi sesudah reset. Pembukaan normal mencoba semua header di
channel, jadi header lama di samping header yang benar tidak lagi
mengunci.

Kunci hanya mengunci sesi. Perangkat mencatat penanda brankas
terakhir per akun: channel, vault, dan revisi serta jumlah isi
manifest, tanpa nama berkas atau passphrase. Semua revisi manifest
diperiksa dan dokumen manifest lama tidak dihapus saat revisi baru
diunggah, karena riwayatnya jadi jalan pemulihan. Penemuan
mencocokkan caption dan nama berkas dokumen. Unduhan yang ukurannya
tidak sama dengan dokumen di server ditolak, bukan dibaca sebagai
kosong. Unduhan di-retry sampai 2 kali dengan koneksi segar dan
pesan diambil ulang untuk file reference baru. Kegagalan satu
strategi unduhan, termasuk `DC_ID_INVALID` dari DC dokumen, lanjut
ke strategi DC utama atau chunk kecil berikutnya. Satu dokumen,
header, manifest, atau channel yang gagal tidak menggagalkan total
bila brankas lain berhasil dibuka. Manifest kosong terbaru tidak
menyembunyikan isi revisi sebelumnya: isinya dipulihkan dan
diunggah ulang sebagai revisi baru. Manifest tombstone hasil hapus
yang sah tetap menang. Bila brankas penanda terbaca menyusut atau
kosong, isi dipulihkan dari snapshot indeks lokal terakhir dan
brankas lain dengan passphrase yang sama. Folder dan berkas
digabung, part disalin antar-channel, dan kunci dibungkus ulang.
Penolakan hanya terjadi bila isi memang tidak ditemukan di mana pun.

Ingat passphrase bersifat opsional. Di layar passphrase ada pilihan
"Ingat passphrase di HP ini". Passphrase disimpan terenkripsi
AES-256-GCM dengan kunci Android Keystore yang wajib sidik jari
kuat atau PIN layar setiap kali dipakai, lewat plugin Kotlin
`SecurePassphrasePlugin`. Syaratnya Android 9+ dan kunci layar
aktif. Buka berikutnya cukup sidik jari atau PIN tanpa mengetik.
Opsi ini bisa dimatikan di Pengaturan, bagian Brankas. Kunci dan
ciphertext-nya dihapus. Kunci batal otomatis bila sidik jari baru
didaftarkan di HP. Tanpa opsi ini, passphrase hanya hidup di memori
selama brankas terbuka.

FLOOD_WAIT dihormati. Bila Telegram membatasi permintaan, durasi
tunggu dari server dicatat sebagai cooldown. Selama masa itu
aplikasi tidak mengirim request unduhan atau thumbnail baru.
Pratinjau menampilkan hitung mundur bahasa Indonesia dan tombol
Coba lagi nonaktif sampai waktunya lewat. Thumbnail dimuat antre
satu-satu dengan jeda antar request. Backfill thumbnail berkas lama
juga antre dengan jeda lebih panjang. Salinan pratinjau dan
thumbnail di-cache selama brankas terbuka agar geser bolak-balik
antar gambar tidak mengunduh ulang. Cache dibuang saat brankas
dikunci atau akun diganti dan dihapus.

Login memakai kebijakan reconnect. Permintaan kode OTP dicoba ulang
otomatis dengan koneksi segar bila jaringan putus, ada batas waktu
25 detik, dan sesi lama yang belum login dan ditolak server dibuang
lalu dibuat ulang. Pesan error ditampilkan dalam bahasa Indonesia
dengan tombol Coba lagi. Migrasi DC ditangani grammers dan sesi
disimpan setelah kode diminta.

## Batas yang diketahui

Layer Telegram memakai grammers-client yang dipin `=0.7.0`
mengikuti API terdokumentasinya. Versi 0.11 dan 0.12 mengubah API
besar-besaran, dan migrasi adalah pekerjaan terpisah.

Unggah dari galeri yang mengembalikan URI `content://` sudah
ditangani dengan menyalin isinya ke cache aplikasi, dan sudah
terbukti di HP asli. Unduh, unduh ZIP, dan unduh cadangan
passphrase memakai dialog simpan yang di Android juga
mengembalikan URI `content://`: hasil dekripsi ditulis ke berkas
sementara cache lalu disalin ke tujuan pilihan pengguna lewat
ContentResolver. Perbaikan jalur simpan ini, termasuk perbaikan
otomatis nama bentrok menjadi angka di depan ekstensi
(`foto.png1` menjadi `foto1.png`), belum dites ulang di HP asli,
termasuk hasil akhir unduh folder ZIP.

Satu part, sampai 1,9 GB, dienkripsi dan didekripsi utuh di RAM.
Part mendekati batas butuh RAM sekitar 2 kali ukurannya. Berkas
ratusan MB aman. Berkas GB-an di HP RAM kecil berisiko.
Perbaikannya AEAD streaming per segmen, belum dikerjakan.

Manifest bersifat last-writer-wins per revisi. Dua perangkat yang
mengubah brankas bersamaan bisa saling menimpa. Belum ada merge.

Semua command berjalan serial lewat satu `Mutex`. Unggahan besar
memblokir command lain selama berjalan, thumbnail gambar ikut antre
di belakangnya. Progres unggah dihitung dari byte yang masuk stream
unggah per bagian 512 KiB. Untuk berkas besar, beberapa bagian
dibaca di muka oleh worker paralel, jadi angka bisa maju sedikit
lebih dulu dari pengakuan server. Tampilan dibatasi di bawah 100%
sampai unggah benar-benar selesai.

Unduh folder ZIP memakai metode stored, tanpa kompresi dan tanpa
dependensi baru. ZIP64 belum ada. Folder atau berkas di atas
sekitar 4 GB ditolak dengan pesan jelas, unduh berkasnya satu per
satu. Ganti nama dan pindah menolak nama bentrok di folder tujuan.
Folder tidak bisa dipindah ke dirinya atau subfoldernya.

Penemuan brankas memindai caption dan nama berkas dokumen channel
sekali setiap membuka brankas. Pindaian yang sama dipakai untuk
header dan manifest, dan hanya revisi manifest tertinggi yang
diunduh lebih dulu. Revisi lama baru diperiksa bila revisi
tertinggi kosong atau gagal dibaca, sebagai jalan pemulihan.
Status awal memakai penanda brankas terakhir di perangkat, jadi
prompt sidik jari tidak menunggu pindaian channel. Brankas yang
sangat besar tetap bisa terasa lambat dibuka. Riwayat dokumen
manifest lama
sengaja disimpan di channel sebagai jalan pemulihan. Reset brankas
membersihkan semuanya. Ganti passphrase menghapus header dan revisi
manifest lama agar passphrase lama tidak bisa membuka lagi.

Kustomisasi akun belum terverifikasi tuntas di HP asli.
Tombol kembali Android ditangani callback native di `MainActivity`
yang memanggil frontend (lihat di atas); di browser demo perilakunya
lewat back browser dan entri penjaga history. Kustomisasi akun bersifat lokal Private dan
tidak mengubah Telegram. Sinkron awal nama, bio, dan foto dari akun
asli serta thumbnail dan progres unggah di HP asli belum terbukti.

## Menjalankan dan membangun

Prasyarat umum: Node.js dan npm, Rust (rustup) untuk core dan
shell.

```bash
npm install
npm run dev          # frontend saja di browser = mode demo lokal
npm run build        # build frontend ke dist/
cargo test --manifest-path crates/private-core/Cargo.toml
```

Desktop Tauri butuh library sistem Tauri 2. Di Linux: `webkit2gtk-4.1`,
`gtk+-3.0`, `libsoup-3.0`, dan lainnya, lihat prasyarat resmi Tauri.
Tauri CLI sudah ada di `devDependencies` `package.json`.

```bash
npx tauri dev
```

### Android (APK/AAB)

`src-tauri/gen/android/` sudah ada di repo, identifier
`id.privdrive.app`, minSdk 24. Prasyarat di mesin build:

- JDK 17+ dengan `JAVA_HOME` terpasang.
- Android SDK (platform-tools, build-tools, platform sesuai target)
  dan NDK, dengan `ANDROID_HOME` dan `NDK_HOME` terpasang.
- Target Rust Android:
  `rustup target add aarch64-linux-android armv7-linux-androideabi i686-linux-android x86_64-linux-android`
- Tauri CLI, seperti di atas.

Lalu:

```bash
npx tauri android init     # sekali: membuat src-tauri/gen/android/
npx tauri android build --apk    # atau --aab untuk Play Store
```

APK yang dibagikan harus hasil build produksi Tauri di atas agar
frontend tertanam di aplikasi. Jangan membagikan APK hasil
`assembleArm64Debug` langsung dari Gradle tanpa build Rust
produksi. Varian debug menunjuk dev server lokal (`127.0.0.1:5173`)
dan akan error di HP.

Tanda tangan APK lokal memakai keystore stabil di `signing/`, yaitu
`private-stable.jks` dan `keystore.properties`. Keduanya di luar
version control lewat `.gitignore`. Build debug dan release lokal
memakai sertifikat yang sama, jadi APK baru bisa dipasang menimpa
APK sebelumnya tanpa uninstall. Tanpa folder `signing/`, misalnya
clone baru, build kembali ke kunci debug bawaan.

## Pengujian

```bash
cargo test --manifest-path crates/private-core/Cargo.toml
npm run build
```

Test core mencakup crypto, manifest, chunk, index, ZIP, klasifikasi
error Telegram, dan facade, termasuk multi-akun, reset, ganti nama
dan pindah, serta ganti passphrase. Ada juga test compile-time
`tests/facade_contract.rs` yang memeriksa tanda tangan facade cocok
dengan yang diasumsikan shell. `cargo check` di `src-tauri` butuh
library sistem Tauri lengkap, jadi buktikan di mesin dengan
prasyarat Tauri atau lewat build Android.

Belum diuji: unggah, unduh, dan hapus sungguhan secara tuntas,
dialog file di Android untuk semua jalur, dan persistensi sesi
antar-restart.

## Struktur

| Path | Isi |
|---|---|
| `src/App.jsx` | Frontend React: setup, login, OTP/2FA, passphrase, manajer berkas, mode demo |
| `src-tauri/` | Shell Tauri 2 (lihat `src-tauri/README.md`) |
| `crates/private-core/` | Core Rust: facade, Telegram, vault, crypto (lihat README-nya) |
| `index.html`, `vite.config.js` | Entri dan konfigurasi Vite untuk Tauri |
