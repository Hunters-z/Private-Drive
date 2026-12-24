# private-core

Core Rust untuk **Private** — cloud drive terenkripsi yang menyimpan file
sebagai dokumen di channel Telegram privat milik user sendiri. Crate ini
tidak bergantung pada Tauri; aplikasi Tauri 2 + React memanggilnya dari sisi
Rust (`src-tauri`).

## Desain

- **Channel privat**: satu broadcast channel tanpa username publik per vault.
  Isinya hanya dokumen bernama buram (`private_<id>_part-0000.bin`, dst).
  Nama file/folder asli tidak pernah muncul di Telegram.
- **Enkripsi**: AES-256-GCM. Master key diturunkan dari passphrase dengan
  Argon2id (64 MiB, t=3; PBKDF2-HMAC-SHA256 tersedia sebagai fallback).
  Tiap file punya file key acak yang di-wrap master key, jadi ganti
  passphrase tidak perlu enkripsi ulang isi file. Tiap chunk memakai nonce
  acak + AAD `file_id:index` (chunk tidak bisa ditukar/diurut ulang).
- **Manifest**: pohon folder virtual + metadata = JSON → gzip → AES-GCM,
  diunggah sebagai dokumen berversi revisi di channel yang sama. Revisi
  tertinggi menang saat sinkron antar perangkat.
- **Index lokal**: SQLite (rusqlite bundled) sebagai cache manifest untuk
  list/search cepat. Bisa dihapus dan dibangun ulang dari manifest.
- **Chunking**: file > 1,9 GB dipecah per 1,9 GB plaintext (ciphertext tetap
  di bawah batas dokumen Telegram 2 GB).
- **Hapus**: tombstone di manifest dulu → push manifest → hapus pesan
  Telegram → purge tombstone belakangan. Perangkat lain yang masih memegang
  manifest lama tidak bisa menghidupkan lagi file yang sudah dihapus.

## Modul

| Modul | Isi |
|---|---|
| `crypto` | Argon2id/PBKDF2 KDF, `VaultHeader` (salt + verifier), AES-256-GCM blob/chunk, wrap/unwrap file key |
| `chunk` | Rencana pemecahan file > 1,9 GB, nama dokumen part/manifest |
| `manifest` | Entry file/folder, tombstone, encode/decode JSON+gzip+enkripsi |
| `index` | SQLite: replace dari manifest, list children, search, stats |
| `telegram` | grammers-client 0.7: login nomor HP + OTP + 2FA, cari/buat channel privat, upload/download/hapus dokumen, scan manifest |
| `drive` | Orkestrasi vault: buat/buka vault, upload/download/list/hapus, folder, rename, move, unduh folder ZIP, ganti passphrase |
| `zip` | Penulis ZIP stored tanpa dependensi untuk unduh folder (belum ZIP64, >±4 GB ditolak) |
| `facade` | `PrivateCore` untuk shell Tauri: multi-akun terpisah penuh, state data_dir/kredensial/TelegramDrive/Vault/passphrase, alur setup → login OTP/2FA → set_passphrase (channel privat `Private`) → operasi file, bagikan berkas B1 (channel terpisah + invite kedaluwarsa 1 orang, catatan `shares.json` mode 0600), tipe Serialize `LoginStep`/`FileEntry`/`AppStatus`/`ShareInfo` |

Feature `telegram` (default) bisa dimatikan untuk build/test murni
crypto+manifest+index: `cargo test --no-default-features`.

## Status verifikasi (jujur)

- Terverifikasi compile + unit test di sandbox (cargo 1.100): 67/67
  test lulus (crypto/manifest/chunk/index/zip + facade + klasifikasi
  error Telegram), clippy bersih, plus test compile-time kontrak
  facade↔shell di `tests/facade_contract.rs`.
- **Terbukti di HP asli** lewat aplikasi utuh: login Telegram,
  membuka brankas, unggah gambar, thumbnail, pemulihan isi.
  **Belum terverifikasi live**: bagikan berkas B1 (channel terpisah,
  invite, timer hapus-otomatis, penghapusan channel kedaluwarsa)
  dan multi-akun asli secara tuntas. API grammers
  yang dipakai mengikuti docs.rs grammers-client 0.7.0 dan source crate-nya.
  grammers dipin `=0.7.0` karena 0.11/0.12 mengubah API secara besar
  (SenderPool/SqliteSession); migrasi adalah langkah terpisah yang disengaja.
- **Batas memori**: satu part dienkripsi/didekripsi utuh di RAM, jadi part
  mendekati 1,9 GB butuh RAM ±2× ukurannya. Sebelum rilis file besar di HP
  RAM kecil, perlu AEAD streaming per segmen.
- **Konflik multi-perangkat**: last-writer-wins per revisi manifest; belum
  ada merge bila dua perangkat mengubah vault bersamaan.
- `api_id`/`api_hash` Telegram (dari my.telegram.org) disediakan aplikasi,
  bukan crate ini. File sesi grammers berisi authorization key — simpan di
  penyimpanan privat aplikasi, jangan ikut ter-backup sembarangan.
- Passphrase hilang = data hilang. Tidak ada recovery; itu konsekuensi
  enkripsi ujung-ke-ujung.
