import { useEffect, useMemo, useRef, useState } from 'react';
import { flushSync } from 'react-dom';
import { Channel, convertFileSrc, invoke } from '@tauri-apps/api/core';
import { open as openDialog, save as saveDialog } from '@tauri-apps/plugin-dialog';
import incognitoIcon from './assets/incognito.png';

/*
 * Private — frontend React untuk Tauri 2.
 *
 * Kontrak perintah backend (invoke) = command shell src-tauri, yang
 * meneruskannya ke facade PrivateCore di crate private-core:
 *   app_status        {} -> { hasCredentials, authorized, vaultExists, vaultOpen }
 *   setup_credentials { apiId: number, apiHash: string }
 *   login_start       { phone: string }    -> LoginStep
 *   login_code        { code: string }     -> LoginStep
 *   login_2fa         { password: string } -> LoginStep
 *   set_passphrase    { passphrase: string }  (buka/buat vault channel "Private")
 *   passphrase_remember_status { accountId } -> { available, stored }
 *   passphrase_remember_store  { accountId, passphrase } (Keystore+sidik jari/PIN)
 *   passphrase_remember_unlock { accountId } -> passphrase tersimpan
 *   passphrase_remember_clear  { accountId } (matikan ingat passphrase)
 *   write_passphrase_backup { destPath, contents } (cadangan terenkripsi)
 *   reset_vault       { confirmation, newPassphrase } (konfirmasi ketik RESET)
 *   lock_vault        {}
 *   list_files        { folderId: string | null } -> FileEntry[] (isi 1 folder)
 *   create_folder     { name: string, parentId: string | null } -> FileEntry
 *   upload_file       { localPath, folderId, onProgress: Channel } -> FileEntry
 *                     onProgress menerima { doneBytes, totalBytes, percent }
 *                     berkala selama unggah berjalan
 *   download_file     { fileId, destPath, destName } -> string (nama akhir;
 *                     nama bentrok di tujuan diperbaiki angka di depan ekstensi)
 *   preview_file      { fileId: string } -> { path, name, mime, kind, size }
 *   thumbnail_file    { fileId: string } -> string | null (path thumbnail gambar;
 *                     jalur cepat thumbnail kecil terenkripsi di channel)
 *   store_thumbnail   { fileId, dataBase64 } (backfill thumbnail berkas lama)
 *   backfill_thumbnail { fileId } -> bool (buat thumbnail berkas lama otomatis)
 *   clear_previews    {} (hapus salinan preview sementara)
 *   rename_entry      { entryId, newName } -> FileEntry
 *   move_entry        { entryId, newParentId: string | null } -> FileEntry
 *   move_entries      { entryIds: string[], newParentId } -> jumlah (atomik)
 *   download_folder   { folderId, destPath, destName } -> nama akhir (ZIP)
 *   change_passphrase { currentPassphrase, newPassphrase } -> peringatan|null
 *   delete_file       { fileId: string }
 *   share_file        { fileId, durationSeconds } -> ShareInfo (B1: berkas asli
 *                     di channel privat terpisah, invite kedaluwarsa 1 orang)
 *   list_shares       {} -> ShareInfo[] (kedaluwarsa dicoba dibersihkan)
 *   revoke_share      { shareId } (invite dicabut, pesan+channel dihapus)
 *   list_accounts     {} -> { accounts: AccountInfo[], activeId }
 *   add_account       { label: string | null } -> AccountsState (akun baru aktif)
 *   switch_account    { accountId: string } -> AccountsState
 *   remove_account    { accountId: string } -> AccountsState (data lokal saja)
 *   get_profile       {} -> { firstName, lastName, username, bio, phone,
 *                              photoPath, localOverride }
 *   update_profile    { firstName, lastName, bio } -> profil tampilan
 *                     (KHUSUS Private, lokal HP; Telegram tidak diubah)
 *   set_profile_photo { path: string } -> () (foto lokal Private saja)
 *   clear_local_profile {} -> profil (kembali mengikuti Telegram)
 *   rename_account    { accountId: string, label: string } -> AccountsState
 * AccountInfo: { id, label, phone, active, hasCredentials }
 * Tiap akun terpisah: kredensial, sesi, channel privat, manifest,
 * indeks lokal, dan passphrase-nya sendiri.
 * LoginStep: { step: 'code_required' }
 *          | { step: 'password_required', hint?: string | null }
 *          | { step: 'done' }
 * FileEntry: { id, name, folderId, kind: 'file'|'folder', isFolder, size,
 *              mime, createdAt, modifiedAt (detik Unix), encrypted, hasThumbnail }
 *
 * Unggah/unduh memakai dialog file Tauri untuk memilih path; isi berkas
 * tidak pernah melewati frontend sebagai byte array. Progres unggah
 * nyata dikirim backend lewat Channel (persen + MB terunggah dari
 * total) selama unggah berjalan.
 *
 * Profil akun: awalnya nama/bio/foto disinkronkan dari Telegram.
 * Diubah di Pengaturan hanya mengubah tampilan khusus Private di HP
 * ini; akun Telegram tidak pernah diubah dari aplikasi ini.
 *
 * Bila backend Tauri tidak terdeteksi (mis. dibuka di browser biasa),
 * aplikasi berjalan dalam mode demo lokal yang diberi label jelas:
 * data contoh hanya di memori dan tidak ada koneksi ke Telegram.
 * api_hash dan passphrase tidak pernah disimpan di localStorage.
 * Opsi ingat passphrase (bila pengguna mengaktifkannya) menyimpan
 * passphrase terenkripsi Android Keystore yang hanya bisa dibuka
 * sidik jari/PIN layar, dan bisa dimatikan di Pengaturan.
 *
 * Tombol kembali Android: selama ada lapisan yang bisa dimunduri
 * (preview, modal, tab selain Berkas, di dalam folder, dll) frontend
 * menaruh satu entri history penjaga. Back bawaan WebView Tauri
 * memunduri history itu (popstate) dan frontend menutup/mundur satu
 * langkah; di beranda root tidak ada penjaga, jadi back berperilaku
 * bawaan (keluar aplikasi). Di browser demo perilakunya sama lewat
 * tombol back browser.
 */


// Cadangan passphrase: berkas yang diunduh TIDAK berisi passphrase
// polos. Passphrase hanya dibuka sesudah sidik jari/PIN, lalu
// dienkripsi lagi AES-256-GCM dengan kata sandi cadangan terpisah
// (PBKDF2-HMAC-SHA256 600 ribu iterasi). Pulihkan dari layar kunci
// memakai berkas + kata sandi cadangan itu; tanpa keduanya reset
// tetap tidak bisa menyelamatkan berkas lama.
const BACKUP_FORMAT = 'private-passphrase-backup-v1';
function bytesToBase64(bytes) {
  let binary = '';
  bytes.forEach((byte) => { binary += String.fromCharCode(byte); });
  return window.btoa(binary);
}
function base64ToBytes(value) {
  const binary = window.atob(value);
  return Uint8Array.from(binary, (char) => char.charCodeAt(0));
}
async function backupKey(password, salt) {
  const material = await window.crypto.subtle.importKey(
    'raw', new TextEncoder().encode(password), 'PBKDF2', false, ['deriveKey'],
  );
  return window.crypto.subtle.deriveKey(
    { name: 'PBKDF2', hash: 'SHA-256', salt, iterations: 600000 },
    material, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt'],
  );
}
async function encryptPassphraseBackup(passphrase, password, accountLabel) {
  const salt = window.crypto.getRandomValues(new Uint8Array(16));
  const iv = window.crypto.getRandomValues(new Uint8Array(12));
  const key = await backupKey(password, salt);
  const ciphertext = await window.crypto.subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: new TextEncoder().encode(BACKUP_FORMAT) },
    key, new TextEncoder().encode(passphrase),
  );
  return JSON.stringify({
    format: BACKUP_FORMAT,
    createdAt: new Date().toISOString(),
    account: accountLabel || 'Private',
    kdf: 'PBKDF2-HMAC-SHA256', iterations: 600000,
    salt: bytesToBase64(salt), iv: bytesToBase64(iv),
    ciphertext: bytesToBase64(new Uint8Array(ciphertext)),
    note: 'Cadangan passphrase Private terenkripsi. Buka hanya di aplikasi Private dengan kata sandi cadangan Anda.',
  }, null, 2);
}
async function decryptPassphraseBackup(contents, password) {
  let data;
  try { data = JSON.parse(contents); } catch { throw new Error('Berkas cadangan tidak terbaca.'); }
  if (data?.format !== BACKUP_FORMAT || !data.salt || !data.iv || !data.ciphertext) {
    throw new Error('Ini bukan berkas cadangan passphrase Private.');
  }
  try {
    const key = await backupKey(password, base64ToBytes(data.salt));
    const plain = await window.crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: base64ToBytes(data.iv), additionalData: new TextEncoder().encode(BACKUP_FORMAT) },
      key, base64ToBytes(data.ciphertext),
    );
    return new TextDecoder().decode(plain);
  } catch {
    throw new Error('Kata sandi cadangan salah atau berkas rusak.');
  }
}

const isTauri =
  typeof window !== 'undefined' && '__TAURI_INTERNALS__' in window;

async function callBackend(command, args = {}) {
  if (!isTauri) throw new Error('Backend Tauri tidak terdeteksi.');
  try {
    return await invoke(command, args);
  } catch (err) {
    throw normalizeBackendError(err);
  }
}

// Backend menandai FLOOD_WAIT sebagai "FLOOD_WAIT:<detik>: <pesan
// Indonesia>". Awalan mesinnya dibuang dari tampilan, detiknya
// disimpan di error agar UI bisa hitung mundur dan menonaktifkan
// Coba lagi selama Telegram membatasi permintaan.
function normalizeBackendError(err) {
  const raw = String(err?.message || err || 'Terjadi kesalahan.');
  const match = raw.match(/FLOOD_WAIT:(\d+):\s*/);
  if (!match) return err instanceof Error ? err : new Error(raw);
  const error = new Error(raw.replace(match[0], ''));
  error.floodWaitSeconds = Number(match[1]);
  return error;
}

function floodWaitSecondsOf(err) {
  if (Number.isFinite(err?.floodWaitSeconds)) return err.floodWaitSeconds;
  const match = String(err?.message || err || '').match(
    /FLOOD_WAIT(?::|_)(\d+)|tunggu (\d+) detik/i,
  );
  const secs = Number(match?.[1] || match?.[2]);
  return Number.isFinite(secs) && secs > 0 ? secs : null;
}

function formatCountdown(totalSeconds) {
  const secs = Math.max(0, Math.ceil(totalSeconds));
  const minutes = Math.floor(secs / 60);
  const rest = secs % 60;
  return minutes > 0
    ? `${minutes} menit ${String(rest).padStart(2, '0')} detik`
    : `${rest} detik`;
}

function formatBytes(bytes) {
  const value = Number(bytes) || 0;
  if (value < 1024) return `${value} B`;
  const units = ['KB', 'MB', 'GB', 'TB'];
  let size = value / 1024;
  let unit = 0;
  while (size >= 1024 && unit < units.length - 1) {
    size /= 1024;
    unit += 1;
  }
  return `${size.toLocaleString('id-ID', { maximumFractionDigits: 1 })} ${units[unit]}`;
}

function formatDate(value) {
  // Backend mengirim detik Unix; data demo memakai string ISO.
  const date =
    typeof value === 'number' ? new Date(value * 1000) : new Date(value);
  if (Number.isNaN(date.getTime())) return '—';
  return date.toLocaleDateString('id-ID', {
    day: 'numeric',
    month: 'short',
    year: 'numeric',
  });
}

function extensionOf(name) {
  const parts = String(name || '').split('.');
  if (parts.length < 2) return 'FILE';
  return parts.pop().slice(0, 4).toUpperCase();
}

// Pisah nama dasar dan ekstensi untuk ganti nama: ekstensi file
// terkunci, hanya nama dasar yang bisa diedit. Nama tanpa ekstensi
// (termasuk berkas tersembunyi seperti .gitignore) utuh sebagai dasar.
function splitExtension(name) {
  const value = String(name || '');
  const dot = value.lastIndexOf('.');
  if (dot <= 0 || dot === value.length - 1) return { base: value, ext: '' };
  return { base: value.slice(0, dot), ext: value.slice(dot) };
}

function formatDateTime(value) {
  if (value == null || value === '') return '—';
  const date =
    typeof value === 'number' ? new Date(value * 1000) : new Date(value);
  if (Number.isNaN(date.getTime())) return '—';
  return date.toLocaleString('id-ID', {
    day: 'numeric', month: 'short', year: 'numeric',
    hour: '2-digit', minute: '2-digit',
  });
}

function fileKind(name) {
  const parts = String(name || '').split('.');
  const ext = parts.length < 2 ? '' : parts.pop().toLowerCase();
  if (['jpg','jpeg','png','gif','webp','heic','svg'].includes(ext)) return { icon: 'image', label: 'Gambar', tone: 'image' };
  if (['mp4','mov','mkv','webm','avi'].includes(ext)) return { icon: 'video', label: 'Video', tone: 'video' };
  if (['mp3','m4a','wav','ogg','flac'].includes(ext)) return { icon: 'music', label: 'Audio', tone: 'audio' };
  if (['apk','aab','xapk','apks','ipa','exe','msi','dmg','deb','rpm','appimage'].includes(ext)) return { icon: 'app', label: 'Aplikasi', tone: 'app' };
  if (['zip','rar','7z','tar','gz'].includes(ext)) return { icon: 'archive', label: 'Arsip', tone: 'archive' };
  if (['xls','xlsx','csv','ods'].includes(ext)) return { icon: 'sheet', label: 'Lembar kerja', tone: 'sheet' };
  if (['ppt','pptx','odp','key'].includes(ext)) return { icon: 'slides', label: 'Presentasi', tone: 'slides' };
  if (['js','jsx','ts','tsx','py','rs','go','java','html','css','json'].includes(ext)) return { icon: 'code', label: 'Kode', tone: 'code' };
  if (ext === 'pdf') return { icon: 'text', label: 'PDF', tone: 'pdf' };
  if (['doc','docx','txt','md','rtf','odt'].includes(ext)) return { icon: 'text', label: 'Dokumen', tone: 'doc' };
  return { icon: 'file', label: 'Berkas', tone: 'file' };
}

// Filter format berkas untuk tombol filter di search bar + chip kategori.
// Satu state (`category`) dipakai keduanya agar selalu sinkron.
const FORMAT_FILTERS = [
  { id: 'semua', label: 'Semua', icon: 'grid', tone: 'doc' },
  { id: 'image', label: 'Gambar', icon: 'image', tone: 'image' },
  { id: 'video', label: 'Video', icon: 'video', tone: 'video' },
  { id: 'audio', label: 'Audio', icon: 'music', tone: 'audio' },
  { id: 'doc', label: 'Dokumen', icon: 'text', tone: 'pdf' },
  { id: 'archive', label: 'Arsip', icon: 'archive', tone: 'archive' },
  { id: 'app', label: 'Aplikasi', icon: 'app', tone: 'app' },
];

// Berkas yang bisa dilihat/diputar di dalam aplikasi.
function previewKind(file) {
  const tone = fileKind(file?.name).tone;
  return ['image', 'audio', 'video'].includes(tone) ? tone : null;
}

function matchesFormat(file, format) {
  if (format === 'semua') return true;
  const tone = fileKind(file.name).tone;
  if (format === 'doc') return ['doc', 'pdf', 'sheet', 'slides', 'text'].includes(tone);
  return tone === format;
}

const ICON_PATHS = {
  folder: 'M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V7z',
  file: 'M14 3H7a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8l-5-5zM14 3v5h5',
  upload: 'M12 16V4m0 0 4 4m-4-4L8 8M4 20h16',
  download: 'M12 4v12m0 0 4-4m-4 4-4-4M4 20h16',
  trash: 'M4 7h16M9 7V4h6v3m-8 0 1 13h8l1-13M10 11v6M14 11v6',
  search: 'M11 5a6 6 0 1 0 0 12 6 6 0 0 0 0-12zM16 16l5 5',
  lock: 'M7 11V8a5 5 0 0 1 10 0v3M5 11h14v10H5zM12 15v3',
  list: 'M8 6h13M8 12h13M8 18h13M3.5 6h.01M3.5 12h.01M3.5 18h.01',
  grid: 'M4 4h7v7H4zM13 4h7v7h-7zM4 13h7v7H4zM13 13h7v7h-7z',
  plus: 'M12 5v14M5 12h14',
  eye: 'M2 12s3.5-6 10-6 10 6 10 6-3.5 6-10 6S2 12 2 12zM12 9a3 3 0 1 0 0 6 3 3 0 0 0 0-6z',
  eyeOff: 'M4 4l16 16M9.9 6.2A9.8 9.8 0 0 1 12 6c6.5 0 10 6 10 6a17 17 0 0 1-3.2 3.4M6 8A16.6 16.6 0 0 0 2 12s3.5 6 10 6c1.5 0 2.9-.3 4.1-.8',
  x: 'M6 6l12 12M18 6L6 18',
  check: 'M5 12.5 10 17.5 19 7',
  shield: 'M12 3l7 3v6c0 4.5-3 7.5-7 9-4-1.5-7-4.5-7-9V6l7-3zM9.5 12l2 2 3.5-4',
  drive: 'M4 5a2 2 0 0 1 2-2h12a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V5zM4 15h16M7.5 18h.01',
  incognito: 'M7 3h10v6H7zM3 11h18M5.5 14h4.5v3.5H5.5zM14 14h4.5v3.5H14zM10 15.2h4',
  dots: 'M5 12h.01M12 12h.01M19 12h.01',
  chevronRight: 'm9 5 7 7-7 7',
  chevronLeft: 'm15 5-7 7 7 7',
  image: 'M4 5a2 2 0 0 1 2-2h12a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V5zM4 16l5-5 3 3 3-3 5 5M9 8h.01',
  video: 'M4 6a2 2 0 0 1 2-2h12a2 2 0 0 1 2 2v12a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V6zM10 9l5 3-5 3V9z',
  music: 'M9 18V6l10-2v12M9 18a3 3 0 1 1-6 0 3 3 0 0 1 6 0zM19 16a3 3 0 1 1-6 0 3 3 0 0 1 6 0z',
  archive: 'M4 4h16v4H4zM6 8v11a1 1 0 0 0 1 1h10a1 1 0 0 0 1-1V8M10 12h4',
  app: 'M5 3h14a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2zM3 8h18M6.5 5.5h.01M9.5 5.5h.01M9 16l2-2.5L13 16l2-2.5',
  text: 'M6 3h12v18H6zM9 8h6M9 12h6M9 16h4',
  sheet: 'M5 3h14v18H5zM5 9h14M5 15h14M12 3v18',
  slides: 'M4 4h16v11H4zM12 15v3M8 21l4-3 4 3M9 11l3-3 3 3',
  code: 'm8 8-4 4 4 4M16 8l4 4-4 4M13 5l-2 14',
  settings: 'M12.22 2h-.44a2 2 0 0 0-2 2v.18a2 2 0 0 1-1 1.73l-.43.25a2 2 0 0 1-2 0l-.15-.08a2 2 0 0 0-2.73.73l-.22.38a2 2 0 0 0 .73 2.73l.15.1a2 2 0 0 1 1 1.72v.51a2 2 0 0 1-1 1.74l-.15.09a2 2 0 0 0-.73 2.73l.22.38a2 2 0 0 0 2.73.73l.15-.08a2 2 0 0 1 2 0l.43.25a2 2 0 0 1 1 1.73V20a2 2 0 0 0 2 2h.44a2 2 0 0 0 2-2v-.18a2 2 0 0 1 1-1.73l.43-.25a2 2 0 0 1 2 0l.15.08a2 2 0 0 0 2.73-.73l.22-.39a2 2 0 0 0-.73-2.73l-.15-.08a2 2 0 0 1-1-1.74v-.5a2 2 0 0 1 1-1.74l.15-.09a2 2 0 0 0 .73-2.73l-.22-.38a2 2 0 0 0-2.73-.73l-.15.08a2 2 0 0 1-2 0l-.43-.25a2 2 0 0 1-1-1.73V4a2 2 0 0 0-2-2zM12 9a3 3 0 1 0 0 6 3 3 0 0 0 0-6z',
  filter: 'M4 6h9M17 6h3M4 12h3M11 12h9M4 18h11M19 18h1M15 4v4M9 10v4M17 16v4',
  transfer: 'M7 4v13m0 0-3-3m3 3 3-3M17 20V7m0 0 3 3m-3-3-3 3',
  folderPlus: 'M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V7zM12 11v6M9 14h6',
  user: 'M12 12a4 4 0 1 0 0-8 4 4 0 0 0 0 8zM4 21c0-4 3.6-6 8-6s8 2 8 6',
  sort: 'M7 5v14m0 0-3-3m3 3 3-3M17 19V5m0 0 3 3m-3-3-3 3',
  sun: 'M12 17a5 5 0 1 0 0-10 5 5 0 0 0 0 10zM12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4',
  moon: 'M20 13.5A8.5 8.5 0 1 1 10.5 4a7 7 0 0 0 9.5 9.5z',
  bell: 'M6 16v-5a6 6 0 1 1 12 0v5l1.5 3h-15L6 16zM10 21a2.2 2.2 0 0 0 4 0',
  minus: 'M5 12h14',
  edit: 'M17 3a2.8 2.8 0 1 1 4 4L8 20l-5 1 1-5L17 3z',
  move: 'M12 3v18M3 12h18M12 3l-3 3m3-3 3 3M12 21l-3-3m3 3 3-3M3 12l3-3M3 12l3 3M21 12l-3-3m3 3-3 3',
  info: 'M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18zM12 11v5M12 8h.01',
  share: 'M12 3v13m0-13L8 7m4-4 4 4M5 13v7a1 1 0 0 0 1 1h12a1 1 0 0 0 1-1v-7',
  link: 'M10 14a5 5 0 0 0 7 0l3-3a5 5 0 0 0-7-7l-1.5 1.5M14 10a5 5 0 0 0-7 0l-3 3a5 5 0 0 0 7 7L12.5 18.5',
  copy: 'M9 9h11v11H9zM5 15H4a1 1 0 0 1-1-1V4a1 1 0 0 1 1-1h10a1 1 0 0 1 1 1v1',
  camera: 'M4 8h3l2-3h6l2 3h3a1 1 0 0 1 1 1v10a1 1 0 0 1-1 1H4a1 1 0 0 1-1-1V9a1 1 0 0 1 1-1zM12 16a3.5 3.5 0 1 0 0-7 3.5 3.5 0 0 0 0 7z',
};

function Icon({ name, size = 18 }) {
  if (name === 'dots' || name === 'dotsVertical') {
    // Titik tiga terisi penuh agar jelas, selalu menurun
    // (vertikal) di kisi maupun daftar/teks.
    const vertical = name === 'dotsVertical';
    return (
      <svg width={size} height={size} viewBox="0 0 24 24" fill="currentColor" aria-hidden="true" focusable="false">
        <circle cx={vertical ? 12 : 5.5} cy={vertical ? 5.5 : 12} r="1.35" />
        <circle cx="12" cy="12" r="1.35" />
        <circle cx={vertical ? 12 : 18.5} cy={vertical ? 18.5 : 12} r="1.35" />
      </svg>
    );
  }
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.8"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
      focusable="false"
    >
      <path d={ICON_PATHS[name] || ICON_PATHS.file} />
    </svg>
  );
}

// Ikon kisi/daftar varian 2 pilihan paduka: ubin terisi lembut.
function ViewIcon({ name, size = 22 }) {
  if (name === 'grid') {
    return (
      <svg width={size} height={size} viewBox="0 0 24 24" fill="currentColor" aria-hidden="true" focusable="false">
        <rect x="4.2" y="4.2" width="7" height="7" rx="2.4" />
        <rect x="12.8" y="4.2" width="7" height="7" rx="2.4" />
        <rect x="4.2" y="12.8" width="7" height="7" rx="2.4" />
        <rect x="12.8" y="12.8" width="7" height="7" rx="2.4" />
      </svg>
    );
  }
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" fill="currentColor" aria-hidden="true" focusable="false">
      <rect x="4" y="4.6" width="3.2" height="3.2" rx="1.1" />
      <rect x="9.6" y="4.6" width="10.4" height="3.2" rx="1.6" />
      <rect x="4" y="10.4" width="3.2" height="3.2" rx="1.1" />
      <rect x="9.6" y="10.4" width="10.4" height="3.2" rx="1.6" />
      <rect x="4" y="16.2" width="3.2" height="3.2" rx="1.1" />
      <rect x="9.6" y="16.2" width="10.4" height="3.2" rx="1.6" />
    </svg>
  );
}

const DEMO_FOLDERS = [
  { id: 'dokumen', name: 'Dokumen', parentId: null, kind: 'folder' },
  { id: 'foto', name: 'Foto', parentId: null, kind: 'folder' },
  { id: 'cadangan', name: 'Cadangan', parentId: null, kind: 'folder' },
  { id: 'pekerjaan', name: 'Pekerjaan', parentId: null, kind: 'folder' },
  { id: 'arsip-2026', name: 'Arsip 2026', parentId: 'dokumen', kind: 'folder' },
];

const DEMO_FILES = [
  { id: 'demo-1', name: 'kontrak-kerja.pdf', size: 482_113, modifiedAt: '2026-12-10T09:30:00', folderId: 'dokumen', encrypted: true },
  { id: 'demo-2', name: 'catatan-keuangan-2026.xlsx', size: 96_204, modifiedAt: '2026-12-08T14:05:00', folderId: 'dokumen', encrypted: true },
  { id: 'demo-3', name: 'IMG_2481.jpg', size: 3_842_010, modifiedAt: '2026-12-12T18:44:00', folderId: 'foto', encrypted: true },
  { id: 'demo-4', name: 'IMG_2482.jpg', size: 3_517_880, modifiedAt: '2026-12-12T18:45:00', folderId: 'foto', encrypted: true },
  { id: 'demo-5', name: 'cadangan-ponsel-2026-12.zip', size: 1_248_000_000, modifiedAt: '2026-12-01T02:10:00', folderId: 'cadangan', encrypted: true },
  { id: 'demo-6', name: 'presentasi-proyek.pptx', size: 5_204_992, modifiedAt: '2026-11-27T11:20:00', folderId: 'pekerjaan', encrypted: true },
  { id: 'demo-7', name: 'rekaman-rapat.m4a', size: 18_400_000, modifiedAt: '2026-11-25T16:02:00', folderId: 'pekerjaan', encrypted: true },
  { id: 'demo-8', name: 'kunci-pemulihan.txt', size: 412, modifiedAt: '2026-11-20T08:15:00', folderId: null, encrypted: true },
  { id: 'demo-10', name: 'video-liburan.mp4', size: 48_200_000, modifiedAt: '2026-12-13T10:15:00', folderId: 'foto', encrypted: true },
  { id: 'demo-9', name: 'Private.apk', size: 30_103_039, modifiedAt: '2026-12-14T23:45:00', folderId: null, encrypted: true },
  { id: 'demo-11', name: 'IMG_2483.jpg', size: 3_204_551, modifiedAt: '2026-12-12T18:46:00', folderId: 'foto', encrypted: true },
  { id: 'demo-12', name: 'IMG_2484.jpg', size: 2_987_330, modifiedAt: '2026-12-12T18:47:00', folderId: 'foto', encrypted: true },
];

const DEMO_ACCOUNTS = [
  { id: 'demo-akun-1', label: 'Akun contoh 1', phone: '+62 ••• ••• 001', active: true, hasCredentials: true },
  { id: 'demo-akun-2', label: 'Akun contoh 2', phone: '+62 ••• ••• 002', active: false, hasCredentials: true },
];

const DEMO_FOLDERS_2 = [
  { id: 'keluarga', name: 'Keluarga', parentId: null, kind: 'folder' },
  { id: 'sekolah', name: 'Sekolah', parentId: null, kind: 'folder' },
];

const DEMO_FILES_2 = [
  { id: 'demo2-1', name: 'foto-keluarga.jpg', size: 2_410_000, modifiedAt: '2026-12-11T10:00:00', folderId: 'keluarga', encrypted: true },
  { id: 'demo2-2', name: 'ijazah.pdf', size: 812_400, modifiedAt: '2026-12-09T08:30:00', folderId: 'sekolah', encrypted: true },
  { id: 'demo2-3', name: 'catatan-belanja.txt', size: 1_204, modifiedAt: '2026-12-13T19:45:00', folderId: null, encrypted: true },
];

function normalizeFile(raw) {
  return {
    id: String(raw.id),
    name: raw.name ?? 'Tanpa nama',
    size: raw.size ?? 0,
    mime: raw.mime ?? null,
    createdAt: raw.createdAt ?? null,
    modifiedAt: raw.modifiedAt ?? null,
    folderId: raw.folderId ?? null,
    kind: 'file',
    encrypted: raw.encrypted !== false,
    hasThumbnail: raw.hasThumbnail === true,
  };
}

function normalizeFolder(raw) {
  return {
    kind: 'folder',
    id: String(raw.id),
    name: raw.name ?? 'Folder',
    parentId: raw.folderId ?? raw.parentId ?? null,
    createdAt: raw.createdAt ?? null,
    modifiedAt: raw.modifiedAt ?? null,
  };
}

// Gambar contoh mode demo: SVG pemandangan berlabel demo, warna dan
// posisi matahari beda per berkas agar geser antar gambar terlihat.
// Ini bukan foto asli dan tidak pernah diklaim sebagai foto pengguna.
function demoImageUrl(file) {
  if (file?.demoUrl) return file.demoUrl;
  const seedText = String(file?.id || file?.name || 'demo');
  let seed = 0;
  for (const char of seedText) seed = (seed * 31 + char.charCodeAt(0)) % 997;
  const hue = (seed * 47) % 360;
  const sunX = 180 + (seed % 5) * 130;
  const sunY = 210 + (seed % 3) * 70;
  const label = String(file?.name || 'gambar-contoh.jpg').replace(/[<>&"]/g, '');
  const svg = `<svg xmlns="http://www.w3.org/2000/svg" width="900" height="1400" viewBox="0 0 900 1400">
<defs><linearGradient id="sky" x1="0" y1="0" x2="0" y2="1">
<stop offset="0" stop-color="hsl(${hue},62%,72%)"/><stop offset="1" stop-color="hsl(${(hue + 40) % 360},58%,88%)"/>
</linearGradient></defs>
<rect width="900" height="1400" fill="url(#sky)"/>
<circle cx="${sunX}" cy="${sunY}" r="86" fill="hsl(${(hue + 48) % 360},92%,72%)"/>
<path d="M0 1020 L220 720 L400 920 L580 650 L760 900 L900 760 L900 1400 L0 1400 Z" fill="hsl(${hue},38%,42%)"/>
<path d="M0 1160 L200 940 L420 1120 L640 900 L900 1100 L900 1400 L0 1400 Z" fill="hsl(${hue},42%,30%)"/>
<path d="M0 1400 L0 1240 Q240 1170 480 1230 T900 1220 L900 1400 Z" fill="hsl(${(hue + 90) % 360},36%,26%)"/>
<rect x="36" y="36" width="330" height="58" rx="29" fill="rgba(10,14,24,.72)"/>
<text x="64" y="74" font-family="sans-serif" font-size="30" font-weight="700" fill="#fff">CONTOH DEMO</text>
<text x="40" y="1346" font-family="sans-serif" font-size="34" font-weight="600" fill="rgba(255,255,255,.92)">${label}</text>
</svg>`;
  return `data:image/svg+xml;charset=utf-8,${encodeURIComponent(svg)}`;
}

function baseName(path) {
  // URI content:// Android: tampilkan segmen terakhir ter-decode saja,
  // bukan URI utuh yang meluber di pesan error / daftar transfer.
  const raw = String(path).split(/[\\/]/).filter(Boolean).pop() || String(path);
  try {
    return decodeURIComponent(raw);
  } catch {
    return raw;
  }
}

let transferCounter = 0;
function nextTransferId() {
  transferCounter += 1;
  return `transfer-${Date.now()}-${transferCounter}`;
}

// Cache thumbnail per berkas selama aplikasi terbuka; backend juga
// men-cache salinan dekripsinya dan membuangnya saat brankas dikunci.
const thumbnailCache = new Map();
// Berkas lama yang thumbnail kecilnya sedang/sudah dibuat dari
// gambar asli yang termuat sekali, agar tidak dibuat berulang.
const thumbnailBackfillDone = new Set();
// Cache pratinjau per berkas selama brankas terbuka: geser
// bolak-balik antar gambar tidak mengunduh ulang (backend juga
// men-cache salinannya), jadi tidak memicu FLOOD_WAIT.
const previewCache = new Map();
// Antrean thumbnail: satu request pada satu waktu + jeda antar
// request. Sebelumnya semua thumbnail daftar menembak backend
// bersamaan (plus backfill unggah per gambar lama) sampai
// Telegram membalas FLOOD_WAIT dan thumbnail/pratinjau gagal.
let thumbnailQueue = Promise.resolve();
const thumbnailInFlight = new Map();
let thumbnailCooldownUntil = 0;

function clearMediaCaches() {
  thumbnailCache.clear();
  thumbnailBackfillDone.clear();
  thumbnailInFlight.clear();
  previewCache.clear();
  thumbnailCooldownUntil = 0;
}

function enqueueThumbnail(task, delayMs = 400) {
  const run = thumbnailQueue.then(async () => {
    const waitMs = thumbnailCooldownUntil - Date.now();
    if (waitMs > 0) {
      const error = new Error(
        `Telegram membatasi permintaan. Tunggu ${Math.ceil(waitMs / 1000)} detik lalu coba lagi.`,
      );
      error.floodWaitSeconds = Math.ceil(waitMs / 1000);
      throw error;
    }
    try {
      return await task();
    } catch (err) {
      const secs = floodWaitSecondsOf(err);
      if (secs) thumbnailCooldownUntil = Date.now() + secs * 1000;
      throw err;
    } finally {
      // Jeda antar request thumbnail agar tidak terlihat seperti
      // banjir permintaan ke Telegram.
      await new Promise((resolve) => setTimeout(resolve, delayMs));
    }
  });
  // Antrean tetap jalan walau satu thumbnail gagal.
  thumbnailQueue = run.catch(() => {});
  return run;
}

function requestThumbnail(entry) {
  if (thumbnailCache.has(entry.id)) {
    return Promise.resolve(thumbnailCache.get(entry.id));
  }
  if (!thumbnailInFlight.has(entry.id)) {
    const promise = enqueueThumbnail(async () => {
      const path = await callBackend('thumbnail_file', { fileId: entry.id });
      if (path) return path;
      // Berkas lama (video/audio/PDF/gambar besar) belum punya
      // thumbnail kecil: buat otomatis sekarang juga dalam antrean
      // yang sama, tanpa harus membuka pratinjau dulu. Satu per
      // satu + cooldown FLOOD_WAIT di enqueueThumbnail tetap
      // berlaku, jadi tidak membanjiri Telegram.
      if (entry.hasThumbnail || thumbnailBackfillDone.has(entry.id)) return null;
      const made = await callBackend('backfill_thumbnail', { fileId: entry.id });
      // Berhasil dibuat atau memang tidak bisa (mis. audio tanpa
      // sampul): jangan dicoba berulang tiap daftar dirender.
      // FLOOD_WAIT melempar error sebelum baris ini, jadi berkas
      // tetap dicoba lagi sesudah masa tunggu lewat.
      thumbnailBackfillDone.add(entry.id);
      if (!made) return null;
      return callBackend('thumbnail_file', { fileId: entry.id });
    }, 1200)
      .then((path) => {
        if (!path) return null;
        const url = convertFileSrc(path);
        thumbnailCache.set(entry.id, url);
        return url;
      })
      .finally(() => thumbnailInFlight.delete(entry.id));
    thumbnailInFlight.set(entry.id, promise);
  }
  return thumbnailInFlight.get(entry.id);
}

function backfillThumbnail(entry, img) {
  if (entry.hasThumbnail || thumbnailBackfillDone.has(entry.id)) return;
  thumbnailBackfillDone.add(entry.id);
  try {
    const srcW = img.naturalWidth || img.videoWidth || 0;
    const srcH = img.naturalHeight || img.videoHeight || 0;
    const longest = Math.max(srcW, srcH);
    if (!longest) return;
    const scale = Math.min(1, 320 / longest);
    const canvas = document.createElement('canvas');
    canvas.width = Math.max(1, Math.round(srcW * scale));
    canvas.height = Math.max(1, Math.round(srcH * scale));
    canvas.getContext('2d').drawImage(img, 0, 0, canvas.width, canvas.height);
    canvas.toBlob(
      (blob) => {
        if (!blob) return;
        blob
          .arrayBuffer()
          .then((buffer) => {
            let binary = '';
            const bytes = new Uint8Array(buffer);
            for (let i = 0; i < bytes.length; i += 0x8000) {
              binary += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
            }
            // Backfill = unggah + revisi manifest: antre + jeda
            // panjang, dan tidak jalan selama cooldown FLOOD_WAIT.
            return enqueueThumbnail(
              () =>
                callBackend('store_thumbnail', {
                  fileId: entry.id,
                  dataBase64: window.btoa(binary),
                }),
              2500,
            );
          })
          .catch(() => {
            // Backfill gagal: thumbnail berikutnya tetap jalur lama.
          });
      },
      'image/jpeg',
      0.7,
    );
  } catch {
    // Canvas tidak bisa membaca gambar ini: lewati backfill.
  }
}

// Ikon berkas; khusus gambar menampilkan thumbnail gambarnya di
// daftar/kisi agar terlihat tanpa harus dibuka dulu. Selama
// thumbnail dimuat / gagal / bukan gambar: ikon format biasa.
function FileThumb({ entry, large = false, demo = false }) {
  const kind = fileKind(entry.name);
  const isImage = kind.tone === 'image';
  // Video (frame), audio (sampul tertanam), dan PDF (halaman pertama)
  // juga punya thumbnail kecil terenkripsi sejak unggah; berkas lain
  // memakai ikon format + label ekstensi.
  const wantsThumb = ['image', 'video', 'audio', 'pdf'].includes(kind.tone);
  const [url, setUrl] = useState(() =>
    wantsThumb ? thumbnailCache.get(entry.id) || null : null,
  );
  // Thumbnail sempat hilang: berkas cache bisa terhapus (kunci
  // brankas / ganti akun) sementara URL lama masih di cache.
  // onError membuang cache dan memicu muat ulang, bukan menyerah
  // jadi ikon sampai aplikasi dibuka lagi.
  const [retry, setRetry] = useState(0);
  useEffect(() => {
    if (!wantsThumb || url) return undefined;
    if (demo) {
      const demoUrl = demoImageUrl(entry);
      thumbnailCache.set(entry.id, demoUrl);
      setUrl(demoUrl);
      return undefined;
    }
    let cancelled = false;
    let timer = null;
    requestThumbnail(entry)
      .then((thumbUrl) => {
        if (cancelled || !thumbUrl) return;
        setUrl(thumbUrl);
      })
      .catch((err) => {
        // Thumbnail gagal: ikon gambar biasa tetap tampil. Bila
        // FLOOD_WAIT, coba lagi hanya sesudah masa tunggu lewat
        // (bukan retry agresif yang memperpanjang batas).
        const secs = floodWaitSecondsOf(err);
        if (!cancelled && secs && retry < 2) {
          timer = window.setTimeout(
            () => setRetry((value) => value + 1),
            secs * 1000 + 1000,
          );
        }
      });
    return () => {
      cancelled = true;
      if (timer) window.clearTimeout(timer);
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [entry.id, wantsThumb, demo, retry, entry.hasThumbnail]);
  if (wantsThumb && url) {
    return (
      <span className={`entry-icon ${kind.tone} thumb${large ? ' large' : ''}`}>
        <img
          className="thumb-img"
          src={url}
          alt=""
          loading="lazy"
          onLoad={(event) => {
            if (!demo && isImage) backfillThumbnail(entry, event.currentTarget);
          }}
          onError={() => {
            thumbnailCache.delete(entry.id);
            setUrl(null);
            if (retry < 1) {
              window.setTimeout(() => setRetry((value) => value + 1), 2500);
            }
          }}
        />
        {kind.tone === 'video' ? <span className="thumb-play" aria-hidden="true" /> : null}
      </span>
    );
  }
  return (
    <span className={`entry-icon ${kind.tone}${large ? ' large' : ''}`}>
      <Icon name={kind.icon} size={large ? 30 : 22} />
      <small>{extensionOf(entry.name)}</small>
    </span>
  );
}

export default function App() {
  const demo = !isTauri;

  // Alur layar: setup -> phone -> otp -> twofa (bila perlu) -> passphrase -> manager
  const [screen, setScreen] = useState('setup');
  // Animasi splash shared element saat aplikasi dibuka (pola video
  // referensi, latar putih): layar putih polos, logo membesar di tengah, nama
  // "Private" mengetik huruf demi huruf di bawahnya, lalu logo +
  // nama yang sama terbang menyusut ke posisi brand di header layar
  // pertama (elemen bersama/FLIP terukur, bukan lembar naik).
  // Sekali saat buka, bukan tiap pindah layar. Mati saat
  // reduced-motion.
  // Animasi splash TIDAK langsung jalan saat aplikasi dibuka.
  // Di HP asli fase awal 'hold': layar putih statis, logo diam,
  // nama belum mengetik. Animasi baru dimulai sesudah sidik
  // jari/PIN berhasil terbaca (handleRememberUnlock), atau
  // sesudah jelas tidak ada sidik jari yang ditunggu (tidak ada
  // passphrase tersimpan, layar setup/telepon, brankas sudah
  // terbuka, atau sidik jari batal/gagal). Demo langsung splash
  // seperti biasa; ?sidik=1 pratinjau fase hold.
  const demoSidikPreview =
    demo && new URLSearchParams(window.location.search).has('sidik');
  const [curtainPhase, setCurtainPhase] = useState(() =>
    window.matchMedia?.('(prefers-reduced-motion: reduce)').matches
      ? 'done'
      : demo && !demoSidikPreview
        ? 'splash'
        : 'hold',
  );
  const curtainPhaseRef = useRef(curtainPhase);
  curtainPhaseRef.current = curtainPhase;
  function startCurtain() {
    if (curtainPhaseRef.current !== 'hold') return;
    setCurtainMinDone(false);
    setSharedFlight(null);
    setCurtainPhase('splash');
  }
  const [curtainMinDone, setCurtainMinDone] = useState(false);
  // Shared element: rect logo/nama splash dan tujuan brand header,
  // diukur sesaat sebelum terbang supaya mendarat persis.
  const curtainTileRef = useRef(null);
  const curtainNameRef = useRef(null);
  const sharedLogoRef = useRef(null);
  const sharedNameRef = useRef(null);
  const [sharedFlight, setSharedFlight] = useState(null);
  // Layar loading buka aplikasi: tampil selagi cek awal backend
  // (akun/sesi/berkas) berjalan. Bila backend lebih lama dari
  // splash curtain, cincin mengelilingi logo tetap jadi penanda
  // loadingnya. Demo tidak menunggu apa pun; ?boot=1 pratinjau.
  const bootPreview =
    demo && new URLSearchParams(window.location.search).has('boot');
  const [booting, setBooting] = useState(!demo || bootPreview);

  // Splash ditahan minimal sampai nama selesai mengetik + jeda
  // sebentar, baru logo + nama boleh terbang ke header.
  // Koreksi paduka (23 Des 2026): tempo logo/tulisan seperti semula,
  // hanya fase ikon+nama naik terbang ke header yang diperlambat.
  useEffect(() => {
    if (curtainPhase !== 'splash') return undefined;
    const timer = setTimeout(() => setCurtainMinDone(true), 2100);
    return () => clearTimeout(timer);
  }, [curtainPhase]);

  useEffect(() => {
    if (curtainPhase !== 'splash' || !curtainMinDone || booting) return;
    const tile = curtainTileRef.current;
    const targetLogo = document.querySelector('.brand-mark');
    if (!tile || !targetLogo) {
      setCurtainPhase('done');
      return;
    }
    const rect = (el) => {
      const r = el.getBoundingClientRect();
      return { x: r.left, y: r.top, width: r.width, height: r.height };
    };
    const name = curtainNameRef.current;
    const targetName = document.querySelector('.brand-name');
    setSharedFlight({
      logoFrom: rect(tile),
      logoTo: rect(targetLogo),
      nameFrom: name ? rect(name) : null,
      nameTo: targetName ? rect(targetName) : null,
      nameColor: targetName
        ? getComputedStyle(targetName).color
        : '#1b2138',
    });
    setCurtainPhase('shared');
  }, [curtainPhase, curtainMinDone, booting]);

  // Terbangnya logo + nama dari splash ke brand header (FLIP):
  // posisi/ukuran awal persis splash, akhir persis header, lalu
  // elemen header asli mengambil alih tanpa lompatan.
  useEffect(() => {
    if (curtainPhase !== 'shared' || !sharedFlight) return undefined;
    const animations = [];
    const fly = (el, from, to, fromExtra, toExtra) => {
      if (!el || !from || !to || !from.width) return;
      const dx = to.x - from.x;
      const dy = to.y - from.y;
      const scale = to.width / from.width;
      animations.push(
        el.animate(
          [
            { transform: 'translate(0px, 0px) scale(1)', ...fromExtra },
            {
              transform: `translate(${dx}px, ${dy}px) scale(${scale})`,
              ...toExtra,
            },
          ],
          {
            duration: 950,
            easing: 'cubic-bezier(.65,0,.25,1)',
            fill: 'forwards',
          },
        ),
      );
    };
    fly(
      sharedLogoRef.current,
      sharedFlight.logoFrom,
      sharedFlight.logoTo,
      { boxShadow: '0 18px 44px rgba(43,71,232,.35)' },
      { boxShadow: '0 0 0 rgba(43,71,232,0)' },
    );
    fly(
      sharedNameRef.current,
      sharedFlight.nameFrom,
      sharedFlight.nameTo,
      { color: '#1b2138' },
      { color: sharedFlight.nameColor },
    );
    const timer = setTimeout(() => setCurtainPhase('done'), 990);
    return () => {
      clearTimeout(timer);
      animations.forEach((animation) => animation.cancel());
    };
  }, [curtainPhase, sharedFlight]);

  // Selama splash/terbang, halaman tidak bisa digeser atau diketuk.
  useEffect(() => {
    if (curtainPhase === 'done') return undefined;
    const root = document.documentElement;
    const previous = root.style.overflow;
    root.style.overflow = 'hidden';
    window.scrollTo(0, 0);
    return () => {
      root.style.overflow = previous;
    };
  }, [curtainPhase]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');
  // Pusat notifikasi: riwayat pemberitahuan (folder dibuat, berkas
  // terhapus, dll) dengan status dibaca. Toast hanya tampil sekali
  // sebentar; riwayatnya tinggal di sini, bukan nempel di layar.
  const [notifications, setNotifications] = useState(() => {
    try {
      const raw = window.localStorage.getItem('private-notifications');
      const parsed = raw ? JSON.parse(raw) : [];
      return Array.isArray(parsed) ? parsed.slice(0, 50) : [];
    } catch {
      return [];
    }
  });
  const [notifOpen, setNotifOpen] = useState(false);
  const [preview, setPreview] = useState(null); // { file, kind, url, loading, error, siblings, index }
  // Zoom/pan preview gambar layar penuh + geseran swipe saat skala 1.
  const [previewZoom, setPreviewZoom] = useState(1);
  const [previewPan, setPreviewPan] = useState({ x: 0, y: 0 });
  const [previewSwipeX, setPreviewSwipeX] = useState(0);
  // Detik berjalan untuk hitung mundur FLOOD_WAIT pratinjau.
  const [previewNow, setPreviewNow] = useState(() => Date.now());
  useEffect(() => {
    if (!preview?.retryAt || preview.retryAt <= Date.now()) return undefined;
    const timer = setInterval(() => setPreviewNow(Date.now()), 500);
    return () => clearInterval(timer);
  }, [preview?.retryAt]);

  const [apiId, setApiId] = useState('');
  const [apiHash, setApiHash] = useState('');
  const [showApiHash, setShowApiHash] = useState(false);

  const [phone, setPhone] = useState('');
  const [code, setCode] = useState('');
  const [resendIn, setResendIn] = useState(0);
  const [twoFactor, setTwoFactor] = useState('');
  const [showTwoFactor, setShowTwoFactor] = useState(false);

  const [passphraseMode, setPassphraseMode] = useState('set');
  const [passphrase, setPassphrase] = useState('');
  const [passphraseConfirm, setPassphraseConfirm] = useState('');
  const [showPassphrase, setShowPassphrase] = useState(false);
  const [resetOpen, setResetOpen] = useState(false);
  const [resetPassphrase, setResetPassphrase] = useState('');
  const [resetPassphraseConfirm, setResetPassphraseConfirm] = useState('');
  const [resetConfirmation, setResetConfirmation] = useState('');
  // Opsi ingat passphrase terenkripsi di HP ini (Keystore + sidik
  // jari/PIN), bisa dimatikan di Pengaturan.
  const [rememberChecked, setRememberChecked] = useState(false);
  const [rememberStatus, setRememberStatus] = useState({
    available: false,
    stored: false,
  });
  const [rememberInput, setRememberInput] = useState('');
  const rememberAutoTriedRef = useRef(false);
  const demoRememberRef = useRef({});
  const [changeCurrent, setChangeCurrent] = useState('');
  const [changeNew, setChangeNew] = useState('');
  const [changeConfirm, setChangeConfirm] = useState('');
  const [backupPassword, setBackupPassword] = useState('');
  const [backupPasswordConfirm, setBackupPasswordConfirm] = useState('');
  const [recoveryOpen, setRecoveryOpen] = useState(false);
  const [recoveryPassword, setRecoveryPassword] = useState('');
  const [recoveryFileName, setRecoveryFileName] = useState('');
  const recoveryContentsRef = useRef('');

  const [folders, setFolders] = useState(demo ? DEMO_FOLDERS : []);
  const [files, setFiles] = useState(demo ? DEMO_FILES : []);
  const [activeFolder, setActiveFolder] = useState('all');
  // Kisi Folder dan Berkas terbaru terpisah: mengubah satu tidak
  // mengubah yang lain. Kunci lama 'private-view' jadi nilai awal
  // keduanya agar pilihan sebelumnya tidak hilang.
  function initialView(key) {
    try {
      const saved =
        window.localStorage.getItem(key) ||
        window.localStorage.getItem('private-view');
      return saved === 'grid' ? 'grid' : 'list';
    } catch {
      return 'list';
    }
  }
  const [folderView, setFolderViewState] = useState(() =>
    initialView('private-folder-view'),
  );
  const [fileView, setFileViewState] = useState(() =>
    initialView('private-file-view'),
  );
  function setFolderView(next) {
    setFolderViewState(next);
    try {
      window.localStorage.setItem('private-folder-view', next);
    } catch {
      // Pilihan tampilan gagal disimpan: tetap berlaku sesi ini.
    }
  }
  function setFileView(next) {
    setFileViewState(next);
    try {
      window.localStorage.setItem('private-file-view', next);
    } catch {
      // Pilihan tampilan gagal disimpan: tetap berlaku sesi ini.
    }
  }
  const [query, setQuery] = useState('');
  const [sort, setSort] = useState('date');
  const [transfers, setTransfers] = useState(
    demo
      ? [
          { id: 'demo-transfer-1', name: 'IMG_2481.jpg', kind: 'unggah', size: 3_842_010, progress: 100, status: 'selesai' },
          { id: 'demo-transfer-2', name: 'kontrak-kerja.pdf', kind: 'unduh', size: 482_113, progress: 100, status: 'selesai' },
        ]
      : [],
  );
  const [modal, setModal] = useState(null); // 'folder' | 'delete' | null
  const [newFolderName, setNewFolderName] = useState('');
  const [fileToDelete, setFileToDelete] = useState(null);
  const [entryAction, setEntryAction] = useState(null); // entri rename/pindah
  const [renameInput, setRenameInput] = useState('');
  const [infoEntry, setInfoEntry] = useState(null); // entri menu Info
  const [shareEntry, setShareEntry] = useState(null); // berkas yang dibagikan
  const [shareDuration, setShareDuration] = useState(86400);
  const [shareResult, setShareResult] = useState(null); // ShareInfo hasil buat
  const [shares, setShares] = useState([]); // daftar bagikan aktif
  const [sharesLoading, setSharesLoading] = useState(false);
  const [shareToRevoke, setShareToRevoke] = useState(null);
  const [moveTargetId, setMoveTargetId] = useState('root');
  const [moveSelection, setMoveSelection] = useState(false); // pindah banyak terpilih
  const longPressRef = useRef(null); // { timer, id, x, y, firedAt }
  const [tab, setTab] = useState('berkas'); // berkas | transfer | pengaturan
  const [selectedIds, setSelectedIds] = useState([]);
  const [menuId, setMenuId] = useState(null);
  const [fabOpen, setFabOpen] = useState(false);
  const [category, setCategory] = useState('semua');
  const [formatMenuOpen, setFormatMenuOpen] = useState(false);
  const [accounts, setAccounts] = useState(demo ? DEMO_ACCOUNTS : []);
  const [activeAccountId, setActiveAccountId] = useState(demo ? 'demo-akun-1' : null);
  const [accountToRemove, setAccountToRemove] = useState(null);
  // Tambah akun yang belum selesai: { newId, previousId }. Selama
  // ini terisi, layar setup/login/passphrase menampilkan tombol
  // batal agar tidak stuck di penambahan API.
  const [pendingAdd, setPendingAdd] = useState(null);
  // Kustomisasi akun aktif: profil Telegram (nama/bio/foto) + label
  // akun lokal. profile = data terakhir dari backend/contoh demo,
  // profileForm = yang sedang diketik pengguna.
  const [profile, setProfile] = useState(null);
  const [profileForm, setProfileForm] = useState({
    label: '',
    firstName: '',
    lastName: '',
    bio: '',
  });
  const [profilePhotoUrl, setProfilePhotoUrl] = useState(null);
  const [profileLoading, setProfileLoading] = useState(false);
  const [profileBusy, setProfileBusy] = useState(false);
  // Field profil hanya tampil saat edit; selain itu ringkasan saja.
  const [profileEditing, setProfileEditing] = useState(false);
  const [profileError, setProfileError] = useState('');
  const profileLoadedForRef = useRef(null);
  const avatarLoadedForRef = useRef(null);
  const profilePhotoInputRef = useRef(null);
  // Profil contoh per akun demo (memori saja, tidak ke Telegram).
  const demoProfilesRef = useRef({
    'demo-akun-1': {
      firstName: 'Contoh',
      lastName: 'Pengguna',
      username: 'contoh_pengguna',
      bio: 'Bio contoh untuk mode demo.',
      phone: '+62 ••• ••• 001',
      photoUrl: null,
    },
    'demo-akun-2': {
      firstName: 'Contoh',
      lastName: 'Kedua',
      username: 'contoh_kedua',
      bio: 'Bio contoh akun kedua.',
      phone: '+62 ••• ••• 002',
      photoUrl: null,
    },
  });
  // Tema tampilan: 'system' ikut HP, atau paksa 'light' / 'dark'.
  // Hanya pilihan tema yang disimpan lokal, bukan data akun.
  const [theme, setTheme] = useState(() => {
    try {
      const saved = window.localStorage.getItem('private-theme');
      return saved === 'light' || saved === 'dark' ? saved : 'system';
    } catch {
      return 'system';
    }
  });
  // Data demo per akun (memori saja): ganti akun = ganti daftar berkas.
  const demoDataRef = useRef({
    'demo-akun-1': { folders: DEMO_FOLDERS, files: DEMO_FILES },
    'demo-akun-2': { folders: DEMO_FOLDERS_2, files: DEMO_FILES_2 },
  });

  const fileInputRef = useRef(null);
  const timersRef = useRef([]);

  useEffect(() => () => timersRef.current.forEach(clearInterval), []);

  // ----- Tombol kembali (Android back / back browser demo) -----
  // Satu entri history "penjaga" dipasang selama ada lapisan yang
  // bisa dimunduri. Back bawaan WebView/browser memunduri entri itu
  // dan memicu popstate; di sini kita mundur satu langkah masuk akal.
  // Di beranda root tidak ada penjaga, jadi back keluar seperti biasa.
  const backStateRef = useRef({});
  backStateRef.current = {
    screen,
    tab,
    preview: Boolean(preview),
    modal,
    notifOpen,
    fabOpen,
    formatMenuOpen,
    menuId,
    selectedCount: selectedIds.length,
    resetOpen,
    folderId: activeFolder === 'all' ? null : activeFolder,
    searching: query.trim().length > 0,
    category,
    pendingAdd: Boolean(pendingAdd),
  };
  const historyGuardRef = useRef(false);
  const suppressPopRef = useRef(false);

  function isBackable(state) {
    if (
      state.preview ||
      state.modal ||
      state.notifOpen ||
      state.fabOpen ||
      state.formatMenuOpen ||
      state.menuId ||
      state.selectedCount > 0
    ) {
      return true;
    }
    if (state.screen === 'manager') {
      return (
        state.tab !== 'berkas' ||
        Boolean(state.folderId) ||
        state.searching ||
        state.category !== 'semua'
      );
    }
    if (state.screen === 'passphrase') return state.resetOpen || state.pendingAdd;
    if (state.screen === 'setup') return state.pendingAdd;
    return ['phone', 'otp', 'twofa'].includes(state.screen);
  }

  // Mundur satu langkah dari lapisan teratas. Hanya memakai setter
  // (stabil) + state snapshot, jadi aman dipanggil dari listener
  // popstate yang dipasang sekali.
  function stepBack(state) {
    if (state.preview) {
      setPreview(null);
      if (!demo) callBackend('clear_previews').catch(() => {});
    } else if (state.notifOpen) {
      setNotifOpen(false);
    } else if (state.modal) {
      setModal(null);
      setFileToDelete(null);
      setEntryAction(null);
      setInfoEntry(null);
      setShareEntry(null);
      setShareResult(null);
      setShareToRevoke(null);
      setAccountToRemove(null);
    } else if (state.fabOpen) {
      setFabOpen(false);
    } else if (state.formatMenuOpen) {
      setFormatMenuOpen(false);
    } else if (state.menuId) {
      setMenuId(null);
    } else if (state.selectedCount > 0) {
      setSelectedIds([]);
    } else if (state.screen === 'manager' && state.tab !== 'berkas') {
      // Tab Pengaturan/Transfer: kembali ke tab Berkas.
      setTab('berkas');
    } else if (state.screen === 'manager' && state.folderId) {
      // Di dalam folder: langsung ke beranda/root, bukan keluar app.
      setActiveFolder('all');
      setQuery('');
      setSelectedIds([]);
      setMenuId(null);
    } else if (state.screen === 'manager' && state.searching) {
      setQuery('');
    } else if (state.screen === 'manager' && state.category !== 'semua') {
      setCategory('semua');
    } else if (state.screen === 'passphrase' && state.resetOpen) {
      setResetOpen(false);
    } else if (state.pendingAdd && ['setup', 'phone', 'otp', 'twofa', 'passphrase'].includes(state.screen)) {
      // Tombol kembali HP saat tambah akun: batalkan penambahan.
      handleCancelAddAccount();
    } else if (state.screen === 'otp' || state.screen === 'twofa') {
      setError('');
      setScreen('phone');
    } else if (state.screen === 'phone') {
      setError('');
      setScreen('setup');
    }
  }

  // Pasang/lepas entri penjaga mengikuti state. Lapisan ditutup lewat
  // tombol UI: entri penjaga ditarik dengan history.back() yang
  // popstate-nya ditelan, supaya back berikutnya tidak terbuang.
  useEffect(() => {
    const backable = isBackable(backStateRef.current);
    if (backable && !historyGuardRef.current) {
      window.history.pushState({ privateBackGuard: true }, '');
      historyGuardRef.current = true;
    } else if (!backable && historyGuardRef.current) {
      historyGuardRef.current = false;
      if (window.history.state?.privateBackGuard) {
        suppressPopRef.current = true;
        window.history.back();
      }
    }
  });

  useEffect(() => {
    const onPopState = () => {
      if (suppressPopRef.current) {
        suppressPopRef.current = false;
        return;
      }
      if (!historyGuardRef.current) return; // bukan entri penjaga kita
      historyGuardRef.current = false;
      stepBack(backStateRef.current);
    };
    window.addEventListener('popstate', onPopState);
    return () => window.removeEventListener('popstate', onPopState);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  // Jembatan tombol kembali Android: TauriActivity mematikan
  // penanganan back bawaan Wry (handleBackNavigation=false), jadi
  // penjaga history saja tidak cukup di HP asli — back langsung
  // menutup aplikasi. MainActivity menangkap back secara native
  // lalu memanggil fungsi ini; true = sudah mundur selangkah di
  // dalam aplikasi, false = memang di beranda, boleh keluar.
  useEffect(() => {
    window.__privateHandleBack = () => {
      const state = backStateRef.current;
      if (!isBackable(state)) return false;
      stepBack(state);
      return true;
    };
    return () => { delete window.__privateHandleBack; };
  });

  // Tema yang benar-benar tampil (system sudah diterjemahkan), untuk
  // ikon matahari/bulan di header.
  const [resolvedTheme, setResolvedTheme] = useState(() =>
    document.documentElement.dataset.theme === 'dark' ? 'dark' : 'light',
  );
  // Cermin resolvedTheme untuk dibaca dari callback reveal yang
  // berjalan sesudah render berikutnya (ketuk cepat berurutan),
  // plus penanda reveal yang sedang berjalan dan ketukan antre.
  const resolvedThemeRef = useRef(resolvedTheme);
  const themeRevealRef = useRef(null);

  useEffect(() => {
    const media = window.matchMedia('(prefers-color-scheme: dark)');
    const apply = () => {
      const resolved = theme === 'system' ? (media.matches ? 'dark' : 'light') : theme;
      // Hanya sentuh DOM/state bila benar-benar berubah: sesudah
      // circular reveal, efek ini berjalan di tengah animasi dan
      // render ulang kedua di sana mencuri frame reveal-nya.
      if (document.documentElement.dataset.theme !== resolved) {
        document.documentElement.dataset.theme = resolved;
      }
      if (document.documentElement.style.colorScheme !== resolved) {
        document.documentElement.style.colorScheme = resolved;
      }
      resolvedThemeRef.current = resolved;
      setResolvedTheme((prev) => (prev === resolved ? prev : resolved));
    };
    apply();
    try {
      if (theme === 'system') window.localStorage.removeItem('private-theme');
      else window.localStorage.setItem('private-theme', theme);
    } catch {
      // Penyimpanan lokal tidak tersedia: tema tetap berlaku sesi ini.
    }
    media.addEventListener('change', apply);
    return () => media.removeEventListener('change', apply);
  }, [theme]);

  // Ganti tema dengan circular reveal: tema baru menyebar sebagai
  // lingkaran dari tengah tombol yang diketuk (toggle matahari/bulan
  // di header atau pilihan Sistem/Terang/Gelap di Pengaturan),
  // memakai View Transitions API. Tanpa dukungan API itu atau saat
  // reduced-motion, tema langsung berganti seperti biasa. Logika
  // tema/penyimpanan tidak berubah: efek di atas tetap yang
  // menerapkan dan menyimpan pilihan; di sini data-theme dipasang
  // sinkron di dalam transisi agar potret tema barunya benar.
  //
  // Dihaluskan untuk WebView Android (60fps): durasi 550ms dengan
  // ease-out halus yang tidak terlalu menumpuk di awal (easing lama
  // 300ms mencapai 76% radius dalam 75ms lalu membeku, terasa
  // patah), transisi warna semua elemen dibekukan selama reveal
  // lewat kelas theme-revealing agar potret tema baru langsung
  // berwarna final dan tidak ada repaint daftar berkas/ikon di
  // tengah animasi, pilihan + tema tampil dipasang dalam satu
  // commit sinkron (tidak ada render kedua dari efek), dan ketuk
  // cepat diantrekan sesudah reveal selesai, bukan memotongnya.
  function changeTheme(next, event) {
    const rect = event?.currentTarget?.getBoundingClientRect?.();
    const x = rect ? rect.left + rect.width / 2 : window.innerWidth / 2;
    const y = rect ? rect.top + rect.height / 2 : window.innerHeight / 2;
    startThemeReveal(next, x, y);
  }

  function startThemeReveal(next, x, y) {
    const media = window.matchMedia('(prefers-color-scheme: dark)');
    const nextResolved =
      next === 'system' ? (media.matches ? 'dark' : 'light') : next;
    const reduced = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    if (
      nextResolved === resolvedThemeRef.current ||
      reduced ||
      typeof document.startViewTransition !== 'function'
    ) {
      setTheme(next);
      return;
    }
    if (themeRevealRef.current) {
      // Reveal masih berjalan: simpan ketukan terakhir, jalankan
      // sesudah reveal ini selesai agar tidak ada lompatan potret.
      themeRevealRef.current.pending = { next, x, y };
      return;
    }
    const root = document.documentElement;
    const radius =
      Math.ceil(
        Math.hypot(
          Math.max(x, window.innerWidth - x),
          Math.max(y, window.innerHeight - y),
        ),
      ) + 2;
    const state = { pending: null };
    themeRevealRef.current = state;
    let transition;
    try {
      transition = document.startViewTransition(() => {
        root.classList.add('theme-revealing');
        root.dataset.theme = nextResolved;
        root.style.colorScheme = nextResolved;
        resolvedThemeRef.current = nextResolved;
        flushSync(() => {
          setTheme(next);
          setResolvedTheme(nextResolved);
        });
      });
    } catch {
      root.classList.remove('theme-revealing');
      themeRevealRef.current = null;
      setTheme(next);
      return;
    }
    transition.ready
      .then(() => {
        root.animate(
          {
            clipPath: [
              `circle(0px at ${x}px ${y}px)`,
              `circle(${radius}px at ${x}px ${y}px)`,
            ],
          },
          {
            duration: 550,
            easing: 'cubic-bezier(.35,.3,.3,1)',
            pseudoElement: '::view-transition-new(root)',
            fill: 'both',
          },
        );
      })
      .catch(() => {
        // Transisi dilewati: tema sudah terpasang di callback.
      });
    const done = () => {
      root.classList.remove('theme-revealing');
      if (themeRevealRef.current === state) themeRevealRef.current = null;
      const pending = state.pending;
      if (pending) startThemeReveal(pending.next, pending.x, pending.y);
    };
    transition.finished.then(done, done);
  }

  // Motion premium "elemen dari tombol": modal, menu titik tiga,
  // panel notifikasi, menu filter, aksi tombol +, dan bar pilihan
  // membesar dari tengah tombol yang memicunya, bukan dari tengah
  // layar. Titik pemicu dicatat saat pointer ditekan (atau Enter/
  // Spasi pada tombol fokus), lalu MutationObserver memasang
  // transform-origin relatif terhadap elemen yang baru muncul
  // sebelum paint pertama, jadi animasi CSS-nya mulai dari tombol
  // itu. Tanpa pemicu tercatat, origin fallback CSS yang berlaku.
  // Reduced-motion: tidak dipasang sama sekali (animasi juga mati
  // di CSS). Loading cincin tidak disentuh.
  useEffect(() => {
    let trigger = null;
    const record = (el) => {
      if (!el?.getBoundingClientRect) return;
      const rect = el.getBoundingClientRect();
      if (!rect.width) return;
      trigger = {
        x: rect.left + rect.width / 2,
        y: rect.top + rect.height / 2,
        at: Date.now(),
      };
    };
    const onPointerDown = (event) => {
      record(
        event.target.closest?.(
          'button, [role="button"], .entry-main, .entry-card-main, .home-folder',
        ),
      );
    };
    const onKeyDown = (event) => {
      if (event.key !== 'Enter' && event.key !== ' ') return;
      record(document.activeElement?.closest?.('button, [role="button"]'));
    };
    const selector =
      '.modal, .entry-menu, .format-menu, .notif-panel, .fab-actions button, .selection-bar';
    const observer = new MutationObserver((records) => {
      if (!trigger || Date.now() - trigger.at > 1500) return;
      if (window.matchMedia('(prefers-reduced-motion: reduce)').matches) return;
      for (const recordItem of records) {
        for (const node of recordItem.addedNodes) {
          if (node.nodeType !== 1) continue;
          const targets = [
            ...(node.matches?.(selector) ? [node] : []),
            ...node.querySelectorAll(selector),
          ];
          for (const target of targets) {
            const rect = target.getBoundingClientRect();
            if (!rect.width) continue;
            const clamp = (value, size) =>
              Math.min(size + 48, Math.max(-48, value));
            target.style.transformOrigin = `${clamp(trigger.x - rect.left, rect.width)}px ${clamp(trigger.y - rect.top, rect.height)}px`;
          }
        }
      }
    });
    document.addEventListener('pointerdown', onPointerDown, true);
    document.addEventListener('keydown', onKeyDown, true);
    observer.observe(document.body, { childList: true, subtree: true });
    return () => {
      document.removeEventListener('pointerdown', onPointerDown, true);
      document.removeEventListener('keydown', onKeyDown, true);
      observer.disconnect();
    };
  }, []);

  useEffect(() => {
    try {
      window.localStorage.setItem(
        'private-notifications',
        JSON.stringify(notifications.slice(0, 50)),
      );
    } catch {
      // Penyimpanan lokal tidak tersedia: riwayat sesi ini saja.
    }
  }, [notifications]);

  // Toast pemberitahuan tampil sekali lalu hilang sendiri; yang
  // permanen adalah entri di pusat notifikasi.
  useEffect(() => {
    if (!notice) return undefined;
    const timer = setTimeout(() => setNotice(''), 3500);
    return () => clearTimeout(timer);
  }, [notice]);

  useEffect(() => {
    if (screen !== 'otp' || resendIn <= 0) return undefined;
    const timer = setTimeout(() => setResendIn((value) => value - 1), 1000);
    return () => clearTimeout(timer);
  }, [screen, resendIn]);

  // Pindah layar/tab/folder selalu mulai dari atas, seperti aplikasi HP.
  useEffect(() => {
    window.scrollTo(0, 0);
  }, [screen, tab, activeFolder]);

  // Muat profil akun aktif sekali tiap masuk tab Pengaturan (atau
  // ganti akun). Ketikan pengguna tidak memicu muat ulang.
  useEffect(() => {
    if (screen !== 'manager' || tab !== 'pengaturan') {
      profileLoadedForRef.current = null;
      return;
    }
    const key = activeAccountId || 'tanpa-akun';
    if (profileLoadedForRef.current === key) return;
    profileLoadedForRef.current = key;
    loadProfile();
    refreshRememberStatus();
    loadShares();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [screen, tab, activeAccountId]);

  // Avatar beranda mengikuti foto akun Telegram: muat profil
  // sekali tiap masuk manajer per akun (bukan hanya di Pengaturan).
  useEffect(() => {
    if (screen !== 'manager') {
      avatarLoadedForRef.current = null;
      return;
    }
    const key = activeAccountId || 'tanpa-akun';
    if (avatarLoadedForRef.current === key) return;
    avatarLoadedForRef.current = key;
    loadProfile();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [screen, activeAccountId]);

  // Channel bagikan kedaluwarsa terhapus otomatis tanpa membuka
  // Pengaturan: list_shares di backend membersihkan yang
  // kedaluwarsa (cabut invite + hapus pesan + hapus channel).
  // Dijalankan saat masuk manajer, tiap menit selama aplikasi
  // terbuka, dan saat aplikasi kembali terlihat. Pesan berkasnya
  // sendiri juga terhapus otomatis oleh timer Telegram di
  // channel bagikan walau aplikasi tertutup; channel kosong
  // tepat waktu persis saat aplikasi tertutup butuh server.
  useEffect(() => {
    if (demo || screen !== 'manager') return undefined;
    let stopped = false;
    const cleanup = async () => {
      try {
        const list = await callBackend('list_shares');
        if (!stopped && Array.isArray(list)) setShares(list);
      } catch { /* offline: dicoba lagi menit berikutnya */ }
    };
    cleanup();
    const timer = window.setInterval(cleanup, 60000);
    const onVisible = () => { if (document.visibilityState === 'visible') cleanup(); };
    document.addEventListener('visibilitychange', onVisible);
    return () => {
      stopped = true;
      window.clearInterval(timer);
      document.removeEventListener('visibilitychange', onVisible);
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [screen, activeAccountId, demo]);

  // Tidak ada sidik jari yang ditunggu (layar setup/telepon, atau
  // brankas sudah terbuka): animasi splash boleh jalan sesudah
  // cek awal backend selesai.
  useEffect(() => {
    if (demoSidikPreview) {
      window.__privateFingerprintSuccess = () => startCurtain();
      return;
    }
    if (curtainPhase === 'hold' && !booting && screen !== 'passphrase') {
      startCurtain();
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [curtainPhase, booting, screen]);

  // Keyboard untuk preview layar penuh (desktop/demo): Esc tutup,
  // panah geser gambar. Zoom hanya lewat cubit (pinch).
  useEffect(() => {
    if (!preview) return undefined;
    const onKey = (event) => {
      if (event.key === 'Escape') closePreview();
      else if (event.key === 'ArrowRight') previewSibling(1);
      else if (event.key === 'ArrowLeft') previewSibling(-1);
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [preview]);

  // Saat aplikasi dibuka lagi: lompat ke layar yang benar berdasarkan
  // state backend (kredensial/sesi/vault), tanpa ketik ulang api_hash.
  useEffect(() => {
    if (demo) return undefined;
    let cancelled = false;
    (async () => {
      try {
        const state = await callBackend('list_accounts');
        if (!cancelled && state) applyAccountsState(state);
        const status = await callBackend('app_status');
        if (cancelled || !status) return;
        if (status.vaultOpen) {
          await loadLibrary();
          if (!cancelled) goTo('manager');
        } else if (status.authorized) {
          setPassphraseMode(status.vaultExists ? 'unlock' : 'set');
          goTo('passphrase');
        } else if (status.hasCredentials) {
          goTo('phone');
        }
      } catch {
        // Backend belum siap/offline: tetap di layar setup, alur manual
        // akan menampilkan error aslinya.
      } finally {
        if (!cancelled) setBooting(false);
      }
    })();
    return () => {
      cancelled = true;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  function fail(message) {
    setError(message);
    setBusy(false);
  }

  // Pemberitahuan: toast sebentar + entri riwayat belum dibaca di
  // pusat notifikasi. Semua setNotice pemberitahuan lewat sini.
  function showNotice(message) {
    setNotice(message);
    setNotifications((current) =>
      [
        {
          id: `notif-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`,
          text: message,
          at: Date.now(),
          read: false,
        },
        ...current,
      ].slice(0, 50),
    );
  }

  const unreadCount = notifications.filter((item) => !item.read).length;

  function markNotificationRead(id) {
    setNotifications((current) =>
      current.map((item) => (item.id === id ? { ...item, read: true } : item)),
    );
  }

  function markAllNotificationsRead() {
    setNotifications((current) => current.map((item) => ({ ...item, read: true })));
  }

  function goTo(next) {
    setError('');
    if (next === 'manager') setPendingAdd(null);
    setScreen(next);
  }

  // Splash shared element: putih polos di atas layar berikutnya.
  // Fase shared: latar putih memudar, logo + nama terbang ke brand
  // header (klon terukur di bawah), layar pertama memudar masuk.
  function curtain() {
    if (curtainPhase === 'done') return null;
    const shared = curtainPhase === 'shared';
    return (
      <div
        className={`curtain${shared ? ' curtain-shared' : ''}${curtainPhase === 'hold' ? ' curtain-hold' : ''}`}
        aria-hidden="true"
      >
        <div className="curtain-center">
          <span className="curtain-tile" ref={curtainTileRef}>
            {booting && curtainMinDone ? (
              <span className="curtain-ring" />
            ) : null}
            <img src={incognitoIcon} alt="" width={46} height={46} />
          </span>
          <div className="curtain-name" ref={curtainNameRef}>
            {'Private'.split('').map((letter, index) => (
              <span
                key={index}
                style={{ animationDelay: `${650 + index * 85}ms` }}
              >
                {letter}
              </span>
            ))}
          </div>
          <div className="curtain-tag">BRANKAS BERKAS TERENKRIPSI</div>
        </div>
        {shared && sharedFlight ? (
          <>
            <span
              className="shared-logo"
              ref={sharedLogoRef}
              style={{
                left: sharedFlight.logoFrom.x,
                top: sharedFlight.logoFrom.y,
                width: sharedFlight.logoFrom.width,
                height: sharedFlight.logoFrom.height,
              }}
            >
              <img src={incognitoIcon} alt="" width={46} height={46} />
            </span>
            {sharedFlight.nameFrom && sharedFlight.nameTo ? (
              <span
                className="shared-name"
                ref={sharedNameRef}
                style={{
                  left: sharedFlight.nameFrom.x,
                  top: sharedFlight.nameFrom.y,
                }}
              >
                Private
              </span>
            ) : null}
          </>
        ) : null}
      </div>
    );
  }

  function curtainContentClass(base) {
    if (curtainPhase === 'splash' || curtainPhase === 'hold') return `${base} curtain-content curtain-wait`;
    if (curtainPhase === 'shared')
      return `${base} curtain-content curtain-shared-content`;
    return base;
  }

  async function goToPassphrase() {
    if (!demo) {
      try {
        const status = await callBackend('app_status');
        setPassphraseMode(status?.vaultExists ? 'unlock' : 'set');
      } catch {
        setPassphraseMode('set');
      }
    }
    goTo('passphrase');
  }

  async function handleSetup(event) {
    event.preventDefault();
    if (!/^\d+$/.test(apiId.trim())) {
      setError('api_id harus berupa angka. Salin dari halaman API development tools Telegram.');
      return;
    }
    if (apiHash.trim().length < 16) {
      setError('api_hash terlihat terlalu pendek. Periksa lagi salinannya.');
      return;
    }
    setBusy(true);
    setError('');
    try {
      if (!demo) {
        await callBackend('setup_credentials', {
          apiId: Number(apiId.trim()),
          apiHash: apiHash.trim(),
        });
      }
      setApiHash('');
      setBusy(false);
      goTo('phone');
    } catch (err) {
      fail(`Gagal menyimpan kredensial API: ${err?.message || err}`);
    }
  }

  // Mengembalikan LoginStep dari backend ('done' bila sesi lama sah).
  async function requestCode() {
    let step = { step: 'code_required' };
    if (!demo) {
      step = await callBackend('login_start', { phone: phone.trim() });
    }
    setResendIn(30);
    return step;
  }

  async function handlePhone(event) {
    event.preventDefault();
    const cleaned = phone.replace(/[\s-]/g, '');
    if (!/^\+?\d{9,16}$/.test(cleaned)) {
      setError('Masukkan nomor telepon yang valid beserta kode negara, contoh +6281234567890.');
      return;
    }
    setBusy(true);
    setError('');
    try {
      const step = await requestCode();
      setCode('');
      setBusy(false);
      if (step?.step === 'done') {
        await goToPassphrase();
      } else if (step?.step === 'password_required') {
        goTo('twofa');
      } else {
        goTo('otp');
      }
    } catch (err) {
      fail(`${err?.message || err}`);
    }
  }

  async function handleResend() {
    if (resendIn > 0 || busy) return;
    setBusy(true);
    setError('');
    try {
      await requestCode();
      showNotice('Kode baru sudah diminta. Cek aplikasi Telegram.');
    } catch (err) {
      setError(`${err?.message || err}`);
    } finally {
      setBusy(false);
    }
  }

  async function handleOtp(event) {
    event.preventDefault();
    if (!/^\d{5,6}$/.test(code.trim())) {
      setError('Kode masuk terdiri dari 5 atau 6 angka.');
      return;
    }
    setBusy(true);
    setError('');
    try {
      // Demo selalu menampilkan layar 2FA agar alurnya terlihat.
      let step = { step: 'password_required' };
      if (!demo) {
        step = await callBackend('login_code', { code: code.trim() });
      }
      setCode('');
      setBusy(false);
      if (step?.step === 'password_required') {
        if (step.hint) setNotice(`Petunjuk kata sandi 2FA: ${step.hint}`);
        goTo('twofa');
      } else {
        await goToPassphrase();
      }
    } catch (err) {
      fail(`${err?.message || err}`);
    }
  }

  async function handleTwoFactor(event) {
    event.preventDefault();
    if (!twoFactor) {
      setError('Isi kata sandi verifikasi dua langkah dulu.');
      return;
    }
    setBusy(true);
    setError('');
    try {
      if (!demo) {
        await callBackend('login_2fa', { password: twoFactor });
      }
      setTwoFactor('');
      setBusy(false);
      await goToPassphrase();
    } catch (err) {
      fail(`${err?.message || err}`);
    }
  }

  // list_files hanya mengembalikan isi satu folder; telusuri pohon
  // folder dari root agar sidebar + filter folder tetap bekerja.
  async function loadLibrary() {
    if (demo) return;
    const foundFolders = [];
    const foundFiles = [];
    const queue = [null];
    const seen = new Set();
    while (queue.length > 0 && seen.size < 1000) {
      const folderId = queue.shift();
      const key = folderId ?? '__root__';
      if (seen.has(key)) continue;
      seen.add(key);
      // eslint-disable-next-line no-await-in-loop
      const entries = await callBackend('list_files', { folderId });
      for (const entry of entries || []) {
        if (entry.isFolder || entry.kind === 'folder') {
          foundFolders.push(normalizeFolder(entry));
          queue.push(entry.id);
        } else {
          foundFiles.push(normalizeFile(entry));
        }
      }
    }
    setFolders(foundFolders);
    setFiles(foundFiles);
  }

  async function refreshRememberStatus() {
    if (demo) {
      setRememberStatus({
        available: true,
        stored: Boolean(activeAccountId && demoRememberRef.current[activeAccountId]),
      });
      return;
    }
    if (!activeAccountId) return;
    try {
      const status = await callBackend('passphrase_remember_status', {
        accountId: activeAccountId,
      });
      if (status) setRememberStatus(status);
    } catch {
      setRememberStatus({ available: false, stored: false });
    }
  }

  // Masuk layar passphrase: muat status ingat passphrase; bila sudah
  // tersimpan, tawarkan sidik jari/PIN sekali otomatis agar tidak
  // capek mengetik. Batal/gagal tetap bisa ketik seperti biasa.
  useEffect(() => {
    if (screen !== 'passphrase') {
      rememberAutoTriedRef.current = false;
      return undefined;
    }
    let cancelled = false;
    (async () => {
      if (demo) {
        if (!cancelled) {
          setRememberStatus({
            available: true,
            stored: Boolean(
              activeAccountId && demoRememberRef.current[activeAccountId],
            ),
          });
          if (demoSidikPreview) {
            // Pratinjau: animasi menunggu sidik jari berhasil.
            window.__privateFingerprintSuccess = () => startCurtain();
          }
        }
        return;
      }
      if (!activeAccountId) return;
      try {
        const status = await callBackend('passphrase_remember_status', {
          accountId: activeAccountId,
        });
        if (cancelled || !status) return;
        setRememberStatus(status);
        if (!status.stored || passphraseMode !== 'unlock') {
          startCurtain();
        }
        if (
          status.stored &&
          passphraseMode === 'unlock' &&
          !rememberAutoTriedRef.current
        ) {
          rememberAutoTriedRef.current = true;
          await handleRememberUnlock();
        }
      } catch {
        if (!cancelled) setRememberStatus({ available: false, stored: false });
      }
    })();
    return () => {
      cancelled = true;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [screen, activeAccountId, passphraseMode]);

  async function handleRememberUnlock() {
    if (busy) return;
    setBusy(true);
    setError('');
    try {
      let saved;
      if (demo) {
        saved = demoRememberRef.current[activeAccountId];
        if (!saved) throw new Error('Passphrase belum disimpan di HP ini.');
      } else {
        saved = await callBackend('passphrase_remember_unlock', {
          accountId: activeAccountId,
        });
        await callBackend('set_passphrase', { passphrase: saved });
        await loadLibrary();
      }
      setPassphrase('');
      setPassphraseConfirm('');
      setBusy(false);
      goTo('manager');
      setNotice('');
      // Sidik jari/PIN berhasil terbaca: animasi baru jalan
      // sekarang, logo + nama terbang ke header beranda.
      startCurtain();
    } catch (err) {
      fail(`${err?.message || err}`);
      refreshRememberStatus();
      // Sidik jari batal/gagal: jangan tahan layar statis,
      // animasi jalan menuju layar passphrase untuk mengetik.
      startCurtain();
    }
  }

  async function storeRememberedPassphrase(value) {
    if (demo) {
      demoRememberRef.current[activeAccountId] = value;
      setRememberStatus({ available: true, stored: true });
      return;
    }
    await callBackend('passphrase_remember_store', {
      accountId: activeAccountId,
      passphrase: value,
    });
    setRememberStatus({ available: true, stored: true });
  }

  async function handleRememberToggle() {
    if (rememberStatus.stored) {
      setBusy(true);
      try {
        if (demo) {
          delete demoRememberRef.current[activeAccountId];
        } else {
          await callBackend('passphrase_remember_clear', {
            accountId: activeAccountId,
          });
        }
        setRememberStatus((current) => ({ ...current, stored: false }));
        setRememberChecked(false);
        showNotice('Ingat passphrase dimatikan. Passphrase tersimpan dihapus dari HP ini.');
      } catch (err) {
        setError(`Gagal mematikan ingat passphrase: ${err?.message || err}`);
      } finally {
        setBusy(false);
      }
      return;
    }
    setRememberInput('');
    setModal('remember-passphrase');
  }

  async function handleRememberEnable(event) {
    event.preventDefault();
    if (rememberInput.length < 8) {
      setError('Passphrase minimal 8 karakter.');
      return;
    }
    setBusy(true);
    setError('');
    try {
      if (!demo) {
        // Verifikasi dulu passphrase ini memang yang membuka
        // brankas yang sedang terbuka, baru simpan terenkripsi.
        await callBackend('set_passphrase', { passphrase: rememberInput });
      }
      await storeRememberedPassphrase(rememberInput);
      setRememberInput('');
      setModal(null);
      showNotice('Passphrase tersimpan terenkripsi di HP ini. Buka berikutnya cukup sidik jari/PIN.');
    } catch (err) {
      setError(`Gagal mengaktifkan ingat passphrase: ${err?.message || err}`);
    } finally {
      setBusy(false);
    }
  }


  async function handleBackupDownload(event) {
    event.preventDefault();
    if (backupPassword.length < 8) { setError('Kata sandi cadangan minimal 8 karakter.'); return; }
    if (backupPassword !== backupPasswordConfirm) { setError('Konfirmasi kata sandi cadangan tidak sama.'); return; }
    setBusy(true); setError('');
    try {
      // Verifikasi pemilik HP dulu: passphrase hanya dibuka sidik jari/PIN.
      const saved = demo
        ? demoRememberRef.current[activeAccountId]
        : await callBackend('passphrase_remember_unlock', { accountId: activeAccountId });
      if (!saved) throw new Error('Aktifkan Ingat passphrase dulu, lalu coba lagi.');
      const label = accounts.find((account) => account.id === activeAccountId)?.label;
      const contents = await encryptPassphraseBackup(saved, backupPassword, label);
      if (demo) {
        const url = URL.createObjectURL(new Blob([contents], { type: 'application/json' }));
        const link = document.createElement('a');
        link.href = url; link.download = 'private-cadangan-passphrase.json'; link.click();
        window.setTimeout(() => URL.revokeObjectURL(url), 1000);
      } else {
        const destPath = await saveDialog({
          defaultPath: 'private-cadangan-passphrase.json',
          title: 'Simpan cadangan passphrase terenkripsi',
        });
        if (!destPath) return;
        await callBackend('write_passphrase_backup', { destPath, contents });
      }
      setBackupPassword(''); setBackupPasswordConfirm(''); setModal(null);
      showNotice('Cadangan terenkripsi tersimpan. Simpan berkas dan kata sandi cadangannya terpisah.');
    } catch (err) {
      setError(`Gagal membuat cadangan: ${err?.message || err}`);
    } finally { setBusy(false); }
  }

  async function handleChangePassphrase(event) {
    event.preventDefault();
    if (changeNew.trim().length < 8) { setError('Passphrase baru minimal 8 karakter.'); return; }
    if (changeNew !== changeConfirm) { setError('Konfirmasi passphrase baru tidak sama.'); return; }
    if (changeNew.trim() === changeCurrent.trim()) { setError('Passphrase baru sama dengan passphrase sekarang.'); return; }
    setBusy(true); setError('');
    try {
      let warning = null;
      if (!demo) {
        warning = await callBackend('change_passphrase', {
          currentPassphrase: changeCurrent,
          newPassphrase: changeNew,
        });
      } else if (demoRememberRef.current[activeAccountId]) {
        demoRememberRef.current[activeAccountId] = changeNew.trim();
      }
      // Passphrase tersimpan sidik jari/PIN masih yang lama: perbarui
      // sekarang (sidik jari/PIN sekali), atau matikan bila gagal agar
      // tidak membuka dengan passphrase lama yang sudah tidak berlaku.
      let rememberNote = '';
      if (!demo && rememberStatus.stored) {
        try {
          await storeRememberedPassphrase(changeNew.trim());
          rememberNote = ' Ingat passphrase diperbarui.';
        } catch {
          try {
            await callBackend('passphrase_remember_clear', { accountId: activeAccountId });
          } catch { /* tetap laporkan di bawah */ }
          setRememberStatus((current) => ({ ...current, stored: false }));
          setRememberChecked(false);
          rememberNote = ' Ingat passphrase dimatikan karena gagal diperbarui; aktifkan lagi di Pengaturan.';
        }
      }
      setChangeCurrent(''); setChangeNew(''); setChangeConfirm('');
      setModal(null);
      showNotice(
        warning
          ? `Passphrase diganti, tapi: ${warning}`
          : `Passphrase diganti. Isi berkas tetap sama; cadangan passphrase lama tidak berlaku lagi, buat cadangan baru.${rememberNote}`,
      );
    } catch (err) {
      setError(`Gagal mengganti passphrase: ${err?.message || err}`);
    } finally { setBusy(false); }
  }

  async function handleRecoveryFile(event) {
    const file = event.target.files?.[0];
    if (!file) return;
    recoveryContentsRef.current = await file.text();
    setRecoveryFileName(file.name);
  }

  async function handleRecovery(event) {
    event.preventDefault();
    if (!recoveryContentsRef.current) { setError('Pilih berkas cadangan dulu.'); return; }
    if (!recoveryPassword) { setError('Isi kata sandi cadangan.'); return; }
    setBusy(true); setError('');
    try {
      const recovered = await decryptPassphraseBackup(recoveryContentsRef.current, recoveryPassword);
      if (!demo) { await callBackend('set_passphrase', { passphrase: recovered }); await loadLibrary(); }
      recoveryContentsRef.current = ''; setRecoveryPassword(''); setRecoveryFileName(''); setRecoveryOpen(false);
      setBusy(false); goTo('manager');
      showNotice('Brankas terbuka dari cadangan passphrase.');
    } catch (err) { fail(`Gagal memulihkan: ${err?.message || err}`); }
  }

  async function handlePassphrase(event) {
    event.preventDefault();
    if (passphrase.length < 8) {
      setError('Passphrase minimal 8 karakter.');
      return;
    }
    if (passphraseMode === 'set' && passphrase !== passphraseConfirm) {
      setError('Konfirmasi passphrase tidak sama. Ketik ulang keduanya.');
      return;
    }
    setBusy(true);
    setError('');
    try {
      if (!demo) {
        await callBackend('set_passphrase', { passphrase });
        await loadLibrary();
      }
      if (rememberChecked && rememberStatus.available && !rememberStatus.stored) {
        try {
          await storeRememberedPassphrase(passphrase);
        } catch (err) {
          showNotice(
            `Brankas terbuka, tapi ingat passphrase gagal diaktifkan: ${err?.message || err}`,
          );
        }
      }
      setPassphrase('');
      setPassphraseConfirm('');
      setBusy(false);
      goTo('manager');
      setNotice('');
    } catch (err) {
      fail(`Gagal membuka brankas: ${err?.message || err}`);
    }
  }

  async function handleResetVault(event) {
    event.preventDefault();
    if (resetConfirmation.trim() !== 'RESET') {
      setError('Reset dibatalkan: ketik RESET persis untuk mengonfirmasi.');
      return;
    }
    if (resetPassphrase.trim().length < 8) {
      setError('Passphrase baru minimal 8 karakter.');
      return;
    }
    if (resetPassphrase !== resetPassphraseConfirm) {
      setError('Konfirmasi passphrase baru tidak sama. Ketik ulang keduanya.');
      return;
    }
    setBusy(true);
    setError('');
    try {
      if (!demo) {
        await callBackend('reset_vault', {
          confirmation: resetConfirmation.trim(),
          newPassphrase: resetPassphrase,
        });
        await loadLibrary();
      } else {
        setFolders([]);
        setFiles([]);
      }
      setPassphrase('');
      setPassphraseConfirm('');
      setResetPassphrase('');
      setResetPassphraseConfirm('');
      setResetConfirmation('');
      setResetOpen(false);
      setBusy(false);
      goTo('manager');
      showNotice('Brankas baru dibuat. Berkas lama tidak bisa dibuka lagi.');
    } catch (err) {
      fail(`Gagal reset brankas: ${err?.message || err}`);
    }
  }

  async function handleLock() {
    clearMediaCaches();
    setPreview(null);
    setNotifOpen(false);
    setError('');
    setNotice('');
    try {
      if (!demo) await callBackend('lock_vault');
    } catch (err) {
      showNotice(`Backend belum mengunci brankas: ${err?.message || err}`);
    }
    setPassphraseMode('unlock');
    rememberAutoTriedRef.current = false;
    setTab('berkas');
    setSelectedIds([]);
    setMenuId(null);
    setPassphrase('');
    setPassphraseConfirm('');
    if (!demo) {
      setFolders([]);
      setFiles([]);
      setActiveFolder('all');
    }
    goTo('passphrase');
  }

  function applyAccountsState(state) {
    if (!state) return;
    setAccounts(state.accounts || []);
    setActiveAccountId(state.activeId || null);
  }

  // Buang tampilan profil akun sebelumnya (nama/foto/form/refs)
  // agar sesudah hapus/ganti akun profil lama tidak terlihat
  // masih ada. Profil akun aktif baru dimuat ulang oleh effect.
  function clearProfileState() {
    setProfile(null);
    setProfileForm({ label: '', firstName: '', lastName: '', bio: '' });
    setProfilePhotoUrl(null);
    setProfileEditing(false);
    setProfileError('');
    setProfileLoading(false);
    profileLoadedForRef.current = null;
    avatarLoadedForRef.current = null;
  }

  const activeAccount =
    accounts.find((account) => account.id === activeAccountId) || accounts[0] || null;

  function saveDemoSnapshot() {
    if (demo && activeAccountId) {
      demoDataRef.current[activeAccountId] = { folders, files };
    }
  }

  function loadDemoAccount(accountId) {
    const data = demoDataRef.current[accountId] || { folders: [], files: [] };
    setFolders(data.folders);
    setFiles(data.files);
    setActiveFolder('all');
    setQuery('');
    setSelectedIds([]);
    setMenuId(null);
    setTab('berkas');
  }

  // Sesudah tambah/ganti/hapus akun (mode asli): lompat ke layar yang
  // benar untuk akun aktif baru.
  async function routeForActiveAccount() {
    const status = await callBackend('app_status');
    setFolders([]);
    setFiles([]);
    setActiveFolder('all');
    setQuery('');
    setSelectedIds([]);
    setTab('berkas');
    if (status?.vaultOpen) {
      await loadLibrary();
      goTo('manager');
    } else if (status?.authorized) {
      setPassphraseMode(status.vaultExists ? 'unlock' : 'set');
      goTo('passphrase');
    } else if (status?.hasCredentials) {
      goTo('phone');
    } else {
      goTo('setup');
    }
  }

  async function handleAddAccount() {
    const previousId = activeAccountId;
    setError('');
    setBusy(true);
    try {
      if (demo) {
        saveDemoSnapshot();
        const n = accounts.length + 1;
        const id = `demo-akun-${Date.now()}`;
        demoDataRef.current[id] = { folders: [], files: [] };
        demoProfilesRef.current[id] = {
          firstName: '', lastName: '', username: null, bio: null, phone: null, photoUrl: null,
        };
        setAccounts((current) => [
          ...current.map((a) => ({ ...a, active: false })),
          { id, label: `Akun contoh ${n}`, phone: null, active: true, hasCredentials: false },
        ]);
        setActiveAccountId(id);
        setPendingAdd({ newId: id, previousId });
        loadDemoAccount(id);
        showNotice('Akun contoh baru dibuat. Isi formulir apa saja yang valid untuk melihat alur login-nya.');
        goTo('setup');
      } else {
        const state = await callBackend('add_account', { label: null });
        applyAccountsState(state);
        setPendingAdd({ newId: state?.activeId || null, previousId });
        showNotice('Akun baru dibuat. Masukkan kredensial API dan login untuk akun ini.');
        await routeForActiveAccount();
      }
    } catch (err) {
      setError(`Gagal menambah akun: ${err?.message || err}`);
    } finally {
      setBusy(false);
    }
  }

  // Batal tambah akun: akun baru yang belum selesai dibuang dan
  // kembali ke akun sebelumnya, tidak stuck di layar API/login.
  async function handleCancelAddAccount() {
    if (!pendingAdd || busy) return;
    const { newId, previousId } = pendingAdd;
    setPendingAdd(null);
    setError('');
    setBusy(true);
    try {
      clearMediaCaches();
      if (demo) {
        if (newId) delete demoDataRef.current[newId];
        const remaining = accounts.filter((a) => a.id !== newId);
        const back =
          remaining.find((a) => a.id === previousId) || remaining[0];
        if (back) {
          setAccounts(
            remaining.map((a) => ({ ...a, active: a.id === back.id })),
          );
          setActiveAccountId(back.id);
          loadDemoAccount(back.id);
        }
        goTo('manager');
        setTab('pengaturan');
      } else {
        if (newId) {
          const state = await callBackend('remove_account', {
            accountId: newId,
          });
          applyAccountsState(state);
          if (previousId && state?.activeId !== previousId) {
            const switched = await callBackend('switch_account', {
              accountId: previousId,
            });
            applyAccountsState(switched);
          }
        }
        await routeForActiveAccount();
        setTab('pengaturan');
      }
      showNotice('Penambahan akun dibatalkan.');
    } catch (err) {
      setError(`Gagal membatalkan penambahan akun: ${err?.message || err}`);
    } finally {
      setBusy(false);
    }
  }

  const cancelAddButton = pendingAdd ? (
    <button
      type="button"
      className="button button-ghost button-block"
      onClick={handleCancelAddAccount}
      disabled={busy}
    >
      Batal tambah akun
    </button>
  ) : null;

  async function handleSwitchAccount(account) {
    if (!account || account.id === activeAccountId || busy) return;
    setError('');
    clearProfileState();
    clearMediaCaches();
    setPreview(null);
    setBusy(true);
    try {
      if (demo) {
        saveDemoSnapshot();
        setAccounts((current) =>
          current.map((a) => ({ ...a, active: a.id === account.id })),
        );
        setActiveAccountId(account.id);
        loadDemoAccount(account.id);
        showNotice(`Sekarang memakai ${account.label} (contoh).`);
        goTo('manager');
      } else {
        const state = await callBackend('switch_account', { accountId: account.id });
        applyAccountsState(state);
        showNotice(`Sekarang memakai ${account.label}. Isi passphrase akun ini.`);
        await routeForActiveAccount();
      }
    } catch (err) {
      setError(`Gagal mengganti akun: ${err?.message || err}`);
    } finally {
      setBusy(false);
    }
  }

  async function handleRemoveAccount() {
    if (!accountToRemove || busy) return;
    const target = accountToRemove;
    const wasActive = target.id === activeAccountId;
    setBusy(true);
    setError('');
    try {
      if (demo) {
        saveDemoSnapshot();
        delete demoDataRef.current[target.id];
        delete demoProfilesRef.current[target.id];
        let remaining = accounts.filter((a) => a.id !== target.id);
        if (remaining.length === 0) {
          const id = `demo-akun-${Date.now()}`;
          demoDataRef.current[id] = { folders: [], files: [] };
          demoProfilesRef.current[id] = {
            firstName: '', lastName: '', username: null, bio: null, phone: null, photoUrl: null,
          };
        demoProfilesRef.current[id] = {
          firstName: '', lastName: '', username: null, bio: null, phone: null, photoUrl: null,
        };
          remaining = [{ id, label: 'Akun contoh baru', phone: null, active: true, hasCredentials: false }];
        }
        const nextActive =
          wasActive ? remaining[0] : remaining.find((a) => a.active) || remaining[0];
        remaining = remaining.map((a) => ({ ...a, active: a.id === nextActive.id }));
        // Akun langsung hilang dari daftar + profilnya dibersihkan.
        setAccounts(remaining);
        setActiveAccountId(nextActive.id);
        clearProfileState();
        clearMediaCaches();
        setPreview(null);
        if (wasActive) loadDemoAccount(nextActive.id);
        setAccountToRemove(null);
        setModal(null);
        showNotice(`"${target.label}" dihapus dari perangkat ini (contoh).`);
        goTo('manager');
        setTab('pengaturan');
      } else {
        const state = await callBackend('remove_account', { accountId: target.id });
        // Terapkan daftar baru dan tutup modal DULU: akun terhapus
        // langsung hilang dari daftar beserta profilnya, walau
        // pengarahan layar sesudahnya gagal.
        applyAccountsState(state);
        clearProfileState();
        clearMediaCaches();
        setPreview(null);
        setAccountToRemove(null);
        setModal(null);
        showNotice(`"${target.label}" dihapus dari perangkat ini. Channel privatnya di Telegram tidak dihapus.`);
        if (wasActive) {
          // Akun aktif berganti: arahkan ke layar akun baru.
          await routeForActiveAccount();
        } else {
          // Akun aktif tidak berubah: tetap di Pengaturan agar
          // daftar tanpa akun terhapus langsung terlihat, dan
          // profil akun aktif dimuat ulang bersih.
          setTab('pengaturan');
          loadProfile();
        }
      }
    } catch (err) {
      setError(`Gagal menghapus akun: ${err?.message || err}`);
    } finally {
      setBusy(false);
    }
  }

  // ----- Kustomisasi akun (profil Telegram + label lokal) -----

  function demoProfileFor(accountId) {
    if (!demoProfilesRef.current[accountId]) {
      demoProfilesRef.current[accountId] = {
        firstName: 'Contoh',
        lastName: 'Pengguna',
        username: 'contoh_pengguna',
        bio: 'Bio contoh untuk mode demo.',
        phone: null,
        photoUrl: null,
      };
    }
    return demoProfilesRef.current[accountId];
  }

  async function loadProfile() {
    const account =
      accounts.find((item) => item.id === activeAccountId) || accounts[0] || null;
    setProfileError('');
    if (demo) {
      const contoh = demoProfileFor(activeAccountId);
      setProfile(contoh);
      setProfileForm({
        label: account?.label || '',
        firstName: contoh.firstName || '',
        lastName: contoh.lastName || '',
        bio: contoh.bio || '',
      });
      setProfilePhotoUrl(contoh.photoUrl || null);
      return;
    }
    setProfileLoading(true);
    setProfileForm((current) => ({ ...current, label: account?.label || '' }));
    try {
      const result = await callBackend('get_profile');
      setProfile(result || null);
      setProfilePhotoUrl(
        result?.photoPath ? `${convertFileSrc(result.photoPath)}?v=${Date.now()}` : null,
      );
      setProfileForm({
        label: account?.label || '',
        firstName: result?.firstName || '',
        lastName: result?.lastName || '',
        bio: result?.bio || '',
      });
    } catch (err) {
      setProfile(null);
      setProfileError(`Gagal memuat profil akun: ${err?.message || err}`);
    } finally {
      setProfileLoading(false);
    }
  }

  function startProfileEdit() {
    setProfileError('');
    setProfileEditing(true);
  }

  function cancelProfileEdit() {
    // Kembalikan isian ke profil tersimpan, field disembunyikan lagi.
    setProfileForm({
      label: activeAccount?.label || '',
      firstName: profile?.firstName || '',
      lastName: profile?.lastName || '',
      bio: profile?.bio || '',
    });
    setProfileError('');
    setProfileEditing(false);
  }

  async function handleSaveProfile(event) {
    event.preventDefault();
    const label = profileForm.label.trim();
    const firstName = profileForm.firstName.trim();
    const lastName = profileForm.lastName.trim();
    const bio = profileForm.bio.trim();
    if (!label) {
      setProfileError('Label akun tidak boleh kosong.');
      return;
    }
    if (!firstName) {
      setProfileError('Nama depan tidak boleh kosong.');
      return;
    }
    if (bio.length > 70) {
      setProfileError('Bio maksimal 70 karakter.');
      return;
    }
    setProfileBusy(true);
    setProfileError('');
    try {
      if (demo) {
        const contoh = demoProfileFor(activeAccountId);
        Object.assign(contoh, { firstName, lastName, bio, localOverride: true });
        setProfile({ ...contoh });
        setAccounts((current) =>
          current.map((item) =>
            item.id === activeAccountId ? { ...item, label } : item,
          ),
        );
        setProfileEditing(false);
        showNotice('Profil contoh disimpan di demo ini saja.');
        return;
      }
      const updated = await callBackend('update_profile', {
        firstName,
        lastName,
        bio,
      });
      if (updated) {
        setProfile(updated);
        if (updated.photoPath) {
          setProfilePhotoUrl(`${convertFileSrc(updated.photoPath)}?v=${Date.now()}`);
        }
      }
      if (activeAccount && label !== activeAccount.label) {
        try {
          const state = await callBackend('rename_account', {
            accountId: activeAccount.id,
            label,
          });
          applyAccountsState(state);
        } catch (err) {
          setProfileError(
            `Profil Private tersimpan, tapi label akun gagal diganti: ${err?.message || err}`,
          );
          return;
        }
      }
      setProfileEditing(false);
      showNotice('Profil Private diperbarui. Akun Telegram tidak berubah.');
    } catch (err) {
      setProfileError(`Gagal menyimpan profil: ${err?.message || err}`);
    } finally {
      setProfileBusy(false);
    }
  }

  // Foto profil: demo memakai object URL pratinjau lokal; mode asli
  // memilih berkas lewat dialog lalu mengirim path-nya ke backend.
  function handleDemoProfilePhoto(event) {
    const file = event.target.files?.[0];
    event.target.value = '';
    if (!file) return;
    const url = URL.createObjectURL(file);
    const contoh = demoProfileFor(activeAccountId);
    if (contoh.photoUrl) URL.revokeObjectURL(contoh.photoUrl);
    contoh.photoUrl = url;
    contoh.localOverride = true;
    setProfilePhotoUrl(url);
    showNotice('Foto contoh tampil sebagai pratinjau demo.');
  }

  async function handleProfilePhotoClick() {
    if (demo) {
      profilePhotoInputRef.current?.click();
      return;
    }
    let selected;
    try {
      selected = await openDialog({
        multiple: false,
        directory: false,
        title: 'Pilih foto profil',
        filters: [{ name: 'Gambar', extensions: ['jpg', 'jpeg', 'png', 'webp'] }],
      });
    } catch (err) {
      setProfileError(`Gagal membuka pemilih foto: ${err?.message || err}`);
      return;
    }
    const path = Array.isArray(selected) ? selected[0] : selected;
    if (!path) return; // pengguna membatalkan
    setProfileBusy(true);
    setProfileError('');
    try {
      await callBackend('set_profile_photo', { path });
      // Muat ulang profil tampilan: foto lokal Private yang baru
      // menang, foto profil Telegram tidak berubah.
      await loadProfile();
      showNotice('Foto akun Private diperbarui. Foto Telegram tidak berubah.');
    } catch (err) {
      setProfileError(`Gagal mengganti foto profil: ${err?.message || err}`);
    } finally {
      setProfileBusy(false);
    }
  }

  // Kembalikan nama/bio/foto mengikuti Telegram lagi (hapus
  // kustomisasi lokal Private).
  async function handleClearLocalProfile() {
    if (demo) {
      const contoh = demoProfileFor(activeAccountId);
      Object.assign(contoh, {
        firstName: 'Contoh',
        lastName: 'Pengguna',
        bio: 'Bio contoh untuk mode demo.',
        photoUrl: null,
      });
      setProfile({ ...contoh });
      setProfilePhotoUrl(null);
      setProfileForm((current) => ({
        ...current,
        firstName: contoh.firstName,
        lastName: contoh.lastName,
        bio: contoh.bio,
      }));
      showNotice('Profil contoh kembali seperti awal demo.');
      return;
    }
    setProfileBusy(true);
    setProfileError('');
    try {
      const result = await callBackend('clear_local_profile');
      setProfile(result || null);
      setProfilePhotoUrl(
        result?.photoPath ? `${convertFileSrc(result.photoPath)}?v=${Date.now()}` : null,
      );
      setProfileForm((current) => ({
        ...current,
        firstName: result?.firstName || '',
        lastName: result?.lastName || '',
        bio: result?.bio || '',
      }));
      showNotice('Nama, bio, dan foto kembali mengikuti Telegram.');
    } catch (err) {
      setProfileError(`Gagal mengembalikan profil Telegram: ${err?.message || err}`);
    } finally {
      setProfileBusy(false);
    }
  }

  function updateTransfer(id, patch) {
    setTransfers((current) =>
      current.map((item) => (item.id === id ? { ...item, ...patch } : item)),
    );
  }

  // Simulasi progres khusus mode demo; di mode Tauri progres datang dari backend.
  function simulateTransfer(id, onDone) {
    let progress = 0;
    const timer = setInterval(() => {
      progress = Math.min(100, progress + 8 + Math.random() * 18);
      if (progress >= 100) {
        clearInterval(timer);
        setTransfers((current) =>
          current.map((item) =>
            item.id === id
              ? { ...item, progress: 100, doneBytes: item.size, status: 'selesai' }
              : item,
          ),
        );
        if (onDone) onDone();
      } else {
        setTransfers((current) =>
          current.map((item) =>
            item.id === id
              ? {
                  ...item,
                  progress: Math.round(progress),
                  doneBytes: Math.round((item.size * progress) / 100),
                  status: 'berjalan',
                }
              : item,
          ),
        );
      }
    }, 280);
    timersRef.current.push(timer);
  }

  function addTransfer(name, kind, size = 0) {
    const id = nextTransferId();
    setTransfers((current) => [
      {
        id,
        name,
        kind,
        size,
        doneBytes: 0,
        progress: demo ? 0 : null,
        status: 'berjalan',
      },
      ...current,
    ]);
    return id;
  }

  // Mode demo saja: berkas contoh dari input file, tidak ke mana-mana.
  function handleDemoUpload(event) {
    const selected = Array.from(event.target.files || []);
    event.target.value = '';
    const folderId = activeFolder === 'all' ? null : activeFolder;
    for (const file of selected) {
      const id = addTransfer(file.name, 'unggah', file.size);
      simulateTransfer(id, () => {
        setFiles((current) => [
          {
            id: `demo-${Date.now()}-${file.name}`,
            name: file.name,
            size: file.size,
            modifiedAt: new Date().toISOString(),
            folderId,
            kind: 'file',
            encrypted: true,
            // Demo saja: gambar pilihan pengguna bisa dipratinjau lokal.
            demoUrl: file.type.startsWith('image/')
              ? URL.createObjectURL(file)
              : undefined,
          },
          ...current,
        ]);
        showNotice(`"${file.name}" masuk daftar demo saja.`);
      });
    }
  }

  // Mode Tauri: pilih berkas lewat dialog sistem, kirim path-nya ke
  // backend (enkripsi + unggah terjadi di Rust, bukan byte array di JS).
  async function handleUploadClick() {
    if (demo) {
      fileInputRef.current?.click();
      return;
    }
    let selected;
    try {
      selected = await openDialog({
        multiple: true,
        directory: false,
        title: 'Pilih berkas untuk diunggah',
      });
    } catch (err) {
      setError(`Gagal membuka pemilih berkas: ${err?.message || err}`);
      return;
    }
    const paths = (Array.isArray(selected) ? selected : [selected]).filter(Boolean);
    const folderId = activeFolder === 'all' ? null : activeFolder;
    for (const localPath of paths) {
      const name = baseName(localPath);
      const id = addTransfer(name, 'unggah');
      try {
        // Progres nyata dari backend: persen + MB terunggah dari
        // total, tampil selama unggah berjalan di tab Transfer.
        const onProgress = new Channel();
        onProgress.onmessage = (event) => {
          updateTransfer(id, {
            progress: event.percent,
            doneBytes: event.doneBytes,
            size: event.totalBytes,
            status: 'berjalan',
          });
        };
        // eslint-disable-next-line no-await-in-loop
        const created = await callBackend('upload_file', {
          localPath,
          folderId,
          onProgress,
        });
        updateTransfer(id, {
          progress: 100,
          doneBytes: created?.size ?? 0,
          status: 'selesai',
          size: created?.size ?? 0,
        });
        // eslint-disable-next-line no-await-in-loop
        await loadLibrary();
      } catch (err) {
        updateTransfer(id, { status: 'gagal' });
        setError(`Gagal mengunggah "${name}": ${err?.message || err}`);
      }
    }
  }

  async function handleDownload(file) {
    if (demo) {
      const id = addTransfer(file.name, 'unduh', file.size);
      simulateTransfer(id, () => {
        showNotice(`Ini demo, jadi "${file.name}" tidak diunduh.`);
      });
      return;
    }

    let destPath;
    try {
      destPath = await saveDialog({
        defaultPath: file.name,
        title: 'Simpan berkas hasil unduhan',
      });
    } catch (err) {
      setError(`Gagal membuka dialog simpan: ${err?.message || err}`);
      return;
    }
    if (!destPath) return; // pengguna membatalkan

    const id = addTransfer(file.name, 'unduh', file.size);
    try {
      const savedPath = await callBackend('download_file', {
        fileId: file.id,
        destPath,
        destName: file.name,
      });
      updateTransfer(id, {
        progress: 100,
        doneBytes: file.size,
        status: 'selesai',
      });
      showNotice(`Berkas tersimpan di: ${savedPath || destPath}`);
    } catch (err) {
      updateTransfer(id, { status: 'gagal' });
      setError(`Gagal mengunduh "${file.name}": ${err?.message || err}`);
    }
  }

  // Preview layar penuh gambar/suara/video. Gambar bisa digeser ke
  // gambar lain di folder yang sama dan di-zoom hanya dengan cubit
  // (pinch), tanpa tombol zoom manual. Mode asli: backend mendekripsi ke salinan
  // sementara di folder privat aplikasi, frontend memutarnya lewat
  // asset protocol Tauri. Salinan dihapus saat preview ditutup /
  // brankas dikunci. Demo: gambar contoh SVG berlabel demo.
  async function openPreview(file, siblings = null) {
    const kind = previewKind(file);
    if (!kind) return;
    setMenuId(null);
    setPreviewZoom(1);
    setPreviewPan({ x: 0, y: 0 });
    setPreviewSwipeX(0);
    const sibs =
      siblings ||
      (kind === 'image'
        ? files
            .filter(
              (item) =>
                previewKind(item) === 'image' &&
                (item.folderId ?? null) === (file.folderId ?? null),
            )
            .sort((a, b) => a.name.localeCompare(b.name, 'id'))
        : [file]);
    const index = Math.max(0, sibs.findIndex((item) => item.id === file.id));
    if (demo) {
      setPreview({
        file,
        kind,
        url: kind === 'image' ? demoImageUrl(file) : null,
        loading: false,
        error: '',
        siblings: sibs,
        index,
      });
      return;
    }
    const cachedPreview = previewCache.get(file.id);
    if (cachedPreview?.url) {
      setPreview({ file, kind: cachedPreview.kind || kind, url: cachedPreview.url, loading: false, error: '', siblings: sibs, index });
      return;
    }
    setPreview({ file, kind, url: null, loading: true, error: '', siblings: sibs, index });
    try {
      const result = await callBackend('preview_file', { fileId: file.id });
      if (result?.path) {
        previewCache.set(file.id, {
          kind: result?.kind || kind,
          url: convertFileSrc(result.path),
        });
      }
      setPreview((current) =>
        current && current.file.id === file.id
          ? {
              file,
              kind: result?.kind || kind,
              url: result?.path ? convertFileSrc(result.path) : null,
              loading: false,
              error: result?.path ? '' : 'Pratinjau tidak tersedia untuk berkas ini.',
              siblings: sibs,
              index,
            }
          : current,
      );
    } catch (err) {
      const floodSecs = floodWaitSecondsOf(err);
      if (floodSecs) {
        // Thumbnail berikutnya juga berhenti selama cooldown.
        thumbnailCooldownUntil = Math.max(
          thumbnailCooldownUntil,
          Date.now() + floodSecs * 1000,
        );
      }
      setPreview((current) =>
        current && current.file.id === file.id
          ? {
              file,
              kind,
              url: null,
              loading: false,
              error: floodSecs
                ? 'Telegram membatasi permintaan pratinjau.'
                : `Gagal membuka pratinjau: ${err?.message || err}`,
              retryAt: floodSecs ? Date.now() + floodSecs * 1000 : null,
              siblings: sibs,
              index,
            }
          : current,
      );
    }
  }

  function previewSibling(delta) {
    if (!preview || preview.kind !== 'image' || !preview.siblings?.length) return;
    // Selama FLOOD_WAIT, geser gambar tidak mengirim request baru.
    if (preview.retryAt && preview.retryAt > Date.now()) return;
    const next = preview.index + delta;
    if (next < 0 || next >= preview.siblings.length) return;
    openPreview(preview.siblings[next], preview.siblings);
  }

  function zoomPreview(nextZoom) {
    const clamped = Math.min(4, Math.max(1, nextZoom));
    setPreviewZoom(clamped);
    if (clamped === 1) setPreviewPan({ x: 0, y: 0 });
  }

  // Gestur preview gambar: satu jari geser (swipe antar gambar saat
  // skala 1, pan saat zoom), dua jari cubit (pinch) untuk zoom.
  // Tidak ada zoom ketuk dua kali / tombol manual.
  const previewGestureRef = useRef({
    pointers: new Map(),
    startX: 0,
    startY: 0,
    lastX: 0,
    lastY: 0,
    pinchDistance: 0,
    pinchZoom: 1,
    moved: 0,
  });

  function previewPointerDown(event) {
    const gesture = previewGestureRef.current;
    try {
      event.currentTarget.setPointerCapture?.(event.pointerId);
    } catch {
      // Pointer sintetis/tidak aktif: gestur tetap dilacak manual.
    }
    gesture.pointers.set(event.pointerId, { x: event.clientX, y: event.clientY });
    if (gesture.pointers.size === 1) {
      gesture.startX = event.clientX;
      gesture.startY = event.clientY;
      gesture.lastX = event.clientX;
      gesture.lastY = event.clientY;
      gesture.moved = 0;
    } else if (gesture.pointers.size === 2) {
      const [a, b] = [...gesture.pointers.values()];
      gesture.pinchDistance = Math.hypot(a.x - b.x, a.y - b.y) || 1;
      gesture.pinchZoom = previewZoom;
      setPreviewSwipeX(0);
    }
  }

  function previewPointerMove(event) {
    const gesture = previewGestureRef.current;
    if (!gesture.pointers.has(event.pointerId)) return;
    gesture.pointers.set(event.pointerId, { x: event.clientX, y: event.clientY });
    if (gesture.pointers.size === 2) {
      const [a, b] = [...gesture.pointers.values()];
      const distance = Math.hypot(a.x - b.x, a.y - b.y);
      zoomPreview(gesture.pinchZoom * (distance / gesture.pinchDistance));
      return;
    }
    const dx = event.clientX - gesture.lastX;
    const dy = event.clientY - gesture.lastY;
    gesture.lastX = event.clientX;
    gesture.lastY = event.clientY;
    gesture.moved += Math.abs(dx) + Math.abs(dy);
    if (previewZoom > 1) {
      const maxX = (window.innerWidth / 2) * (previewZoom - 1) + 40;
      const maxY = (window.innerHeight / 2) * (previewZoom - 1) + 40;
      setPreviewPan((pan) => ({
        x: Math.min(maxX, Math.max(-maxX, pan.x + dx)),
        y: Math.min(maxY, Math.max(-maxY, pan.y + dy)),
      }));
    } else {
      setPreviewSwipeX(event.clientX - gesture.startX);
    }
  }

  function previewPointerUp(event) {
    const gesture = previewGestureRef.current;
    const wasSingle = gesture.pointers.size === 1;
    gesture.pointers.delete(event.pointerId);
    if (!wasSingle) return;
    const totalDx = event.clientX - gesture.startX;
    const totalDy = event.clientY - gesture.startY;
    setPreviewSwipeX(0);
    if (previewZoom === 1 && Math.abs(totalDx) > 56 && Math.abs(totalDx) > Math.abs(totalDy)) {
      previewSibling(totalDx < 0 ? 1 : -1);
    }
  }

  function closePreview() {
    setPreview(null);
    setPreviewZoom(1);
    setPreviewPan({ x: 0, y: 0 });
    setPreviewSwipeX(0);
    // Salinan pratinjau sengaja di-cache selama brankas terbuka
    // agar membuka lagi tidak mengunduh ulang (FLOOD_WAIT);
    // backend membuangnya saat brankas dikunci/ganti akun.
  }

  function openRename(entry) {
    setMenuId(null);
    setError('');
    setEntryAction(entry);
    // File: hanya nama dasar yang diedit, ekstensi terkunci.
    // Folder: nama utuh bebas diubah.
    setRenameInput(entry.kind === 'folder' ? entry.name : splitExtension(entry.name).base);
    setModal('rename');
  }

  function openInfo(entry) {
    setMenuId(null);
    setError('');
    setInfoEntry(entry);
    setModal('info');
  }

  // Bagikan B1: berkas asli di channel privat Telegram terpisah,
  // invite kedaluwarsa batas 1 orang. Peringatan plaintext wajib
  // tampil sebelum membuat tautan (lihat modal bagikan).
  function openShare(entry) {
    setMenuId(null);
    setError('');
    setShareEntry(entry);
    setShareResult(null);
    setShareDuration(86400);
    setModal('share');
  }

  async function loadShares() {
    if (demo) return;
    setSharesLoading(true);
    try {
      const list = await callBackend('list_shares');
      setShares(Array.isArray(list) ? list : []);
    } catch {
      // Daftar gagal dimuat tidak boleh menghalangi Pengaturan;
      // bagikan yang ada tetap bisa dicabut sesudah dimuat ulang.
    } finally {
      setSharesLoading(false);
    }
  }

  async function handleCreateShare(event) {
    event.preventDefault();
    if (!shareEntry) return;
    setBusy(true); setError('');
    try {
      let result;
      if (demo) {
        const now = Math.floor(Date.now() / 1000);
        result = {
          id: `demo-share-${now}`,
          fileId: shareEntry.id,
          fileName: shareEntry.name,
          size: shareEntry.size,
          inviteLink: 'https://t.me/+CONTOH-DEMO-BUKAN-TAUTAN-ASLI',
          createdAt: now,
          expiresAt: now + shareDuration,
          expired: false,
        };
        setShares((current) => [result, ...current]);
      } else {
        result = await callBackend('share_file', {
          fileId: shareEntry.id,
          durationSeconds: shareDuration,
        });
        setShares((current) => [result, ...current.filter((item) => item.id !== result.id)]);
      }
      setShareResult(result);
      showNotice(demo
        ? 'Demo lokal: tautan contoh dibuat, tidak ada channel Telegram asli.'
        : `Tautan bagikan "${shareEntry.name}" dibuat.`);
    } catch (err) {
      setError(`Gagal membuat tautan bagikan: ${err?.message || err}`);
    } finally { setBusy(false); }
  }

  async function copyShareLink(link) {
    try {
      await navigator.clipboard.writeText(link);
      showNotice('Tautan bagikan disalin.');
      return true;
    } catch {
      // WebView lama tanpa Clipboard API: salin lewat textarea.
      try {
        const area = document.createElement('textarea');
        area.value = link;
        area.style.position = 'fixed';
        area.style.opacity = '0';
        document.body.appendChild(area);
        area.select();
        document.execCommand('copy');
        area.remove();
        showNotice('Tautan bagikan disalin.');
        return true;
      } catch {
        setError('Tautan tidak bisa disalin otomatis. Salin manual dari kolom tautan.');
        return false;
      }
    }
  }

  async function shareShareLink(share) {
    const text = `Berkas "${share.fileName}" dibagikan lewat Telegram. Tautan hanya untuk 1 orang dan kedaluwarsa ${formatDateTime(share.expiresAt)}: ${share.inviteLink}`;
    if (navigator.share) {
      try {
        await navigator.share({ title: share.fileName, text, url: share.inviteLink });
        return;
      } catch {
        // Dibatalkan pengguna / tidak didukung: jatuh ke salin.
      }
    }
    await copyShareLink(share.inviteLink);
  }

  async function openShareLink(link) {
    if (demo) {
      showNotice('Demo lokal: tautan contoh tidak dibuka.');
      return;
    }
    try {
      await invoke('plugin:opener|open_url', { url: link });
    } catch (err) {
      setError(`Gagal membuka Telegram: ${err?.message || err}`);
    }
  }

  async function handleRevokeShare() {
    if (!shareToRevoke) return;
    const target = shareToRevoke;
    setBusy(true); setError('');
    try {
      if (!demo) await callBackend('revoke_share', { shareId: target.id });
      setShares((current) => current.filter((item) => item.id !== target.id));
      if (shareResult?.id === target.id) setShareResult(null);
      setShareToRevoke(null);
      setModal(null);
      showNotice(demo
        ? 'Demo lokal: bagikan contoh dicabut.'
        : `Bagikan "${target.fileName}" dicabut dan channelnya dihapus.`);
    } catch (err) {
      setError(`Gagal mencabut bagikan: ${err?.message || err}`);
    } finally { setBusy(false); }
  }

  // Jalur lokasi folder, mis. "Berkas / Dokumen / Arsip 2026".
  function folderPathById(id) {
    const parts = [];
    let current = id;
    const seen = new Set();
    while (current && !seen.has(current)) {
      seen.add(current);
      const folder = folders.find((item) => item.id === current);
      if (!folder) break;
      parts.unshift(folder.name);
      current = folder.parentId ?? null;
    }
    return ['Berkas', ...parts].join(' / ');
  }

  async function handleRename(event) {
    event.preventDefault();
    if (!entryAction) return;
    const ext = entryAction.kind === 'folder' ? '' : splitExtension(entryAction.name).ext;
    let base = renameInput.trim();
    // Bila pengguna mengetik ulang ekstensinya, jangan digandakan.
    if (ext && base.toLowerCase().endsWith(ext.toLowerCase())) {
      base = base.slice(0, -ext.length).trim();
    }
    const name = base + ext;
    if (!base || name.includes('/') || name.includes('\\')) {
      setError('Nama tidak boleh kosong atau mengandung / atau \\.');
      return;
    }
    const parentId = entryAction.kind === 'folder'
      ? (entryAction.parentId ?? null)
      : (entryAction.folderId ?? null);
    const clash = [...folders, ...files].some((item) =>
      item.id !== entryAction.id &&
      (item.kind === 'folder' ? (item.parentId ?? null) : (item.folderId ?? null)) === parentId &&
      item.name.toLowerCase() === name.toLowerCase());
    if (clash) { setError(`Nama "${name}" sudah ada di folder ini.`); return; }
    setBusy(true); setError('');
    try {
      if (!demo) {
        await callBackend('rename_entry', { entryId: entryAction.id, newName: name });
        await loadLibrary();
      } else if (entryAction.kind === 'folder') {
        setFolders((current) => current.map((f) => (f.id === entryAction.id ? { ...f, name } : f)));
      } else {
        setFiles((current) => current.map((f) => (f.id === entryAction.id ? { ...f, name } : f)));
      }
      setModal(null); setEntryAction(null);
      showNotice(`Nama diganti jadi "${name}".`);
    } catch (err) {
      setError(`Gagal mengganti nama: ${err?.message || err}`);
    } finally { setBusy(false); }
  }

  function folderDescendantIds(folderId) {
    const out = new Set([folderId]);
    let grew = true;
    while (grew) {
      grew = false;
      for (const folder of folders) {
        if (folder.parentId && out.has(folder.parentId) && !out.has(folder.id)) {
          out.add(folder.id); grew = true;
        }
      }
    }
    return out;
  }

  function openMove(entry) {
    setMenuId(null);
    setError('');
    setMoveSelection(false);
    setEntryAction(entry);
    const parentId = entry.kind === 'folder' ? entry.parentId : entry.folderId;
    setMoveTargetId(parentId || 'root');
    setModal('move');
  }

  // Pindah banyak berkas/folder terpilih sekaligus (tekan lama
  // untuk memilih, lalu tombol Pindah di bar pilihan).
  function openMoveSelected() {
    if (selectedIds.length === 0) return;
    setMenuId(null);
    setError('');
    setEntryAction(null);
    setMoveSelection(true);
    setMoveTargetId(activeFolder === 'all' ? 'root' : activeFolder);
    setModal('move');
  }

  async function handleMove(event) {
    event.preventDefault();
    if (!entryAction && !moveSelection) return;
    const newParentId = moveTargetId === 'root' ? null : moveTargetId;
    const targetName = newParentId ? folderNameById(newParentId) : 'Berkas';
    setBusy(true); setError('');
    try {
      if (moveSelection) {
        const ids = [...selectedIds];
        if (!demo) {
          // Satu panggilan atomik + satu unggahan manifest untuk
          // semuanya; satu nama bentrok membatalkan semua.
          await callBackend('move_entries', { entryIds: ids, newParentId });
          await loadLibrary();
        } else {
          const idSet = new Set(ids);
          setFolders((current) => current.map((f) => (idSet.has(f.id) ? { ...f, parentId: newParentId } : f)));
          setFiles((current) => current.map((f) => (idSet.has(f.id) ? { ...f, folderId: newParentId } : f)));
        }
        setModal(null); setMoveSelection(false); setSelectedIds([]);
        showNotice(`${ids.length} item dipindah ke ${targetName}.`);
        return;
      }
      if (!demo) {
        await callBackend('move_entry', { entryId: entryAction.id, newParentId });
        await loadLibrary();
      } else if (entryAction.kind === 'folder') {
        setFolders((current) => current.map((f) => (f.id === entryAction.id ? { ...f, parentId: newParentId } : f)));
      } else {
        setFiles((current) => current.map((f) => (f.id === entryAction.id ? { ...f, folderId: newParentId } : f)));
      }
      setModal(null); setEntryAction(null); setSelectedIds([]);
      showNotice(`"${entryAction.name}" dipindah ke ${targetName}.`);
    } catch (err) {
      setError(`Gagal memindah: ${err?.message || err}`);
    } finally { setBusy(false); }
  }

  async function handleDownloadFolder(folder) {
    setMenuId(null);
    const ids = folderDescendantIds(folder.id);
    const size = files.filter((f) => ids.has(f.folderId)).reduce((sum, f) => sum + (Number(f.size) || 0), 0);
    if (demo) {
      const id = addTransfer(`${folder.name}.zip`, 'unduh', size);
      simulateTransfer(id, () => showNotice(`Ini demo, jadi folder "${folder.name}" tidak diunduh.`));
      return;
    }
    let destPath;
    try {
      destPath = await saveDialog({ defaultPath: `${folder.name}.zip`, title: 'Simpan ZIP folder' });
    } catch (err) {
      setError(`Gagal membuka dialog simpan: ${err?.message || err}`);
      return;
    }
    if (!destPath) return;
    const id = addTransfer(`${folder.name}.zip`, 'unduh', size);
    try {
      const savedPath = await callBackend('download_folder', { folderId: folder.id, destPath, destName: `${folder.name}.zip` });
      updateTransfer(id, { progress: 100, doneBytes: size, status: 'selesai' });
      showNotice(`ZIP folder tersimpan di: ${savedPath || destPath}`);
    } catch (err) {
      updateTransfer(id, { status: 'gagal' });
      setError(`Gagal mengunduh folder "${folder.name}": ${err?.message || err}`);
    }
  }

  async function handleDelete() {
    if (!fileToDelete) return;
    const target = fileToDelete;
    setBusy(true);
    setError('');
    try {
      if (!demo) {
        await callBackend('delete_file', { fileId: target.id });
        await loadLibrary();
      } else if (target.kind === 'folder') {
        const ids = folderDescendantIds(target.id);
        setFolders((current) => current.filter((folder) => !ids.has(folder.id)));
        setFiles((current) => current.filter((file) => !ids.has(file.folderId)));
        if (ids.has(activeFolder)) setActiveFolder('all');
      } else {
        setFiles((current) => current.filter((file) => file.id !== target.id));
      }
      setModal(null);
      setFileToDelete(null);
      showNotice(`"${target.name}" dihapus.`);
    } catch (err) {
      setError(`Gagal menghapus berkas: ${err?.message || err}`);
    } finally {
      setBusy(false);
    }
  }

  async function handleCreateFolder(event) {
    event.preventDefault();
    const name = newFolderName.trim();
    if (!name) {
      setError('Nama folder tidak boleh kosong.');
      return;
    }
    const parentId = activeFolder === 'all' ? null : activeFolder;
    if (
      folders.some(
        (folder) =>
          (folder.parentId ?? null) === parentId &&
          folder.name.toLowerCase() === name.toLowerCase(),
      )
    ) {
      setError(`Folder "${name}" sudah ada di sini.`);
      return;
    }
    setBusy(true);
    setError('');
    try {
      let folder = { id: `folder-${Date.now()}`, name, parentId };
      if (!demo) {
        const created = await callBackend('create_folder', { name, parentId });
        if (created) folder = normalizeFolder(created);
        await loadLibrary();
      }
      setFolders((current) =>
        current.some((item) => item.id === folder.id) ? current : [...current, folder],
      );
      setNewFolderName('');
      setModal(null);
      showNotice(`Folder virtual "${name}" dibuat.`);
    } catch (err) {
      setError(`Gagal membuat folder: ${err?.message || err}`);
    } finally {
      setBusy(false);
    }
  }

  const folderNameById = useMemo(() => {
    const map = new Map(folders.map((folder) => [folder.id, folder.name]));
    return (id) => (id ? map.get(id) || 'Folder' : 'Tanpa folder');
  }, [folders]);

  const currentFolderId = activeFolder === 'all' ? null : activeFolder;
  const searching = query.trim().length > 0;

  const visibleFolders = useMemo(() => {
    // Filter format aktif: folder tidak punya format, jadi disembunyikan.
    if (category !== 'semua') return [];
    const keyword = query.trim().toLowerCase();
    return folders
      .filter((folder) =>
        searching
          ? folder.name.toLowerCase().includes(keyword)
          : (folder.parentId ?? null) === currentFolderId,
      )
      .sort((a, b) => a.name.localeCompare(b.name, 'id'));
  }, [folders, currentFolderId, query, searching, category]);

  const visibleFiles = useMemo(() => {
    const keyword = query.trim().toLowerCase();
    const filtered = files.filter((file) => {
      if (!matchesFormat(file, category)) return false;
      if (searching) return file.name.toLowerCase().includes(keyword);
      return (file.folderId ?? null) === currentFolderId;
    });
    const sorted = [...filtered];
    if (sort === 'name') sorted.sort((a, b) => a.name.localeCompare(b.name, 'id'));
    else if (sort === 'size') sorted.sort((a, b) => b.size - a.size);
    else {
      const time = (value) =>
        typeof value === 'number' ? value * 1000 : new Date(value).getTime() || 0;
      sorted.sort((a, b) => time(b.modifiedAt) - time(a.modifiedAt));
    }
    return sorted;
  }, [files, currentFolderId, query, sort, searching, category]);

  const entries = useMemo(
    () => [...visibleFolders, ...visibleFiles],
    [visibleFolders, visibleFiles],
  );

  const breadcrumb = useMemo(() => {
    const chain = [];
    let cursor = folders.find((folder) => folder.id === currentFolderId) || null;
    const guard = new Set();
    while (cursor && !guard.has(cursor.id)) {
      guard.add(cursor.id);
      chain.unshift(cursor);
      cursor = folders.find((folder) => folder.id === cursor.parentId) || null;
    }
    return chain;
  }, [folders, currentFolderId]);

  const activeFolderName =
    breadcrumb.length > 0 ? breadcrumb[breadcrumb.length - 1].name : 'Berkas';
  const totalSize = files.reduce((sum, file) => sum + (Number(file.size) || 0), 0);
  const activeTransfers = transfers.filter((item) => item.status === 'berjalan').length;
  const selectedFiles = files.filter((file) => selectedIds.includes(file.id));
  const selectedEntries = [...folders, ...files].filter((entry) =>
    selectedIds.includes(entry.id),
  );

  // Ketuk Berkas di navigasi bawah selalu pulang ke halaman awal:
  // keluar folder, bersihkan pencarian/filter/pilihan. Sebelumnya
  // hanya ganti tab, jadi dari dalam folder tampilannya tidak berubah.
  function goHome() {
    setTab('berkas');
    setActiveFolder('all');
    setQuery('');
    setCategory('semua');
    setSelectedIds([]);
    setMenuId(null);
    setFabOpen(false);
  }

  function openFolder(folderId) {
    setActiveFolder(folderId || 'all');
    setQuery('');
    setSelectedIds([]);
    setMenuId(null);
    setTab('berkas');
  }

  function toggleSelect(id) {
    setSelectedIds((current) =>
      current.includes(id) ? current.filter((item) => item !== id) : [...current, id],
    );
    setMenuId(null);
  }

  // Tekan lama berkas/folder = masuk mode pilih tanpa titik tiga.
  // Ketuk berikutnya menambah/mengurangi pilihan. Gerakan geser
  // (scroll) membatalkan; klik sesudah tekan lama ditelan agar
  // berkas tidak ikut terbuka.
  function entryPressHandlers(entry) {
    const clear = () => {
      if (longPressRef.current?.timer) {
        window.clearTimeout(longPressRef.current.timer);
        longPressRef.current.timer = null;
      }
    };
    return {
      onPointerDown: (event) => {
        if (event.button !== undefined && event.button !== 0) return;
        clear();
        const press = {
          timer: null,
          id: entry.id,
          x: event.clientX,
          y: event.clientY,
          firedAt: 0,
        };
        press.timer = window.setTimeout(() => {
          press.timer = null;
          press.firedAt = Date.now();
          try { navigator.vibrate?.(15); } catch { /* getar opsional */ }
          setMenuId(null);
          setSelectedIds((current) =>
            current.includes(entry.id) ? current : [...current, entry.id],
          );
        }, 450);
        longPressRef.current = press;
      },
      onPointerMove: (event) => {
        const press = longPressRef.current;
        if (!press || press.id !== entry.id || !press.timer) return;
        if (Math.hypot(event.clientX - press.x, event.clientY - press.y) > 10) clear();
      },
      onPointerUp: clear,
      onPointerLeave: clear,
      onPointerCancel: clear,
      onContextMenu: (event) => event.preventDefault(),
    };
  }

  function entryClick(entry) {
    const press = longPressRef.current;
    if (press && press.id === entry.id && press.firedAt && Date.now() - press.firedAt < 700) {
      press.firedAt = 0;
      return; // klik sisa tekan lama: jangan buka berkas/folder
    }
    if (selectedIds.length > 0) toggleSelect(entry.id);
    else if (entry.kind === 'folder') openFolder(entry.id);
    else if (previewKind(entry)) openPreview(entry);
    else setMenuId(menuId === entry.id ? null : entry.id);
  }

  async function handleDeleteSelected() {
    if (selectedEntries.length === 0) return;
    setBusy(true);
    setError('');
    try {
      if (!demo) {
        for (const entry of selectedEntries) {
          // eslint-disable-next-line no-await-in-loop
          await callBackend('delete_file', { fileId: entry.id });
        }
        await loadLibrary();
      } else {
        const ids = new Set(selectedEntries.map((entry) => entry.id));
        // Folder terpilih ikut menghapus isinya di demo.
        for (const entry of selectedEntries) {
          if (entry.kind === 'folder') {
            for (const id of folderDescendantIds(entry.id)) ids.add(id);
          }
        }
        setFolders((current) => current.filter((folder) => !ids.has(folder.id)));
        setFiles((current) => current.filter((file) => !ids.has(file.id) && !ids.has(file.folderId)));
      }
      showNotice(`${selectedEntries.length} item dihapus.`);
      setSelectedIds([]);
      setModal(null);
    } catch (err) {
      setError(`Gagal menghapus item terpilih: ${err?.message || err}`);
    } finally {
      setBusy(false);
    }
  }

  const stepNumber = { setup: 1, phone: 2, otp: 2, twofa: 2, passphrase: 3 }[screen];
  const stepLabel = { 1: 'Kredensial API', 2: 'Masuk ke Telegram', 3: 'Passphrase enkripsi' }[
    stepNumber
  ];

  function passwordField({ id, label, value, onChange, show, onToggle, autoComplete, placeholder, hint }) {
    return (
      <div className="field">
        <label htmlFor={id}>{label}</label>
        <div className="input-with-button">
          <input
            id={id}
            type={show ? 'text' : 'password'}
            value={value}
            onChange={(event) => onChange(event.target.value)}
            autoComplete={autoComplete}
            placeholder={placeholder}
            spellCheck="false"
          />
          <button
            type="button"
            className="icon-button"
            onClick={onToggle}
            aria-label={show ? `Sembunyikan ${label}` : `Tampilkan ${label}`}
            title={show ? 'Sembunyikan' : 'Tampilkan'}
          >
            <Icon name={show ? 'eyeOff' : 'eye'} size={18} />
          </button>
        </div>
        {hint ? <p className="field-hint">{hint}</p> : null}
      </div>
    );
  }

  // Ikon matahari/bulan di pojok kanan header: sekali ketuk ganti
  // terang/gelap. Pilihan di Pengaturan (Sistem/Terang/Gelap) memakai
  // state yang sama, jadi keduanya selalu sinkron. Ketuk dari Sistem
  // mengunci ke lawan tema yang sedang tampil.
  const themeToggle = (
    <button
      type="button"
      className="theme-toggle"
      onClick={(event) =>
        changeTheme(resolvedTheme === 'dark' ? 'light' : 'dark', event)
      }
      aria-label={resolvedTheme === 'dark' ? 'Ganti ke mode terang' : 'Ganti ke mode gelap'}
      title={resolvedTheme === 'dark' ? 'Mode terang' : 'Mode gelap'}
    >
      <Icon name={resolvedTheme === 'dark' ? 'sun' : 'moon'} size={21} />
    </button>
  );

  function authShell(title, description, children) {
    return (
      <>
        {curtain()}
        <div className={curtainContentClass('auth-page')}>
        <header className="auth-topbar">
          <div className="brand">
            <img className="brand-mark" src={incognitoIcon} alt="" width={34} height={34} />
            <span className="brand-name">Private</span>
          </div>
          <span className="topbar-actions">
            {demo ? <span className="demo-badge">Demo lokal</span> : null}
            {themeToggle}
          </span>
        </header>

        <main className="auth-main">
          {demo ? (
            <div className="demo-banner" role="note">
              <strong>Demo lokal.</strong> Isinya data contoh.
            </div>
          ) : null}

          <p className="step-label">
            Langkah {stepNumber} dari 3: {stepLabel}
          </p>
          <div className="step-track" aria-hidden="true">
            {[1, 2, 3].map((step) => (
              <span key={step} className={step <= stepNumber ? 'step done' : 'step'} />
            ))}
          </div>

          <h1>{title}</h1>
          <p className="auth-description">{description}</p>

          {error ? (
            <div className="alert alert-error" role="alert">{error}</div>
          ) : null}
          {notice && screen !== 'manager' ? (
            <div className="alert alert-notice" role="status">{notice}</div>
          ) : null}

          {children}
        </main>

        <footer className="auth-footer">
          Berkas dienkripsi di HP ini sebelum disimpan. Passphrase tidak disimpan.
        </footer>
        </div>
      </>
    );
  }

  if (booting) {
    // Selagi backend dicek, yang tampil splash curtain yang sama;
    // cincin mengelilingi logo muncul bila ceknya lebih lama dari
    // animasi nama. Reduced-motion: layar loading cincin biasa.
    if (curtainPhase === 'done') {
      return (
        <div className="boot-splash" role="status" aria-label="Private sedang dimuat">
          <div className="boot-logo-wrap">
            <span className="boot-ring" aria-hidden="true" />
            <img className="boot-logo" src={incognitoIcon} alt="" />
          </div>
          <strong>Private</strong>
        </div>
      );
    }
    return (
      <div role="status" aria-label="Private sedang dimuat">
        {curtain()}
      </div>
    );
  }

  if (screen === 'setup') {
    return authShell(
      'Kredensial API Telegram',
      'Isi api_id dan api_hash dari akun Telegram sendiri.',
      <form className="auth-form" onSubmit={handleSetup}>
        <ol className="setup-steps">
          <li>Buka my.telegram.org, masuk dengan nomor Telegram.</li>
          <li>Pilih “API development tools” dan buat aplikasi bila belum ada.</li>
          <li>Salin App api_id dan App api_hash ke formulir di bawah.</li>
        </ol>

        <div className="field">
          <label htmlFor="api-id">api_id</label>
          <input
            id="api-id"
            inputMode="numeric"
            autoComplete="off"
            placeholder="Contoh: 12345678"
            value={apiId}
            onChange={(event) => setApiId(event.target.value.replace(/[^\d]/g, ''))}
          />
        </div>

        {passwordField({
          id: 'api-hash',
          label: 'api_hash',
          value: apiHash,
          onChange: setApiHash,
          show: showApiHash,
          onToggle: () => setShowApiHash((value) => !value),
          autoComplete: 'off',
          placeholder: '32 karakter heksadesimal',
          hint: 'Perlakukan api_hash seperti kata sandi. Jangan bagikan ke siapa pun.',
        })}

        <button type="submit" className="button button-primary button-block" disabled={busy}>
          {busy ? 'Menyimpan…' : 'Simpan dan lanjut'}
        </button>
        {cancelAddButton}
      </form>,
    );
  }

  if (screen === 'phone') {
    return authShell(
      'Masuk dengan nomor telepon',
      'Kode masuk dikirim ke aplikasi Telegram.',
      <form className="auth-form" onSubmit={handlePhone}>
        <div className="field">
          <label htmlFor="phone">Nomor telepon</label>
          <input
            id="phone"
            type="tel"
            autoComplete="tel"
            placeholder="+6281234567890"
            value={phone}
            onChange={(event) => setPhone(event.target.value)}
          />
          <p className="field-hint">Sertakan kode negara, contoh +62 untuk Indonesia.</p>
        </div>
        <button type="submit" className="button button-primary button-block" disabled={busy}>
          {busy ? 'Mengirim kode…' : error ? 'Coba lagi' : 'Kirim kode masuk'}
        </button>
        <button
          type="button"
          className="button button-ghost button-block"
          onClick={() => goTo('setup')}
        >
          Kembali ke kredensial API
        </button>
        {cancelAddButton}
      </form>,
    );
  }

  if (screen === 'otp') {
    return authShell(
      'Masukkan kode masuk',
      `Kode 5–6 angka dikirim ke Telegram untuk nomor ${phone || 'ini'}. Jangan berikan ke siapa pun.`,
      <form className="auth-form" onSubmit={handleOtp}>
        <div className="field">
          <label htmlFor="otp">Kode masuk</label>
          <input
            id="otp"
            className="otp-input"
            inputMode="numeric"
            autoComplete="one-time-code"
            placeholder="12345"
            maxLength={6}
            value={code}
            onChange={(event) => setCode(event.target.value.replace(/[^\d]/g, ''))}
          />
          {demo ? (
            <p className="field-hint">Demo: isi angka apa saja, misalnya 12345.</p>
          ) : null}
        </div>
        <button type="submit" className="button button-primary button-block" disabled={busy}>
          {busy ? 'Memeriksa…' : 'Periksa kode'}
        </button>
        <div className="form-row-between">
          <button type="button" className="text-button" onClick={() => goTo('phone')}>
            Ganti nomor
          </button>
          <button
            type="button"
            className="text-button"
            onClick={handleResend}
            disabled={busy || resendIn > 0}
          >
            {resendIn > 0 ? `Kirim ulang dalam ${resendIn} detik` : 'Kirim ulang kode'}
          </button>
        </div>
        {cancelAddButton}
      </form>,
    );
  }

  if (screen === 'twofa') {
    return authShell(
      'Verifikasi dua langkah',
      'Akun ini memakai kata sandi tambahan. Isi kata sandi dua langkahnya.',
      <form className="auth-form" onSubmit={handleTwoFactor}>
        {passwordField({
          id: 'two-factor',
          label: 'Kata sandi dua langkah',
          value: twoFactor,
          onChange: setTwoFactor,
          show: showTwoFactor,
          onToggle: () => setShowTwoFactor((value) => !value),
          autoComplete: 'current-password',
          placeholder: 'Kata sandi 2FA Telegram',
          hint: demo ? 'Demo: isi kata sandi apa saja.' : null,
        })}
        <button type="submit" className="button button-primary button-block" disabled={busy}>
          {busy ? 'Memeriksa…' : 'Lanjut'}
        </button>
        <button
          type="button"
          className="button button-ghost button-block"
          onClick={() => goTo('phone')}
        >
          Masuk dengan nomor lain
        </button>
        {cancelAddButton}
      </form>,
    );
  }

  if (screen === 'passphrase') {
    const setting = passphraseMode === 'set';
    return authShell(
      setting ? 'Buat passphrase enkripsi' : 'Buka brankas',
      setting
        ? 'Passphrase ini dipakai mengenkripsi berkas. Pakai frasa yang gampang diingat, susah ditebak.'
        : 'Isi passphrase untuk membuka daftar berkas.',
      <>
      <form className="auth-form" onSubmit={handlePassphrase}>
        <div className="encryption-note">
          <Icon name="shield" size={20} />
          <p>
            {rememberStatus.stored
              ? 'Passphrase tersimpan terenkripsi di HP ini, dibuka dengan sidik jari/PIN. Di Pengaturan bisa unduh cadangan terenkripsi untuk berjaga-jaga.'
              : 'Passphrase tidak disimpan. Kalau lupa dan tidak punya cadangan terenkripsi, berkasnya tidak bisa dibuka lagi.'}
          </p>
        </div>

        {passwordField({
          id: 'passphrase',
          label: 'Passphrase',
          value: passphrase,
          onChange: setPassphrase,
          show: showPassphrase,
          onToggle: () => setShowPassphrase((value) => !value),
          autoComplete: setting ? 'new-password' : 'current-password',
          placeholder: 'Minimal 8 karakter',
          hint: setting
            ? 'Contoh frasa: kuda-baterai-benar-panjang. Hindari tanggal lahir dan nama.'
            : null,
        })}

        {!setting && rememberStatus.stored ? (
          <button
            type="button"
            className="button button-primary button-block"
            disabled={busy}
            onClick={handleRememberUnlock}
          >
            {busy ? 'Menunggu sidik jari/PIN…' : 'Buka dengan sidik jari / PIN'}
          </button>
        ) : null}

        {rememberStatus.available && !rememberStatus.stored ? (
          <label className="remember-row">
            <input
              type="checkbox"
              checked={rememberChecked}
              onChange={(event) => setRememberChecked(event.target.checked)}
            />
            <span>
              <strong>Ingat passphrase di HP ini</strong>
              <small>
                Tersimpan terenkripsi Android Keystore; buka berikutnya
                cukup sidik jari/PIN, tanpa mengetik. Bisa dimatikan di
                Pengaturan.
              </small>
            </span>
          </label>
        ) : null}

        {!setting && !resetOpen && !recoveryOpen ? (
          <div className="passphrase-links">
            <button type="button" className="text-button reset-link" disabled={busy} onClick={() => setRecoveryOpen(true)}>
              Pulihkan dari cadangan
            </button>
            <button type="button" className="text-button reset-link" disabled={busy} onClick={() => setResetOpen(true)}>
              Reset
            </button>
          </div>
        ) : null}

        {setting
          ? passwordField({
              id: 'passphrase-confirm',
              label: 'Ulangi passphrase',
              value: passphraseConfirm,
              onChange: setPassphraseConfirm,
              show: showPassphrase,
              onToggle: () => setShowPassphrase((value) => !value),
              autoComplete: 'new-password',
              placeholder: 'Ketik ulang passphrase yang sama',
            })
          : null}

        <button type="submit" className="button button-primary button-block" disabled={busy}>
          {busy ? 'Membuka…' : setting ? 'Simpan passphrase dan buka brankas' : 'Buka brankas'}
        </button>
        {cancelAddButton}
      </form>

      {!setting && recoveryOpen ? (
        <form className="auth-form reset-vault" onSubmit={handleRecovery}>
          <div className="encryption-note">
            <Icon name="shield" size={20} />
            <p>Pilih berkas cadangan terenkripsi, lalu isi kata sandi cadangan yang Anda buat sendiri saat cadangan itu diunduh di Pengaturan. Bukan PIN HP dan bukan passphrase. Passphrase tidak ditampilkan; brankas langsung dibuka bila benar.</p>
          </div>
          <div className="field">
            <label htmlFor="recovery-file">Berkas cadangan</label>
            <input id="recovery-file" type="file" accept=".json,application/json" onChange={handleRecoveryFile} />
            {recoveryFileName ? <small>{recoveryFileName}</small> : null}
          </div>
          {passwordField({
            id: 'recovery-password', label: 'Kata sandi cadangan', value: recoveryPassword,
            onChange: setRecoveryPassword, show: showPassphrase,
            onToggle: () => setShowPassphrase((value) => !value),
            autoComplete: 'current-password', placeholder: 'Kata sandi yang dibuat saat unduh cadangan',
          })}
          <button type="submit" className="button button-primary button-block" disabled={busy}>
            {busy ? 'Memulihkan…' : 'Pulihkan dan buka brankas'}
          </button>
          <button type="button" className="button button-ghost button-block" disabled={busy} onClick={() => setRecoveryOpen(false)}>
            Batal
          </button>
        </form>
      ) : null}
      {!setting && resetOpen ? (
        <form className="auth-form reset-vault" onSubmit={handleResetVault}>
          <div className="alert alert-error" role="alert">
            Reset menghapus header dan manifest lama di channel, lalu membuat
            brankas baru. Berkas lama tidak bisa dibuka lagi sesudah ini.
            Pakai hanya bila passphrase yang benar tetap ditolak atau
            passphrase lupa dan tidak ada cadangan. Sidik jari/PIN saja tidak bisa mereset passphrase sambil menyelamatkan berkas lama.
          </div>
          {passwordField({
            id: 'reset-passphrase',
            label: 'Passphrase baru',
            value: resetPassphrase,
            onChange: setResetPassphrase,
            show: showPassphrase,
            onToggle: () => setShowPassphrase((value) => !value),
            autoComplete: 'new-password',
            placeholder: 'Minimal 8 karakter',
          })}
          {passwordField({
            id: 'reset-passphrase-confirm',
            label: 'Ulangi passphrase baru',
            value: resetPassphraseConfirm,
            onChange: setResetPassphraseConfirm,
            show: showPassphrase,
            onToggle: () => setShowPassphrase((value) => !value),
            autoComplete: 'new-password',
            placeholder: 'Ketik ulang passphrase baru yang sama',
          })}
          <div className="field">
            <label htmlFor="reset-confirmation">Ketik RESET untuk mengonfirmasi</label>
            <input
              id="reset-confirmation"
              type="text"
              value={resetConfirmation}
              onChange={(event) => setResetConfirmation(event.target.value)}
              autoComplete="off"
              autoCapitalize="characters"
              spellCheck="false"
              placeholder="RESET"
            />
          </div>
          <button
            type="submit"
            className="button button-danger button-block"
            disabled={
              busy ||
              resetConfirmation.trim() !== 'RESET' ||
              resetPassphrase.trim().length < 8 ||
              resetPassphrase !== resetPassphraseConfirm
            }
          >
            {busy ? 'Mereset…' : 'Reset brankas dan buat yang baru'}
          </button>
          <button
            type="button"
            className="button button-ghost button-block"
            disabled={busy}
            onClick={() => setResetOpen(false)}
          >
            Batal, kembali membuka brankas
          </button>
        </form>
      ) : null}
      </>,
    );
  }

  function entryIcon(entry, large = false) {
    if (entry.kind === 'folder') {
      return (
        <span className={large ? 'entry-icon folder large' : 'entry-icon folder'}>
          <Icon name="folder" size={large ? 34 : 24} />
        </span>
      );
    }
    return <FileThumb entry={entry} large={large} demo={demo} />;
  }

  function entryMeta(entry) {
    if (entry.kind === 'folder') {
      const count = files.filter((file) => file.folderId === entry.id).length;
      const sub = folders.filter((folder) => folder.parentId === entry.id).length;
      const parts = [];
      if (sub) parts.push(`${sub} folder`);
      parts.push(`${count} berkas`);
      return searching ? `${parts.join(' · ')} · di ${folderNameById(entry.parentId)}` : parts.join(' · ');
    }
    const base = `${formatBytes(entry.size)} · ${formatDate(entry.modifiedAt)}`;
    return searching ? `${base} · ${folderNameById(entry.folderId)}` : base;
  }

  function entryMenu(entry) {
    if (menuId !== entry.id) return null;
    return (
      <span className="entry-menu" role="menu" aria-label={`Menu ${entry.name}`}>
        {entry.kind === 'folder' ? (
          <button type="button" onClick={() => openFolder(entry.id)}>
            <Icon name="folder" size={17} /> Buka folder
          </button>
        ) : previewKind(entry) ? (
          <button type="button" onClick={() => openPreview(entry)}>
            <Icon name="eye" size={17} /> Lihat
          </button>
        ) : null}
        <button
          type="button"
          onClick={() => {
            setMenuId(null);
            if (entry.kind === 'folder') handleDownloadFolder(entry);
            else handleDownload(entry);
          }}
        >
          <Icon name="download" size={17} />
          {entry.kind === 'folder' ? 'Unduh folder sebagai ZIP' : 'Unduh berkas'}
        </button>
        <button type="button" onClick={() => openRename(entry)}>
          <Icon name="edit" size={17} /> Ganti nama
        </button>
        <button type="button" onClick={() => openMove(entry)}>
          <Icon name="move" size={17} /> Pindah ke…
        </button>
        <button type="button" onClick={() => toggleSelect(entry.id)}>
          <Icon name="check" size={17} />
          {selectedIds.includes(entry.id)
            ? 'Batalkan pilihan'
            : entry.kind === 'folder'
              ? 'Pilih folder'
              : 'Pilih berkas'}
        </button>
        {entry.kind !== 'folder' ? (
          <button type="button" onClick={() => openShare(entry)}>
            <Icon name="share" size={17} /> Bagikan
          </button>
        ) : null}
        <button type="button" onClick={() => openInfo(entry)}>
          <Icon name="info" size={17} /> Info
        </button>
        <button
          type="button"
          className="danger"
          onClick={() => {
            setMenuId(null);
            setFileToDelete(entry);
            setModal('delete');
          }}
        >
          <Icon name="trash" size={17} /> Hapus
        </button>
      </span>
    );
  }

  function entryRow(entry) {
    const selected = selectedIds.includes(entry.id);
    return (
      <div className={selected ? 'entry-row selected' : 'entry-row'} key={entry.id}>
        <button
          type="button"
          className="entry-main"
          {...entryPressHandlers(entry)}
          onClick={() => entryClick(entry)}
          aria-label={entry.kind === 'folder' ? `Buka folder ${entry.name}` : entry.name}
          aria-pressed={selectedIds.length > 0 ? selected : undefined}
        >
          {entryIcon(entry)}
          <span className="entry-text">
            <strong title={entry.name}>{entry.name}</strong>
            <small>
              {entryMeta(entry)}
              {entry.kind !== 'folder' && entry.encrypted ? ' · Terenkripsi' : ''}
            </small>
          </span>
          {selected ? (
            <span className="selected-check"><Icon name="check" size={15} /></span>
          ) : null}
        </button>
        <span className="entry-menu-wrap">
          <button
            type="button"
            className="icon-button dots-button dots-vertical"
            onClick={() => setMenuId(menuId === entry.id ? null : entry.id)}
            aria-label={`Menu ${entry.name}`}
            aria-expanded={menuId === entry.id}
          >
            <Icon name="dotsVertical" size={16} />
          </button>
          {entryMenu(entry)}
        </span>
      </div>
    );
  }

  function entryCard(entry) {
    const selected = selectedIds.includes(entry.id);
    return (
      <article className={selected ? 'entry-card selected' : 'entry-card'} key={entry.id}>
        <button
          type="button"
          className="entry-card-main"
          {...entryPressHandlers(entry)}
          onClick={() => entryClick(entry)}
          aria-label={entry.kind === 'folder' ? `Buka folder ${entry.name}` : entry.name}
          aria-pressed={selectedIds.length > 0 ? selected : undefined}
        >
          {entryIcon(entry, true)}
          <strong title={entry.name}>{entry.name}</strong>
          <small>{entryMeta(entry)}</small>
          {selected ? (
            <span className="selected-check card-check"><Icon name="check" size={15} /></span>
          ) : null}
        </button>
        <span className="entry-menu-wrap card-menu">
          <button
            type="button"
            className="icon-button dots-button dots-vertical"
            onClick={() => setMenuId(menuId === entry.id ? null : entry.id)}
            aria-label={`Menu ${entry.name}`}
            aria-expanded={menuId === entry.id}
          >
            <Icon name="dotsVertical" size={16} />
          </button>
          {entryMenu(entry)}
        </span>
      </article>
    );
  }

  const CATEGORIES = FORMAT_FILTERS;
  const formatLabel = FORMAT_FILTERS.find((f) => f.id === category)?.label || 'Semua';
  const recentFiles = [...files]
    .filter((f) => matchesFormat(f, category))
    .filter(
      (f) =>
        !searching || f.name.toLowerCase().includes(query.trim().toLowerCase()),
    )
    .sort((a, b) => new Date(b.modifiedAt) - new Date(a.modifiedAt))
    .slice(0, searching ? 50 : 6);
  const rootFolders = folders.filter((f) => (f.parentId ?? null) === null);
  const isHome = tab === 'berkas' && !currentFolderId;
  const sortLabel = { date: 'Terbaru', name: 'Nama A–Z', size: 'Terbesar' }[sort];

  const searchBox = (
            <div className="search-wrap">
            <div className="search-box">
              <span className="search-leading" aria-hidden="true"><Icon name="search" size={20} /></span>
              <input
                type="search"
                placeholder="Cari berkas"
                value={query}
                onChange={(event) => {
                  setQuery(event.target.value);
                  setSelectedIds([]);
                  setMenuId(null);
                }}
                aria-label="Cari berkas"
              />
              {query ? (
                <button
                  type="button"
                  className="search-clear"
                  onClick={() => setQuery('')}
                  aria-label="Bersihkan pencarian"
                >
                  <Icon name="x" size={15} />
                </button>
              ) : null}
              <button
                type="button"
                className="search-filter"
                onClick={() => setFormatMenuOpen((open) => !open)}
                aria-haspopup="menu"
                aria-expanded={formatMenuOpen}
                aria-label={`Filter format berkas: ${formatLabel}. Ketuk untuk memilih format`}
                title={`Format: ${formatLabel}`}
              >
                <Icon name="filter" size={18} /><span>{formatLabel}</span>
              </button>
            </div>
            {formatMenuOpen ? (
              <>
                <button
                  type="button"
                  className="format-menu-scrim"
                  aria-label="Tutup filter format"
                  onClick={() => setFormatMenuOpen(false)}
                />
                <div className="format-menu" role="menu" aria-label="Filter format berkas">
                  {FORMAT_FILTERS.map((format) => (
                    <button
                      type="button"
                      key={format.id}
                      role="menuitemradio"
                      aria-checked={category === format.id}
                      className={category === format.id ? 'format-option active' : 'format-option'}
                      onClick={() => {
                        setCategory(format.id);
                        setFormatMenuOpen(false);
                        setSelectedIds([]);
                        setMenuId(null);
                      }}
                    >
                      <span className={`entry-icon chip-icon ${format.tone}`}>
                        <Icon name={format.icon} size={18} />
                      </span>
                      <span>{format.label}</span>
                      {category === format.id ? <Icon name="check" size={17} /> : null}
                    </button>
                  ))}
                </div>
              </>
            ) : null}
            </div>
  );

  return (
    <>
      {curtain()}
      <div className={curtainContentClass('app-shell')}>
      <header className="fm-topbar">
        <div className="brand">
          <img className="brand-mark" src={incognitoIcon} alt="" width={34} height={34} />
          <span className="brand-name">Private</span>
          {demo ? <span className="demo-badge">Demo lokal</span> : null}
        </div>
        <span className="topbar-actions">
          <span className="encryption-status">
            <Icon name="lock" size={15} />
            Terenkripsi
          </span>
          <button
            type="button"
            className="theme-toggle notif-bell"
            onClick={() => setNotifOpen((open) => !open)}
            aria-label={
              unreadCount > 0
                ? `Notifikasi, ${unreadCount} belum dibaca`
                : 'Notifikasi'
            }
            aria-expanded={notifOpen}
            title="Notifikasi"
          >
            <Icon name="bell" size={21} />
            {unreadCount > 0 ? (
              <span className="notif-badge">{unreadCount > 99 ? '99+' : unreadCount}</span>
            ) : null}
          </button>
          {themeToggle}
        </span>
      </header>

      {menuId ? (
        <button
          type="button"
          className="menu-scrim"
          aria-label="Tutup menu"
          onClick={() => setMenuId(null)}
        />
      ) : null}

      <main className="fm-main">
        {tab === 'berkas' ? (
          <>

            {isHome ? (
              <section className="home-hero" aria-label="Beranda berkas">
                <div className="home-greeting">
                  <div>
                    <h1>Penyimpanan</h1>
                    <p>Channel privat, isinya terenkripsi</p>
                  </div>
                  <button type="button" className="avatar-user" onClick={() => setTab('pengaturan')} aria-label="Buka pengaturan akun">{profilePhotoUrl ? <img src={profilePhotoUrl} alt="" /> : <Icon name="user" size={22} />}</button>
                </div>
                {!searching ? (
                <div className="storage-card">
                  <span className="storage-card-icon"><Icon name="folder" size={24} /></span>
                  <span className="storage-card-text">
                    <span className="storage-card-label">Total tersimpan</span>
                    <strong>{formatBytes(totalSize)}</strong>
                    <small>{files.length} berkas · {folders.length} folder virtual</small>
                  </span>
                  <span className="storage-lock"><Icon name="lock" size={14} /> Terenkripsi</span>
                  <img className="storage-incognito-bg" src={incognitoIcon} alt="" aria-hidden="true" />
                </div>
                ) : null}
                {searchBox}
                {!searching ? (<>
                <div className="home-section-head">
                  <h2>Folder</h2>
                  <button
                    type="button"
                    className="home-view-toggle"
                    onClick={() => setFolderView(folderView === 'grid' ? 'list' : 'grid')}
                    aria-label={folderView === 'grid' ? 'Tampilkan folder sebagai daftar' : 'Tampilkan folder sebagai kisi'}
                    title={folderView === 'grid' ? 'Daftar' : 'Kisi'}
                  >
                    <ViewIcon name={folderView === 'grid' ? 'list' : 'grid'} size={22} />
                  </button>
                </div>
                {folderView === 'grid' ? (
                  <div className="home-folders">
                    {rootFolders.map((folder) => (
                      <button type="button" key={folder.id} className="home-folder" onClick={() => openFolder(folder.id)}>
                        <span className="home-folder-icon"><Icon name="folder" size={30} /></span>
                        <strong>{folder.name}</strong>
                        <small>{files.filter((f) => f.folderId === folder.id).length} berkas</small>
                      </button>
                    ))}
                  </div>
                ) : (
                  <section className="entry-list home-folder-list" aria-label="Daftar folder">
                    {rootFolders.map((folder) => entryRow(folder))}
                  </section>
                )}
                <div className="home-section-head"><h2>Kategori</h2></div>
                <div className="category-chips" role="group" aria-label="Kategori berkas">
                  {CATEGORIES.map((cat) => (
                    <button type="button" key={cat.id} className={category === cat.id ? 'category-chip active' : 'category-chip'} onClick={() => setCategory(cat.id)} aria-pressed={category === cat.id}>
                      {cat.label}
                    </button>
                  ))}
                </div>
                <div className="home-section-head"><h2>Berkas terbaru</h2></div>
                </>) : null}
              </section>
            ) : null}
            {!isHome ? (<>
            <nav className="breadcrumb" aria-label="Jalur folder">
              <button
                type="button"
                className={breadcrumb.length === 0 ? 'crumb current' : 'crumb'}
                onClick={() => openFolder(null)}
              >
                Berkas
              </button>
              {breadcrumb.map((folder, index) => (
                <span className="crumb-wrap" key={folder.id}>
                  <Icon name="chevronRight" size={15} />
                  <button
                    type="button"
                    className={index === breadcrumb.length - 1 ? 'crumb current' : 'crumb'}
                    onClick={() => openFolder(folder.id)}
                  >
                    {folder.name}
                  </button>
                </span>
              ))}
            </nav>

            <div className="fm-heading">
              <div>
                <h1>{searching ? 'Hasil pencarian' : activeFolderName}</h1>
                <p>
                  {visibleFolders.length} folder · {visibleFiles.length} berkas
                  {searching ? ` untuk “${query.trim()}”` : ''}
                </p>
              </div>
            </div>

            </>) : null}
            <div className="fm-toolbar">
              {!isHome ? searchBox : null}
              <div className="fm-toolbar-row">
                <label className="sort-box">
                  <Icon name="sort" size={16} />
                  <span className="sr-only">Urutkan: {sortLabel}</span>
                  <select
                    value={sort}
                    onChange={(event) => setSort(event.target.value)}
                    aria-label="Urutkan berkas"
                  >
                    <option value="date">Terbaru</option>
                    <option value="name">Nama A–Z</option>
                    <option value="size">Terbesar</option>
                  </select>
                </label>
                <div className="view-toggle" role="group" aria-label="Tampilan berkas">
                  <button
                    type="button"
                    className={fileView === 'list' ? 'toggle-button active' : 'toggle-button'}
                    onClick={() => setFileView('list')}
                    aria-pressed={fileView === 'list'}
                    aria-label="Tampilan daftar"
                    title="Daftar"
                  >
                    <ViewIcon name="list" size={20} />
                  </button>
                  <button
                    type="button"
                    className={fileView === 'grid' ? 'toggle-button active' : 'toggle-button'}
                    onClick={() => setFileView('grid')}
                    aria-pressed={fileView === 'grid'}
                    aria-label="Tampilan kisi"
                    title="Kisi"
                  >
                    <ViewIcon name="grid" size={20} />
                  </button>
                </div>
              </div>
            </div>

            {error ? <div className="alert alert-error" role="alert">{error}</div> : null}
            {notice ? <div className="alert alert-notice" role="status">{notice}</div> : null}

            {isHome ? (
              recentFiles.length === 0 ? (
                <section className="empty-state"><Icon name="folder" size={38} /><h2>{category === 'semua' ? 'Belum ada berkas' : `Tidak ada berkas ${formatLabel.toLowerCase()}`}</h2><p>{category === 'semua' ? 'Ketuk tombol + untuk mengunggah berkas pertama.' : 'Ganti filter format di search bar untuk melihat berkas lain.'}</p></section>
              ) : fileView === 'grid' ? (
                <section className="entry-grid" aria-label="Kisi berkas terbaru">{recentFiles.map(entryCard)}</section>
              ) : (
                <section className="entry-list" aria-label="Berkas terbaru">{recentFiles.map(entryRow)}</section>
              )
            ) : entries.length === 0 ? (
              <section className="empty-state">
                <Icon name="folder" size={38} />
                <h2>{searching ? 'Tidak ada yang cocok' : 'Folder ini kosong'}</h2>
                <p>
                  {searching
                    ? 'Coba kata pencarian lain.'
                    : 'Ketuk tombol + untuk mengunggah berkas atau membuat folder.'}
                </p>
              </section>
            ) : fileView === 'list' ? (
              <section className="entry-list" aria-label="Daftar folder dan berkas">
                {entries.map(entryRow)}
              </section>
            ) : (
              <section className="entry-grid" aria-label="Kisi folder dan berkas">
                {entries.map(entryCard)}
              </section>
            )}
          </>
        ) : null}

        {tab === 'transfer' ? (
          <section className="fm-page" aria-label="Status transfer">
            <div className="fm-heading">
              <div>
                <h1>Transfer</h1>
                <p>
                  {activeTransfers > 0
                    ? `${activeTransfers} transfer berjalan`
                    : 'Tidak ada transfer berjalan'}
                </p>
              </div>
              {transfers.some((item) => item.status !== 'berjalan') ? (
                <button
                  type="button"
                  className="text-button"
                  onClick={() =>
                    setTransfers((current) =>
                      current.filter((item) => item.status === 'berjalan'),
                    )
                  }
                >
                  Bersihkan
                </button>
              ) : null}
            </div>
            {error ? <div className="alert alert-error" role="alert">{error}</div> : null}
            {notice ? <div className="alert alert-notice" role="status">{notice}</div> : null}
            {transfers.length === 0 ? (
              <div className="empty-state">
                <Icon name="transfer" size={38} />
                <h2>Belum ada transfer</h2>
                <p>Unggahan dan unduhan akan tampil di sini.</p>
              </div>
            ) : (
              <ul className="transfer-list page">
                {transfers.map((item) => (
                  <li key={item.id} className="transfer-item card">
                    <span className="entry-icon file">
                      <Icon name={item.kind === 'unggah' ? 'upload' : 'download'} size={21} />
                    </span>
                    <span className="transfer-body">
                      <span className="transfer-meta">
                        <span className="transfer-name" title={item.name}>
                          {item.kind === 'unggah' ? 'Mengunggah' : 'Mengunduh'} {item.name}
                        </span>
                        <span className={`transfer-status ${item.status}`}>
                          {item.status === 'berjalan'
                            ? item.progress === null
                              ? 'Berjalan…'
                              : `${item.progress}%`
                            : item.status === 'selesai'
                              ? 'Selesai'
                              : 'Gagal'}
                        </span>
                      </span>
                      <span
                        className="progress-track"
                        role="progressbar"
                        aria-valuenow={item.progress ?? undefined}
                        aria-valuemin="0"
                        aria-valuemax="100"
                        aria-label={`Progres ${item.name}`}
                      >
                        <span
                          className={
                            item.status === 'gagal'
                              ? 'progress-fill failed'
                              : item.progress === null && item.status === 'berjalan'
                                ? 'progress-fill indeterminate'
                                : 'progress-fill'
                          }
                          style={
                            item.progress === null
                              ? undefined
                              : { width: `${item.progress}%` }
                          }
                        />
                      </span>
                      <span className="transfer-size">
                        {item.status === 'berjalan' && item.size > 0
                          ? `${formatBytes(item.doneBytes || 0)} dari ${formatBytes(item.size)} ter${item.kind === 'unggah' ? 'unggah' : 'unduh'}`
                          : formatBytes(item.size)}
                      </span>
                    </span>
                  </li>
                ))}
              </ul>
            )}
            {transfers.length > 0 && activeTransfers === 0 ? (
              <div className="transfer-rest">
                <Icon name="check" size={20} />
                <p>Semua transfer selesai. Unggahan dan unduhan berikutnya tampil di sini.</p>
              </div>
            ) : null}
          </section>
        ) : null}

        {tab === 'pengaturan' ? (
          <section className="fm-page" aria-label="Pengaturan">
            <div className="fm-heading">
              <div>
                <h1>Pengaturan</h1>
                <p>Akun dan penyimpanan</p>
              </div>
            </div>
            {notice ? <div className="alert alert-notice" role="status">{notice}</div> : null}
            {error ? <div className="alert alert-error" role="alert">{error}</div> : null}
            <h2 className="settings-heading">Kustomisasi akun</h2>
            <p className="settings-note">
              {demo
                ? 'Demo lokal: nama, bio, dan foto di bawah hanya contoh di perangkat ini, tidak dikirim ke Telegram.'
                : 'Awalnya nama, bio, dan foto mengikuti Telegram. Diubah di sini hanya berlaku di Private pada HP ini, akun Telegram tidak berubah.'}
            </p>
            <form className="profile-card" onSubmit={handleSaveProfile}>
              <div className="profile-head">
                <span className="profile-avatar" aria-hidden="true">
                  {profilePhotoUrl ? (
                    <img
                      src={profilePhotoUrl}
                      alt=""
                      onError={() => setProfilePhotoUrl(null)}
                    />
                  ) : (
                    <span>
                      {(profileForm.firstName.trim()[0] ||
                        profileForm.label.trim()[0] ||
                        '?').toUpperCase()}
                    </span>
                  )}
                </span>
                <span className="profile-head-text">
                  <strong>
                    {[profileForm.firstName, profileForm.lastName]
                      .filter(Boolean)
                      .join(' ') || 'Profil akun'}
                    {demo ? <span className="active-badge">Contoh</span> : null}
                  </strong>
                  <small>
                    {profileLoading
                      ? 'Memuat profil…'
                      : [
                          profile?.username ? `@${profile.username}` : null,
                          profile?.phone || activeAccount?.phone || null,
                        ]
                          .filter(Boolean)
                          .join(' · ') || 'Username dan nomor tampil di sini'}
                  </small>
                  {profileEditing ? (
                    <button
                      type="button"
                      className="text-button profile-photo-button"
                      onClick={handleProfilePhotoClick}
                      disabled={profileBusy || profileLoading}
                    >
                      <Icon name="camera" size={16} /> Ganti foto profil
                    </button>
                  ) : (
                    <button
                      type="button"
                      className="text-button profile-photo-button"
                      onClick={startProfileEdit}
                      disabled={profileBusy || profileLoading}
                    >
                      <Icon name="edit" size={16} /> Edit profil
                    </button>
                  )}
                </span>
              </div>
              <input
                ref={profilePhotoInputRef}
                type="file"
                accept="image/*"
                hidden
                onChange={handleDemoProfilePhoto}
                aria-label="Pilih foto profil contoh"
              />
              {profileError ? (
                <div className="alert alert-error" role="alert">{profileError}</div>
              ) : null}
              {profileEditing ? (
                <>
              <div className="field">
                <label htmlFor="profile-label">Label akun di HP ini</label>
                <input
                  id="profile-label"
                  type="text"
                  value={profileForm.label}
                  onChange={(event) =>
                    setProfileForm((current) => ({ ...current, label: event.target.value }))
                  }
                  placeholder="Contoh: Akun utama"
                  autoComplete="off"
                />
              </div>
              <div className="profile-name-row">
                <div className="field">
                  <label htmlFor="profile-first-name">Nama depan</label>
                  <input
                    id="profile-first-name"
                    type="text"
                    value={profileForm.firstName}
                    onChange={(event) =>
                      setProfileForm((current) => ({
                        ...current,
                        firstName: event.target.value,
                      }))
                    }
                    placeholder="Nama depan di Private"
                    autoComplete="given-name"
                  />
                </div>
                <div className="field">
                  <label htmlFor="profile-last-name">Nama belakang</label>
                  <input
                    id="profile-last-name"
                    type="text"
                    value={profileForm.lastName}
                    onChange={(event) =>
                      setProfileForm((current) => ({
                        ...current,
                        lastName: event.target.value,
                      }))
                    }
                    placeholder="Opsional"
                    autoComplete="family-name"
                  />
                </div>
              </div>
              <div className="field">
                <label htmlFor="profile-bio">Bio</label>
                <input
                  id="profile-bio"
                  type="text"
                  value={profileForm.bio}
                  maxLength={70}
                  onChange={(event) =>
                    setProfileForm((current) => ({ ...current, bio: event.target.value }))
                  }
                  placeholder="Bio singkat di Private"
                  autoComplete="off"
                />
                <p className="field-hint">{profileForm.bio.length}/70 karakter</p>
              </div>
              <button
                type="submit"
                className="button button-primary button-block"
                disabled={profileBusy || profileLoading}
              >
                {profileBusy ? 'Menyimpan…' : 'Simpan profil Private'}
              </button>
              <button
                type="button"
                className="button button-ghost button-block"
                disabled={profileBusy}
                onClick={cancelProfileEdit}
              >
                Batal
              </button>
                </>
              ) : null}
              {profile?.localOverride ? (
                <button
                  type="button"
                  className="button button-ghost button-block"
                  disabled={profileBusy || profileLoading}
                  onClick={handleClearLocalProfile}
                >
                  Kembali mengikuti Telegram
                </button>
              ) : null}
            </form>
            <h2 className="settings-heading">Tampilan</h2>
            <div className="settings-list">
              <div className="settings-row theme-row">
                <span className="entry-icon doc"><Icon name="eye" size={22} /></span>
                <span className="settings-text">
                  <strong>Mode tampilan</strong>
                  <small>Sistem mengikuti pengaturan HP.</small>
                </span>
              </div>
              <div className="theme-options" role="group" aria-label="Mode tampilan">
                {[
                  ['system', 'Sistem'],
                  ['light', 'Terang'],
                  ['dark', 'Gelap'],
                ].map(([value, label]) => (
                  <button
                    type="button"
                    key={value}
                    className={theme === value ? 'theme-option active' : 'theme-option'}
                    aria-pressed={theme === value}
                    onClick={(event) => changeTheme(value, event)}
                  >
                    {label}
                  </button>
                ))}
              </div>
            </div>
            <h2 className="settings-heading">Akun Telegram</h2>
            <p className="settings-note">
              Tiap akun punya channel dan passphrase sendiri. Hapus akun
              hanya membersihkan HP ini.
              {demo ? ' Yang tampil di bawah akun contoh.' : ''}
            </p>
            <div className="settings-list account-list">
              {accounts.map((account) => (
                <div className={account.active ? 'settings-row account-row active' : 'settings-row account-row'} key={account.id}>
                  <span className="entry-icon doc"><Icon name="user" size={22} /></span>
                  <span className="settings-text">
                    <strong>
                      {account.label}
                      {account.active ? <span className="active-badge">Aktif</span> : null}
                    </strong>
                    <small>
                      {account.phone || (account.hasCredentials ? 'Sudah setup kredensial' : 'Belum login')}
                      {demo ? ' · contoh' : ''}
                    </small>
                  </span>
                  <span className="account-actions">
                    {!account.active ? (
                      <button type="button" className="account-button" onClick={() => handleSwitchAccount(account)} disabled={busy}>
                        Gunakan
                      </button>
                    ) : null}
                    <button
                      type="button"
                      className="account-button danger"
                      onClick={() => { setAccountToRemove(account); setModal('remove-account'); }}
                      disabled={busy}
                      aria-label={`Hapus ${account.label}`}
                    >
                      Hapus
                    </button>
                  </span>
                </div>
              ))}
              <button type="button" className="settings-row button-row" onClick={handleAddAccount} disabled={busy}>
                <span className="entry-icon folder"><Icon name="plus" size={22} /></span>
                <span className="settings-text">
                  <strong>Tambah akun</strong>
                  <small>Login akun Telegram lain dengan brankasnya sendiri.</small>
                </span>
                <Icon name="chevronRight" size={18} />
              </button>
            </div>
            <h2 className="settings-heading">Bagikan berkas</h2>
            <p className="settings-note">
              Berkas yang dibagikan diunggah sebagai berkas asli ke channel
              privat Telegram terpisah dengan tautan kedaluwarsa batas
              1 orang. Selama channel bagikan hidup berkas itu tidak
              terenkripsi Private di server Telegram. Cabut akses untuk
              menghapus channelnya; channel kedaluwarsa juga terhapus
              otomatis saat aplikasi dibuka dan selama aplikasi
              berjalan, pesan berkasnya terhapus otomatis oleh timer
              Telegram. Yang sudah diunduh penerima tidak bisa
              ditarik kembali.
              {demo ? ' Daftar di bawah contoh demo lokal.' : ''}
            </p>
            <div className="settings-list">
              {sharesLoading ? (
                <div className="settings-row">
                  <span className="entry-icon doc"><Icon name="link" size={22} /></span>
                  <span className="settings-text">
                    <strong>Memuat bagikan…</strong>
                    <small>Bagikan kedaluwarsa dibersihkan sekalian.</small>
                  </span>
                </div>
              ) : shares.length === 0 ? (
                <div className="settings-row">
                  <span className="entry-icon doc"><Icon name="share" size={22} /></span>
                  <span className="settings-text">
                    <strong>Belum ada bagikan aktif</strong>
                    <small>Bagikan dari menu titik tiga berkas.</small>
                  </span>
                </div>
              ) : shares.map((share) => (
                <div className="settings-row share-row" key={share.id}>
                  <span className="entry-icon doc"><Icon name="link" size={22} /></span>
                  <span className="settings-text">
                    <strong title={share.fileName}>{share.fileName}</strong>
                    <small>
                      {formatBytes(share.size)} · {share.expired
                        ? `tautan kedaluwarsa ${formatDateTime(share.expiresAt)}`
                        : `berlaku sampai ${formatDateTime(share.expiresAt)}`}
                    </small>
                  </span>
                  <span className="account-actions">
                    <button type="button" className="account-button" onClick={() => copyShareLink(share.inviteLink)} disabled={busy}>
                      Salin
                    </button>
                    <button
                      type="button"
                      className="account-button danger"
                      onClick={() => { setError(''); setShareToRevoke(share); setModal('revoke-share'); }}
                      disabled={busy}
                      aria-label={`Cabut bagikan ${share.fileName}`}
                    >
                      Cabut
                    </button>
                  </span>
                </div>
              ))}
            </div>
            <h2 className="settings-heading">Brankas</h2>
            <div className="settings-list">
              <div className="settings-row">
                <span className="entry-icon folder"><Icon name="drive" size={22} /></span>
                <span className="settings-text">
                  <strong>Total tersimpan</strong>
                  <small>{formatBytes(totalSize)} · {files.length} berkas · {folders.length} folder virtual</small>
                </span>
              </div>
              <div className="settings-row">
                <span className="entry-icon doc"><Icon name="shield" size={22} /></span>
                <span className="settings-text">
                  <strong>Enkripsi aktif</strong>
                  <small>Berkas dienkripsi di perangkat sebelum disimpan.</small>
                </span>
              </div>
              {demo ? (
                <div className="settings-row">
                  <span className="entry-icon archive"><Icon name="eye" size={22} /></span>
                  <span className="settings-text">
                    <strong>Demo lokal</strong>
                    <small>Isinya data contoh.</small>
                  </span>
                </div>
              ) : null}
              <button
                type="button"
                className="settings-row button-row"
                onClick={() => {
                  setError('');
                  setModal('folder');
                }}
              >
                <span className="entry-icon folder"><Icon name="folderPlus" size={22} /></span>
                <span className="settings-text">
                  <strong>Folder virtual baru</strong>
                  <small>Dibuat di folder yang sedang dibuka.</small>
                </span>
                <Icon name="chevronRight" size={18} />
              </button>
              <button
                type="button"
                className="settings-row button-row"
                onClick={handleRememberToggle}
                disabled={busy || (!rememberStatus.available && !rememberStatus.stored)}
              >
                <span className="entry-icon doc"><Icon name="shield" size={22} /></span>
                <span className="settings-text">
                  <strong>Ingat passphrase di HP ini</strong>
                  <small>
                    {rememberStatus.stored
                      ? 'Aktif: buka brankas cukup sidik jari/PIN. Ketuk untuk mematikan.'
                      : rememberStatus.available
                        ? 'Mati: ketuk untuk menyimpan terenkripsi, dibuka sidik jari/PIN.'
                        : 'Butuh kunci layar sidik jari/PIN dan Android 9+.'}
                  </small>
                </span>
                <span className={rememberStatus.stored ? 'active-badge' : 'inactive-badge'}>
                  {rememberStatus.stored ? 'Aktif' : 'Mati'}
                </span>
              </button>

              <button
                type="button"
                className="settings-row button-row"
                disabled={busy}
                onClick={() => { setError(''); setModal('change-passphrase'); }}
              >
                <span className="entry-icon doc"><Icon name="lock" size={22} /></span>
                <span className="settings-text">
                  <strong>Ganti passphrase</strong>
                  <small>Isi berkas tetap sama. Cadangan lama tidak berlaku lagi sesudah diganti.</small>
                </span>
                <Icon name="chevronRight" size={18} />
              </button>
              <button
                type="button"
                className="settings-row button-row"
                disabled={busy || !rememberStatus.stored}
                onClick={() => { setError(''); setModal('passphrase-backup'); }}
              >
                <span className="entry-icon doc"><Icon name="download" size={22} /></span>
                <span className="settings-text">
                  <strong>Cadangan passphrase terenkripsi</strong>
                  <small>
                    {rememberStatus.stored
                      ? 'Ketuk untuk membuat kata sandi cadangan sendiri di sini, lalu unduh berkasnya sesudah sidik jari/PIN. PIN itu kunci layar HP, diatur di Pengaturan Android, bukan di Private.'
                      : 'Aktifkan Ingat passphrase dulu. Kata sandi cadangan nanti dibuat sendiri saat mengunduh cadangan; PIN kunci layar HP diatur di Pengaturan Android.'}
                  </small>
                </span>
                <Icon name="chevronRight" size={18} />
              </button>
              <button type="button" className="settings-row button-row" onClick={handleLock}>
                <span className="entry-icon pdf"><Icon name="lock" size={22} /></span>
                <span className="settings-text">
                  <strong>Kunci brankas</strong>
                  <small>
                    {rememberStatus.stored
                      ? 'Buka lagi cukup sidik jari/PIN.'
                      : 'Passphrase diminta lagi untuk membuka berkas.'}
                  </small>
                </span>
                <Icon name="chevronRight" size={18} />
              </button>
            </div>
          </section>
        ) : null}
      </main>

      <input
        ref={fileInputRef}
        type="file"
        multiple
        hidden
        onChange={handleDemoUpload}
        aria-label="Pilih berkas untuk diunggah"
      />

      {selectedIds.length > 0 && tab === 'berkas' ? (
        <div className="selection-bar" role="toolbar" aria-label="Item terpilih">
          <div className="selection-head">
            <strong>{selectedIds.length} terpilih</strong>
            <button
              type="button"
              className="selection-cancel"
              onClick={() => setSelectedIds([])}
            >
              <Icon name="x" size={16} /> Batal
            </button>
          </div>
          <div className="selection-actions">
            <button
              type="button"
              className="selection-action"
              onClick={openMoveSelected}
            >
              <Icon name="move" size={19} /> Pindah
            </button>
            <button
              type="button"
              className="selection-action"
              onClick={() => {
                selectedFiles.forEach((file) => handleDownload(file));
                selectedEntries
                  .filter((entry) => entry.kind === 'folder')
                  .forEach((folder) => handleDownloadFolder(folder));
              }}
            >
              <Icon name="download" size={19} /> Unduh
            </button>
            <button
              type="button"
              className="selection-action danger"
              onClick={() => setModal('delete-selected')}
            >
              <Icon name="trash" size={19} /> Hapus
            </button>
          </div>
        </div>
      ) : tab === 'berkas' ? (
        <>
          {fabOpen ? (
            <div className="fab-actions">
              <button
                type="button"
                onClick={() => {
                  setFabOpen(false);
                  setError('');
                  setModal('folder');
                }}
              >
                <Icon name="folderPlus" size={19} /> Folder baru
              </button>
              <button
                type="button"
                onClick={() => {
                  setFabOpen(false);
                  handleUploadClick();
                }}
              >
                <Icon name="upload" size={19} /> Unggah berkas
              </button>
            </div>
          ) : null}
        </>
      ) : null}

      <nav className="bottom-nav" aria-label="Navigasi utama">
        <button
          type="button"
          className={tab === 'berkas' ? 'bottom-nav-item active' : 'bottom-nav-item'}
          onClick={goHome}
          aria-current={tab === 'berkas' ? 'page' : undefined}
        >
          <Icon name="folder" size={22} />
          <span>Berkas</span>
        </button>
        <button
          type="button"
          className={tab === 'transfer' ? 'bottom-nav-item active' : 'bottom-nav-item'}
          onClick={() => setTab('transfer')}
          aria-current={tab === 'transfer' ? 'page' : undefined}
        >
          <span className="nav-icon-wrap">
            <Icon name="transfer" size={22} />
            {activeTransfers > 0 ? <span className="nav-badge">{activeTransfers}</span> : null}
          </span>
          <span>Transfer</span>
        </button>
        <button
          type="button"
          className={fabOpen ? 'bottom-nav-plus open' : 'bottom-nav-plus'}
          onClick={() => { setTab('berkas'); setFabOpen((v) => !v); }}
          aria-label="Tambah berkas atau folder"
          aria-expanded={fabOpen}
        >
          <Icon name="plus" size={26} />
        </button>
        <button type="button" className="bottom-nav-item" onClick={handleLock}>
          <Icon name="lock" size={22} />
          <span>Kunci</span>
        </button>
        <button
          type="button"
          className={tab === 'pengaturan' ? 'bottom-nav-item active' : 'bottom-nav-item'}
          onClick={() => setTab('pengaturan')}
          aria-current={tab === 'pengaturan' ? 'page' : undefined}
        >
          <span className="nav-settings-icon"><Icon name="settings" size={22} /></span>
          <span>Pengaturan</span>
        </button>
      </nav>

      {notifOpen ? (
        <>
          <button
            type="button"
            className="menu-scrim"
            aria-label="Tutup notifikasi"
            onClick={() => setNotifOpen(false)}
          />
          <section className="notif-panel" aria-label="Pusat notifikasi">
            <div className="notif-heading">
              <h2>Notifikasi</h2>
              {unreadCount > 0 ? (
                <button type="button" className="text-button" onClick={markAllNotificationsRead}>
                  Tandai semua dibaca
                </button>
              ) : null}
              <button
                type="button"
                className="icon-button"
                onClick={() => setNotifOpen(false)}
                aria-label="Tutup notifikasi"
              >
                <Icon name="x" size={18} />
              </button>
            </div>
            {notifications.length === 0 ? (
              <p className="notif-empty">
                Belum ada notifikasi. Pemberitahuan seperti folder dibuat
                atau berkas terhapus akan muncul di sini.
              </p>
            ) : (
              <ul className="notif-list">
                {notifications.map((item) => (
                  <li key={item.id}>
                    <button
                      type="button"
                      className={item.read ? 'notif-item read' : 'notif-item unread'}
                      onClick={() => markNotificationRead(item.id)}
                      aria-label={
                        item.read
                          ? item.text
                          : `${item.text} (belum dibaca, ketuk untuk menandai dibaca)`
                      }
                    >
                      <span className="notif-dot" aria-hidden="true" />
                      <span className="notif-text">
                        <span>{item.text}</span>
                        <small>
                          {new Date(item.at).toLocaleString('id-ID', {
                            day: 'numeric',
                            month: 'short',
                            hour: '2-digit',
                            minute: '2-digit',
                          })}
                          {item.read ? '' : ' · Belum dibaca'}
                        </small>
                      </span>
                    </button>
                  </li>
                ))}
              </ul>
            )}
          </section>
        </>
      ) : null}

      {preview ? (
        <div
          className="viewer"
          role="dialog"
          aria-modal="true"
          aria-label={`Pratinjau ${preview.file.name}`}
        >
          <div className="viewer-top">
            <button
              type="button"
              className="viewer-button"
              onClick={closePreview}
              aria-label="Tutup pratinjau"
            >
              <Icon name="x" size={22} />
            </button>
            <span className="viewer-title">
              <strong title={preview.file.name}>{preview.file.name}</strong>
              <small>
                {formatBytes(preview.file.size)} · {formatDate(preview.file.modifiedAt)}
                {preview.kind === 'image' && preview.siblings?.length > 1
                  ? ` · ${preview.index + 1} dari ${preview.siblings.length}`
                  : ''}
                {demo ? ' · Demo lokal' : ''}
              </small>
            </span>
            <button
              type="button"
              className="viewer-button"
              onClick={() => {
                const file = preview.file;
                closePreview();
                handleDownload(file);
              }}
              aria-label={`Unduh ${preview.file.name}`}
              title="Unduh"
            >
              <Icon name="download" size={21} />
            </button>
          </div>

          <div
            className={preview.kind === 'image' ? 'viewer-stage image' : 'viewer-stage'}
            onPointerDown={preview.kind === 'image' ? previewPointerDown : undefined}
            onPointerMove={preview.kind === 'image' ? previewPointerMove : undefined}
            onPointerUp={preview.kind === 'image' ? previewPointerUp : undefined}
            onPointerCancel={preview.kind === 'image' ? previewPointerUp : undefined}
          >
            {preview.loading ? (
              <p className="preview-status">Mendekripsi berkas untuk pratinjau…</p>
            ) : preview.error ? (
              <div className="viewer-error">
                <div className="alert alert-error" role="alert">
                  {preview.error}
                  {preview.retryAt && preview.retryAt > previewNow
                    ? ` Tunggu ${formatCountdown((preview.retryAt - previewNow) / 1000)} lagi, lalu coba lagi.`
                    : ''}
                </div>
                <button
                  type="button"
                  className="button button-primary"
                  disabled={Boolean(preview.retryAt && preview.retryAt > previewNow)}
                  onClick={() => openPreview(preview.file, preview.siblings)}
                >
                  {preview.retryAt && preview.retryAt > previewNow
                    ? `Coba lagi dalam ${formatCountdown((preview.retryAt - previewNow) / 1000)}`
                    : 'Coba lagi'}
                </button>
              </div>
            ) : preview.kind === 'image' && preview.url ? (
              <img
                className="viewer-image"
                src={preview.url}
                alt={preview.file.name}
                draggable={false}
                style={{
                  transform: `translate(${previewPan.x + previewSwipeX}px, ${previewPan.y}px) scale(${previewZoom})`,
                }}
              />
            ) : preview.kind === 'audio' ? (
              <div className="preview-audio viewer-media">
                <span className="entry-icon audio large">
                  <Icon name="music" size={30} />
                  <small>{extensionOf(preview.file.name)}</small>
                </span>
                {preview.url ? (
                  <audio controls autoPlay src={preview.url} aria-label={preview.file.name} />
                ) : (
                  <p className="preview-status">Contoh demo, tidak ada suara aslinya.</p>
                )}
              </div>
            ) : preview.kind === 'video' ? (
              preview.url ? (
                <video
                  className="viewer-video"
                  controls
                  autoPlay
                  playsInline
                  src={preview.url}
                  aria-label={preview.file.name}
                  onLoadedData={(event) => {
                    // Video lama belum punya thumbnail: tangkap frame
                    // ini sekali, simpan kecil terenkripsi (backfill).
                    if (!demo) {
                      window.setTimeout(
                        () => backfillThumbnail(preview.file, event.currentTarget),
                        600,
                      );
                    }
                  }}
                />
              ) : (
                <div className="preview-audio viewer-media">
                  <span className="entry-icon video large">
                    <Icon name="video" size={30} />
                    <small>{extensionOf(preview.file.name)}</small>
                  </span>
                  <p className="preview-status">Contoh demo, tidak ada video aslinya.</p>
                </div>
              )
            ) : (
              <p className="preview-status">Pratinjau tidak tersedia untuk berkas ini.</p>
            )}

            {preview.kind === 'image' && preview.siblings?.length > 1 ? (
              <>
                <button
                  type="button"
                  className="viewer-nav prev"
                  onClick={() => previewSibling(-1)}
                  disabled={preview.index === 0 || Boolean(preview.retryAt && preview.retryAt > previewNow)}
                  aria-label="Gambar sebelumnya"
                >
                  <Icon name="chevronLeft" size={26} />
                </button>
                <button
                  type="button"
                  className="viewer-nav next"
                  onClick={() => previewSibling(1)}
                  disabled={preview.index >= preview.siblings.length - 1 || Boolean(preview.retryAt && preview.retryAt > previewNow)}
                  aria-label="Gambar berikutnya"
                >
                  <Icon name="chevronRight" size={26} />
                </button>
              </>
            ) : null}
          </div>

          <div className="viewer-bottom">
            {preview.kind === 'image' ? (
              <>
                <span className="viewer-hint">
                  Geser untuk gambar lain · cubit untuk zoom
                </span>
              </>
            ) : (
              <span className="viewer-hint">
                {demo
                  ? 'Demo lokal, berkas contoh.'
                  : 'Salinan sementara dihapus saat pratinjau ditutup.'}
              </span>
            )}
          </div>
        </div>
      ) : null}

      {modal === 'remember-passphrase' ? (
        <div className="modal-backdrop" role="presentation">
          <form className="modal" onSubmit={handleRememberEnable} aria-label="Ingat passphrase di HP ini">
            <div className="modal-heading">
              <h2>Ingat passphrase di HP ini</h2>
              <button
                type="button"
                className="icon-button"
                onClick={() => setModal(null)}
                aria-label="Tutup"
              >
                <Icon name="x" size={18} />
              </button>
            </div>
            <p>
              Passphrase disimpan terenkripsi Android Keystore dan hanya
              bisa dibuka sidik jari/PIN layar HP ini. Ketik passphrase
              brankas untuk mengaktifkannya; bisa dimatikan kapan pun di
              Pengaturan.
            </p>
            {error ? <div className="alert alert-error" role="alert">{error}</div> : null}
            {passwordField({
              id: 'remember-passphrase-input',
              label: 'Passphrase brankas',
              value: rememberInput,
              onChange: setRememberInput,
              show: showPassphrase,
              onToggle: () => setShowPassphrase((value) => !value),
              autoComplete: 'current-password',
              placeholder: 'Passphrase yang membuka brankas ini',
            })}
            <div className="modal-actions">
              <button type="button" className="button button-secondary" onClick={() => setModal(null)}>
                Batal
              </button>
              <button type="submit" className="button button-primary" disabled={busy}>
                {busy ? 'Menyimpan…' : 'Simpan terenkripsi'}
              </button>
            </div>
          </form>
        </div>
      ) : null}


      {modal === 'passphrase-backup' ? (
        <div className="modal-backdrop" role="presentation">
          <form className="modal" onSubmit={handleBackupDownload} aria-label="Cadangan passphrase terenkripsi">
            <div className="modal-heading">
              <h2>Cadangan passphrase</h2>
              <button type="button" className="icon-button" onClick={() => setModal(null)} aria-label="Tutup">
                <Icon name="x" size={18} />
              </button>
            </div>
            <p>
              Kata sandi cadangan diatur di sini, sekarang: buat sendiri di
              dua kolom bawah ini. Itu bukan PIN HP dan bukan passphrase.
              PIN/sidik jari adalah kunci layar HP, diatur di Pengaturan
              Android, dan hanya dipakai untuk verifikasi sebelum unduh.
            </p>
            <ol className="backup-steps">
              <li>Buat kata sandi cadangan baru (minimal 8 karakter, beda dari passphrase), lalu ulangi.</li>
              <li>Ketuk Verifikasi &amp; unduh, lalu buktikan sidik jari/PIN kunci layar HP.</li>
              <li>Berkas cadangan terunduh. Simpan berkas dan kata sandi cadangan di tempat terpisah; lupa kata sandi cadangan berarti berkas tidak bisa dipakai.</li>
            </ol>
            {error ? <div className="alert alert-error" role="alert">{error}</div> : null}
            {passwordField({
              id: 'backup-password', label: 'Buat kata sandi cadangan baru', value: backupPassword,
              onChange: setBackupPassword, show: showPassphrase,
              onToggle: () => setShowPassphrase((value) => !value),
              autoComplete: 'new-password', placeholder: 'Buat sendiri di sini, minimal 8 karakter',
            })}
            {passwordField({
              id: 'backup-password-confirm', label: 'Ulangi kata sandi cadangan', value: backupPasswordConfirm,
              onChange: setBackupPasswordConfirm, show: showPassphrase,
              onToggle: () => setShowPassphrase((value) => !value),
              autoComplete: 'new-password', placeholder: 'Ketik ulang kata sandi cadangan',
            })}
            <div className="modal-actions">
              <button type="button" className="button button-secondary" onClick={() => setModal(null)}>Batal</button>
              <button type="submit" className="button button-primary" disabled={busy}>
                {busy ? 'Menunggu sidik jari/PIN…' : 'Verifikasi & unduh'}
              </button>
            </div>
          </form>
        </div>
      ) : null}

      {modal === 'rename' && entryAction ? (
        <div className="modal-backdrop" role="presentation">
          <form className="modal" onSubmit={handleRename} aria-label="Ganti nama">
            <div className="modal-heading">
              <h2>Ganti nama</h2>
              <button type="button" className="icon-button" onClick={() => { setModal(null); setEntryAction(null); }} aria-label="Tutup">
                <Icon name="x" size={18} />
              </button>
            </div>
            {error ? <div className="alert alert-error" role="alert">{error}</div> : null}
            <div className="field">
              <label htmlFor="rename-input">Nama baru</label>
              {entryAction.kind !== 'folder' && splitExtension(entryAction.name).ext ? (
                <>
                  <div className="rename-field">
                    <input
                      id="rename-input"
                      autoFocus
                      value={renameInput}
                      onChange={(event) => setRenameInput(event.target.value)}
                      aria-describedby="rename-ext-hint"
                    />
                    <span className="rename-ext" aria-label={`Ekstensi ${splitExtension(entryAction.name).ext} terkunci`}>
                      <Icon name="lock" size={13} />
                      {splitExtension(entryAction.name).ext}
                    </span>
                  </div>
                  <p className="field-hint" id="rename-ext-hint">
                    Ekstensi {splitExtension(entryAction.name).ext} terkunci dan tidak berubah.
                  </p>
                </>
              ) : (
                <input
                  id="rename-input"
                  autoFocus
                  value={renameInput}
                  onChange={(event) => setRenameInput(event.target.value)}
                />
              )}
            </div>
            <div className="modal-actions">
              <button type="button" className="button button-secondary" onClick={() => { setModal(null); setEntryAction(null); }}>Batal</button>
              <button type="submit" className="button button-primary" disabled={busy}>
                {busy ? 'Menyimpan…' : 'Simpan nama'}
              </button>
            </div>
          </form>
        </div>
      ) : null}

      {modal === 'info' && infoEntry ? (
        <div className="modal-backdrop" role="presentation">
          <div className="modal" role="dialog" aria-modal="true" aria-label={`Info ${infoEntry.name}`}>
            <div className="modal-heading">
              <h2>Info</h2>
              <button type="button" className="icon-button" onClick={() => { setModal(null); setInfoEntry(null); }} aria-label="Tutup">
                <Icon name="x" size={18} />
              </button>
            </div>
            <div className="info-head">
              {entryIcon(infoEntry, true)}
              <strong title={infoEntry.name}>{infoEntry.name}</strong>
            </div>
            <dl className="info-list">
              <div><dt>Nama</dt><dd>{infoEntry.name}</dd></div>
              {infoEntry.kind === 'folder' ? (
                <>
                  <div><dt>Jenis</dt><dd>Folder</dd></div>
                  <div>
                    <dt>Isi</dt>
                    <dd>
                      {files.filter((file) => file.folderId === infoEntry.id).length} berkas
                      {' · '}
                      {folders.filter((folder) => folder.parentId === infoEntry.id).length} subfolder
                    </dd>
                  </div>
                  <div>
                    <dt>Ukuran isi</dt>
                    <dd>{formatBytes(files.filter((file) => file.folderId === infoEntry.id).reduce((sum, file) => sum + (Number(file.size) || 0), 0))}</dd>
                  </div>
                  <div><dt>Lokasi</dt><dd>{folderPathById(infoEntry.parentId ?? null)}</dd></div>
                </>
              ) : (
                <>
                  <div><dt>Jenis</dt><dd>{fileKind(infoEntry.name).label}</dd></div>
                  <div><dt>Ekstensi</dt><dd>{splitExtension(infoEntry.name).ext || '—'}</dd></div>
                  {infoEntry.mime ? <div><dt>Tipe MIME</dt><dd>{infoEntry.mime}</dd></div> : null}
                  <div>
                    <dt>Ukuran</dt>
                    <dd>{formatBytes(infoEntry.size)} ({(Number(infoEntry.size) || 0).toLocaleString('id-ID')} byte)</dd>
                  </div>
                  <div><dt>Lokasi</dt><dd>{folderPathById(infoEntry.folderId ?? null)}</dd></div>
                  <div><dt>Enkripsi</dt><dd>{infoEntry.encrypted ? 'Terenkripsi' : 'Tidak terenkripsi'}</dd></div>
                </>
              )}
              {infoEntry.createdAt ? (
                <div><dt>Dibuat</dt><dd>{formatDateTime(infoEntry.createdAt)}</dd></div>
              ) : null}
              {infoEntry.modifiedAt ? (
                <div><dt>Diubah</dt><dd>{formatDateTime(infoEntry.modifiedAt)}</dd></div>
              ) : null}
            </dl>
            <div className="modal-actions">
              <button type="button" className="button button-primary" onClick={() => { setModal(null); setInfoEntry(null); }}>
                Tutup
              </button>
            </div>
          </div>
        </div>
      ) : null}

      {modal === 'share' && shareEntry ? (
        <div className="modal-backdrop" role="presentation">
          <form className="modal" onSubmit={handleCreateShare} aria-label={`Bagikan ${shareEntry.name}`}>
            <div className="modal-heading">
              <h2>Bagikan berkas</h2>
              <button type="button" className="icon-button" onClick={() => { setModal(null); setShareEntry(null); setShareResult(null); }} aria-label="Tutup">
                <Icon name="x" size={18} />
              </button>
            </div>
            <div className="info-head">
              {entryIcon(shareEntry, true)}
              <strong title={shareEntry.name}>{shareEntry.name}</strong>
            </div>
            <p>
              Penerima membuka tautan di Telegram untuk melihat dan
              mengunduh berkas ini. Tautan hanya bisa dipakai bergabung
              oleh 1 orang, lalu kedaluwarsa sesuai pilihan di bawah.
            </p>
            <div className="alert alert-warning" role="alert">
              Berkas asli (tidak terenkripsi Private) diunggah ke channel
              privat Telegram terpisah. Selama channel itu hidup, berkas
              tidak terenkripsi di server Telegram. Yang sudah diunduh
              penerima tidak bisa ditarik kembali, dan yang sudah
              bergabung baru kehilangan akses sesudah akses dicabut atau
              bagikan kedaluwarsa dibersihkan. Pesan berkas terhapus
              otomatis oleh Telegram sesuai durasi (pilihan 1 jam:
              pengaman timer Telegram minimum 1 hari, tautan tetap
              mati 1 jam), dan channelnya terhapus otomatis saat
              aplikasi dibuka/dijalankan sesudah kedaluwarsa.
              {demo ? ' Ini demo lokal: tidak ada channel atau tautan asli.' : ''}
            </div>
            {error ? <div className="alert alert-error" role="alert">{error}</div> : null}
            {!shareResult ? (
              <>
                <div className="field">
                  <label id="share-duration-label">Tautan berlaku</label>
                  <div className="share-durations" role="radiogroup" aria-labelledby="share-duration-label">
                    {[
                      [3600, '1 jam'],
                      [86400, '24 jam'],
                      [604800, '7 hari'],
                      [2592000, '30 hari'],
                    ].map(([value, label]) => (
                      <button
                        type="button"
                        key={value}
                        role="radio"
                        aria-checked={shareDuration === value}
                        className={shareDuration === value ? 'theme-option active' : 'theme-option'}
                        onClick={() => setShareDuration(value)}
                        disabled={busy}
                      >
                        {label}
                      </button>
                    ))}
                  </div>
                </div>
                <div className="modal-actions">
                  <button type="button" className="button button-secondary" onClick={() => { setModal(null); setShareEntry(null); }}>Batal</button>
                  <button type="submit" className="button button-primary" disabled={busy}>
                    {busy ? 'Membuat tautan…' : 'Buat tautan'}
                  </button>
                </div>
              </>
            ) : (
              <>
                <div className="field">
                  <label htmlFor="share-link">Tautan undangan Telegram</label>
                  <input id="share-link" readOnly value={shareResult.inviteLink} onFocus={(event) => event.target.select()} />
                  <p className="field-hint">
                    Berlaku sampai {formatDateTime(shareResult.expiresAt)} · batas 1 orang.
                    Kelola/cabut di Pengaturan → Bagikan berkas.
                  </p>
                </div>
                <div className="share-actions">
                  <button type="button" className="button button-primary" onClick={() => copyShareLink(shareResult.inviteLink)}>
                    <Icon name="copy" size={17} /> Salin tautan
                  </button>
                  <button type="button" className="button button-secondary" onClick={() => shareShareLink(shareResult)}>
                    <Icon name="share" size={17} /> Bagikan tautan
                  </button>
                  <button type="button" className="button button-secondary" onClick={() => openShareLink(shareResult.inviteLink)}>
                    <Icon name="link" size={17} /> Buka di Telegram
                  </button>
                </div>
                <div className="modal-actions">
                  <button type="button" className="button button-primary" onClick={() => { setModal(null); setShareEntry(null); setShareResult(null); }}>
                    Selesai
                  </button>
                </div>
              </>
            )}
          </form>
        </div>
      ) : null}

      {modal === 'revoke-share' && shareToRevoke ? (
        <div className="modal-backdrop" role="presentation">
          <div className="modal" role="alertdialog" aria-label="Cabut bagikan">
            <div className="modal-heading">
              <h2>Cabut bagikan ini?</h2>
              <button type="button" className="icon-button" onClick={() => { setModal(null); setShareToRevoke(null); }} aria-label="Tutup">
                <Icon name="x" size={18} />
              </button>
            </div>
            <p>
              Tautan “{shareToRevoke.fileName}” dicabut, pesan berkas dan
              channel bagikannya dihapus dari Telegram. Penerima yang
              sudah bergabung kehilangan akses, tetapi berkas yang sudah
              diunduh tidak bisa ditarik kembali.
              {demo ? ' Ini demo lokal, tidak ada channel asli.' : ''}
            </p>
            {error ? <div className="alert alert-error" role="alert">{error}</div> : null}
            <div className="modal-actions">
              <button type="button" className="button button-secondary" onClick={() => { setModal(null); setShareToRevoke(null); }}>Batal</button>
              <button type="button" className="button button-danger" onClick={handleRevokeShare} disabled={busy}>
                {busy ? 'Mencabut…' : 'Cabut & hapus channel'}
              </button>
            </div>
          </div>
        </div>
      ) : null}

      {modal === 'move' && (entryAction || moveSelection) ? (
        <div className="modal-backdrop" role="presentation">
          <form className="modal" onSubmit={handleMove} aria-label="Pindah ke folder">
            <div className="modal-heading">
              <h2>Pindah ke…</h2>
              <button type="button" className="icon-button" onClick={() => { setModal(null); setEntryAction(null); setMoveSelection(false); }} aria-label="Tutup">
                <Icon name="x" size={18} />
              </button>
            </div>
            <p>
              {moveSelection
                ? `Pilih folder tujuan untuk ${selectedIds.length} item terpilih. Semua dipindah sekaligus; satu nama bentrok membatalkan semuanya.`
                : `Pilih folder tujuan untuk “${entryAction.name}”.`}
            </p>
            {error ? <div className="alert alert-error" role="alert">{error}</div> : null}
            <div className="move-list" role="radiogroup" aria-label="Folder tujuan">
              {[{ id: 'root', name: 'Berkas (paling atas)' },
                ...folders
                  .filter((folder) => {
                    if (moveSelection) {
                      // Folder tujuan tidak boleh folder terpilih
                      // itu sendiri atau subfoldernya.
                      return !selectedEntries.some(
                        (entry) =>
                          entry.kind === 'folder' &&
                          folderDescendantIds(entry.id).has(folder.id),
                      );
                    }
                    return entryAction.kind !== 'folder' || !folderDescendantIds(entryAction.id).has(folder.id);
                  })
                  .sort((a, b) => a.name.localeCompare(b.name, 'id')),
              ].map((folder) => (
                <button
                  type="button"
                  key={folder.id}
                  role="radio"
                  aria-checked={moveTargetId === folder.id}
                  className={moveTargetId === folder.id ? 'move-option active' : 'move-option'}
                  onClick={() => setMoveTargetId(folder.id)}
                >
                  <Icon name="folder" size={18} />
                  <span>{folder.name}</span>
                  {moveTargetId === folder.id ? <Icon name="check" size={17} /> : null}
                </button>
              ))}
            </div>
            <div className="modal-actions">
              <button type="button" className="button button-secondary" onClick={() => { setModal(null); setEntryAction(null); setMoveSelection(false); }}>Batal</button>
              <button type="submit" className="button button-primary" disabled={busy}>
                {busy ? 'Memindah…' : moveSelection ? `Pindah ${selectedIds.length} item` : 'Pindah'}
              </button>
            </div>
          </form>
        </div>
      ) : null}

      {modal === 'change-passphrase' ? (
        <div className="modal-backdrop" role="presentation">
          <form className="modal" onSubmit={handleChangePassphrase} aria-label="Ganti passphrase">
            <div className="modal-heading">
              <h2>Ganti passphrase</h2>
              <button type="button" className="icon-button" onClick={() => setModal(null)} aria-label="Tutup">
                <Icon name="x" size={18} />
              </button>
            </div>
            <p>
              Isi berkas tetap sama dan tidak dienkripsi ulang. Sesudah diganti,
              passphrase lama dan cadangan passphrase lama tidak berlaku lagi;
              buat cadangan baru. Ingat passphrase di HP ini diperbarui sesudahnya
              dengan sidik jari/PIN bila sedang aktif.
              {demo ? ' Ini demo lokal, tidak ada brankas asli yang berubah.' : ''}
            </p>
            {error ? <div className="alert alert-error" role="alert">{error}</div> : null}
            {passwordField({
              id: 'change-current', label: 'Passphrase sekarang', value: changeCurrent,
              onChange: setChangeCurrent, show: showPassphrase,
              onToggle: () => setShowPassphrase((value) => !value),
              autoComplete: 'current-password', placeholder: 'Passphrase yang membuka brankas ini',
            })}
            {passwordField({
              id: 'change-new', label: 'Passphrase baru', value: changeNew,
              onChange: setChangeNew, show: showPassphrase,
              onToggle: () => setShowPassphrase((value) => !value),
              autoComplete: 'new-password', placeholder: 'Minimal 8 karakter, frasa panjang lebih baik',
            })}
            {passwordField({
              id: 'change-confirm', label: 'Ulangi passphrase baru', value: changeConfirm,
              onChange: setChangeConfirm, show: showPassphrase,
              onToggle: () => setShowPassphrase((value) => !value),
              autoComplete: 'new-password', placeholder: 'Ketik ulang passphrase baru',
            })}
            <div className="modal-actions">
              <button type="button" className="button button-secondary" onClick={() => setModal(null)}>Batal</button>
              <button type="submit" className="button button-primary" disabled={busy}>
                {busy ? 'Mengganti…' : 'Ganti passphrase'}
              </button>
            </div>
          </form>
        </div>
      ) : null}

      {modal === 'folder' ? (
        <div className="modal-backdrop" role="presentation">
          <form className="modal" onSubmit={handleCreateFolder} aria-label="Buat folder virtual">
            <div className="modal-heading">
              <h2>Folder virtual baru</h2>
              <button
                type="button"
                className="icon-button"
                onClick={() => setModal(null)}
                aria-label="Tutup"
              >
                <Icon name="x" size={18} />
              </button>
            </div>
            <p>
              Dibuat di {currentFolderId ? `folder “${activeFolderName}”` : 'Berkas'}.
              Folder virtual hanya mengelompokkan berkas di aplikasi ini.
            </p>
            {error ? <div className="alert alert-error" role="alert">{error}</div> : null}
            <div className="field">
              <label htmlFor="folder-name">Nama folder</label>
              <input
                id="folder-name"
                autoFocus
                placeholder="Contoh: Arsip keluarga"
                value={newFolderName}
                onChange={(event) => setNewFolderName(event.target.value)}
              />
            </div>
            <div className="modal-actions">
              <button type="button" className="button button-secondary" onClick={() => setModal(null)}>
                Batal
              </button>
              <button type="submit" className="button button-primary" disabled={busy}>
                {busy ? 'Membuat…' : 'Buat folder'}
              </button>
            </div>
          </form>
        </div>
      ) : null}

      {modal === 'delete' && fileToDelete ? (
        <div className="modal-backdrop" role="presentation">
          <div className="modal" role="alertdialog" aria-label="Hapus berkas">
            <div className="modal-heading">
              <h2>{fileToDelete.kind === 'folder' ? 'Hapus folder ini?' : 'Hapus berkas ini?'}</h2>
              <button
                type="button"
                className="icon-button"
                onClick={() => setModal(null)}
                aria-label="Tutup"
              >
                <Icon name="x" size={18} />
              </button>
            </div>
            <p>
              {fileToDelete.kind === 'folder'
                ? `“${fileToDelete.name}” beserta seluruh isi dan subfoldernya akan dihapus${demo ? ' dari daftar demo' : ' dari penyimpanan'}.`
                : `“${fileToDelete.name}” (${formatBytes(fileToDelete.size)}) akan dihapus${demo ? ' dari daftar demo' : ' dari penyimpanan'}.`}
              {' '}Tindakan ini tidak bisa dibatalkan.
            </p>
            <div className="modal-actions">
              <button type="button" className="button button-secondary" onClick={() => setModal(null)}>
                Batal
              </button>
              <button
                type="button"
                className="button button-danger"
                onClick={handleDelete}
                disabled={busy}
              >
                {busy ? 'Menghapus…' : fileToDelete.kind === 'folder' ? 'Hapus folder' : 'Hapus berkas'}
              </button>
            </div>
          </div>
        </div>
      ) : null}

      {modal === 'remove-account' && accountToRemove ? (
        <div className="modal-backdrop" role="presentation">
          <div className="modal" role="alertdialog" aria-label="Hapus akun">
            <div className="modal-heading">
              <h2>Hapus akun ini?</h2>
              <button type="button" className="icon-button" onClick={() => setModal(null)} aria-label="Tutup">
                <Icon name="x" size={18} />
              </button>
            </div>
            <p>
              “{accountToRemove.label}” akan dihapus dari perangkat ini:
              kredensial, sesi login, dan daftar berkas lokalnya dibuang.
              Channel privat dan berkas terenkripsi di Telegram tidak dihapus;
              akun bisa ditambahkan lagi dan dibuka dengan passphrase yang sama.
            </p>
            <div className="modal-actions">
              <button type="button" className="button button-secondary" onClick={() => setModal(null)}>
                Batal
              </button>
              <button type="button" className="button button-danger" onClick={handleRemoveAccount} disabled={busy}>
                {busy ? 'Menghapus…' : 'Hapus akun'}
              </button>
            </div>
          </div>
        </div>
      ) : null}

      {modal === 'delete-selected' ? (
        <div className="modal-backdrop" role="presentation">
          <div className="modal" role="alertdialog" aria-label="Hapus berkas terpilih">
            <div className="modal-heading">
              <h2>Hapus {selectedIds.length} item?</h2>
              <button
                type="button"
                className="icon-button"
                onClick={() => setModal(null)}
                aria-label="Tutup"
              >
                <Icon name="x" size={18} />
              </button>
            </div>
            <p>
              Item terpilih akan dihapus{demo ? ' dari daftar demo' : ' dari penyimpanan'}.
              Folder terpilih ikut menghapus seluruh isinya. Tindakan ini
              tidak bisa dibatalkan.
            </p>
            <div className="modal-actions">
              <button type="button" className="button button-secondary" onClick={() => setModal(null)}>
                Batal
              </button>
              <button
                type="button"
                className="button button-danger"
                onClick={handleDeleteSelected}
                disabled={busy}
              >
                {busy ? 'Menghapus…' : 'Hapus semua'}
              </button>
            </div>
          </div>
        </div>
      ) : null}
      </div>
    </>
  );
}
