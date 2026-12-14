import { useEffect, useMemo, useRef, useState } from 'react';
import { invoke } from '@tauri-apps/api/core';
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
 *   lock_vault        {}
 *   list_files        { folderId: string | null } -> FileEntry[] (isi 1 folder)
 *   create_folder     { name: string, parentId: string | null } -> FileEntry
 *   upload_file       { localPath: string, folderId: string | null } -> FileEntry
 *   download_file     { fileId: string, destPath: string } -> string (path akhir)
 *   delete_file       { fileId: string }
 *   list_accounts     {} -> { accounts: AccountInfo[], activeId }
 *   add_account       { label: string | null } -> AccountsState (akun baru aktif)
 *   switch_account    { accountId: string } -> AccountsState
 *   remove_account    { accountId: string } -> AccountsState (data lokal saja)
 * AccountInfo: { id, label, phone, active, hasCredentials }
 * Tiap akun terpisah: kredensial, sesi, channel privat, manifest,
 * indeks lokal, dan passphrase-nya sendiri.
 * LoginStep: { step: 'code_required' }
 *          | { step: 'password_required', hint?: string | null }
 *          | { step: 'done' }
 * FileEntry: { id, name, folderId, kind: 'file'|'folder', isFolder, size,
 *              mime, createdAt, modifiedAt (detik Unix), encrypted }
 *
 * Unggah/unduh memakai dialog file Tauri untuk memilih path; isi berkas
 * tidak pernah melewati frontend sebagai byte array. Backend belum
 * mengirim event progres, jadi status transfer tampil tak-tentu
 * (berjalan -> selesai/gagal), bukan persen karangan.
 *
 * Bila backend Tauri tidak terdeteksi (mis. dibuka di browser biasa),
 * aplikasi berjalan dalam mode demo lokal yang diberi label jelas:
 * data contoh hanya di memori dan tidak ada koneksi ke Telegram.
 * api_hash dan passphrase tidak pernah disimpan di localStorage.
 */

const isTauri =
  typeof window !== 'undefined' && '__TAURI_INTERNALS__' in window;

async function callBackend(command, args = {}) {
  if (!isTauri) throw new Error('Backend Tauri tidak terdeteksi.');
  return invoke(command, args);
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
  dots: 'M12 5h.01M12 12h.01M12 19h.01',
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
};

function Icon({ name, size = 18 }) {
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
  { id: 'demo-9', name: 'Private.apk', size: 30_103_039, modifiedAt: '2026-12-14T23:45:00', folderId: null, encrypted: true },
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
    modifiedAt: raw.modifiedAt ?? null,
    folderId: raw.folderId ?? null,
    kind: 'file',
    encrypted: raw.encrypted !== false,
  };
}

function normalizeFolder(raw) {
  return {
    kind: 'folder',
    id: String(raw.id),
    name: raw.name ?? 'Folder',
    parentId: raw.folderId ?? raw.parentId ?? null,
  };
}

function baseName(path) {
  return String(path).split(/[\\/]/).filter(Boolean).pop() || String(path);
}

let transferCounter = 0;
function nextTransferId() {
  transferCounter += 1;
  return `transfer-${Date.now()}-${transferCounter}`;
}

export default function App() {
  const demo = !isTauri;

  // Alur layar: setup -> phone -> otp -> twofa (bila perlu) -> passphrase -> manager
  const [screen, setScreen] = useState('setup');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');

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

  const [folders, setFolders] = useState(demo ? DEMO_FOLDERS : []);
  const [files, setFiles] = useState(demo ? DEMO_FILES : []);
  const [activeFolder, setActiveFolder] = useState('all');
  const [view, setView] = useState('list');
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
  const [tab, setTab] = useState('berkas'); // berkas | transfer | pengaturan
  const [selectedIds, setSelectedIds] = useState([]);
  const [menuId, setMenuId] = useState(null);
  const [fabOpen, setFabOpen] = useState(false);
  const [category, setCategory] = useState('semua');
  const [formatMenuOpen, setFormatMenuOpen] = useState(false);
  const [accounts, setAccounts] = useState(demo ? DEMO_ACCOUNTS : []);
  const [activeAccountId, setActiveAccountId] = useState(demo ? 'demo-akun-1' : null);
  const [accountToRemove, setAccountToRemove] = useState(null);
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

  // Tema yang benar-benar tampil (system sudah diterjemahkan), untuk
  // ikon matahari/bulan di header.
  const [resolvedTheme, setResolvedTheme] = useState('light');

  useEffect(() => {
    const media = window.matchMedia('(prefers-color-scheme: dark)');
    const apply = () => {
      const resolved = theme === 'system' ? (media.matches ? 'dark' : 'light') : theme;
      document.documentElement.dataset.theme = resolved;
      document.documentElement.style.colorScheme = resolved;
      setResolvedTheme(resolved);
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

  useEffect(() => {
    if (screen !== 'otp' || resendIn <= 0) return undefined;
    const timer = setTimeout(() => setResendIn((value) => value - 1), 1000);
    return () => clearTimeout(timer);
  }, [screen, resendIn]);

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

  function goTo(next) {
    setError('');
    setScreen(next);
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
      setNotice('Kode baru sudah diminta. Cek aplikasi Telegram.');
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
      setPassphrase('');
      setPassphraseConfirm('');
      setBusy(false);
      goTo('manager');
      setNotice('');
    } catch (err) {
      fail(`Gagal membuka brankas: ${err?.message || err}`);
    }
  }

  async function handleLock() {
    setError('');
    try {
      if (!demo) await callBackend('lock_vault');
    } catch (err) {
      setNotice(`Backend belum mengunci brankas: ${err?.message || err}`);
    }
    setPassphraseMode('unlock');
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
    setError('');
    setBusy(true);
    try {
      if (demo) {
        saveDemoSnapshot();
        const n = accounts.length + 1;
        const id = `demo-akun-${Date.now()}`;
        demoDataRef.current[id] = { folders: [], files: [] };
        setAccounts((current) => [
          ...current.map((a) => ({ ...a, active: false })),
          { id, label: `Akun contoh ${n}`, phone: null, active: true, hasCredentials: false },
        ]);
        setActiveAccountId(id);
        loadDemoAccount(id);
        setNotice('Akun contoh baru dibuat. Isi formulir apa saja yang valid untuk melihat alur login-nya.');
        goTo('setup');
      } else {
        const state = await callBackend('add_account', { label: null });
        applyAccountsState(state);
        setNotice('Akun baru dibuat. Masukkan kredensial API dan login untuk akun ini.');
        await routeForActiveAccount();
      }
    } catch (err) {
      setError(`Gagal menambah akun: ${err?.message || err}`);
    } finally {
      setBusy(false);
    }
  }

  async function handleSwitchAccount(account) {
    if (!account || account.id === activeAccountId || busy) return;
    setError('');
    setBusy(true);
    try {
      if (demo) {
        saveDemoSnapshot();
        setAccounts((current) =>
          current.map((a) => ({ ...a, active: a.id === account.id })),
        );
        setActiveAccountId(account.id);
        loadDemoAccount(account.id);
        setNotice(`Sekarang memakai ${account.label} (contoh).`);
        goTo('manager');
      } else {
        const state = await callBackend('switch_account', { accountId: account.id });
        applyAccountsState(state);
        setNotice(`Sekarang memakai ${account.label}. Isi passphrase akun ini.`);
        await routeForActiveAccount();
      }
    } catch (err) {
      setError(`Gagal mengganti akun: ${err?.message || err}`);
    } finally {
      setBusy(false);
    }
  }

  async function handleRemoveAccount() {
    if (!accountToRemove) return;
    const target = accountToRemove;
    setBusy(true);
    setError('');
    try {
      if (demo) {
        saveDemoSnapshot();
        delete demoDataRef.current[target.id];
        let remaining = accounts.filter((a) => a.id !== target.id);
        if (remaining.length === 0) {
          const id = `demo-akun-${Date.now()}`;
          demoDataRef.current[id] = { folders: [], files: [] };
          remaining = [{ id, label: 'Akun contoh 1', phone: null, active: true, hasCredentials: false }];
        }
        const nextActive =
          target.id === activeAccountId ? remaining[0] : remaining.find((a) => a.active) || remaining[0];
        remaining = remaining.map((a) => ({ ...a, active: a.id === nextActive.id }));
        setAccounts(remaining);
        setActiveAccountId(nextActive.id);
        loadDemoAccount(nextActive.id);
        setNotice(`"${target.label}" dihapus dari perangkat ini (contoh).`);
        goTo('manager');
        setTab('pengaturan');
      } else {
        const state = await callBackend('remove_account', { accountId: target.id });
        applyAccountsState(state);
        setNotice(`"${target.label}" dihapus dari perangkat ini. Channel privatnya di Telegram tidak dihapus.`);
        await routeForActiveAccount();
      }
      setAccountToRemove(null);
      setModal(null);
    } catch (err) {
      setError(`Gagal menghapus akun: ${err?.message || err}`);
    } finally {
      setBusy(false);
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
        updateTransfer(id, { progress: 100, status: 'selesai' });
        if (onDone) onDone();
      } else {
        updateTransfer(id, { progress: Math.round(progress), status: 'berjalan' });
      }
    }, 280);
    timersRef.current.push(timer);
  }

  function addTransfer(name, kind, size = 0) {
    const id = nextTransferId();
    setTransfers((current) => [
      { id, name, kind, size, progress: demo ? 0 : null, status: 'berjalan' },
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
          },
          ...current,
        ]);
        setNotice(`"${file.name}" masuk daftar demo saja.`);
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
        // eslint-disable-next-line no-await-in-loop
        const created = await callBackend('upload_file', { localPath, folderId });
        updateTransfer(id, {
          progress: 100,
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
        setNotice(`Ini demo, jadi "${file.name}" tidak diunduh.`);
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
      });
      updateTransfer(id, { progress: 100, status: 'selesai' });
      setNotice(`Berkas tersimpan di: ${savedPath || destPath}`);
    } catch (err) {
      updateTransfer(id, { status: 'gagal' });
      setError(`Gagal mengunduh "${file.name}": ${err?.message || err}`);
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
      } else {
        setFiles((current) => current.filter((file) => file.id !== target.id));
      }
      setModal(null);
      setFileToDelete(null);
      setNotice(`"${target.name}" dihapus.`);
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
      setNotice(`Folder virtual "${name}" dibuat.`);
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

  async function handleDeleteSelected() {
    if (selectedFiles.length === 0) return;
    setBusy(true);
    setError('');
    try {
      if (!demo) {
        for (const file of selectedFiles) {
          // eslint-disable-next-line no-await-in-loop
          await callBackend('delete_file', { fileId: file.id });
        }
        await loadLibrary();
      } else {
        const ids = new Set(selectedFiles.map((file) => file.id));
        setFiles((current) => current.filter((file) => !ids.has(file.id)));
      }
      setNotice(`${selectedFiles.length} berkas dihapus.`);
      setSelectedIds([]);
      setModal(null);
    } catch (err) {
      setError(`Gagal menghapus berkas terpilih: ${err?.message || err}`);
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
      onClick={() => setTheme(resolvedTheme === 'dark' ? 'light' : 'dark')}
      aria-label={resolvedTheme === 'dark' ? 'Ganti ke mode terang' : 'Ganti ke mode gelap'}
      title={resolvedTheme === 'dark' ? 'Mode terang' : 'Mode gelap'}
    >
      <Icon name={resolvedTheme === 'dark' ? 'sun' : 'moon'} size={21} />
    </button>
  );

  function authShell(title, description, children) {
    return (
      <div className="auth-page">
        <header className="auth-topbar">
          <div className="brand">
            <img className="brand-mark" src={incognitoIcon} alt="" width={34} height={34} />
            <span>Private</span>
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
      <form className="auth-form" onSubmit={handlePassphrase}>
        <div className="encryption-note">
          <Icon name="shield" size={20} />
          <p>
            Passphrase tidak disimpan. Kalau lupa, berkasnya tidak bisa dibuka lagi.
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
          hint: 'Contoh frasa: kuda-baterai-benar-panjang. Hindari tanggal lahir dan nama.',
        })}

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
      </form>,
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
    const kind = fileKind(entry.name);
    return (
      <span className={`entry-icon ${kind.tone}${large ? ' large' : ''}`}>
        <Icon name={kind.icon} size={large ? 30 : 22} />
        <small>{extensionOf(entry.name)}</small>
      </span>
    );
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
        ) : (
          <>
            <button
              type="button"
              onClick={() => {
                setMenuId(null);
                handleDownload(entry);
              }}
            >
              <Icon name="download" size={17} /> Unduh
            </button>
            <button type="button" onClick={() => toggleSelect(entry.id)}>
              <Icon name="check" size={17} />
              {selectedIds.includes(entry.id) ? 'Batalkan pilihan' : 'Pilih berkas'}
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
          </>
        )}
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
          onClick={() => {
            if (selectedIds.length > 0 && entry.kind !== 'folder') toggleSelect(entry.id);
            else if (entry.kind === 'folder') openFolder(entry.id);
            else setMenuId(menuId === entry.id ? null : entry.id);
          }}
          aria-label={entry.kind === 'folder' ? `Buka folder ${entry.name}` : entry.name}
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
            className="icon-button dots-button"
            onClick={() => setMenuId(menuId === entry.id ? null : entry.id)}
            aria-label={`Menu ${entry.name}`}
            aria-expanded={menuId === entry.id}
          >
            <Icon name="dots" size={20} />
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
          onClick={() => {
            if (selectedIds.length > 0 && entry.kind !== 'folder') toggleSelect(entry.id);
            else if (entry.kind === 'folder') openFolder(entry.id);
            else setMenuId(menuId === entry.id ? null : entry.id);
          }}
          aria-label={entry.kind === 'folder' ? `Buka folder ${entry.name}` : entry.name}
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
            className="icon-button dots-button"
            onClick={() => setMenuId(menuId === entry.id ? null : entry.id)}
            aria-label={`Menu ${entry.name}`}
            aria-expanded={menuId === entry.id}
          >
            <Icon name="dots" size={19} />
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
    .sort((a, b) => new Date(b.modifiedAt) - new Date(a.modifiedAt))
    .slice(0, 6);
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
    <div className="app-shell">
      <header className="fm-topbar">
        <div className="brand">
          <img className="brand-mark" src={incognitoIcon} alt="" width={34} height={34} />
          <span>Private</span>
          {demo ? <span className="demo-badge">Demo lokal</span> : null}
        </div>
        <span className="topbar-actions">
          <span className="encryption-status">
            <Icon name="lock" size={15} />
            Terenkripsi
          </span>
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
                  <button type="button" className="avatar-user" onClick={() => setTab('pengaturan')} aria-label="Buka pengaturan akun"><Icon name="user" size={22} /></button>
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
                    onClick={() => setView(view === 'grid' ? 'list' : 'grid')}
                    aria-label={view === 'grid' ? 'Tampilkan folder sebagai daftar' : 'Tampilkan folder sebagai kisi'}
                    title={view === 'grid' ? 'Daftar' : 'Kisi'}
                  >
                    <ViewIcon name={view === 'grid' ? 'list' : 'grid'} size={22} />
                  </button>
                </div>
                <div className="home-folders">
                  {rootFolders.map((folder) => (
                    <button type="button" key={folder.id} className="home-folder" onClick={() => openFolder(folder.id)}>
                      <span className="home-folder-icon"><Icon name="folder" size={30} /></span>
                      <strong>{folder.name}</strong>
                      <small>{files.filter((f) => f.folderId === folder.id).length} berkas</small>
                    </button>
                  ))}
                </div>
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
                    className={view === 'list' ? 'toggle-button active' : 'toggle-button'}
                    onClick={() => setView('list')}
                    aria-pressed={view === 'list'}
                    aria-label="Tampilan daftar"
                    title="Daftar"
                  >
                    <ViewIcon name="list" size={20} />
                  </button>
                  <button
                    type="button"
                    className={view === 'grid' ? 'toggle-button active' : 'toggle-button'}
                    onClick={() => setView('grid')}
                    aria-pressed={view === 'grid'}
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
            ) : view === 'list' ? (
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
                      <span className="transfer-size">{formatBytes(item.size)}</span>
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
                    onClick={() => setTheme(value)}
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
              <button type="button" className="settings-row button-row" onClick={handleLock}>
                <span className="entry-icon pdf"><Icon name="lock" size={22} /></span>
                <span className="settings-text">
                  <strong>Kunci brankas</strong>
                  <small>Passphrase diminta lagi untuk membuka berkas.</small>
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
        <div className="selection-bar" role="toolbar" aria-label="Berkas terpilih">
          <button
            type="button"
            className="icon-button"
            onClick={() => setSelectedIds([])}
            aria-label="Batalkan pilihan"
          >
            <Icon name="x" size={19} />
          </button>
          <strong>{selectedIds.length} terpilih</strong>
          <button
            type="button"
            className="selection-action"
            onClick={() => selectedFiles.forEach((file) => handleDownload(file))}
          >
            <Icon name="download" size={18} /> Unduh
          </button>
          <button
            type="button"
            className="selection-action danger"
            onClick={() => setModal('delete-selected')}
          >
            <Icon name="trash" size={18} /> Hapus
          </button>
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
          onClick={() => setTab('berkas')}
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
          className="bottom-nav-plus"
          onClick={() => { setTab('berkas'); setFabOpen((v) => !v); }}
          aria-label="Tambah berkas atau folder"
          aria-expanded={fabOpen}
        >
          <Icon name="plus" size={26} />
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
        <button type="button" className="bottom-nav-item" onClick={handleLock}>
          <Icon name="lock" size={22} />
          <span>Kunci</span>
        </button>
      </nav>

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
              <h2>Hapus berkas ini?</h2>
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
              “{fileToDelete.name}” ({formatBytes(fileToDelete.size)}) akan dihapus
              {demo ? ' dari daftar demo' : ' dari penyimpanan'}. Tindakan ini tidak
              bisa dibatalkan.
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
                {busy ? 'Menghapus…' : 'Hapus berkas'}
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
              <h2>Hapus {selectedIds.length} berkas?</h2>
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
              Berkas terpilih akan dihapus{demo ? ' dari daftar demo' : ' dari penyimpanan'}.
              Tindakan ini tidak bisa dibatalkan.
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
  );
}
