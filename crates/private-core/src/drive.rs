//! High-level vault operations tying crypto + manifest + index + Telegram.
//!
//! Channel layout (all documents, opaque names/captions):
//! - `private_vault_header.json` — [`VaultHeader`] JSON (salt + verifier only)
//! - `private_<vault_id>_manifest-<revision>.bin` — encrypted manifest
//! - `private_<file_id>_part-<index>.bin` — encrypted file parts
//!
//! Known limitation: a part is encrypted/decrypted in memory as one blob, so
//! a near-1.9 GB part needs roughly 2x its size in RAM. Segmented streaming
//! AEAD is the planned fix before shipping large-file support on low-RAM
//! phones; files up to a few hundred MB are fine as-is.

use crate::chunk::{manifest_document_name, part_document_name, plan_chunks, thumb_document_name};
use crate::crypto::{
    decrypt_chunk, encrypt_chunk, random_key, sha256_hex, unwrap_file_key, wrap_file_key, Key32,
    VaultHeader,
};
use crate::error::{Error, Result};
use crate::index::Index;
use crate::manifest::{Entry, EntryKind, Manifest, PartRef};
use crate::telegram::TelegramDrive;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

pub const HEADER_DOCUMENT_NAME: &str = "private_vault_header.json";
/// How many recent channel documents to scan when discovering a vault.
/// The header is the oldest document in the channel, so this must cover
/// every part ever uploaded or a fresh device would miss the header and
/// try to create a second vault, orphaning the first. Scanning is
/// caption-only; correctness wins over speed here, so there is no
/// finite cap: a cap would silently turn "header beyond the cap" into
/// "no vault" and let a new empty vault win over the old one.
const DISCOVERY_SCAN_LIMIT: usize = usize::MAX;

#[derive(Debug, Clone, Copy)]
pub struct Progress {
    pub done_bytes: u64,
    pub total_bytes: u64,
    pub part_index: u32,
    pub part_count: u32,
}

pub struct Vault {
    tg: TelegramDrive,
    master: Key32,
    header: VaultHeader,
    header_message_id: Option<i32>,
    manifest: Manifest,
    manifest_message_id: Option<i32>,
    index: Index,
    work_dir: PathBuf,
}

/// Header yang diunduh kosong berarti unggahan pertama terputus sebelum
/// isi tertulis: belum ada vault, bukan JSON rusak. `None` = perlakukan
/// sebagai brankas baru (regresi error EOF 2026-12-15).
fn parse_header_bytes(bytes: &[u8]) -> Result<Option<VaultHeader>> {
    if bytes.iter().all(|b| b.is_ascii_whitespace()) {
        return Ok(None);
    }
    Ok(Some(serde_json::from_slice(bytes)?))
}

/// Manifest yang diunduh kosong / belum ada juga berarti brankas baru:
/// `None` = buat manifest terenkripsi kosong lalu unggah.
/// Caption dokumen manifest vault mana pun (termasuk vault lama hasil
/// percobaan pertama): `private_<vault_id>_manifest-<revision>.bin`.
fn is_manifest_caption(caption: &str) -> bool {
    caption
        .strip_prefix("private_")
        .and_then(|rest| rest.split_once("_manifest-"))
        .map(|(vault_id, rev)| {
            !vault_id.is_empty()
                && rev
                    .strip_suffix(".bin")
                    .map(|r| !r.is_empty() && r.chars().all(|c| c.is_ascii_digit()))
                    .unwrap_or(false)
        })
        .unwrap_or(false)
}

/// Dokumen yang harus hilang saat reset brankas: semua header dan semua
/// manifest (vault lama maupun baru), bukan dokumen berkas. Berkas lama
/// tetap ada sebagai part terenkripsi yatim dan tidak bisa dibuka lagi
/// karena kunci manifest-nya hilang; UI wajib memperingatkan itu.
fn select_reset_document_ids(documents: &[(i32, String, String)]) -> Vec<i32> {
    documents
        .iter()
        .filter(|(_, caption, file_name)| {
            caption == HEADER_DOCUMENT_NAME
                || file_name == HEADER_DOCUMENT_NAME
                || is_manifest_caption(caption)
                || is_manifest_caption(file_name)
        })
        .map(|(id, _, _)| *id)
        .collect()
}

/// Dokumen channel cocok dengan nama yang dicari bila caption ATAU
/// nama berkas dokumennya sama. Caption saja tidak cukup: caption
/// yang hilang/berubah membuat manifest berisi terlewat dan brankas
/// terbaca kosong (2026-12-15), padahal nama berkasnya tetap ada.
fn document_name_matches(caption: &str, file_name: &str, wanted: &str) -> bool {
    caption == wanted || file_name == wanted
}

/// Revisi manifest dari caption atau nama berkas dokumen vault ini.
fn manifest_revision_of(caption: &str, file_name: &str, vault_id: &str) -> Option<u64> {
    let prefix = format!("private_{vault_id}_manifest-");
    [caption, file_name].iter().find_map(|name| {
        name.strip_prefix(&prefix)
            .and_then(|rest| rest.strip_suffix(".bin"))
            .and_then(|rev| rev.parse::<u64>().ok())
    })
}

/// Dokumen manifest satu vault dari hasil SATU pindaian channel.
/// Membuka brankas dulu memindai seluruh pesan channel berkali-kali
/// (cari header, lalu cari manifest per header yang terbuka) dan
/// mengunduh semua revisi manifest; makin banyak berkas/revisi,
/// makin lama sidik jari terasa "dibaca" padahal yang lama adalah
/// penemuan sesudahnya. Sekarang satu pindaian dipakai bersama.
fn manifest_documents_from(documents: &[(i32, String, String)], vault_id: &str) -> Vec<(i32, u64)> {
    let mut docs: Vec<(i32, u64)> = documents
        .iter()
        .filter_map(|(id, caption, file_name)| {
            manifest_revision_of(caption, file_name, vault_id).map(|rev| (*id, rev))
        })
        .collect();
    docs.sort_by_key(|(_, rev)| *rev);
    docs
}

/// Apakah hasil unduhan kelompok revisi tertinggi sudah cukup
/// menentukan manifest, tanpa mengunduh revisi lama: revisi
/// tertinggi yang berisi (atau tombstone sah) selalu menang atas
/// revisi lama (lihat pick_manifest_revision). Revisi lama hanya
/// perlu diunduh bila kelompok tertinggi kosong/gagal semua,
/// yaitu jalur pemulihan manifest kosong yang terunggah belakangan.
fn highest_revision_decides(downloaded: &[(i32, u64, Option<Manifest>)]) -> bool {
    downloaded.iter().any(|(_, _, manifest)| {
        manifest
            .as_ref()
            .map(|m| m.visible_count() > 0 || !m.entries.is_empty())
            .unwrap_or(false)
    })
}

fn manifest_from_download(
    master: &Key32,
    vault_id: &str,
    bytes: &[u8],
) -> Result<Option<Manifest>> {
    if bytes.iter().all(|b| b.is_ascii_whitespace()) {
        return Ok(None);
    }
    let (manifest, was_empty) = Manifest::decode_or_empty(master, vault_id, bytes)?;
    // Isi JSON kosong di dalam blob yang sah juga brankas baru.
    Ok(if was_empty { None } else { Some(manifest) })
}

/// Skor kekayaan manifest untuk memilih vault yang benar di antara
/// header/channel sisa percobaan lama yang sama-sama terbuka dengan
/// passphrase yang sama: berkas terlihat dulu, lalu semua entri
/// terlihat, revisi, dan waktu ubah terakhir. Vault kosong yang lebih
/// baru tidak boleh mengalahkan vault lama yang berisi folder/berkas
/// (folder "hilang" sesudah install ulang, 2026-12-15).
pub fn manifest_score(manifest: &Manifest) -> (usize, usize, u64, i64) {
    let files = manifest
        .entries
        .iter()
        .filter(|e| !e.deleted && e.kind == EntryKind::File)
        .count();
    (
        files,
        manifest.visible_count(),
        manifest.revision,
        manifest.updated_at,
    )
}

/// Keputusan sesudah mencoba semua header yang bisa dibuka di satu
/// channel: kegagalan membaca manifest satu vault (list_documents /
/// unduh / dekripsi error) TIDAK boleh ditelan hanya karena vault
/// lain berhasil dibuka — yang berhasil bisa jadi vault kosong sisa
/// percobaan terakhir, dan memilihnya membuat isi vault yang gagal
/// dibaca terlihat hilang. Error naik; user mencoba lagi sesudah
/// koneksi membaik, bukan disuguhi brankas kosong.
fn ensure_no_manifest_candidate_failed<T>(
    candidates: Vec<T>,
    failure: Option<Error>,
) -> Result<Vec<T>> {
    // Satu vault/dokumen gagal dibaca tidak boleh menggagalkan
    // total bila vault lain di channel yang sama berhasil dibuka
    // (unduhan 0 byte satu header, 2026-12-15). Yang dipilih
    // tetap yang paling berisi di antara yang berhasil; error
    // hanya naik bila tidak ada satu pun yang bisa dibuka.
    if !candidates.is_empty() {
        return Ok(candidates);
    }
    match failure {
        Some(e) => Err(Error::Telegram(format!(
            "Isi brankas di channel tidak bisa diperiksa ({e}). Brankas kosong tidak dibuat agar isi lama tidak tertimpa; periksa internet lalu coba lagi."
        ))),
        None => Err(Error::Manifest(
            "tidak ada manifest yang bisa dibaca".into(),
        )),
    }
}

/// Pilih dokumen manifest yang dipakai dari semua revisi di channel.
/// Normalnya revisi tertinggi. Pengecualian pemulihan: revisi
/// tertinggi yang benar-benar kosong (0 entri, termasuk dokumen
/// kosong) TIDAK boleh menyembunyikan revisi lama yang berisi —
/// itu pola "folder/berkas hilang sesudah kunci/buka lagi"
/// (2026-12-15), misalnya manifest kosong terunggah di atas isi.
/// Manifest hasil hapus-semua yang sah berisi tombstone (entri > 0,
/// terlihat 0) dan tetap menang, jadi berkas yang memang dihapus
/// tidak hidup lagi. Mengembalikan (indeks terpilih, perlu_sembuh):
/// perlu_sembuh berarti manifest terpilih diunggah ulang sebagai
/// revisi baru di atas yang kosong agar pembukaan berikutnya
/// langsung menemukan isi yang sama.
fn pick_manifest_revision(docs: &[(u64, usize, usize)]) -> (usize, bool) {
    // docs: (revision, visible_count, entries_len); tidak kosong.
    let highest = docs.iter().map(|d| d.0).max().unwrap_or(0);
    // Di antara revisi tertinggi, yang berisi menang atas yang kosong
    // (dua dokumen bisa berbagi nomor revisi yang sama).
    let mut best_top: Option<usize> = None;
    for (i, d) in docs.iter().enumerate() {
        if d.0 == highest && best_top.map(|b| d.1 > docs[b].1).unwrap_or(true) {
            best_top = Some(i);
        }
    }
    let top = best_top.expect("docs tidak kosong");
    if docs[top].1 > 0 || docs[top].2 > 0 {
        // Berisi, atau tombstone hasil hapus yang sah.
        let heal = docs.iter().any(|d| d.0 == highest && d.2 == 0 && d.1 == 0) && docs[top].1 > 0;
        return (top, heal);
    }
    // Revisi tertinggi kosong total: cari revisi lama paling berisi.
    let mut richest: Option<usize> = None;
    for (i, d) in docs.iter().enumerate() {
        if d.1 > 0
            && richest
                .map(|b| (d.1, d.0) > (docs[b].1, docs[b].0))
                .unwrap_or(true)
        {
            richest = Some(i);
        }
    }
    match richest {
        Some(i) => (i, true),
        None => (top, false),
    }
}

/// Indeks chunk khusus thumbnail: AAD-nya beda dari semua part
/// berkas asli, jadi thumbnail tidak bisa tertukar dengan isi.
pub const THUMB_CHUNK_INDEX: u32 = u32::MAX;
/// Batas byte thumbnail yang diterima (JPEG kecil ±320px).
pub const THUMB_MAX_PLAIN_BYTES: usize = 1024 * 1024;

/// Gabungkan entri berkas dari manifest lain ke manifest terpilih.
/// `transform` menyesuaikan tiap berkas sebelum masuk (bungkus ulang
/// kunci ke master terpilih, salin part antar-channel, dst) dan
/// mengembalikan `None` untuk melewati berkas yang gagal. Folder
/// digabung dulu dengan peta induk; berkas yang induknya tidak
/// ketemu dipulihkan ke root, nama bentrok diberi akhiran
/// " (pulih)" — pemulihan tidak boleh menghilangkan berkas hanya
/// karena nama/induknya bentrok. Mengembalikan jumlah berkas masuk.
fn merge_file_entries<F>(
    chosen: &mut Manifest,
    other: &Manifest,
    folder_map: &std::collections::HashMap<String, String>,
    mut transform: F,
) -> usize
where
    F: FnMut(&Entry) -> Option<Entry>,
{
    let mut added = 0;
    for entry in &other.entries {
        if entry.kind != EntryKind::File || entry.deleted {
            continue;
        }
        if chosen.get(&entry.id).is_some() {
            continue;
        }
        let Some(mut recovered) = transform(entry) else {
            continue;
        };
        recovered.parent_id = match &entry.parent_id {
            None => None,
            Some(pid) => folder_map.get(pid).cloned(),
        };
        // Nama bentrok di folder tujuan: beri akhiran, jangan buang.
        let mut name = recovered.name.clone();
        let mut suffix = 1;
        while chosen.entries.iter().any(|e| {
            !e.deleted && e.parent_id == recovered.parent_id && e.name.eq_ignore_ascii_case(&name)
        }) {
            suffix += 1;
            name = if suffix == 2 {
                format!("{} (pulih)", recovered.name)
            } else {
                format!("{} (pulih {suffix})", recovered.name)
            };
        }
        recovered.name = name;
        if chosen.add(recovered).is_ok() {
            added += 1;
        }
    }
    added
}

/// Bungkus ulang kunci berkas dari master vault asal ke master
/// vault terpilih, agar berkas hasil gabungan tetap bisa dibuka.
/// `None` bila kunci terbungkusnya hilang/rusak.
fn rewrap_entry_key(entry: &Entry, from: &Key32, to: &Key32) -> Option<Entry> {
    let wrapped = entry.wrapped_key_b64.as_deref()?;
    let file_key = unwrap_file_key(from, &entry.id, wrapped).ok()?;
    let mut recovered = entry.clone();
    recovered.wrapped_key_b64 = Some(wrap_file_key(to, &entry.id, &file_key).ok()?);
    Some(recovered)
}

/// Bungkus ulang semua kunci berkas manifest dari master lama ke
/// master baru (ganti passphrase). Berkas terlihat yang kuncinya
/// gagal dibuka menggagalkan seluruh proses sebelum apa pun
/// diunggah; tombstone yang kuncinya rusak dibersihkan saja karena
/// dokumennya sudah dihapus dari channel.
fn rewrap_manifest_keys(manifest: &Manifest, from: &Key32, to: &Key32) -> Result<Manifest> {
    let mut next = manifest.clone();
    for entry in &mut next.entries {
        let Some(wrapped) = entry.wrapped_key_b64.clone() else {
            continue;
        };
        match unwrap_file_key(from, &entry.id, &wrapped) {
            Ok(file_key) => {
                entry.wrapped_key_b64 = Some(wrap_file_key(to, &entry.id, &file_key)?);
            }
            Err(e) => {
                if entry.deleted {
                    entry.wrapped_key_b64 = None;
                } else {
                    return Err(Error::Crypto(format!(
                        "kunci berkas \"{}\" tidak bisa dibungkus ulang ({e}); passphrase tidak diganti",
                        entry.name
                    )));
                }
            }
        }
    }
    next.touch_for_rekey();
    Ok(next)
}

/// Nama aman untuk satu segmen path di dalam ZIP: pemisah path dan
/// titik-titik dibuang agar isi folder tidak bisa keluar dari folder
/// tujuan saat ZIP dibuka aplikasi lain.
fn zip_segment(name: &str) -> String {
    let cleaned: String = name
        .chars()
        .map(|c| {
            if matches!(c, '/' | '\\') || c.is_control() {
                '_'
            } else {
                c
            }
        })
        .collect();
    let cleaned = cleaned.trim().trim_matches('.').trim().to_string();
    if cleaned.is_empty() {
        "tanpa-nama".to_string()
    } else {
        cleaned
    }
}

impl Vault {
    /// Create a brand-new vault in the already-selected private channel.
    /// Fails if a vault header already exists in the channel (use
    /// [`Vault::open_existing`] instead) so we never orphan an old vault.
    pub async fn create_new(
        tg: TelegramDrive,
        passphrase: &str,
        index_path: &Path,
        work_dir: &Path,
    ) -> Result<Self> {
        if Self::find_header_message(&tg).await?.is_some() {
            return Err(Error::InvalidInput(
                "channel already contains a vault header; open the existing vault".into(),
            ));
        }
        Self::initialize(tg, passphrase, index_path, work_dir, None).await
    }

    /// Buat header + manifest terenkripsi baru lalu unggah keduanya.
    /// `stale_header_id` adalah dokumen header kosong sisa percobaan
    /// pertama yang terputus; dihapus best-effort sesudah header baru
    /// terunggah agar penemuan berikutnya tidak menemukannya lagi.
    async fn initialize(
        tg: TelegramDrive,
        passphrase: &str,
        index_path: &Path,
        work_dir: &Path,
        stale_header_id: Option<i32>,
    ) -> Result<Self> {
        let (header, master) = VaultHeader::create(passphrase)?;
        std::fs::create_dir_all(work_dir)?;
        let header_path = work_dir.join(HEADER_DOCUMENT_NAME);
        std::fs::write(&header_path, serde_json::to_vec_pretty(&header)?)?;
        let header_message_id = tg
            .upload_document(&header_path, HEADER_DOCUMENT_NAME)
            .await?;
        let _ = std::fs::remove_file(&header_path);
        if let Some(stale_id) = stale_header_id {
            let _ = tg.delete_messages(&[stale_id]).await;
        }

        let manifest = Manifest::new(&header.vault_id);
        let mut index = Index::open(index_path)?;
        index.replace_all(&manifest)?;
        let mut vault = Self {
            tg,
            master,
            header,
            header_message_id: Some(header_message_id),
            manifest,
            manifest_message_id: None,
            index,
            work_dir: work_dir.to_path_buf(),
        };
        vault.push_manifest().await?;
        Ok(vault)
    }

    /// Open the vault already in the channel: download header, verify
    /// passphrase, download the highest-revision manifest, rebuild index.
    ///
    /// Header kosong, manifest belum ada, atau manifest kosong (unggahan
    /// pertama yang terputus di tengah) diperlakukan sebagai brankas
    /// baru: manifest terenkripsi kosong dibuat dan diunggah, bukan
    /// error EOF. Header yang utuh tetap mengunci passphrase: passphrase
    /// salah tetap ditolak sebelum manifest disentuh.
    pub async fn open_existing(
        mut tg: TelegramDrive,
        passphrase: &str,
        index_path: &Path,
        work_dir: &Path,
    ) -> Result<Self> {
        std::fs::create_dir_all(work_dir)?;
        // Coba SEMUA header di channel, bukan hanya yang pertama cocok:
        // percobaan pembuatan brankas sebelumnya bisa meninggalkan
        // beberapa header, dan passphrase yang sama bisa membuka lebih
        // dari satu. Yang dipakai adalah yang manifest-nya paling
        // berisi (lihat manifest_score), bukan yang terbaru — vault
        // kosong sisa percobaan terakhir tidak boleh menyembunyikan
        // folder/berkas vault lama sesudah install ulang.
        // Satu pindaian seluruh channel untuk header + manifest
        // semua vault kandidat (dulu pindaian penuh diulang per
        // tahap dan per header: buka brankas terasa lama).
        let documents = tg.list_documents(DISCOVERY_SCAN_LIMIT).await?;
        let header_ids: Vec<i32> = documents
            .iter()
            .filter(|(_, caption, file_name)| {
                document_name_matches(caption, file_name, HEADER_DOCUMENT_NAME)
            })
            .map(|(id, _, _)| *id)
            .collect();
        if header_ids.is_empty() {
            return Err(Error::NotFound("vault header in channel".into()));
        }
        let mut first_empty_id: Option<i32> = None;
        let mut saw_valid_header = false;
        let mut header_error: Option<Error> = None;
        let mut unlockable: Vec<(i32, VaultHeader, Key32)> = Vec::new();
        // Header identik (salt+parameter+verifier sama) tidak
        // menjalankan Argon2id 64 MiB lagi: hasilnya pasti sama.
        let mut unlock_cache: std::collections::HashMap<String, Option<Key32>> =
            std::collections::HashMap::new();
        for header_message_id in header_ids {
            let header_path = work_dir.join(HEADER_DOCUMENT_NAME);
            // Satu dokumen header gagal diunduh (mis. 0 byte
            // sesudah retry) tidak menggagalkan header lain yang
            // bisa dibuka; errornya hanya naik bila tidak ada
            // header yang berhasil dibuka sama sekali.
            let downloaded = async {
                tg.download_document(header_message_id, &header_path)
                    .await?;
                let bytes = std::fs::read(&header_path)?;
                let _ = std::fs::remove_file(&header_path);
                parse_header_bytes(&bytes)
            }
            .await;
            let header = match downloaded {
                Ok(Some(header)) => header,
                Ok(None) => {
                    first_empty_id.get_or_insert(header_message_id);
                    continue;
                }
                Err(e) => {
                    if header_error.is_none() {
                        header_error = Some(e);
                    }
                    continue;
                }
            };
            saw_valid_header = true;
            let cache_key = format!(
                "{:?}|{}|{}|{}|{}",
                header.kdf,
                header.salt_b64,
                header.argon2_m_cost_kib,
                header.iterations,
                header.verifier_b64
            );
            let unlocked = match unlock_cache.get(&cache_key) {
                Some(cached) => match cached {
                    Some(master) => Ok(*master),
                    None => Err(Error::WrongPassphrase),
                },
                None => {
                    let result = header.unlock(passphrase);
                    match &result {
                        Ok(master) => {
                            unlock_cache.insert(cache_key, Some(*master));
                        }
                        Err(Error::WrongPassphrase) => {
                            unlock_cache.insert(cache_key, None);
                        }
                        Err(_) => {}
                    }
                    result
                }
            };
            match unlocked {
                Ok(master) => unlockable.push((header_message_id, header, master)),
                // Header dari percobaan lain dengan passphrase beda.
                Err(Error::WrongPassphrase) => continue,
                Err(e) => {
                    if header_error.is_none() {
                        header_error = Some(e);
                    }
                }
            }
        }
        if unlockable.is_empty() {
            if let Some(e) = header_error {
                if !saw_valid_header {
                    return Err(e);
                }
            }
            if !saw_valid_header {
                // Hanya header kosong: belum pernah ada vault yang utuh
                // di channel ini, mulai sebagai brankas baru.
                return Self::initialize(tg, passphrase, index_path, work_dir, first_empty_id)
                    .await;
            }
            return Err(Error::WrongPassphrase);
        }

        struct Candidate {
            header_message_id: i32,
            header: VaultHeader,
            master: Key32,
            manifest: Manifest,
            manifest_message_id: Option<i32>,
            needs_push: bool,
        }
        let mut candidates: Vec<Candidate> = Vec::new();
        let mut last_error: Option<Error> = None;
        for (header_message_id, header, master) in unlockable {
            let candidate = async {
                let mut manifest_message_id = None;
                let mut needs_push = false;
                // Revisi tertinggi diunduh dulu. Bila berisi, revisi
                // lama tidak perlu diunduh (revisi tertinggi yang
                // berisi selalu menang). Bila kelompok tertinggi
                // kosong/gagal semua, barulah revisi lama diperiksa:
                // manifest kosong yang terunggah belakangan tidak
                // boleh menyembunyikan isi revisi sebelumnya (folder
                // hilang sesudah kunci/buka lagi, 2026-12-15).
                let manifest_docs = manifest_documents_from(&documents, &header.vault_id);
                let manifest = if manifest_docs.is_empty() {
                    // Belum ada manifest sama sekali (header
                    // terunggah, manifest belum): brankas baru.
                    needs_push = true;
                    Manifest::new(&header.vault_id)
                } else {
                    let mut downloaded: Vec<(i32, u64, Option<Manifest>)> = Vec::new();
                    let mut manifest_error: Option<Error> = None;
                    let highest_revision = manifest_docs.iter().map(|d| d.1).max().unwrap_or(0);
                    // Kelompok revisi tertinggi dulu, sisanya hanya
                    // bila kelompok itu tidak menentukan (kosong/gagal).
                    let ordered_docs: Vec<&(i32, u64)> = manifest_docs
                        .iter()
                        .filter(|d| d.1 == highest_revision)
                        .collect();
                    let older_docs: Vec<&(i32, u64)> = manifest_docs
                        .iter()
                        .filter(|d| d.1 != highest_revision)
                        .collect();
                    let mut stage = 0;
                    loop {
                        let batch = if stage == 0 {
                            &ordered_docs
                        } else {
                            &older_docs
                        };
                        for (message_id, revision) in batch.iter().copied() {
                            let manifest_path = work_dir.join("manifest-download.bin");
                            // Satu revisi manifest gagal diunduh tidak
                            // menggagalkan revisi lain yang utuh.
                            let fetched = async {
                                tg.download_document(*message_id, &manifest_path).await?;
                                let bytes = std::fs::read(&manifest_path)?;
                                let _ = std::fs::remove_file(&manifest_path);
                                manifest_from_download(&master, &header.vault_id, &bytes)
                            }
                            .await;
                            match fetched {
                                Ok(parsed) => {
                                    downloaded.push((*message_id, *revision, parsed));
                                }
                                Err(e) => {
                                    if manifest_error.is_none() {
                                        manifest_error = Some(e);
                                    }
                                }
                            }
                        }
                        if stage == 0 && !highest_revision_decides(&downloaded) {
                            stage = 1;
                            continue;
                        }
                        break;
                    }
                    if downloaded.is_empty() {
                        if let Some(e) = manifest_error {
                            return Err(e);
                        }
                    }
                    let shape: Vec<(u64, usize, usize)> = downloaded
                        .iter()
                        .map(|(_, revision, manifest)| {
                            (
                                *revision,
                                manifest.as_ref().map(|m| m.visible_count()).unwrap_or(0),
                                manifest.as_ref().map(|m| m.entries.len()).unwrap_or(0),
                            )
                        })
                        .collect();
                    let (picked, heal) = pick_manifest_revision(&shape);
                    let highest_revision = shape.iter().map(|d| d.0).max().unwrap_or(0);
                    let (message_id, _revision, parsed) = downloaded
                        .into_iter()
                        .nth(picked)
                        .expect("indeks terpilih ada");
                    manifest_message_id = Some(message_id);
                    match parsed {
                        Some(mut manifest) => {
                            if heal {
                                // Unggah ulang isi yang dipulihkan
                                // sebagai revisi di atas yang kosong.
                                manifest.revision = highest_revision + 1;
                                needs_push = true;
                            }
                            manifest
                        }
                        // Hanya manifest kosong: mulai kosong,
                        // dokumen kosongnya dihapus oleh push_manifest.
                        None => {
                            needs_push = true;
                            Manifest::new(&header.vault_id)
                        }
                    }
                };
                Ok::<Candidate, Error>(Candidate {
                    header_message_id,
                    header,
                    master,
                    manifest,
                    manifest_message_id,
                    needs_push,
                })
            }
            .await;
            match candidate {
                Ok(candidate) => candidates.push(candidate),
                // Kegagalan satu kandidat dicatat dan dinaikkan di
                // bawah, bukan ditelan: kandidat yang sehat bisa
                // jadi vault kosong, yang gagal bisa yang berisi.
                Err(e) => {
                    if last_error.is_none() {
                        last_error = Some(e);
                    }
                }
            }
        }
        let mut candidates = ensure_no_manifest_candidate_failed(candidates, last_error)?;
        // Paling berisi menang; seri -> header terbaru (id terbesar).
        candidates.sort_by(|a, b| {
            manifest_score(&a.manifest)
                .cmp(&manifest_score(&b.manifest))
                .then_with(|| a.header_message_id.cmp(&b.header_message_id))
        });
        let mut chosen = candidates.pop().expect("candidates tidak kosong");
        // Folder DAN berkas dari vault lain yang se-passphrase di
        // channel yang sama dipulihkan ke vault terpilih: part-nya
        // ada di channel ini, kuncinya dibungkus ulang ke master
        // terpilih. Menggabung folder saja membuat berkasnya tetap
        // terlihat hilang (terbaca 0 dari 6, 2026-12-15).
        let mut merged = 0;
        for other in &candidates {
            let folder_map = chosen.manifest.merge_folders_mapped(&other.manifest);
            let from = other.master;
            let to = chosen.master;
            merged += merge_file_entries(
                &mut chosen.manifest,
                &other.manifest,
                &folder_map,
                |entry| rewrap_entry_key(entry, &from, &to),
            );
        }
        drop(candidates);

        let mut index = Index::open(index_path)?;
        // Pemulihan dari snapshot indeks lokal: manifest channel
        // terbaca lebih sedikit dari yang terakhir terlihat di HP
        // ini pada revisi yang sama/lebih lama. Snapshot adalah
        // salinan sah terakhir (part + kunci terbungkus utuh), jadi
        // isinya digabung kembali dan diunggah sebagai revisi baru,
        // bukan ditolak/ditampilkan kosong. Revisi channel yang
        // lebih baru (hapus sah perangkat lain) tetap menang.
        let mut recovered_from_index = 0;
        if let Ok(Some(snapshot)) = index.load_snapshot() {
            if snapshot.vault_id == chosen.header.vault_id
                && snapshot.revision >= chosen.manifest.revision
                && snapshot.visible_count() > chosen.manifest.visible_count()
            {
                let folder_map = chosen.manifest.merge_folders_mapped(&snapshot);
                recovered_from_index =
                    merge_file_entries(&mut chosen.manifest, &snapshot, &folder_map, |entry| {
                        Some(entry.clone())
                    });
            }
        }
        index.replace_all(&chosen.manifest)?;
        let needs_push = chosen.needs_push || merged > 0 || recovered_from_index > 0;
        let mut vault = Self {
            tg,
            master: chosen.master,
            header: chosen.header,
            header_message_id: Some(chosen.header_message_id),
            manifest: chosen.manifest,
            manifest_message_id: chosen.manifest_message_id,
            index,
            work_dir: work_dir.to_path_buf(),
        };
        if needs_push {
            vault.push_manifest().await?;
        }
        Ok(vault)
    }

    /// Gabungkan folder dari manifest vault lain (channel lain yang
    /// se-passphrase) lalu unggah manifest baru bila ada yang masuk.
    pub async fn merge_folders_from(&mut self, other: &Manifest) -> Result<usize> {
        let merged = self.manifest.merge_folders_from(other);
        if merged > 0 {
            self.push_manifest().await?;
        }
        Ok(merged)
    }

    /// Serap isi vault lain (channel lain, passphrase sama) ke vault
    /// ini: folder digabung, berkas disalin part-nya antar-channel
    /// (unduh dari channel asal, verifikasi SHA-256, unggah ke
    /// channel ini) dan kuncinya dibungkus ulang. Dipakai memulihkan
    /// isi yang ternyata ada di channel sisa percobaan lama saat
    /// vault terpilih terbaca kosong/menyusut. Berkas yang gagal
    /// disalin dilewati; bila tidak ada satu pun yang masuk padahal
    /// ada yang gagal, errornya naik agar tidak terlihat berhasil.
    /// Bongkar vault jadi (koneksi, master, manifest) untuk absorb:
    /// memegang `&Vault` melewati await membuat future tidak Send
    /// (indeks SQLite tidak Sync), jadi yang dibawa hanya bagiannya.
    pub fn into_parts(self) -> (TelegramDrive, Key32, Manifest) {
        (self.tg, self.master, self.manifest)
    }

    pub async fn absorb(
        &mut self,
        mut other_tg: TelegramDrive,
        other_master: Key32,
        other_manifest: Manifest,
    ) -> Result<usize> {
        let folder_map = self.manifest.merge_folders_mapped(&other_manifest);
        let mut merged = 0usize;
        let mut failures = 0usize;
        // Kumpulkan dulu daftar berkasnya agar tidak meminjam
        // manifest sambil mengubah manifest sendiri.
        let files: Vec<Entry> = other_manifest
            .entries
            .iter()
            .filter(|e| {
                e.kind == EntryKind::File && !e.deleted && self.manifest.get(&e.id).is_none()
            })
            .cloned()
            .collect();
        for entry in files {
            match self
                .absorb_one_file(&mut other_tg, &other_master, &entry, &folder_map)
                .await
            {
                Ok(true) => merged += 1,
                Ok(false) => {}
                Err(_) => failures += 1,
            }
        }
        if merged > 0 {
            self.push_manifest().await?;
        } else if failures > 0 {
            return Err(Error::Telegram(format!(
                "{failures} berkas di channel brankas lain gagal disalin untuk pemulihan; periksa internet lalu coba lagi."
            )));
        }
        Ok(merged)
    }

    async fn absorb_one_file(
        &mut self,
        other_tg: &mut TelegramDrive,
        other_master: &Key32,
        entry: &Entry,
        folder_map: &std::collections::HashMap<String, String>,
    ) -> Result<bool> {
        let Some(mut recovered) = rewrap_entry_key(entry, other_master, &self.master) else {
            return Ok(false);
        };
        // Salin part + thumbnail; salinan yang sudah terunggah
        // dihapus lagi bila berkas ini gagal di tengah.
        let mut copied_ids: Vec<i32> = Vec::new();
        let copy_result = async {
            let mut new_parts = Vec::new();
            for part in &entry.parts {
                let temp_path = self
                    .work_dir
                    .join(format!("absorb-{}-{}.bin", entry.id, part.index));
                other_tg
                    .download_document(part.message_id, &temp_path)
                    .await?;
                let cipher = std::fs::read(&temp_path)?;
                if cipher.len() as u64 != part.cipher_len
                    || sha256_hex(&cipher) != part.cipher_sha256
                {
                    let _ = std::fs::remove_file(&temp_path);
                    return Err(Error::Crypto(format!(
                        "part {} berkas pulihan gagal verifikasi",
                        part.index
                    )));
                }
                let doc_name = part_document_name(&entry.id, part.index);
                let message_id = self.tg.upload_document(&temp_path, &doc_name).await?;
                let _ = std::fs::remove_file(&temp_path);
                copied_ids.push(message_id);
                new_parts.push(PartRef {
                    message_id,
                    ..part.clone()
                });
            }
            recovered.parts = new_parts;
            if let Some(thumb) = &entry.thumb_part {
                let temp_path = self.work_dir.join(format!("absorb-{}-thumb.bin", entry.id));
                let copied_thumb = async {
                    other_tg
                        .download_document(thumb.message_id, &temp_path)
                        .await?;
                    let cipher = std::fs::read(&temp_path)?;
                    if cipher.len() as u64 != thumb.cipher_len
                        || sha256_hex(&cipher) != thumb.cipher_sha256
                    {
                        return Err(Error::Crypto(
                            "thumbnail berkas pulihan gagal verifikasi".into(),
                        ));
                    }
                    let doc_name = thumb_document_name(&entry.id);
                    let message_id = self.tg.upload_document(&temp_path, &doc_name).await?;
                    Ok::<i32, Error>(message_id)
                }
                .await;
                let _ = std::fs::remove_file(&temp_path);
                match copied_thumb {
                    Ok(message_id) => {
                        copied_ids.push(message_id);
                        recovered.thumb_part = Some(PartRef {
                            message_id,
                            ..thumb.clone()
                        });
                    }
                    // Thumbnail gagal disalin tidak menggagalkan berkas.
                    Err(_) => {
                        recovered.thumb_part = None;
                        recovered.thumb_mime = None;
                    }
                }
            }
            Ok::<(), Error>(())
        }
        .await;
        if let Err(e) = copy_result {
            let _ = self.tg.delete_messages(&copied_ids).await;
            return Err(e);
        }
        let parent = match &entry.parent_id {
            None => None,
            Some(pid) => folder_map.get(pid).cloned(),
        };
        recovered.parent_id = parent;
        let mut name = recovered.name.clone();
        let mut suffix = 1;
        while self.manifest.entries.iter().any(|e| {
            !e.deleted && e.parent_id == recovered.parent_id && e.name.eq_ignore_ascii_case(&name)
        }) {
            suffix += 1;
            name = if suffix == 2 {
                format!("{} (pulih)", recovered.name)
            } else {
                format!("{} (pulih {suffix})", recovered.name)
            };
        }
        recovered.name = name;
        match self.manifest.add(recovered) {
            Ok(()) => Ok(true),
            Err(e) => {
                let _ = self.tg.delete_messages(&copied_ids).await;
                Err(e)
            }
        }
    }

    pub fn channel_id(&self) -> Option<i64> {
        self.tg.channel_id()
    }

    /// Koneksi Telegram yang sedang dimiliki vault terbuka, untuk
    /// operasi akun (profil) yang tidak menyentuh isi vault.
    /// Meminjam, bukan mengambil: vault tetap terbuka dan master
    /// key tidak hilang hanya karena user mengganti foto profil.
    pub fn telegram(&self) -> &TelegramDrive {
        &self.tg
    }

    /// Whether the selected channel already contains a vault header.
    /// Lets callers choose create-vs-open (and report status) without
    /// consuming the connection on a failed open attempt.
    pub async fn header_exists(tg: &TelegramDrive) -> Result<bool> {
        Ok(Self::find_header_message(tg).await?.is_some())
    }

    async fn find_header_message(tg: &TelegramDrive) -> Result<Option<i32>> {
        Ok(Self::find_header_messages(tg).await?.into_iter().next())
    }

    /// Semua dokumen header di channel, terbaru dulu (urutan
    /// `list_documents`). Lebih dari satu berarti ada sisa percobaan
    /// pembuatan brankas sebelumnya.
    async fn find_header_messages(tg: &TelegramDrive) -> Result<Vec<i32>> {
        Ok(tg
            .list_documents(DISCOVERY_SCAN_LIMIT)
            .await?
            .into_iter()
            .filter(|(_, caption, file_name)| {
                document_name_matches(caption, file_name, HEADER_DOCUMENT_NAME)
            })
            .map(|(id, _, _)| id)
            .collect())
    }

    /// Reset brankas: buat header + manifest baru dengan passphrase baru,
    /// lalu hapus semua header/manifest lama di channel. Header baru
    /// diunggah DULU (jadi yang terbaru dan yang ditemukan penemuan
    /// berikutnya) sebelum yang lama dihapus, jadi kegagalan di tengah
    /// tidak meninggalkan channel tanpa header sama sekali. Berkas lama
    /// tidak bisa dibuka lagi sesudah ini (part terenkripsinya yatim).
    pub async fn reset(
        tg: TelegramDrive,
        passphrase: &str,
        index_path: &Path,
        work_dir: &Path,
    ) -> Result<Self> {
        let documents = tg.list_documents(DISCOVERY_SCAN_LIMIT).await?;
        let old_ids = select_reset_document_ids(&documents);
        let vault = Self::initialize(tg, passphrase, index_path, work_dir, None).await?;
        if !old_ids.is_empty() {
            let deleted = vault.tg.delete_messages(&old_ids).await?;
            if deleted < old_ids.len() {
                return Err(Error::Telegram(format!(
                    "Brankas baru sudah dibuat dan bisa dibuka dengan passphrase baru, tapi {}/{} dokumen header/manifest lama gagal dihapus dari channel. Hapus manual dokumen private_vault_header.json dan manifest lama di channel Private.",
                    old_ids.len() - deleted,
                    old_ids.len()
                )));
            }
        }
        Ok(vault)
    }

    /// Semua dokumen manifest vault ini di channel:
    /// `(message_id, revision)`, urutan revisi menaik.
    async fn find_manifest_documents(
        tg: &TelegramDrive,
        vault_id: &str,
    ) -> Result<Vec<(i32, u64)>> {
        let mut docs: Vec<(i32, u64)> = Vec::new();
        for (id, caption, file_name) in tg.list_documents(DISCOVERY_SCAN_LIMIT).await? {
            if let Some(rev) = manifest_revision_of(&caption, &file_name, vault_id) {
                docs.push((id, rev));
            }
        }
        docs.sort_by_key(|(_, rev)| *rev);
        Ok(docs)
    }

    pub fn manifest(&self) -> &Manifest {
        &self.manifest
    }

    pub fn vault_id(&self) -> &str {
        &self.header.vault_id
    }

    pub fn list(&self, parent_id: Option<&str>) -> Result<Vec<Entry>> {
        self.index.list_children(parent_id)
    }

    pub fn search(&self, query: &str) -> Result<Vec<Entry>> {
        self.index.search(query)
    }

    pub fn stats(&self) -> Result<(u64, u64)> {
        self.index.stats()
    }

    /// Upload the current manifest as a new revision. Dokumen
    /// manifest lama SENGAJA tidak dihapus: riwayat revisi adalah
    /// jalan pemulihan bila revisi terbaru terbaca kosong/rusak —
    /// menghapusnya membuat satu manifest kosong menghancurkan
    /// satu-satunya daftar berkas (isi terbaca 0, 2026-12-15).
    /// Manifest kecil; reset brankas membersihkan semuanya.
    async fn push_manifest(&mut self) -> Result<()> {
        let name = manifest_document_name(&self.header.vault_id, self.manifest.revision);
        let path = self.work_dir.join(&name);
        std::fs::write(&path, self.manifest.encode(&self.master)?)?;
        let new_id = self.tg.upload_document(&path, &name).await?;
        let _ = std::fs::remove_file(&path);
        self.manifest_message_id = Some(new_id);
        self.index.replace_all(&self.manifest)?;
        Ok(())
    }

    pub async fn create_folder(&mut self, name: &str, parent_id: Option<String>) -> Result<String> {
        let folder = Entry::new_folder(name, parent_id);
        let id = folder.id.clone();
        self.manifest.add(folder)?;
        self.push_manifest().await?;
        Ok(id)
    }

    pub async fn rename(&mut self, id: &str, new_name: &str) -> Result<()> {
        self.manifest.rename(id, new_name)?;
        self.push_manifest().await
    }

    pub async fn move_to(&mut self, id: &str, new_parent: Option<String>) -> Result<()> {
        self.manifest.move_to(id, new_parent)?;
        self.push_manifest().await
    }

    /// Pindah banyak berkas/folder sekaligus: validasi atomik di
    /// manifest, lalu SATU unggahan manifest untuk semuanya (dulu
    /// pindah satu-satu mengunggah manifest per berkas). Unggahan
    /// gagal mengembalikan manifest di memori seperti semula.
    pub async fn move_many(&mut self, ids: &[String], new_parent: Option<String>) -> Result<usize> {
        let backup = self.manifest.clone();
        let count = self.manifest.move_many(ids, new_parent)?;
        if let Err(e) = self.push_manifest().await {
            self.manifest = backup;
            return Err(e);
        }
        Ok(count)
    }

    /// Encrypt and upload a local file (chunked above 1.9 GB).
    /// On failure, already-uploaded parts are deleted best-effort.
    /// `thumb` adalah thumbnail JPEG kecil (gambar saja) yang dibuat
    /// shell saat unggah: dienkripsi dengan kunci berkas yang sama
    /// dan diunggah sebagai dokumen terpisah, agar daftar berkas
    /// memuat thumbnail cepat tanpa mengunduh berkas asli.
    /// Kegagalan thumbnail tidak menggagalkan unggahan berkasnya.
    pub async fn upload_file(
        &mut self,
        local_path: &Path,
        parent_id: Option<String>,
        name: &str,
        mime: Option<String>,
        thumb: Option<(Vec<u8>, String)>,
        on_progress: &Arc<dyn Fn(Progress) + Send + Sync>,
    ) -> Result<String> {
        let size = std::fs::metadata(local_path)?.len();
        let mut entry = Entry::new_file(name, parent_id, size, mime);
        let file_key = random_key();
        entry.wrapped_key_b64 = Some(wrap_file_key(&self.master, &entry.id, &file_key)?);

        let plans = plan_chunks(size);
        let part_count = plans.len() as u32;
        let mut uploaded_ids: Vec<i32> = Vec::new();
        let result = async {
            let mut file = File::open(local_path)?;
            let mut done = 0u64;
            for plan in &plans {
                let mut plain = vec![0u8; plan.len as usize];
                file.seek(SeekFrom::Start(plan.offset))?;
                file.read_exact(&mut plain)?;
                let cipher = encrypt_chunk(&file_key, &entry.id, plan.index, &plain)?;
                let doc_name = part_document_name(&entry.id, plan.index);
                let temp_path = self.work_dir.join(&doc_name);
                std::fs::write(&temp_path, &cipher)?;
                // Progres nyata per bagian 512 KiB dari stream unggah
                // dipetakan ke byte plaintext berkas asli, jadi UI
                // bisa menampilkan persen + MB terunggah dari total
                // selama unggah berjalan, bukan tiba-tiba selesai.
                let done_before = done;
                let part_plain_len = plan.len;
                let part_index = plan.index;
                let progress_sink = Arc::clone(on_progress);
                let message_id = self
                    .tg
                    .upload_document_with_progress(
                        &temp_path,
                        &doc_name,
                        Arc::new(move |sent, sent_total| {
                            let fraction = if sent_total == 0 {
                                1.0
                            } else {
                                sent as f64 / sent_total as f64
                            };
                            let part_done = (part_plain_len as f64 * fraction).round() as u64;
                            progress_sink(Progress {
                                done_bytes: (done_before + part_done).min(size),
                                total_bytes: size,
                                part_index,
                                part_count,
                            });
                        }),
                    )
                    .await?;
                let _ = std::fs::remove_file(&temp_path);
                uploaded_ids.push(message_id);
                entry.parts.push(PartRef {
                    index: plan.index,
                    message_id,
                    plain_len: plan.len,
                    cipher_len: cipher.len() as u64,
                    cipher_sha256: sha256_hex(&cipher),
                });
                done += plan.len;
                on_progress(Progress {
                    done_bytes: done,
                    total_bytes: size,
                    part_index: plan.index,
                    part_count,
                });
            }
            if let Some((thumb_bytes, thumb_mime)) = &thumb {
                if !thumb_bytes.is_empty() && thumb_bytes.len() <= THUMB_MAX_PLAIN_BYTES {
                    if let Ok(cipher) =
                        encrypt_chunk(&file_key, &entry.id, THUMB_CHUNK_INDEX, thumb_bytes)
                    {
                        let doc_name = thumb_document_name(&entry.id);
                        let temp_path = self.work_dir.join(&doc_name);
                        if std::fs::write(&temp_path, &cipher).is_ok() {
                            if let Ok(message_id) =
                                self.tg.upload_document(&temp_path, &doc_name).await
                            {
                                uploaded_ids.push(message_id);
                                entry.thumb_part = Some(PartRef {
                                    index: THUMB_CHUNK_INDEX,
                                    message_id,
                                    plain_len: thumb_bytes.len() as u64,
                                    cipher_len: cipher.len() as u64,
                                    cipher_sha256: sha256_hex(&cipher),
                                });
                                entry.thumb_mime = Some(thumb_mime.clone());
                            }
                            let _ = std::fs::remove_file(&temp_path);
                        }
                    }
                }
            }
            Ok::<(), Error>(())
        }
        .await;

        if let Err(e) = result {
            let _ = self.tg.delete_messages(&uploaded_ids).await;
            return Err(e);
        }
        let id = entry.id.clone();
        self.manifest.add(entry)?;
        self.push_manifest().await?;
        Ok(id)
    }

    /// Download, verify (SHA-256 of ciphertext), decrypt and reassemble a
    /// file. Writes via `<dest>.part` then renames, so a failed download
    /// never leaves a truncated file at `dest`.
    pub async fn download_file(
        &mut self,
        entry_id: &str,
        dest: &Path,
        on_progress: &(dyn Fn(Progress) + Sync),
    ) -> Result<()> {
        let entry = self
            .manifest
            .get(entry_id)
            .filter(|e| !e.deleted && e.kind == EntryKind::File)
            .ok_or_else(|| Error::NotFound(entry_id.to_string()))?
            .clone();
        let wrapped = entry
            .wrapped_key_b64
            .as_deref()
            .ok_or_else(|| Error::Manifest("file entry has no wrapped key".into()))?;
        let file_key = unwrap_file_key(&self.master, &entry.id, wrapped)?;

        let mut parts = entry.parts.clone();
        parts.sort_by_key(|p| p.index);
        let part_count = parts.len() as u32;

        let partial = PathBuf::from(format!("{}.part", dest.display()));
        let result = async {
            let mut out = File::create(&partial)?;
            let mut done = 0u64;
            for part in &parts {
                let temp_path = self
                    .work_dir
                    .join(part_document_name(&entry.id, part.index));
                self.tg
                    .download_document(part.message_id, &temp_path)
                    .await?;
                let cipher = std::fs::read(&temp_path)?;
                let _ = std::fs::remove_file(&temp_path);
                if cipher.len() as u64 != part.cipher_len
                    || sha256_hex(&cipher) != part.cipher_sha256
                {
                    return Err(Error::Crypto(format!(
                        "part {} failed integrity check (size/sha256)",
                        part.index
                    )));
                }
                let plain = decrypt_chunk(&file_key, &entry.id, part.index, &cipher)?;
                if plain.len() as u64 != part.plain_len {
                    return Err(Error::Crypto(format!(
                        "part {} length mismatch",
                        part.index
                    )));
                }
                out.write_all(&plain)?;
                done += part.plain_len;
                on_progress(Progress {
                    done_bytes: done,
                    total_bytes: entry.size,
                    part_index: part.index,
                    part_count,
                });
            }
            out.flush()?;
            Ok::<(), Error>(())
        }
        .await;

        match result {
            Ok(()) => {
                std::fs::rename(&partial, dest)?;
                Ok(())
            }
            Err(e) => {
                let _ = std::fs::remove_file(&partial);
                Err(e)
            }
        }
    }

    /// Unduh + dekripsi thumbnail kecil berkas ke `dest`.
    /// `Ok(false)` bila berkas belum punya thumbnail (berkas lama /
    /// bukan gambar): pemanggil jatuh ke unduhan asli sekali, lalu
    /// bisa menyimpan thumbnail lewat [`Vault::store_thumbnail`].
    pub async fn download_thumbnail(&mut self, entry_id: &str, dest: &Path) -> Result<bool> {
        let entry = self
            .manifest
            .get(entry_id)
            .filter(|e| !e.deleted && e.kind == EntryKind::File)
            .ok_or_else(|| Error::NotFound(entry_id.to_string()))?
            .clone();
        let Some(thumb) = &entry.thumb_part else {
            return Ok(false);
        };
        let wrapped = entry
            .wrapped_key_b64
            .as_deref()
            .ok_or_else(|| Error::Manifest("file entry has no wrapped key".into()))?;
        let file_key = unwrap_file_key(&self.master, &entry.id, wrapped)?;
        let temp_path = self.work_dir.join(thumb_document_name(&entry.id));
        self.tg
            .download_document(thumb.message_id, &temp_path)
            .await?;
        let cipher = std::fs::read(&temp_path)?;
        let _ = std::fs::remove_file(&temp_path);
        if cipher.len() as u64 != thumb.cipher_len || sha256_hex(&cipher) != thumb.cipher_sha256 {
            return Err(Error::Crypto(
                "thumbnail gagal verifikasi integritas".into(),
            ));
        }
        let plain = decrypt_chunk(&file_key, &entry.id, THUMB_CHUNK_INDEX, &cipher)?;
        if plain.len() as u64 != thumb.plain_len {
            return Err(Error::Crypto("thumbnail length mismatch".into()));
        }
        if let Some(parent) = dest.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(dest, &plain)?;
        Ok(true)
    }

    /// Simpan thumbnail kecil untuk berkas yang sudah ada (backfill
    /// berkas lama): enkripsi dengan kunci berkas, unggah dokumen
    /// thumbnail, catat di manifest. Thumbnail lama diganti.
    pub async fn store_thumbnail(
        &mut self,
        entry_id: &str,
        thumb_bytes: &[u8],
        thumb_mime: &str,
    ) -> Result<()> {
        if thumb_bytes.is_empty() || thumb_bytes.len() > THUMB_MAX_PLAIN_BYTES {
            return Err(Error::InvalidInput(
                "thumbnail kosong atau terlalu besar".into(),
            ));
        }
        let entry = self
            .manifest
            .get(entry_id)
            .filter(|e| !e.deleted && e.kind == EntryKind::File)
            .ok_or_else(|| Error::NotFound(entry_id.to_string()))?
            .clone();
        let wrapped = entry
            .wrapped_key_b64
            .as_deref()
            .ok_or_else(|| Error::Manifest("file entry has no wrapped key".into()))?;
        let file_key = unwrap_file_key(&self.master, &entry.id, wrapped)?;
        let cipher = encrypt_chunk(&file_key, &entry.id, THUMB_CHUNK_INDEX, thumb_bytes)?;
        let doc_name = thumb_document_name(&entry.id);
        let temp_path = self.work_dir.join(&doc_name);
        std::fs::write(&temp_path, &cipher)?;
        let message_id = self.tg.upload_document(&temp_path, &doc_name).await;
        let _ = std::fs::remove_file(&temp_path);
        let message_id = message_id?;
        let old_thumb_id = entry.thumb_part.as_ref().map(|t| t.message_id);
        let stored = self.manifest.get_mut(entry_id).expect("entri ada");
        stored.thumb_part = Some(PartRef {
            index: THUMB_CHUNK_INDEX,
            message_id,
            plain_len: thumb_bytes.len() as u64,
            cipher_len: cipher.len() as u64,
            cipher_sha256: sha256_hex(&cipher),
        });
        stored.thumb_mime = Some(thumb_mime.to_string());
        self.manifest.touch_for_thumbnail();
        if let Err(e) = self.push_manifest().await {
            let _ = self.tg.delete_messages(&[message_id]).await;
            return Err(e);
        }
        if let Some(old_id) = old_thumb_id {
            let _ = self.tg.delete_messages(&[old_id]).await;
        }
        Ok(())
    }

    /// Delete an entry (folder = whole subtree): tombstone + push manifest
    /// first, then delete the Telegram documents. Tombstones stay until
    /// [`Vault::purge_tombstones`] so other devices cannot resurrect files.
    pub async fn delete(&mut self, entry_id: &str) -> Result<usize> {
        let message_ids = self.manifest.mark_deleted(entry_id)?;
        self.push_manifest().await?;
        self.tg.delete_messages(&message_ids).await
    }

    pub async fn purge_tombstones(&mut self, cutoff_unix: i64) -> Result<usize> {
        let removed = self.manifest.purge_tombstones(cutoff_unix);
        if removed > 0 {
            self.push_manifest().await?;
        }
        Ok(removed)
    }

    /// Ganti passphrase brankas yang sedang terbuka tanpa mengubah
    /// isi berkas: header baru (salt/verifier baru, vault_id sama),
    /// semua kunci berkas dibungkus ulang ke master key baru, dan
    /// manifest diunggah sebagai revisi baru terenkripsi master
    /// baru. Sesudah keduanya terunggah, header lama + revisi
    /// manifest lama dihapus dari channel agar passphrase lama
    /// benar-benar tidak bisa membuka lagi (riwayat manifest lama
    /// adalah jalan pemulihan, tapi juga membuka isi dengan
    /// passphrase lama). Mengembalikan peringatan bila pembersihan
    /// dokumen lama gagal: passphrase baru tetap berlaku, tapi
    /// passphrase lama mungkin masih bisa membuka salinan lama di
    /// channel sampai dibersihkan. Cadangan passphrase lama dan
    /// passphrase tersimpan sidik jari/PIN tidak ikut berubah.
    pub async fn change_passphrase(
        &mut self,
        current: &str,
        new_passphrase: &str,
    ) -> Result<Option<String>> {
        let unlocked = self.header.unlock(current)?;
        if unlocked != self.master {
            return Err(Error::WrongPassphrase);
        }
        if new_passphrase == current {
            return Err(Error::InvalidInput(
                "passphrase baru sama dengan passphrase sekarang".into(),
            ));
        }
        let (new_header, new_master) =
            VaultHeader::create_with_vault_id(new_passphrase, self.header.vault_id.clone())?;
        let new_manifest = rewrap_manifest_keys(&self.manifest, &self.master, &new_master)?;

        // Catat dokumen lama sebelum mengunggah yang baru.
        let old_header_id = self.header_message_id;
        let old_manifest_ids: Vec<i32> =
            Self::find_manifest_documents(&self.tg, &self.header.vault_id)
                .await
                .map(|docs| docs.into_iter().map(|(id, _)| id).collect())
                .unwrap_or_default();

        // Manifest baru dulu, header baru sesudahnya: bila terputus
        // di tengah, header lama + revisi manifest lama masih utuh
        // dan passphrase lama masih membuka brankas seperti semula.
        let manifest_name = manifest_document_name(&new_header.vault_id, new_manifest.revision);
        let manifest_path = self.work_dir.join(&manifest_name);
        std::fs::write(&manifest_path, new_manifest.encode(&new_master)?)?;
        let new_manifest_id = self
            .tg
            .upload_document(&manifest_path, &manifest_name)
            .await;
        let _ = std::fs::remove_file(&manifest_path);
        let new_manifest_id = new_manifest_id?;

        let header_path = self.work_dir.join(HEADER_DOCUMENT_NAME);
        std::fs::write(&header_path, serde_json::to_vec_pretty(&new_header)?)?;
        let new_header_id = self
            .tg
            .upload_document(&header_path, HEADER_DOCUMENT_NAME)
            .await;
        let _ = std::fs::remove_file(&header_path);
        let new_header_id = match new_header_id {
            Ok(id) => id,
            Err(e) => {
                // Manifest baru yatim tidak dipakai header mana pun;
                // hapus best-effort agar tidak membingungkan penemuan.
                let _ = self.tg.delete_messages(&[new_manifest_id]).await;
                return Err(e);
            }
        };

        self.header = new_header;
        self.master = new_master;
        self.manifest = new_manifest;
        self.header_message_id = Some(new_header_id);
        self.manifest_message_id = Some(new_manifest_id);
        self.index.replace_all(&self.manifest)?;

        let mut stale: Vec<i32> = old_manifest_ids;
        if let Some(id) = old_header_id {
            if id != new_header_id {
                stale.push(id);
            }
        }
        stale.retain(|id| *id != new_manifest_id && *id != new_header_id);
        stale.sort_unstable();
        stale.dedup();
        if stale.is_empty() {
            return Ok(None);
        }
        match self.tg.delete_messages(&stale).await {
            Ok(_) => Ok(None),
            Err(e) => Ok(Some(format!(
                "passphrase sudah diganti, tapi dokumen lama di channel gagal dibersihkan ({e}); passphrase lama mungkin masih bisa membuka salinan lama sampai channel dibersihkan"
            ))),
        }
    }

    /// Unduh satu folder (beserta subfolder) sebagai satu berkas
    /// ZIP stored ke `dest`. Tiap berkas didekripsi ke salinan
    /// sementara di folder kerja aplikasi, dimasukkan ZIP, lalu
    /// salinannya dihapus. ZIP ditulis lewat `<dest>.part` agar
    /// kegagalan tidak meninggalkan ZIP setengah jadi di tujuan.
    pub async fn download_folder_zip(&mut self, folder_id: &str, dest: &Path) -> Result<()> {
        let root = self
            .manifest
            .get(folder_id)
            .filter(|e| !e.deleted && e.kind == EntryKind::Folder)
            .cloned()
            .ok_or_else(|| Error::NotFound(folder_id.to_string()))?;

        // Kumpulkan subpohon terlihat + path relatif di dalam ZIP.
        let mut zip_entries: Vec<(String, Option<String>)> = Vec::new(); // (path zip, entry id berkas)
        let mut stack: Vec<(String, String)> = vec![(root.id.clone(), zip_segment(&root.name))];
        let mut guard = 0usize;
        while let Some((id, prefix)) = stack.pop() {
            guard += 1;
            if guard > 100_000 {
                return Err(Error::Manifest("folder terlalu dalam/besar".into()));
            }
            zip_entries.push((format!("{prefix}/"), None));
            let mut children: Vec<Entry> = self
                .manifest
                .entries
                .iter()
                .filter(|e| !e.deleted && e.parent_id.as_deref() == Some(id.as_str()))
                .cloned()
                .collect();
            children.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
            for child in children {
                let child_path = format!("{prefix}/{}", zip_segment(&child.name));
                match child.kind {
                    EntryKind::Folder => stack.push((child.id.clone(), child_path)),
                    EntryKind::File => zip_entries.push((child_path, Some(child.id.clone()))),
                }
            }
        }
        let total: u64 = zip_entries
            .iter()
            .filter_map(|(_, id)| id.as_ref())
            .filter_map(|id| self.manifest.get(id))
            .map(|e| e.size)
            .sum();
        if total > u32::MAX as u64 {
            return Err(Error::InvalidInput(
                "folder ini lebih dari 4 GB; unduh berkasnya satu per satu".into(),
            ));
        }

        let temp_dir = self.work_dir.join(format!("zip-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&temp_dir)?;
        let result = async {
            let mut sources: Vec<(String, Option<PathBuf>)> = Vec::new();
            for (index, (zip_path, entry_id)) in zip_entries.iter().enumerate() {
                match entry_id {
                    None => sources.push((zip_path.clone(), None)),
                    Some(id) => {
                        let temp = temp_dir.join(format!("{index}.bin"));
                        self.download_file(id, &temp, &|_| {}).await?;
                        sources.push((zip_path.clone(), Some(temp)));
                    }
                }
            }
            let partial = PathBuf::from(format!("{}.part", dest.display()));
            let write_result = (|| -> Result<()> {
                let refs: Vec<(String, Option<&Path>)> = sources
                    .iter()
                    .map(|(name, path)| (name.clone(), path.as_deref()))
                    .collect();
                let mut out = std::io::BufWriter::new(File::create(&partial)?);
                crate::zip::write_stored_zip(&mut out, &refs)?;
                out.flush()?;
                Ok(())
            })();
            match write_result {
                Ok(()) => {
                    std::fs::rename(&partial, dest)?;
                    Ok(())
                }
                Err(e) => {
                    let _ = std::fs::remove_file(&partial);
                    Err(e)
                }
            }
        }
        .await;
        let _ = std::fs::remove_dir_all(&temp_dir);
        result
    }

    pub fn header_message_id(&self) -> Option<i32> {
        self.header_message_id
    }

    pub fn into_telegram(self) -> TelegramDrive {
        self.tg
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::random_key;

    #[test]
    fn rewrap_manifest_keys_moves_to_new_master() {
        // Ganti passphrase: kunci berkas sama, bungkusnya pindah ke
        // master baru; master lama tidak lagi membuka manifest baru.
        let old_master = random_key();
        let new_master = random_key();
        let file_key = random_key();
        let mut manifest = Manifest::new("vault-1");
        let mut file = Entry::new_file("rahasia.pdf", None, 10, None);
        file.wrapped_key_b64 = Some(wrap_file_key(&old_master, &file.id, &file_key).unwrap());
        let file_id = file.id.clone();
        manifest.add(file).unwrap();
        let revision_before = manifest.revision;

        let next = rewrap_manifest_keys(&manifest, &old_master, &new_master).unwrap();
        assert_eq!(next.revision, revision_before + 1);
        let wrapped = next
            .get(&file_id)
            .unwrap()
            .wrapped_key_b64
            .as_deref()
            .unwrap();
        assert_eq!(
            unwrap_file_key(&new_master, &file_id, wrapped).unwrap(),
            file_key
        );
        assert!(unwrap_file_key(&old_master, &file_id, wrapped).is_err());
        let blob = next.encode(&new_master).unwrap();
        assert!(Manifest::decode(&new_master, "vault-1", &blob).is_ok());
        assert!(Manifest::decode(&old_master, "vault-1", &blob).is_err());
        // Master asal yang salah menggagalkan sebelum apa pun berubah.
        assert!(rewrap_manifest_keys(&manifest, &new_master, &old_master).is_err());
    }

    #[test]
    fn manifest_documents_from_one_scan_and_highest_decides() {
        // Satu pindaian channel: header + manifest semua vault
        // dipilah dari daftar yang sama, tanpa pindai ulang.
        let documents = vec![
            (9, "private_vault_header.json".into(), String::new()),
            (8, "private_vault-1_manifest-3.bin".into(), String::new()),
            (7, String::new(), "private_vault-1_manifest-2.bin".into()),
            (6, "private_vault-2_manifest-5.bin".into(), String::new()),
            (5, "berkas-biasa".into(), "foto.jpg".into()),
        ];
        assert_eq!(
            manifest_documents_from(&documents, "vault-1"),
            vec![(7, 2), (8, 3)]
        );
        assert_eq!(manifest_documents_from(&documents, "vault-2"), vec![(6, 5)]);
        // Kelompok revisi tertinggi yang berisi menentukan sendiri;
        // yang kosong tidak, revisi lama harus diperiksa (pemulihan).
        let mut filled = Manifest::new("vault-1");
        filled.add(Entry::new_folder("Contoh", None)).unwrap();
        assert!(highest_revision_decides(&[(8, 3, Some(filled))]));
        assert!(!highest_revision_decides(&[(8, 3, None)]));
        assert!(!highest_revision_decides(&[(
            8,
            3,
            Some(Manifest::new("vault-1"))
        )]));
        assert!(!highest_revision_decides(&[]));
    }

    #[test]
    fn zip_segment_strips_path_separators() {
        assert_eq!(zip_segment("../jahat"), "_jahat");
        assert_eq!(zip_segment("a/b\\c"), "a_b_c");
        assert_eq!(zip_segment("..."), "tanpa-nama");
        assert_eq!(zip_segment("Foto Liburan"), "Foto Liburan");
    }

    #[test]
    fn empty_header_and_manifest_mean_new_vault_not_eof_error() {
        // Regresi 2026-12-15: buka brankas pertama di HP gagal dengan
        // "json error: EOF while parsing a value at line 1 column 0".
        assert!(parse_header_bytes(b"").unwrap().is_none());
        assert!(parse_header_bytes(b"  \n").unwrap().is_none());
        let key = random_key();
        assert!(manifest_from_download(&key, "vault-1", b"")
            .unwrap()
            .is_none());
        assert!(manifest_from_download(&key, "vault-1", b" \n")
            .unwrap()
            .is_none());
    }

    #[test]
    fn valid_header_and_manifest_still_parse() {
        let (header, master) = VaultHeader::create("frasa-yang-cukup-panjang").unwrap();
        let bytes = serde_json::to_vec(&header).unwrap();
        let parsed = parse_header_bytes(&bytes).unwrap().unwrap();
        assert_eq!(parsed.vault_id, header.vault_id);

        let manifest = Manifest::new(&header.vault_id);
        let blob = manifest.encode(&master).unwrap();
        let back = manifest_from_download(&master, &header.vault_id, &blob)
            .unwrap()
            .unwrap();
        assert_eq!(back.vault_id, header.vault_id);
        // Header utuh + passphrase salah tetap ditolak.
        assert!(parsed.unlock("frasa-yang-salah-total").is_err());
    }

    #[test]
    fn stale_header_does_not_lock_out_correct_passphrase() {
        // Regresi 2026-12-15: header sisa percobaan pertama menolak
        // passphrase yang benar. Pembukaan mencoba semua header, jadi
        // header yang cocok tetap ketemu di antara header lama.
        let (stale, _) = VaultHeader::create("frasa-percobaan-pertama").unwrap();
        let (current, master) = VaultHeader::create("frasa-yang-benar-dipakai").unwrap();
        let headers = [stale, current];
        let mut found = None;
        for header in &headers {
            if let Ok(key) = header.unlock("frasa-yang-benar-dipakai") {
                found = Some(key);
                break;
            }
        }
        assert_eq!(found, Some(master));
    }

    #[test]
    fn richer_manifest_wins_over_newer_empty_one() {
        // Regresi 2026-12-15: folder dibuat, install ulang, folder
        // hilang karena vault kosong yang lebih baru terpilih.
        let mut with_folder = Manifest::new("vault-lama");
        with_folder.add(Entry::new_folder("Contoh", None)).unwrap();
        let empty_newer = Manifest::new("vault-baru");
        assert!(manifest_score(&with_folder) > manifest_score(&empty_newer));
        let mut with_file = Manifest::new("vault-file");
        with_file
            .add(Entry::new_file("foto.jpg", None, 10, None))
            .unwrap();
        assert!(manifest_score(&with_file) > manifest_score(&with_folder));
    }

    #[test]
    fn manifest_candidate_failure_is_not_swallowed_by_empty_vault() {
        // Satu vault gagal dibaca tapi vault lain berhasil dibuka:
        // tidak gagal total (unduhan 0 byte satu dokumen,
        // 2026-12-15); yang berhasil diteruskan.
        assert_eq!(
            ensure_no_manifest_candidate_failed(
                vec!["vault-terbuka"],
                Some(Error::Telegram(
                    "unduhan dokumen tidak lengkap (0 dari 274 byte)".into()
                )),
            )
            .unwrap(),
            vec!["vault-terbuka"]
        );
        // Tidak ada yang berhasil: error aslinya naik.
        let result = ensure_no_manifest_candidate_failed(
            Vec::<&str>::new(),
            Some(Error::Telegram("koneksi terputus".into())),
        );
        let err = result.unwrap_err().to_string();
        assert!(err.contains("tidak bisa diperiksa"), "{err}");
        assert!(err.contains("koneksi terputus"), "{err}");

        // Tanpa kegagalan, kandidat sehat diteruskan apa adanya.
        assert_eq!(
            ensure_no_manifest_candidate_failed(vec!["vault-isi"], None).unwrap(),
            vec!["vault-isi"]
        );
        // Tidak ada kandidat dan tidak ada error spesifik: tetap error.
        assert!(ensure_no_manifest_candidate_failed(Vec::<&str>::new(), None).is_err());
    }

    #[test]
    fn empty_newest_manifest_does_not_hide_older_contents() {
        // Regresi 2026-12-15: sesudah dikunci lalu dibuka lagi isi
        // hilang kosong. Manifest kosong revisi tertinggi tidak
        // boleh menang atas revisi lama yang berisi.
        // (revision, visible, entries)
        let docs = vec![(1, 3, 3), (2, 0, 0)];
        assert_eq!(pick_manifest_revision(&docs), (0, true));
        // Dokumen kosong (0 entri) di revisi sama dengan yang berisi.
        let docs = vec![(2, 0, 0), (2, 2, 2)];
        assert_eq!(pick_manifest_revision(&docs), (1, true));
        // Hapus-semua yang sah: tombstone tetap menang, tidak sembuh.
        let docs = vec![(1, 3, 3), (2, 0, 3)];
        assert_eq!(pick_manifest_revision(&docs), (1, false));
        // Normal: revisi tertinggi berisi menang apa adanya.
        let docs = vec![(1, 3, 3), (2, 4, 4)];
        assert_eq!(pick_manifest_revision(&docs), (1, false));
        // Semua kosong: revisi tertinggi, tanpa sembuh.
        let docs = vec![(1, 0, 0), (2, 0, 0)];
        assert_eq!(pick_manifest_revision(&docs), (1, false));
    }

    #[test]
    fn merge_files_from_other_vault_rewraps_key_and_recovers_contents() {
        // Regresi 2026-12-15: berkas ada di vault lain se-passphrase,
        // vault terpilih kosong. Folder + berkas digabung, kunci
        // dibungkus ulang ke master terpilih agar bisa dibuka.
        let master_chosen = random_key();
        let master_other = random_key();
        let mut chosen = Manifest::new("vault-terpilih");
        let mut other = Manifest::new("vault-isi");
        let folder = Entry::new_folder("Contoh", None);
        let fid = folder.id.clone();
        other.add(folder).unwrap();
        let file_key = random_key();
        for name in ["satu.jpg", "dua.jpg"] {
            let mut file = Entry::new_file(name, Some(fid.clone()), 10, None);
            file.wrapped_key_b64 = Some(wrap_file_key(&master_other, &file.id, &file_key).unwrap());
            file.parts.push(PartRef {
                index: 0,
                message_id: 7,
                plain_len: 10,
                cipher_len: 38,
                cipher_sha256: "cd".into(),
            });
            other.add(file).unwrap();
        }
        let folder_map = chosen.merge_folders_mapped(&other);
        let added = merge_file_entries(&mut chosen, &other, &folder_map, |entry| {
            rewrap_entry_key(entry, &master_other, &master_chosen)
        });
        assert_eq!(added, 2);
        assert_eq!(chosen.visible_count(), 3);
        for entry in chosen.entries.iter().filter(|e| e.kind == EntryKind::File) {
            assert_eq!(entry.parent_id.as_deref(), Some(fid.as_str()));
            let unwrapped = unwrap_file_key(
                &master_chosen,
                &entry.id,
                entry.wrapped_key_b64.as_deref().unwrap(),
            )
            .unwrap();
            assert_eq!(unwrapped, file_key);
        }
        // Menggabung lagi tidak menggandakan.
        let folder_map = chosen.merge_folders_mapped(&other);
        assert_eq!(
            merge_file_entries(&mut chosen, &other, &folder_map, |entry| {
                rewrap_entry_key(entry, &master_other, &master_chosen)
            }),
            0
        );
    }

    #[test]
    fn thumbnail_chunk_is_bound_to_file_and_index() {
        let key = random_key();
        let blob = encrypt_chunk(&key, "file-1", THUMB_CHUNK_INDEX, b"jpeg-kecil").unwrap();
        assert_eq!(
            decrypt_chunk(&key, "file-1", THUMB_CHUNK_INDEX, &blob).unwrap(),
            b"jpeg-kecil"
        );
        // Thumbnail tidak bisa dipakai sebagai part berkas asli.
        assert!(decrypt_chunk(&key, "file-1", 0, &blob).is_err());
    }

    #[test]
    fn reset_selects_only_header_and_manifest_documents() {
        let docs = vec![
            (10, HEADER_DOCUMENT_NAME.to_string(), String::new()),
            (
                9,
                "private_vault-lama_manifest-00000003.bin".to_string(),
                String::new(),
            ),
            (8, "private_file-1_part-0000.bin".to_string(), String::new()),
            (7, HEADER_DOCUMENT_NAME.to_string(), String::new()),
            (
                6,
                "private_vault-baru_manifest-00000000.bin".to_string(),
                String::new(),
            ),
            (
                5,
                "private_manifest-tanpa-revisi.bin".to_string(),
                String::new(),
            ),
            (4, "catatan biasa".to_string(), String::new()),
            // Caption hilang, nama berkas dokumen tetap manifest:
            // tetap terdeteksi untuk reset maupun penemuan.
            (
                3,
                String::new(),
                "private_vault-lama_manifest-00000007.bin".to_string(),
            ),
            (2, String::new(), HEADER_DOCUMENT_NAME.to_string()),
        ];
        assert_eq!(select_reset_document_ids(&docs), vec![10, 9, 7, 6, 3, 2]);
        assert_eq!(
            manifest_revision_of("", "private_vault-lama_manifest-00000007.bin", "vault-lama"),
            Some(7)
        );
        assert!(document_name_matches(
            "",
            HEADER_DOCUMENT_NAME,
            HEADER_DOCUMENT_NAME
        ));
        assert!(is_manifest_caption("private_abc_manifest-00000012.bin"));
        assert!(!is_manifest_caption("private_abc_part-0000.bin"));
        assert!(!is_manifest_caption("private_abc_manifest-.bin"));
    }
}
