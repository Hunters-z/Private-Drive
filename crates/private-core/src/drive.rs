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

use crate::chunk::{manifest_document_name, part_document_name, plan_chunks};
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

pub const HEADER_DOCUMENT_NAME: &str = "private_vault_header.json";
/// How many recent channel documents to scan when discovering a vault.
/// The header is the oldest document in the channel, so this must cover
/// every part ever uploaded or a fresh device would miss the header and
/// try to create a second vault, orphaning the first. Scanning is
/// caption-only; correctness wins over speed here.
const DISCOVERY_SCAN_LIMIT: usize = 100_000;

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
        tg: TelegramDrive,
        passphrase: &str,
        index_path: &Path,
        work_dir: &Path,
    ) -> Result<Self> {
        std::fs::create_dir_all(work_dir)?;
        let header_message_id = Self::find_header_message(&tg)
            .await?
            .ok_or_else(|| Error::NotFound("vault header in channel".into()))?;
        let header_path = work_dir.join(HEADER_DOCUMENT_NAME);
        tg.download_document(header_message_id, &header_path)
            .await?;
        let header_bytes = std::fs::read(&header_path)?;
        let _ = std::fs::remove_file(&header_path);
        let Some(header) = parse_header_bytes(&header_bytes)? else {
            // Header kosong: belum pernah ada vault yang utuh di channel
            // ini, jadi mulai sebagai brankas baru dengan passphrase ini.
            return Self::initialize(
                tg,
                passphrase,
                index_path,
                work_dir,
                Some(header_message_id),
            )
            .await;
        };
        let master = header.unlock(passphrase)?;

        let mut manifest_message_id = None;
        let mut needs_push = false;
        let manifest = match Self::find_latest_manifest(&tg, &header.vault_id).await? {
            Some((message_id, _revision)) => {
                let manifest_path = work_dir.join("manifest-download.bin");
                tg.download_document(message_id, &manifest_path).await?;
                let bytes = std::fs::read(&manifest_path)?;
                let _ = std::fs::remove_file(&manifest_path);
                match manifest_from_download(&master, &header.vault_id, &bytes)? {
                    Some(manifest) => {
                        manifest_message_id = Some(message_id);
                        manifest
                    }
                    // Manifest kosong: mulai kosong, dokumen kosongnya
                    // dihapus oleh push_manifest di bawah.
                    None => {
                        manifest_message_id = Some(message_id);
                        needs_push = true;
                        Manifest::new(&header.vault_id)
                    }
                }
            }
            // Belum ada manifest sama sekali (header terunggah, manifest
            // belum): brankas baru, buat manifest terenkripsinya.
            None => {
                needs_push = true;
                Manifest::new(&header.vault_id)
            }
        };

        let mut index = Index::open(index_path)?;
        index.replace_all(&manifest)?;
        let mut vault = Self {
            tg,
            master,
            header,
            header_message_id: Some(header_message_id),
            manifest,
            manifest_message_id,
            index,
            work_dir: work_dir.to_path_buf(),
        };
        if needs_push {
            vault.push_manifest().await?;
        }
        Ok(vault)
    }

    /// Whether the selected channel already contains a vault header.
    /// Lets callers choose create-vs-open (and report status) without
    /// consuming the connection on a failed open attempt.
    pub async fn header_exists(tg: &TelegramDrive) -> Result<bool> {
        Ok(Self::find_header_message(tg).await?.is_some())
    }

    async fn find_header_message(tg: &TelegramDrive) -> Result<Option<i32>> {
        for (id, caption) in tg.list_documents(DISCOVERY_SCAN_LIMIT).await? {
            if caption == HEADER_DOCUMENT_NAME {
                return Ok(Some(id));
            }
        }
        Ok(None)
    }

    async fn find_latest_manifest(
        tg: &TelegramDrive,
        vault_id: &str,
    ) -> Result<Option<(i32, u64)>> {
        let prefix = format!("private_{vault_id}_manifest-");
        let mut best: Option<(i32, u64)> = None;
        for (id, caption) in tg.list_documents(DISCOVERY_SCAN_LIMIT).await? {
            if let Some(rest) = caption.strip_prefix(&prefix) {
                if let Some(rev) = rest
                    .strip_suffix(".bin")
                    .and_then(|s| s.parse::<u64>().ok())
                {
                    if best.map(|(_, r)| rev > r).unwrap_or(true) {
                        best = Some((id, rev));
                    }
                }
            }
        }
        Ok(best)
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

    /// Upload the current manifest as a new revision and delete the old one.
    async fn push_manifest(&mut self) -> Result<()> {
        let name = manifest_document_name(&self.header.vault_id, self.manifest.revision);
        let path = self.work_dir.join(&name);
        std::fs::write(&path, self.manifest.encode(&self.master)?)?;
        let new_id = self.tg.upload_document(&path, &name).await?;
        let _ = std::fs::remove_file(&path);
        if let Some(old_id) = self.manifest_message_id.replace(new_id) {
            // Best effort: a leftover old manifest is harmless because the
            // highest revision wins on discovery.
            let _ = self.tg.delete_messages(&[old_id]).await;
        }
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

    /// Encrypt and upload a local file (chunked above 1.9 GB).
    /// On failure, already-uploaded parts are deleted best-effort.
    pub async fn upload_file(
        &mut self,
        local_path: &Path,
        parent_id: Option<String>,
        name: &str,
        mime: Option<String>,
        on_progress: &(dyn Fn(Progress) + Sync),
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
                let message_id = self.tg.upload_document(&temp_path, &doc_name).await?;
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
}
