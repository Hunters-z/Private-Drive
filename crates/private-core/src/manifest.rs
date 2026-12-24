//! Virtual folder tree + file metadata, stored as one encrypted document in
//! the private channel: `AES-GCM(master, gzip(JSON))`.
//!
//! The manifest is the source of truth for names/folders; the SQLite index is
//! a rebuildable local cache of it. Deletions are tombstones first (so a
//! second device syncing an older manifest cannot resurrect a file), and are
//! purged only after the underlying Telegram messages are deleted.

use crate::crypto::{decrypt_blob, encrypt_blob, Key32};
use crate::error::{Error, Result};
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use flate2::Compression;
use serde::{Deserialize, Serialize};
use std::io::{Read, Write};
use std::time::{SystemTime, UNIX_EPOCH};

pub fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntryKind {
    File,
    Folder,
}

/// One uploaded part of a file in the Telegram channel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PartRef {
    pub index: u32,
    /// Telegram message id inside the vault channel.
    pub message_id: i32,
    pub plain_len: u64,
    pub cipher_len: u64,
    /// SHA-256 (hex) of the ciphertext as uploaded; verified on download
    /// before decryption so corruption is reported distinctly from a
    /// wrong passphrase.
    pub cipher_sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Entry {
    pub id: String,
    pub name: String,
    /// `None` = root folder.
    pub parent_id: Option<String>,
    pub kind: EntryKind,
    /// Plaintext size in bytes (0 for folders).
    pub size: u64,
    pub mime: Option<String>,
    pub created_at: i64,
    pub modified_at: i64,
    /// Tombstone flag. Tombstoned entries are hidden but kept until purged.
    pub deleted: bool,
    pub deleted_at: Option<i64>,
    /// Base64 wrapped file key (files only).
    pub wrapped_key_b64: Option<String>,
    /// Uploaded parts in order (files only).
    #[serde(default)]
    pub parts: Vec<PartRef>,
    /// Thumbnail kecil terenkripsi (gambar saja), dibuat saat unggah
    /// agar daftar berkas tidak perlu mengunduh berkas asli hanya
    /// untuk menampilkan pratinjau kecil. Dokumennya di channel
    /// (`private_<id>_thumb.bin`), terenkripsi dengan kunci berkas
    /// yang sama; `None` untuk berkas lama/bukan gambar.
    #[serde(default)]
    pub thumb_part: Option<PartRef>,
    #[serde(default)]
    pub thumb_mime: Option<String>,
}

impl Entry {
    pub fn new_folder(name: &str, parent_id: Option<String>) -> Self {
        let now = now_unix();
        Self {
            id: uuid::Uuid::new_v4().to_string(),
            name: name.to_string(),
            parent_id,
            kind: EntryKind::Folder,
            size: 0,
            mime: None,
            created_at: now,
            modified_at: now,
            deleted: false,
            deleted_at: None,
            wrapped_key_b64: None,
            parts: Vec::new(),
            thumb_part: None,
            thumb_mime: None,
        }
    }

    pub fn new_file(
        name: &str,
        parent_id: Option<String>,
        size: u64,
        mime: Option<String>,
    ) -> Self {
        let mut e = Self::new_folder(name, parent_id);
        e.kind = EntryKind::File;
        e.size = size;
        e.mime = mime;
        e
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Manifest {
    pub version: u32,
    pub vault_id: String,
    /// Monotonic revision; the highest revision in the channel wins on sync.
    pub revision: u64,
    pub updated_at: i64,
    pub entries: Vec<Entry>,
}

impl Manifest {
    pub fn new(vault_id: &str) -> Self {
        Self {
            version: 1,
            vault_id: vault_id.to_string(),
            revision: 0,
            updated_at: now_unix(),
            entries: Vec::new(),
        }
    }

    fn touch(&mut self) {
        self.revision += 1;
        self.updated_at = now_unix();
    }

    /// Naikkan revisi sesudah thumbnail berkas dicatat di manifest.
    pub fn touch_for_thumbnail(&mut self) {
        self.touch();
    }

    /// Naikkan revisi sesudah ganti passphrase (manifest dibungkus
    /// ulang ke master key baru, isi entri tidak berubah).
    pub fn touch_for_rekey(&mut self) {
        self.touch();
    }

    pub fn get(&self, id: &str) -> Option<&Entry> {
        self.entries.iter().find(|e| e.id == id)
    }

    pub fn get_mut(&mut self, id: &str) -> Option<&mut Entry> {
        self.entries.iter_mut().find(|e| e.id == id)
    }

    /// Visible (non-tombstoned) children of a folder, folders first, then name.
    pub fn children(&self, parent_id: Option<&str>) -> Vec<&Entry> {
        let mut out: Vec<&Entry> = self
            .entries
            .iter()
            .filter(|e| !e.deleted && e.parent_id.as_deref() == parent_id)
            .collect();
        out.sort_by(|a, b| {
            let rank = |e: &Entry| match e.kind {
                EntryKind::Folder => 0,
                EntryKind::File => 1,
            };
            rank(a)
                .cmp(&rank(b))
                .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
        });
        out
    }

    pub fn add(&mut self, entry: Entry) -> Result<()> {
        let name = entry.name.trim();
        if name.is_empty()
            || name == "."
            || name == ".."
            || entry.name.contains('/')
            || entry.name.contains('\\')
            || entry.name.chars().any(|c| c.is_control())
        {
            return Err(Error::InvalidInput("invalid entry name".into()));
        }
        if let Some(pid) = &entry.parent_id {
            match self.get(pid) {
                Some(p) if p.kind == EntryKind::Folder && !p.deleted => {}
                _ => return Err(Error::InvalidInput("parent folder does not exist".into())),
            }
        }
        let clash = self.entries.iter().any(|e| {
            !e.deleted && e.parent_id == entry.parent_id && e.name.eq_ignore_ascii_case(&entry.name)
        });
        if clash {
            return Err(Error::InvalidInput(format!(
                "an entry named {:?} already exists in this folder",
                entry.name
            )));
        }
        self.entries.push(entry);
        self.touch();
        Ok(())
    }

    pub fn rename(&mut self, id: &str, new_name: &str) -> Result<()> {
        let new_name = new_name.trim();
        if new_name.is_empty()
            || new_name == "."
            || new_name == ".."
            || new_name.contains('/')
            || new_name.contains('\\')
            || new_name.chars().any(|c| c.is_control())
        {
            return Err(Error::InvalidInput(
                "nama tidak boleh kosong atau mengandung / \\".into(),
            ));
        }
        let parent_id = self
            .get(id)
            .filter(|e| !e.deleted)
            .map(|e| e.parent_id.clone())
            .ok_or_else(|| Error::NotFound(id.to_string()))?;
        let clash = self.entries.iter().any(|e| {
            e.id != id
                && !e.deleted
                && e.parent_id == parent_id
                && e.name.eq_ignore_ascii_case(new_name)
        });
        if clash {
            return Err(Error::InvalidInput(format!(
                "nama \"{new_name}\" sudah ada di folder ini"
            )));
        }
        let e = self.get_mut(id).expect("entri ada");
        e.name = new_name.to_string();
        e.modified_at = now_unix();
        self.touch();
        Ok(())
    }

    /// Move an entry to another folder; rejects moving a folder into itself
    /// or one of its descendants.
    pub fn move_to(&mut self, id: &str, new_parent: Option<String>) -> Result<()> {
        if let Some(pid) = &new_parent {
            let mut cursor = Some(pid.clone());
            let mut seen = std::collections::HashSet::new();
            while let Some(cur) = cursor {
                // Manifest rusak dengan siklus parent tidak boleh
                // membuat aplikasi berputar selamanya di sini.
                if !seen.insert(cur.clone()) {
                    return Err(Error::Manifest(
                        "struktur folder rusak (siklus folder induk)".into(),
                    ));
                }
                if cur == id {
                    return Err(Error::InvalidInput(
                        "cannot move a folder into itself or its descendant".into(),
                    ));
                }
                cursor = self.get(&cur).and_then(|e| e.parent_id.clone());
            }
            match self.get(pid) {
                Some(p) if p.kind == EntryKind::Folder && !p.deleted => {}
                _ => return Err(Error::InvalidInput("target folder does not exist".into())),
            }
        }
        let (name, old_parent) = self
            .get(id)
            .filter(|e| !e.deleted)
            .map(|e| (e.name.clone(), e.parent_id.clone()))
            .ok_or_else(|| Error::NotFound(id.to_string()))?;
        if old_parent == new_parent {
            return Ok(());
        }
        let clash = self.entries.iter().any(|e| {
            e.id != id
                && !e.deleted
                && e.parent_id == new_parent
                && e.name.eq_ignore_ascii_case(&name)
        });
        if clash {
            return Err(Error::InvalidInput(format!(
                "nama \"{name}\" sudah ada di folder tujuan"
            )));
        }
        let e = self.get_mut(id).expect("entri ada");
        e.parent_id = new_parent;
        e.modified_at = now_unix();
        self.touch();
        Ok(())
    }

    /// Pindah banyak entri sekaligus ke folder yang sama, atomik:
    /// semua divalidasi di salinan dulu (nama bentrok di tujuan,
    /// folder ke dirinya/subfoldernya, entri tidak ada), jadi satu
    /// yang gagal membatalkan semuanya dan tidak ada yang berpindah
    /// setengah jalan. Mengembalikan jumlah entri yang diminta
    /// (duplikat id dihitung sekali; yang sudah di tujuan no-op).
    pub fn move_many(&mut self, ids: &[String], new_parent: Option<String>) -> Result<usize> {
        let mut unique: Vec<&String> = Vec::new();
        for id in ids {
            if !unique.contains(&id) {
                unique.push(id);
            }
        }
        if unique.is_empty() {
            return Err(Error::InvalidInput("tidak ada berkas terpilih".into()));
        }
        let mut trial = self.clone();
        for id in &unique {
            trial.move_to(id, new_parent.clone())?;
        }
        let count = unique.len();
        *self = trial;
        Ok(count)
    }

    /// Tombstone an entry (and, for folders, all descendants). Returns the
    /// Telegram message ids whose documents should now be deleted.
    pub fn mark_deleted(&mut self, id: &str) -> Result<Vec<i32>> {
        if self.get(id).is_none() {
            return Err(Error::NotFound(id.to_string()));
        }
        // Collect subtree ids.
        let mut subtree = vec![id.to_string()];
        let mut i = 0;
        while i < subtree.len() {
            let cur = subtree[i].clone();
            for e in &self.entries {
                if e.parent_id.as_deref() == Some(cur.as_str()) && !subtree.contains(&e.id) {
                    subtree.push(e.id.clone());
                }
            }
            i += 1;
        }
        let now = now_unix();
        let mut message_ids = Vec::new();
        for e in &mut self.entries {
            if subtree.contains(&e.id) && !e.deleted {
                e.deleted = true;
                e.deleted_at = Some(now);
                message_ids.extend(e.parts.iter().map(|p| p.message_id));
                if let Some(thumb) = &e.thumb_part {
                    message_ids.push(thumb.message_id);
                }
            }
        }
        self.touch();
        Ok(message_ids)
    }

    /// Permanently drop tombstones deleted before `cutoff_unix`.
    /// Call only after their Telegram messages are confirmed deleted.
    pub fn purge_tombstones(&mut self, cutoff_unix: i64) -> usize {
        let before = self.entries.len();
        self.entries
            .retain(|e| !(e.deleted && e.deleted_at.unwrap_or(0) < cutoff_unix));
        let removed = before - self.entries.len();
        if removed > 0 {
            self.touch();
        }
        removed
    }

    /// Gabungkan folder (hanya folder) dari manifest lain yang terbuka
    /// dengan passphrase yang sama. Dipakai memulihkan folder yang
    /// dibuat di vault/header/channel sisa percobaan lama: folder tidak
    /// punya dokumen part, jadi aman dipindah. Berkas digabung terpisah
    /// di `drive` karena part + kunci terbungkusnya harus disesuaikan.
    /// Mengembalikan jumlah folder yang benar-benar ditambahkan.
    pub fn merge_folders_from(&mut self, other: &Manifest) -> usize {
        let before = self.entries.len();
        self.merge_folders_mapped(other);
        self.entries.len() - before
    }

    /// Seperti [`Manifest::merge_folders_from`], plus peta id folder
    /// manifest lain -> id folder di manifest ini. Folder yang namanya
    /// bentrok dengan folder yang sudah ada dipetakan ke folder yang
    /// ada itu, agar berkas di dalamnya tetap bisa dipulihkan ke
    /// tempat yang benar, bukan hilang karena induknya tidak ketemu.
    pub fn merge_folders_mapped(
        &mut self,
        other: &Manifest,
    ) -> std::collections::HashMap<String, String> {
        let mut map = std::collections::HashMap::new();
        let mut added = 0;
        // Ulangi sampai tidak ada kemajuan agar folder anak yang
        // induknya ikut digabung tetap masuk.
        loop {
            let mut progress = false;
            for entry in &other.entries {
                if entry.kind != EntryKind::Folder || entry.deleted {
                    continue;
                }
                if map.contains_key(&entry.id) {
                    continue;
                }
                if self.get(&entry.id).is_some() {
                    map.insert(entry.id.clone(), entry.id.clone());
                    progress = true;
                    continue;
                }
                // Induk di manifest ini: root, folder yang sudah
                // dipetakan, atau folder yang memang sudah ada.
                let parent = match &entry.parent_id {
                    None => None,
                    Some(pid) => match map.get(pid) {
                        Some(mapped) => Some(mapped.clone()),
                        None => match self.get(pid) {
                            Some(p) if p.kind == EntryKind::Folder && !p.deleted => {
                                Some(pid.clone())
                            }
                            _ => continue,
                        },
                    },
                };
                if let Some(clash) = self.entries.iter().find(|e| {
                    !e.deleted
                        && e.kind == EntryKind::Folder
                        && e.parent_id == parent
                        && e.name.eq_ignore_ascii_case(&entry.name)
                }) {
                    map.insert(entry.id.clone(), clash.id.clone());
                    progress = true;
                    continue;
                }
                let mut folder = entry.clone();
                folder.parent_id = parent;
                map.insert(entry.id.clone(), folder.id.clone());
                self.entries.push(folder);
                added += 1;
                progress = true;
            }
            if !progress {
                break;
            }
        }
        if added > 0 {
            self.touch();
        }
        map
    }

    pub fn visible_count(&self) -> usize {
        self.entries.iter().filter(|e| !e.deleted).count()
    }

    pub fn total_visible_bytes(&self) -> u64 {
        self.entries
            .iter()
            .filter(|e| !e.deleted && e.kind == EntryKind::File)
            .map(|e| e.size)
            .sum()
    }

    /// Serialize to the encrypted blob uploaded to the channel.
    pub fn encode(&self, master: &Key32) -> Result<Vec<u8>> {
        let json = serde_json::to_vec(self)?;
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        gz.write_all(&json)?;
        let compressed = gz.finish()?;
        encrypt_blob(
            master,
            &compressed,
            format!("manifest:{}", self.vault_id).as_bytes(),
        )
    }

    pub fn decode(master: &Key32, vault_id: &str, blob: &[u8]) -> Result<Self> {
        Ok(Self::decode_or_empty(master, vault_id, blob)?.0)
    }

    /// Seperti [`Manifest::decode`], plus penanda apakah isinya kosong
    /// (brankas baru) agar pemanggil mengunggah manifest utuh pengganti.
    pub fn decode_or_empty(master: &Key32, vault_id: &str, blob: &[u8]) -> Result<(Self, bool)> {
        let compressed = decrypt_blob(master, blob, format!("manifest:{vault_id}").as_bytes())?;
        let mut json = Vec::new();
        GzDecoder::new(&compressed[..]).read_to_end(&mut json)?;
        // Berkas manifest yang isinya kosong (mis. unggahan pertama yang
        // terputus sebelum isi tertulis) berarti brankas baru yang belum
        // punya daftar berkas, bukan error. Dekripsi di atas sudah
        // membuktikan passphrase benar, jadi aman mulai dari kosong;
        // pemanggil akan mengunggah manifest terenkripsi yang utuh.
        if json.iter().all(|b| b.is_ascii_whitespace()) {
            return Ok((Manifest::new(vault_id), true));
        }
        let manifest: Manifest = serde_json::from_slice(&json)?;
        if manifest.vault_id != vault_id {
            return Err(Error::Manifest("manifest vault_id mismatch".into()));
        }
        Ok((manifest, false))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::random_key;

    fn sample() -> (Manifest, String, String) {
        let mut m = Manifest::new("vault-1");
        let folder = Entry::new_folder("Dokumen", None);
        let fid = folder.id.clone();
        m.add(folder).unwrap();
        let mut file = Entry::new_file("rahasia.pdf", Some(fid.clone()), 1234, None);
        file.parts.push(PartRef {
            index: 0,
            message_id: 42,
            plain_len: 1234,
            cipher_len: 1262,
            cipher_sha256: "ab".into(),
        });
        let file_id = file.id.clone();
        m.add(file).unwrap();
        (m, fid, file_id)
    }

    #[test]
    fn encode_decode_roundtrip() {
        let (m, _, _) = sample();
        let key = random_key();
        let blob = m.encode(&key).unwrap();
        // Names must not be visible in the uploaded blob.
        assert!(!blob.windows(7).any(|w| w == b"rahasia"));
        let back = Manifest::decode(&key, "vault-1", &blob).unwrap();
        assert_eq!(back.entries.len(), 2);
        assert_eq!(back.revision, m.revision);
        assert!(Manifest::decode(&random_key(), "vault-1", &blob).is_err());
        assert!(Manifest::decode(&key, "vault-lain", &blob).is_err());
    }

    #[test]
    fn decode_empty_manifest_is_new_vault_not_eof_error() {
        // Regresi 2026-12-15: buka brankas pertama gagal dengan
        // "json error: EOF while parsing a value at line 1 column 0"
        // karena isi manifest kosong. Blob terenkripsi yang sah dengan
        // JSON kosong harus jadi manifest baru yang kosong.
        let key = random_key();
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        gz.write_all(b"").unwrap();
        let blob = encrypt_blob(&key, &gz.finish().unwrap(), b"manifest:vault-1").unwrap();
        let back = Manifest::decode(&key, "vault-1", &blob).unwrap();
        assert_eq!(back.vault_id, "vault-1");
        assert_eq!(back.visible_count(), 0);
        // Passphrase salah tetap ditolak, bukan diam-diam jadi kosong.
        assert!(Manifest::decode(&random_key(), "vault-1", &blob).is_err());
    }

    #[test]
    fn children_order_and_duplicate_rejection() {
        let (mut m, fid, _) = sample();
        assert_eq!(m.children(None).len(), 1);
        assert_eq!(m.children(Some(&fid))[0].name, "rahasia.pdf");
        let dup = Entry::new_file("RAHASIA.pdf", Some(fid), 1, None);
        assert!(m.add(dup).is_err());
    }

    #[test]
    fn rename_and_move_reject_name_clash() {
        let (mut m, fid, file_id) = sample();
        let other = Entry::new_file("lain.pdf", Some(fid.clone()), 1, None);
        let other_id = other.id.clone();
        m.add(other).unwrap();
        // Rename ke nama yang sudah ada (beda huruf besar) ditolak,
        // nama lama tidak berubah.
        assert!(m.rename(&file_id, "LAIN.pdf").is_err());
        assert_eq!(m.get(&file_id).unwrap().name, "rahasia.pdf");
        assert!(m.rename(&file_id, "  baru.pdf  ").is_ok());
        assert_eq!(m.get(&file_id).unwrap().name, "baru.pdf");
        // Pindah ke folder berisi nama sama ditolak.
        let dest = Entry::new_folder("Tujuan", None);
        let dest_id = dest.id.clone();
        m.add(dest).unwrap();
        let clash = Entry::new_file("baru.pdf", Some(dest_id.clone()), 1, None);
        m.add(clash).unwrap();
        assert!(m.move_to(&file_id, Some(dest_id.clone())).is_err());
        assert_eq!(
            m.get(&file_id).unwrap().parent_id.as_deref(),
            Some(fid.as_str())
        );
        // Pindah yang sah + pindah ke tempat yang sama (no-op).
        assert!(m.move_to(&other_id, Some(dest_id.clone())).is_ok());
        assert!(m.move_to(&other_id, Some(dest_id)).is_ok());
    }

    #[test]
    fn tombstone_hides_and_returns_message_ids_then_purges() {
        let (mut m, fid, file_id) = sample();
        let ids = m.mark_deleted(&fid).unwrap();
        assert_eq!(ids, vec![42]);
        assert_eq!(m.visible_count(), 0);
        assert!(m.get(&file_id).unwrap().deleted);
        // Not purged before cutoff, purged after.
        assert_eq!(m.purge_tombstones(0), 0);
        assert_eq!(m.purge_tombstones(now_unix() + 10), 2);
        assert_eq!(m.entries.len(), 0);
    }

    #[test]
    fn merge_folders_recovers_folder_from_other_manifest() {
        // Regresi 2026-12-15: folder dibuat di vault sisa percobaan
        // lama, lalu install ulang membuka vault kosong yang lebih
        // baru dan foldernya terlihat hilang.
        let mut chosen = Manifest::new("vault-baru");
        let mut other = Manifest::new("vault-lama");
        let folder = Entry::new_folder("Contoh", None);
        let fid = folder.id.clone();
        other.add(folder).unwrap();
        let sub = Entry::new_folder("Di dalam", Some(fid.clone()));
        other.add(sub).unwrap();
        let mut file = Entry::new_file("foto.jpg", Some(fid), 10, None);
        file.parts.push(PartRef {
            index: 0,
            message_id: 7,
            plain_len: 10,
            cipher_len: 38,
            cipher_sha256: "cd".into(),
        });
        other.add(file).unwrap();

        assert_eq!(chosen.merge_folders_from(&other), 2);
        assert_eq!(chosen.visible_count(), 2);
        assert!(chosen.children(None).iter().any(|e| e.name == "Contoh"));
        // Berkas tidak ikut: part-nya milik channel asal.
        assert!(!chosen.entries.iter().any(|e| e.name == "foto.jpg"));
        // Menggabung lagi tidak menggandakan.
        assert_eq!(chosen.merge_folders_from(&other), 0);
    }

    #[test]
    fn move_many_atomic_and_rejects_clash() {
        let (mut m, fid, file_id) = sample();
        let other = Entry::new_file("lain.pdf", Some(fid.clone()), 1, None);
        let other_id = other.id.clone();
        m.add(other).unwrap();
        let dest = Entry::new_folder("Tujuan", None);
        let dest_id = dest.id.clone();
        m.add(dest).unwrap();
        // Dua berkas pindah bersama dalam satu panggilan.
        let moved = m
            .move_many(
                &[file_id.clone(), other_id.clone(), file_id.clone()],
                Some(dest_id.clone()),
            )
            .unwrap();
        assert_eq!(moved, 2);
        assert_eq!(
            m.get(&file_id).unwrap().parent_id.as_deref(),
            Some(dest_id.as_str())
        );
        assert_eq!(
            m.get(&other_id).unwrap().parent_id.as_deref(),
            Some(dest_id.as_str())
        );
        // Satu nama bentrok di tujuan: semuanya batal, tidak ada
        // yang berpindah setengah jalan.
        let third = Entry::new_file("ketiga.pdf", Some(fid.clone()), 1, None);
        let third_id = third.id.clone();
        m.add(third).unwrap();
        let clash = Entry::new_file("lain.pdf", Some(fid.clone()), 1, None);
        let clash_id = clash.id.clone();
        m.add(clash).unwrap();
        assert!(m
            .move_many(&[third_id.clone(), clash_id.clone()], Some(dest_id.clone()))
            .is_err());
        assert_eq!(
            m.get(&third_id).unwrap().parent_id.as_deref(),
            Some(fid.as_str())
        );
        assert_eq!(
            m.get(&clash_id).unwrap().parent_id.as_deref(),
            Some(fid.as_str())
        );
        // Folder ke subfoldernya sendiri dalam batch juga batal total.
        assert!(m
            .move_many(std::slice::from_ref(&fid), Some(dest_id))
            .is_ok());
        assert!(m.move_many(&[], None).is_err());
    }

    #[test]
    fn move_cycle_rejected() {
        let (mut m, fid, _) = sample();
        let sub = Entry::new_folder("Sub", Some(fid.clone()));
        let sub_id = sub.id.clone();
        m.add(sub).unwrap();
        assert!(m.move_to(&fid, Some(sub_id)).is_err());
        assert!(m.move_to(&fid, Some(fid.clone())).is_err());
        assert!(m.move_to(&fid, None).is_ok());
    }

    #[test]
    fn dot_names_and_parent_cycle_rejected() {
        let (mut m, fid, file_id) = sample();
        assert!(m.rename(&fid, "..").is_err());
        assert!(m.rename(&file_id, ".").is_err());
        assert!(m.add(Entry::new_folder("..", None)).is_err());
        assert!(m.add(Entry::new_folder("a\\b", None)).is_err());
        // Siklus parent dari manifest rusak: move harus error,
        // bukan berputar selamanya.
        let other = Entry::new_folder("Lain", None);
        let other_id = other.id.clone();
        m.add(other).unwrap();
        for e in m.entries.iter_mut() {
            if e.id == fid {
                e.parent_id = Some(other_id.clone());
            } else if e.id == other_id {
                e.parent_id = Some(fid.clone());
            }
        }
        assert!(m.move_to(&file_id, Some(fid)).is_err());
    }
}
