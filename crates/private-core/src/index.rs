//! Local SQLite index: a rebuildable cache of the manifest for fast
//! listing/search on device. The manifest in the channel stays the source
//! of truth; this database can be deleted and rebuilt from it at any time.

use crate::error::Result;
use crate::manifest::{Entry, EntryKind, Manifest, PartRef};
use rusqlite::{params, Connection, OptionalExtension};
use std::path::Path;

pub struct Index {
    conn: Connection,
}

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS entries (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    parent_id TEXT,
    kind TEXT NOT NULL,
    size INTEGER NOT NULL,
    mime TEXT,
    created_at INTEGER NOT NULL,
    modified_at INTEGER NOT NULL,
    deleted INTEGER NOT NULL DEFAULT 0,
    deleted_at INTEGER,
    wrapped_key_b64 TEXT
);
CREATE INDEX IF NOT EXISTS idx_entries_parent ON entries(parent_id, deleted);
CREATE INDEX IF NOT EXISTS idx_entries_name ON entries(name);
CREATE TABLE IF NOT EXISTS parts (
    entry_id TEXT NOT NULL REFERENCES entries(id) ON DELETE CASCADE,
    idx INTEGER NOT NULL,
    message_id INTEGER NOT NULL,
    plain_len INTEGER NOT NULL,
    cipher_len INTEGER NOT NULL,
    cipher_sha256 TEXT NOT NULL,
    PRIMARY KEY (entry_id, idx)
);
";

impl Index {
    pub fn open<P: AsRef<Path>>(path: P) -> Result<Self> {
        let conn = Connection::open(path)?;
        Self::init(conn)
    }

    pub fn open_in_memory() -> Result<Self> {
        Self::init(Connection::open_in_memory()?)
    }

    fn init(conn: Connection) -> Result<Self> {
        conn.execute_batch(SCHEMA)?;
        // Migrasi: thumbnail terenkripsi per berkas (JSON PartRef +
        // mime) agar snapshot indeks bisa memulihkan manifest utuh.
        let has_thumb: bool = conn
            .query_row(
                "SELECT COUNT(*) FROM pragma_table_info('entries') WHERE name='thumb_json'",
                [],
                |r| r.get::<_, i64>(0),
            )
            .map(|n| n > 0)
            .unwrap_or(false);
        if !has_thumb {
            conn.execute_batch("ALTER TABLE entries ADD COLUMN thumb_json TEXT")?;
        }
        conn.execute_batch("PRAGMA foreign_keys = ON; PRAGMA journal_mode = WAL;")?;
        Ok(Self { conn })
    }

    /// Replace the whole index with a manifest (single transaction).
    pub fn replace_all(&mut self, manifest: &Manifest) -> Result<()> {
        let tx = self.conn.transaction()?;
        tx.execute("DELETE FROM parts", [])?;
        tx.execute("DELETE FROM entries", [])?;
        {
            let mut stmt = tx.prepare(
                "INSERT INTO entries (id,name,parent_id,kind,size,mime,created_at,modified_at,deleted,deleted_at,wrapped_key_b64,thumb_json)
                 VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12)",
            )?;
            for e in &manifest.entries {
                stmt.execute(params![
                    e.id,
                    e.name,
                    e.parent_id,
                    match e.kind {
                        EntryKind::File => "file",
                        EntryKind::Folder => "folder",
                    },
                    e.size as i64,
                    e.mime,
                    e.created_at,
                    e.modified_at,
                    e.deleted as i64,
                    e.deleted_at,
                    e.wrapped_key_b64,
                    serde_json::to_string(&(&e.thumb_part, &e.thumb_mime)).ok(),
                ])?;
            }
        }
        {
            let mut stmt = tx.prepare(
                "INSERT INTO parts (entry_id,idx,message_id,plain_len,cipher_len,cipher_sha256)
                 VALUES (?1,?2,?3,?4,?5,?6)",
            )?;
            for e in &manifest.entries {
                for p in &e.parts {
                    stmt.execute(params![
                        e.id,
                        p.index,
                        p.message_id,
                        p.plain_len as i64,
                        p.cipher_len as i64,
                        p.cipher_sha256
                    ])?;
                }
            }
        }
        tx.execute(
            "INSERT INTO meta(key,value) VALUES('vault_id',?1)
             ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            params![manifest.vault_id],
        )?;
        tx.execute(
            "INSERT INTO meta(key,value) VALUES('manifest_revision',?1)
             ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            params![manifest.revision.to_string()],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn manifest_revision(&self) -> Result<Option<u64>> {
        let v: Option<String> = self
            .conn
            .query_row(
                "SELECT value FROM meta WHERE key='manifest_revision'",
                [],
                |r| r.get(0),
            )
            .optional()?;
        Ok(v.and_then(|s| s.parse().ok()))
    }

    fn row_to_entry(&self, row: &rusqlite::Row<'_>) -> rusqlite::Result<Entry> {
        let kind: String = row.get(3)?;
        Ok(Entry {
            id: row.get(0)?,
            name: row.get(1)?,
            parent_id: row.get(2)?,
            kind: if kind == "folder" {
                EntryKind::Folder
            } else {
                EntryKind::File
            },
            size: row.get::<_, i64>(4)? as u64,
            mime: row.get(5)?,
            created_at: row.get(6)?,
            modified_at: row.get(7)?,
            deleted: row.get::<_, i64>(8)? != 0,
            deleted_at: row.get(9)?,
            wrapped_key_b64: row.get(10)?,
            parts: Vec::new(),
            thumb_part: None,
            thumb_mime: None,
        })
    }

    fn load_parts(&self, entry: &mut Entry) -> Result<()> {
        let mut stmt = self.conn.prepare(
            "SELECT idx,message_id,plain_len,cipher_len,cipher_sha256 FROM parts
             WHERE entry_id=?1 ORDER BY idx",
        )?;
        let parts = stmt.query_map(params![entry.id], |r| {
            Ok(PartRef {
                index: r.get(0)?,
                message_id: r.get(1)?,
                plain_len: r.get::<_, i64>(2)? as u64,
                cipher_len: r.get::<_, i64>(3)? as u64,
                cipher_sha256: r.get(4)?,
            })
        })?;
        entry.parts = parts.collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(())
    }

    const COLS: &'static str =
        "id,name,parent_id,kind,size,mime,created_at,modified_at,deleted,deleted_at,wrapped_key_b64";

    /// Snapshot manifest terakhir yang pernah ditulis ke indeks ini,
    /// lengkap dengan part + kunci terbungkus + thumbnail. Dipakai
    /// memulihkan isi bila manifest di channel terbaca kosong/
    /// menyusut padahal perangkat ini terakhir melihat isi yang
    /// lebih banyak (2026-12-15): indeks lokal adalah salinan
    /// terakhir yang sah, bukan sekadar cache tampilan.
    pub fn load_snapshot(&self) -> Result<Option<Manifest>> {
        let vault_id: Option<String> = self
            .conn
            .query_row("SELECT value FROM meta WHERE key='vault_id'", [], |r| {
                r.get(0)
            })
            .optional()?;
        let Some(vault_id) = vault_id else {
            return Ok(None);
        };
        let revision = self.manifest_revision()?.unwrap_or(0);
        let sql = format!("SELECT {},thumb_json FROM entries", Self::COLS);
        let mut stmt = self.conn.prepare(&sql)?;
        let rows = stmt.query_map([], |r| {
            let mut entry = self.row_to_entry(r)?;
            if let Some(raw) = r.get::<_, Option<String>>(11)? {
                if let Ok((thumb_part, thumb_mime)) =
                    serde_json::from_str::<(Option<PartRef>, Option<String>)>(&raw)
                {
                    entry.thumb_part = thumb_part;
                    entry.thumb_mime = thumb_mime;
                }
            }
            Ok(entry)
        })?;
        let mut entries: Vec<Entry> = rows.collect::<rusqlite::Result<Vec<_>>>()?;
        for entry in &mut entries {
            self.load_parts(entry)?;
        }
        Ok(Some(Manifest {
            version: 1,
            vault_id,
            revision,
            updated_at: 0,
            entries,
        }))
    }

    /// Visible children of a folder (folders first), without parts loaded.
    pub fn list_children(&self, parent_id: Option<&str>) -> Result<Vec<Entry>> {
        let sql = format!(
            "SELECT {} FROM entries WHERE deleted=0 AND parent_id IS ?1
             ORDER BY (kind='file'), lower(name)",
            Self::COLS
        );
        let mut stmt = self.conn.prepare(&sql)?;
        let rows = stmt.query_map(params![parent_id], |r| self.row_to_entry(r))?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    /// One entry with its parts loaded.
    pub fn get(&self, id: &str) -> Result<Option<Entry>> {
        let sql = format!("SELECT {} FROM entries WHERE id=?1", Self::COLS);
        let mut entry: Option<Entry> = self
            .conn
            .query_row(&sql, params![id], |r| self.row_to_entry(r))
            .optional()?;
        if let Some(e) = &mut entry {
            self.load_parts(e)?;
        }
        Ok(entry)
    }

    /// Case-insensitive substring search over visible entries.
    pub fn search(&self, query: &str) -> Result<Vec<Entry>> {
        let sql = format!(
            "SELECT {} FROM entries WHERE deleted=0 AND lower(name) LIKE '%' || lower(?1) || '%'
             ORDER BY (kind='file'), lower(name) LIMIT 200",
            Self::COLS
        );
        let mut stmt = self.conn.prepare(&sql)?;
        let rows = stmt.query_map(params![query], |r| self.row_to_entry(r))?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    /// (visible file count, visible total bytes)
    pub fn stats(&self) -> Result<(u64, u64)> {
        let (count, bytes): (i64, i64) = self.conn.query_row(
            "SELECT COUNT(*), COALESCE(SUM(size),0) FROM entries WHERE deleted=0 AND kind='file'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        Ok((count as u64, bytes as u64))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::Entry;

    #[test]
    fn replace_list_search_get_stats() {
        let mut m = Manifest::new("vault-1");
        let folder = Entry::new_folder("Foto", None);
        let fid = folder.id.clone();
        m.add(folder).unwrap();
        let mut file = Entry::new_file(
            "liburan.jpg",
            Some(fid.clone()),
            5000,
            Some("image/jpeg".into()),
        );
        file.parts.push(PartRef {
            index: 0,
            message_id: 7,
            plain_len: 5000,
            cipher_len: 5028,
            cipher_sha256: "cd".into(),
        });
        let file_id = file.id.clone();
        m.add(file).unwrap();
        m.add(Entry::new_file("catatan.txt", None, 10, None))
            .unwrap();

        let mut idx = Index::open_in_memory().unwrap();
        idx.replace_all(&m).unwrap();
        assert_eq!(idx.manifest_revision().unwrap(), Some(m.revision));

        let root = idx.list_children(None).unwrap();
        assert_eq!(root.len(), 2);
        assert_eq!(root[0].name, "Foto"); // folder first
        assert_eq!(
            idx.list_children(Some(&fid)).unwrap()[0].name,
            "liburan.jpg"
        );
        assert_eq!(idx.search("LIBUR").unwrap().len(), 1);
        let got = idx.get(&file_id).unwrap().unwrap();
        assert_eq!(got.parts.len(), 1);
        assert_eq!(got.parts[0].message_id, 7);
        assert_eq!(idx.stats().unwrap(), (2, 5010));

        // Snapshot indeks memulihkan manifest utuh (part + thumbnail)
        // bila manifest channel terbaca kosong.
        let mut with_thumb = m.clone();
        with_thumb.entries[1].thumb_part = Some(PartRef {
            index: u32::MAX,
            message_id: 99,
            plain_len: 100,
            cipher_len: 128,
            cipher_sha256: "ef".into(),
        });
        with_thumb.entries[1].thumb_mime = Some("image/jpeg".into());
        idx.replace_all(&with_thumb).unwrap();
        let snapshot = idx.load_snapshot().unwrap().unwrap();
        assert_eq!(snapshot.vault_id, "vault-1");
        assert_eq!(snapshot.visible_count(), 3);
        let snap_file = snapshot.get(&file_id).unwrap();
        assert_eq!(snap_file.parts[0].message_id, 7);
        assert_eq!(snap_file.thumb_part.as_ref().unwrap().message_id, 99);
        assert_eq!(snap_file.thumb_mime.as_deref(), Some("image/jpeg"));

        // Tombstones disappear from listing/search/stats after re-sync.
        m.mark_deleted(&file_id).unwrap();
        idx.replace_all(&m).unwrap();
        assert_eq!(idx.list_children(Some(&fid)).unwrap().len(), 0);
        assert_eq!(idx.stats().unwrap(), (1, 10));
    }
}
