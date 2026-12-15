//! Chunk planning for files larger than Telegram's per-document limit.
//!
//! Telegram allows documents up to 2 GB (4 GB for Premium accounts, which we
//! do not assume). We cap each encrypted part at 1.9 GB of *plaintext* so the
//! ciphertext (plaintext + 12 B nonce + 16 B tag) stays comfortably under the
//! limit even if Telegram counts in GiB vs GB differently.

/// Max plaintext bytes per uploaded part: 1.9 GB.
pub const MAX_PART_PLAINTEXT: u64 = 1_900_000_000;
/// Per-part encryption overhead: 12 B nonce + 16 B GCM tag.
pub const PART_OVERHEAD: u64 = 28;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChunkPlan {
    pub index: u32,
    pub offset: u64,
    pub len: u64,
}

impl ChunkPlan {
    pub fn cipher_len(&self) -> u64 {
        self.len + PART_OVERHEAD
    }
}

/// Plan parts for a file of `size` bytes. An empty file still gets one
/// zero-length part so it exists as a document in the channel.
pub fn plan_chunks(size: u64) -> Vec<ChunkPlan> {
    plan_chunks_with_limit(size, MAX_PART_PLAINTEXT)
}

pub fn plan_chunks_with_limit(size: u64, max_part: u64) -> Vec<ChunkPlan> {
    assert!(max_part > 0, "max_part must be > 0");
    if size == 0 {
        return vec![ChunkPlan {
            index: 0,
            offset: 0,
            len: 0,
        }];
    }
    let count = size.div_ceil(max_part);
    (0..count)
        .map(|i| {
            let offset = i * max_part;
            ChunkPlan {
                index: i as u32,
                offset,
                len: max_part.min(size - offset),
            }
        })
        .collect()
}

/// Caption / document name for a part, e.g. `private_<file_id>_part-0002.bin`.
/// The real filename never leaves the encrypted manifest; the channel only
/// sees opaque ids. This also lets a rebuild scan match parts to files.
/// (Underscores, not colons, so the name is a valid filename everywhere.)
pub fn part_document_name(file_id: &str, index: u32) -> String {
    format!("private_{file_id}_part-{index:04}.bin")
}

/// Caption / nama dokumen thumbnail terenkripsi satu berkas gambar.
pub fn thumb_document_name(file_id: &str) -> String {
    format!("private_{file_id}_thumb.bin")
}

pub fn manifest_document_name(vault_id: &str, revision: u64) -> String {
    format!("private_{vault_id}_manifest-{revision:08}.bin")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_file_one_zero_part() {
        assert_eq!(
            plan_chunks(0),
            vec![ChunkPlan {
                index: 0,
                offset: 0,
                len: 0
            }]
        );
    }

    #[test]
    fn small_and_exact_limit_single_part() {
        assert_eq!(plan_chunks(1).len(), 1);
        let p = plan_chunks(MAX_PART_PLAINTEXT);
        assert_eq!(p.len(), 1);
        assert_eq!(p[0].len, MAX_PART_PLAINTEXT);
        assert!(p[0].cipher_len() < 2_000_000_000);
    }

    #[test]
    fn just_over_limit_splits() {
        let p = plan_chunks(MAX_PART_PLAINTEXT + 1);
        assert_eq!(p.len(), 2);
        assert_eq!(p[1].offset, MAX_PART_PLAINTEXT);
        assert_eq!(p[1].len, 1);
    }

    #[test]
    fn large_file_plan_covers_exactly() {
        let size = 5_000_000_123u64;
        let p = plan_chunks_with_limit(size, 1_000_000_000);
        assert_eq!(p.len(), 6);
        assert_eq!(p.iter().map(|c| c.len).sum::<u64>(), size);
        for (i, c) in p.iter().enumerate() {
            assert_eq!(c.index as usize, i);
            if i > 0 {
                assert_eq!(c.offset, p[i - 1].offset + p[i - 1].len);
            }
        }
    }
}
