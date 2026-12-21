//! Penulis ZIP minimal (metode *stored*, tanpa kompresi) untuk
//! unduh folder sebagai satu berkas `.zip`. Tanpa dependensi baru:
//! berkas di dalam brankas umumnya sudah terkompresi (foto/video),
//! jadi stored cukup dan isinya bisa dibuka aplikasi arsip biasa.
//!
//! Batas jujur: belum ZIP64, jadi satu berkas/arsip di atas ±4 GB
//! ditolak dengan pesan jelas, bukan menghasilkan ZIP rusak.

use crate::error::{Error, Result};
use std::fs::File;
use std::io::{Read, Write};
use std::path::Path;

const CRC_TABLE: [u32; 256] = {
    let mut table = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u32;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 != 0 {
                0xedb8_8320 ^ (c >> 1)
            } else {
                c >> 1
            };
            k += 1;
        }
        table[i] = c;
        i += 1;
    }
    table
};

pub fn crc32_update(mut crc: u32, data: &[u8]) -> u32 {
    crc = !crc;
    for &b in data {
        crc = CRC_TABLE[((crc ^ b as u32) & 0xff) as usize] ^ (crc >> 8);
    }
    !crc
}

struct Central {
    name: Vec<u8>,
    crc: u32,
    size: u32,
    offset: u32,
}

/// Tulis ZIP stored ke `out`. Tiap entri `(nama_di_zip, sumber)`:
/// `sumber = None` berarti entri folder (nama wajib berakhir `/`).
/// Isi berkas disalin per potongan, tidak dimuat utuh ke RAM.
pub fn write_stored_zip<W: Write>(
    out: &mut W,
    entries: &[(String, Option<&Path>)],
) -> Result<u64> {
    let mut written: u64 = 0;
    let mut centrals: Vec<Central> = Vec::new();
    let mut buf = vec![0u8; 256 * 1024];

    for (name, source) in entries {
        let name_bytes = name.as_bytes();
        if name_bytes.is_empty() || name_bytes.len() > u16::MAX as usize {
            return Err(Error::InvalidInput("nama di dalam ZIP tidak valid".into()));
        }
        if written > u32::MAX as u64 {
            return Err(Error::InvalidInput(
                "folder ini lebih dari 4 GB; unduh berkasnya satu per satu".into(),
            ));
        }
        // CRC + ukuran harus diketahui sebelum header lokal ditulis,
        // jadi berkas sumber dibaca sekali untuk CRC lalu sekali lagi
        // untuk disalin (sumbernya salinan sementara di HP).
        let (crc, size) = match source {
            None => (0, 0u64),
            Some(path) => {
                let mut file = File::open(path)?;
                let mut crc = 0u32;
                let mut size = 0u64;
                loop {
                    let n = file.read(&mut buf)?;
                    if n == 0 {
                        break;
                    }
                    crc = crc32_update(crc, &buf[..n]);
                    size += n as u64;
                }
                (crc, size)
            }
        };
        if size > u32::MAX as u64 {
            return Err(Error::InvalidInput(
                "satu berkas di folder ini lebih dari 4 GB; unduh berkas itu terpisah".into(),
            ));
        }
        let offset = written as u32;
        let mut header = Vec::with_capacity(30 + name_bytes.len());
        header.extend_from_slice(&0x0403_4b50u32.to_le_bytes()); // local file header
        header.extend_from_slice(&20u16.to_le_bytes()); // version needed
        header.extend_from_slice(&0x0800u16.to_le_bytes()); // flag: nama UTF-8
        header.extend_from_slice(&0u16.to_le_bytes()); // method: stored
        header.extend_from_slice(&0u16.to_le_bytes()); // mod time
        header.extend_from_slice(&0x21u16.to_le_bytes()); // mod date: 1980-01-01
        header.extend_from_slice(&crc.to_le_bytes());
        header.extend_from_slice(&(size as u32).to_le_bytes()); // compressed
        header.extend_from_slice(&(size as u32).to_le_bytes()); // uncompressed
        header.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        header.extend_from_slice(&0u16.to_le_bytes()); // extra len
        header.extend_from_slice(name_bytes);
        out.write_all(&header)?;
        written += header.len() as u64;

        if let Some(path) = source {
            let mut file = File::open(path)?;
            let mut copied = 0u64;
            loop {
                let n = file.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                out.write_all(&buf[..n])?;
                copied += n as u64;
            }
            if copied != size {
                return Err(Error::Manifest(
                    "berkas berubah saat ZIP dibuat; coba lagi".into(),
                ));
            }
            written += copied;
        }
        centrals.push(Central {
            name: name_bytes.to_vec(),
            crc,
            size: size as u32,
            offset,
        });
    }

    let central_start = written;
    for c in &centrals {
        let mut rec = Vec::with_capacity(46 + c.name.len());
        rec.extend_from_slice(&0x0201_4b50u32.to_le_bytes()); // central directory
        rec.extend_from_slice(&20u16.to_le_bytes()); // version made by
        rec.extend_from_slice(&20u16.to_le_bytes()); // version needed
        rec.extend_from_slice(&0x0800u16.to_le_bytes());
        rec.extend_from_slice(&0u16.to_le_bytes());
        rec.extend_from_slice(&0u16.to_le_bytes());
        rec.extend_from_slice(&0x21u16.to_le_bytes());
        rec.extend_from_slice(&c.crc.to_le_bytes());
        rec.extend_from_slice(&c.size.to_le_bytes());
        rec.extend_from_slice(&c.size.to_le_bytes());
        rec.extend_from_slice(&(c.name.len() as u16).to_le_bytes());
        rec.extend_from_slice(&0u16.to_le_bytes()); // extra
        rec.extend_from_slice(&0u16.to_le_bytes()); // comment
        rec.extend_from_slice(&0u16.to_le_bytes()); // disk start
        rec.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
        rec.extend_from_slice(&0u32.to_le_bytes()); // external attrs
        rec.extend_from_slice(&c.offset.to_le_bytes());
        rec.extend_from_slice(&c.name);
        out.write_all(&rec)?;
        written += rec.len() as u64;
    }
    let central_size = written - central_start;
    if central_start > u32::MAX as u64 || centrals.len() > u16::MAX as usize {
        return Err(Error::InvalidInput(
            "folder ini terlalu besar untuk satu ZIP; unduh berkasnya satu per satu".into(),
        ));
    }
    let mut end = Vec::with_capacity(22);
    end.extend_from_slice(&0x0605_4b50u32.to_le_bytes()); // end of central dir
    end.extend_from_slice(&0u16.to_le_bytes());
    end.extend_from_slice(&0u16.to_le_bytes());
    end.extend_from_slice(&(centrals.len() as u16).to_le_bytes());
    end.extend_from_slice(&(centrals.len() as u16).to_le_bytes());
    end.extend_from_slice(&(central_size as u32).to_le_bytes());
    end.extend_from_slice(&(central_start as u32).to_le_bytes());
    end.extend_from_slice(&0u16.to_le_bytes()); // comment len
    out.write_all(&end)?;
    written += end.len() as u64;
    out.flush()?;
    Ok(written)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc32_known_vector() {
        // Vektor baku CRC-32: "123456789" -> 0xCBF43926.
        assert_eq!(crc32_update(0, b"123456789"), 0xcbf4_3926);
        let mut crc = crc32_update(0, b"1234");
        crc = crc32_update(crc, b"56789");
        assert_eq!(crc, 0xcbf4_3926);
    }

    #[test]
    fn stored_zip_structure() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("halo.txt");
        std::fs::write(&src, b"halo private").unwrap();
        let mut out: Vec<u8> = Vec::new();
        let entries = vec![
            ("Folder/".to_string(), None),
            ("Folder/halo.txt".to_string(), Some(src.as_path())),
        ];
        let total = write_stored_zip(&mut out, &entries).unwrap();
        assert_eq!(total as usize, out.len());
        assert_eq!(&out[0..4], &0x0403_4b50u32.to_le_bytes());
        // End of central directory di 22 byte terakhir, 2 entri.
        let eocd = &out[out.len() - 22..];
        assert_eq!(&eocd[0..4], &0x0605_4b50u32.to_le_bytes());
        assert_eq!(u16::from_le_bytes([eocd[10], eocd[11]]), 2);
        assert!(out.windows(12).any(|w| w == b"halo private"));
    }
}
