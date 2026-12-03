//! TexturePack slot persistence.
//!
//! Ported from `CacheManager.get_texturepack_slot_*` and
//! `CacheScraper._store_texpack_slot_ktx2_unchecked`: exact Roblox mip-pack
//! responses are archived under `<Cache>/TexturePack/slots`, and the canonical
//! `<id>_slot<N>.ktx2` keeps the highest-resolution capture for each slot
//! (0 = Color, 1 = Normal, 2 = ORM).
//!
//! Archive names carry the payload digest so two captures with the same
//! packIndex and dimensions never overwrite each other. The canonical file
//! compares the KTX2 dimensions stored at offsets 20/24 and keeps full-byte
//! comparison only when resolutions are equal.

use std::collections::BTreeSet;
use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

/// KTX2 identifier (`\xABKTX 20\xBB\r\n\x1A\n`).
pub const KTX2_MAGIC: &[u8; 12] = b"\xabKTX 20\xbb\r\n\x1a\n";
/// Smallest KTX2 payload Python accepts for a slot.
pub const MIN_KTX2_BYTES: usize = 80;
/// Slot directory below the cache root.
pub const SLOT_DIRECTORY: &str = "TexturePack/slots";

/// Errors from slot paths and slot storage.
#[derive(Debug)]
pub enum TexturePackSlotError {
    /// Slot must be 0, 1 or 2.
    InvalidSlot(i64),
    /// The archive digest filtered to an empty string.
    EmptyDigest,
    /// Filesystem failure.
    Io(io::Error),
}

impl fmt::Display for TexturePackSlotError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidSlot(slot) => write!(formatter, "invalid TexturePack slot: {slot}"),
            Self::EmptyDigest => {
                write!(formatter, "TexturePack mip-pack digest must not be empty")
            }
            Self::Io(error) => write!(formatter, "TexturePack slot io error: {error}"),
        }
    }
}

impl std::error::Error for TexturePackSlotError {}

impl From<io::Error> for TexturePackSlotError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

/// `Header` fields used for resolution ordering and naming.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ktx2Header {
    /// Pixel width (`pixelWidth`).
    pub width: u32,
    /// Pixel height (`pixelHeight`).
    pub height: u32,
    /// Mip level count.
    pub level_count: u32,
}

impl Ktx2Header {
    /// Python `_ktx2_resolution_rank`: `(pixels, longest side, width, height)`.
    #[must_use]
    pub fn resolution_rank(self) -> (u64, u32, u32, u32) {
        (
            u64::from(self.width) * u64::from(self.height),
            self.width.max(self.height),
            self.width,
            self.height,
        )
    }
}

/// What happened to the canonical slot file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CanonicalUpdate {
    /// No canonical file existed.
    Created,
    /// A smaller canonical file was replaced.
    Upgraded {
        /// Previous width.
        from_width: u32,
        /// Previous height.
        from_height: u32,
    },
    /// An equal-resolution canonical file changed bytes.
    Replaced,
    /// The canonical file already held these bytes.
    Unchanged,
}

/// Result of storing one captured slot payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SlotStoreOutcome {
    /// The payload was archived (when new) and considered for canonical duties.
    Stored {
        /// Newly written archive file, when this exact payload was not archived.
        archived_pack: Option<PathBuf>,
        /// Canonical path.
        canonical_path: PathBuf,
        /// Canonical update kind.
        canonical: CanonicalUpdate,
        /// Payload width.
        width: u32,
        /// Payload height.
        height: u32,
        /// Mip level count.
        level_count: u32,
        /// SHA-256 hex digest of the payload.
        digest: String,
        /// Pack index read from KTX2 KVD data, when present.
        pack_index: Option<i64>,
    },
    /// Not a KTX2 payload; Python logs and ignores it.
    IgnoredNonKtx2,
    /// Zero-sized dimensions; Python logs and ignores it.
    IgnoredInvalidDimensions {
        /// Parsed width.
        width: u32,
        /// Parsed height.
        height: u32,
    },
}

impl SlotStoreOutcome {
    /// Whether bytes reached the slot directory.
    #[must_use]
    pub fn stored(&self) -> bool {
        matches!(self, Self::Stored { .. })
    }
}

/// Slot directory, created when missing (`get_texturepack_slot_dir`).
pub fn slot_dir(cache_dir: &Path) -> Result<PathBuf, TexturePackSlotError> {
    let directory = cache_dir.join(SLOT_DIRECTORY);
    fs::create_dir_all(&directory)?;
    Ok(directory)
}

fn validate_slot(slot: i64) -> Result<(), TexturePackSlotError> {
    if (0..=2).contains(&slot) {
        Ok(())
    } else {
        Err(TexturePackSlotError::InvalidSlot(slot))
    }
}

/// Canonical `<asset_id>_slot<N>.ktx2` (`get_texturepack_slot_path`).
pub fn canonical_slot_path(
    cache_dir: &Path,
    asset_id: &str,
    slot: i64,
) -> Result<PathBuf, TexturePackSlotError> {
    validate_slot(slot)?;
    Ok(slot_dir(cache_dir)?.join(format!("{asset_id}_slot{slot}.ktx2")))
}

/// Archived `<asset_id>_slot<N>_pack<P>_q<q>_<w>x<h>_mips<m>_<digest>.ktx2`
/// (`get_texturepack_slot_pack_path`).
pub fn archived_slot_path(
    cache_dir: &Path,
    asset_id: &str,
    slot: i64,
    pack_index: Option<i64>,
    quality: i64,
    header: Ktx2Header,
    digest: &str,
) -> Result<PathBuf, TexturePackSlotError> {
    validate_slot(slot)?;
    let safe_digest: String = digest
        .to_lowercase()
        .chars()
        .filter(|character| character.is_ascii_hexdigit())
        .collect();
    if safe_digest.is_empty() {
        return Err(TexturePackSlotError::EmptyDigest);
    }
    let pack_label = match pack_index {
        Some(index) => format!("pack{index}"),
        None => "packunknown".to_owned(),
    };
    Ok(slot_dir(cache_dir)?.join(format!(
        "{asset_id}_slot{slot}_{pack_label}_q{}_\
         {}x{}_mips{}_{safe_digest}.ktx2",
        quality.max(0),
        header.width,
        header.height,
        header.level_count
    )))
}

/// Archived files for one asset, optionally one slot (`get_texturepack_slot_pack_paths`).
pub fn archived_slot_paths(
    cache_dir: &Path,
    asset_id: &str,
    slot: Option<i64>,
) -> Result<Vec<PathBuf>, TexturePackSlotError> {
    if let Some(slot) = slot {
        validate_slot(slot)?;
    }
    let directory = slot_dir(cache_dir)?;
    let prefix = match slot {
        Some(slot) => format!("{asset_id}_slot{slot}_"),
        None => format!("{asset_id}_slot"),
    };
    let mut paths: Vec<PathBuf> = Vec::new();
    for entry in fs::read_dir(&directory)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if !name.starts_with(&prefix) || !name.ends_with(".ktx2") {
            continue;
        }
        if slot.is_none() {
            // `slot?` in Python requires the slot digit before the next `_`.
            let rest = &name[prefix.len()..];
            let Some((slot_text, tail)) = rest.split_once('_') else {
                continue;
            };
            if !matches!(slot_text, "0" | "1" | "2") || tail.is_empty() {
                continue;
            }
        }
        paths.push(entry.path());
    }
    paths.sort();
    Ok(paths)
}

/// Delete canonical and archived files for one TexturePack
/// (`delete_texturepack_slot_files`). Returns how many files were removed.
pub fn delete_slot_files(cache_dir: &Path, asset_id: &str) -> Result<usize, TexturePackSlotError> {
    let mut paths: BTreeSet<PathBuf> = archived_slot_paths(cache_dir, asset_id, None)?
        .into_iter()
        .collect();
    for slot in 0..=2 {
        paths.insert(canonical_slot_path(cache_dir, asset_id, slot)?);
    }
    let mut deleted = 0;
    for path in paths {
        // Python logs a per-file failure and keeps deleting the rest.
        if fs::remove_file(path).is_ok() {
            deleted += 1;
        }
    }
    Ok(deleted)
}

/// Parse the KTX2 fields used by slot handling. `None` for non-KTX2 or short data.
#[must_use]
pub fn parse_ktx2_header(data: &[u8]) -> Option<Ktx2Header> {
    if data.len() < MIN_KTX2_BYTES || !data.starts_with(KTX2_MAGIC) {
        return None;
    }
    let width = read_u32(data, 20)?;
    let height = read_u32(data, 24)?;
    let level_count = read_u32(data, 40)?;
    Some(Ktx2Header {
        width,
        height,
        level_count,
    })
}

fn read_u32(data: &[u8], offset: usize) -> Option<u32> {
    let bytes: [u8; 4] = data.get(offset..offset + 4)?.try_into().ok()?;
    Some(u32::from_le_bytes(bytes))
}

/// Read one KVD entry (`_ktx2_kvd_value`).
#[must_use]
pub fn ktx2_kvd_value<'a>(data: &'a [u8], requested_key: &[u8]) -> Option<&'a [u8]> {
    if data.len() < MIN_KTX2_BYTES || !data.starts_with(KTX2_MAGIC) {
        return None;
    }
    let kvd_offset = usize::try_from(read_u32(data, 56)?).ok()?;
    let kvd_length = usize::try_from(read_u32(data, 60)?).ok()?;
    if kvd_offset < MIN_KTX2_BYTES || kvd_length == 0 || kvd_offset + kvd_length > data.len() {
        return None;
    }
    let mut position = kvd_offset;
    let end = kvd_offset + kvd_length;
    while position + 4 <= end {
        let entry_length = usize::try_from(read_u32(data, position)?).ok()?;
        position += 4;
        if entry_length == 0 || position + entry_length > end {
            break;
        }
        let entry = &data[position..position + entry_length];
        position += entry_length;
        position += (4 - (position % 4)) % 4;
        let Some(separator) = entry.iter().position(|byte| *byte == 0) else {
            continue;
        };
        if &entry[..separator] == requested_key {
            return Some(&entry[separator + 1..]);
        }
    }
    None
}

/// Roblox's `packIndex` KVD entry (`_ktx2_pack_index`).
#[must_use]
pub fn ktx2_pack_index(data: &[u8]) -> Option<i64> {
    let value = ktx2_kvd_value(data, b"packIndex")?;
    let trimmed = value
        .iter()
        .copied()
        .take_while(|byte| *byte != 0)
        .collect::<Vec<u8>>();
    std::str::from_utf8(&trimmed).ok()?.parse().ok()
}

/// SHA-256 hex digest used in archive names.
#[must_use]
pub fn payload_digest(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn canonical_rank(path: &Path) -> (i64, u32, u32) {
    let Ok(file) = fs::File::open(path) else {
        return (-1, 0, 0);
    };
    let mut header = [0u8; 28];
    let mut filled = 0;
    use std::io::Read;
    let mut file = file;
    while filled < header.len() {
        match file.read(&mut header[filled..]) {
            Ok(0) => break,
            Ok(read) => filled += read,
            Err(_) => return (-1, 0, 0),
        }
    }
    if filled < 28 || !header.starts_with(KTX2_MAGIC) {
        return (-1, 0, 0);
    }
    let width = u32::from_le_bytes(header[20..24].try_into().unwrap_or_default());
    let height = u32::from_le_bytes(header[24..28].try_into().unwrap_or_default());
    if width == 0 || height == 0 {
        return (-1, 0, 0);
    }
    (i64::from(width) * i64::from(height), width, height)
}

/// Archive one payload and update the canonical slot file
/// (`_store_texpack_slot_ktx2_unchecked`).
pub fn store_slot(
    cache_dir: &Path,
    asset_id: &str,
    slot: i64,
    quality: i64,
    data: &[u8],
) -> Result<SlotStoreOutcome, TexturePackSlotError> {
    validate_slot(slot)?;
    let Some(header) = parse_ktx2_header(data) else {
        return Ok(SlotStoreOutcome::IgnoredNonKtx2);
    };
    if header.width == 0 || header.height == 0 {
        return Ok(SlotStoreOutcome::IgnoredInvalidDimensions {
            width: header.width,
            height: header.height,
        });
    }
    let pack_index = ktx2_pack_index(data);
    let digest = payload_digest(data);
    let pack_path = archived_slot_path(
        cache_dir, asset_id, slot, pack_index, quality, header, &digest,
    )?;
    let canonical_path = canonical_slot_path(cache_dir, asset_id, slot)?;

    let archived_pack = if pack_path.exists() {
        None
    } else {
        fs::write(&pack_path, data)?;
        Some(pack_path)
    };

    let new_rank = (
        i64::from(header.width) * i64::from(header.height),
        header.width,
        header.height,
    );
    let existing = fs::read(&canonical_path).ok();
    let existing_rank = canonical_rank(&canonical_path);
    let update = match existing.as_deref() {
        None => {
            fs::write(&canonical_path, data)?;
            CanonicalUpdate::Created
        }
        Some(existing) => {
            if existing == data {
                CanonicalUpdate::Unchanged
            } else if existing_rank < new_rank {
                fs::write(&canonical_path, data)?;
                CanonicalUpdate::Upgraded {
                    from_width: existing_rank.1,
                    from_height: existing_rank.2,
                }
            } else if existing_rank == new_rank {
                fs::write(&canonical_path, data)?;
                CanonicalUpdate::Replaced
            } else {
                CanonicalUpdate::Unchanged
            }
        }
    };

    Ok(SlotStoreOutcome::Stored {
        archived_pack,
        canonical_path,
        canonical: update,
        width: header.width,
        height: header.height,
        level_count: header.level_count,
        digest,
        pack_index,
    })
}

#[cfg(test)]
pub(crate) fn ktx2_fixture(width: u32, height: u32, levels: u32, pack: Option<i64>) -> Vec<u8> {
    let mut data = vec![0u8; MIN_KTX2_BYTES];
    data[..12].copy_from_slice(KTX2_MAGIC);
    data[12..16].copy_from_slice(&0u32.to_le_bytes());
    data[20..24].copy_from_slice(&width.to_le_bytes());
    data[24..28].copy_from_slice(&height.to_le_bytes());
    data[40..44].copy_from_slice(&levels.to_le_bytes());
    if let Some(pack) = pack {
        let mut kvd = Vec::new();
        if pack >= 0 {
            let value = format!("{pack}\0");
            kvd.extend_from_slice(&u32::try_from(value.len() + 10).unwrap().to_le_bytes());
            kvd.extend_from_slice(b"packIndex\0");
            kvd.extend_from_slice(value.as_bytes());
            while kvd.len() % 4 != 0 {
                kvd.push(0);
            }
        }
        let offset = data.len();
        data[56..60].copy_from_slice(&u32::try_from(offset).unwrap().to_le_bytes());
        data[60..64].copy_from_slice(&u32::try_from(kvd.len()).unwrap().to_le_bytes());
        data.extend_from_slice(&kvd);
    }
    data
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slot_paths_match_python_names_and_validation() {
        let dir = tempfile::tempdir().unwrap();
        let canonical = canonical_slot_path(dir.path(), "123", 1).unwrap();
        assert!(canonical.ends_with("TexturePack/slots/123_slot1.ktx2"));
        assert_eq!(
            canonical_slot_path(dir.path(), "123", 3)
                .unwrap_err()
                .to_string(),
            "invalid TexturePack slot: 3"
        );

        let header = Ktx2Header {
            width: 1024,
            height: 512,
            level_count: 11,
        };
        let archive =
            archived_slot_path(dir.path(), "123", 2, Some(4), 3, header, "AABBcc0011ff").unwrap();
        assert!(archive.ends_with("123_slot2_pack4_q3_1024x512_mips11_aabbcc0011ff.ktx2"));
        assert_eq!(
            archived_slot_path(dir.path(), "123", 0, None, -2, header, "zz")
                .unwrap_err()
                .to_string(),
            "TexturePack mip-pack digest must not be empty"
        );
    }

    #[test]
    fn ktx2_header_and_pack_index_parse() {
        let data = ktx2_fixture(2048, 1024, 12, Some(7));
        let header = parse_ktx2_header(&data).expect("valid header");
        assert_eq!(
            header,
            Ktx2Header {
                width: 2048,
                height: 1024,
                level_count: 12
            }
        );
        assert_eq!(header.resolution_rank(), (2048 * 1024, 2048, 2048, 1024));
        assert_eq!(ktx2_pack_index(&data), Some(7));
        assert!(parse_ktx2_header(b"not ktx2").is_none());
        assert!(ktx2_pack_index(&ktx2_fixture(1, 1, 1, None)).is_none());
    }

    #[test]
    fn canonical_keeps_the_highest_resolution_and_archives_every_pack() {
        let dir = tempfile::tempdir().unwrap();
        let cache = dir.path();

        let small = ktx2_fixture(256, 256, 9, Some(0));
        let large = ktx2_fixture(1024, 1024, 11, Some(1));
        let outcome = store_slot(cache, "55", 0, 0, &small).unwrap();
        assert!(matches!(
            outcome,
            SlotStoreOutcome::Stored {
                canonical: CanonicalUpdate::Created,
                ..
            }
        ));
        let outcome = store_slot(cache, "55", 0, 1, &large).unwrap();
        let SlotStoreOutcome::Stored {
            canonical:
                CanonicalUpdate::Upgraded {
                    from_width: 256,
                    from_height: 256,
                },
            ..
        } = outcome
        else {
            panic!("expected an upgrade: {outcome:?}");
        };
        assert_eq!(
            fs::read(canonical_slot_path(cache, "55", 0).unwrap()).unwrap(),
            large
        );
        assert_eq!(archived_slot_paths(cache, "55", None).unwrap().len(), 2);
        assert_eq!(archived_slot_paths(cache, "55", Some(0)).unwrap().len(), 2);
        assert!(archived_slot_paths(cache, "55", Some(1))
            .unwrap()
            .is_empty());

        // A late smaller response never downgrades the canonical file.
        let outcome = store_slot(cache, "55", 0, 2, &small).unwrap();
        assert!(matches!(
            outcome,
            SlotStoreOutcome::Stored {
                canonical: CanonicalUpdate::Unchanged,
                ..
            }
        ));
        assert_eq!(
            fs::read(canonical_slot_path(cache, "55", 0).unwrap()).unwrap(),
            large
        );

        // Equal resolution with different bytes replaces the canonical file.
        let mut changed = large.clone();
        changed.push(1);
        let outcome = store_slot(cache, "55", 0, 3, &changed).unwrap();
        assert!(matches!(
            outcome,
            SlotStoreOutcome::Stored {
                canonical: CanonicalUpdate::Replaced,
                ..
            }
        ));
        assert_eq!(
            fs::read(canonical_slot_path(cache, "55", 0).unwrap()).unwrap(),
            changed
        );
    }

    #[test]
    fn invalid_payloads_are_ignored_without_writing() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(
            store_slot(dir.path(), "1", 0, 0, b"png").unwrap(),
            SlotStoreOutcome::IgnoredNonKtx2
        );
        let zero = ktx2_fixture(0, 0, 1, None);
        assert_eq!(
            store_slot(dir.path(), "1", 0, 0, &zero).unwrap(),
            SlotStoreOutcome::IgnoredInvalidDimensions {
                width: 0,
                height: 0
            }
        );
        assert!(archived_slot_paths(dir.path(), "1", None)
            .unwrap()
            .is_empty());
        assert!(!canonical_slot_path(dir.path(), "1", 0).unwrap().exists());
    }

    #[test]
    fn deletes_canonical_and_archived_files_for_one_pack() {
        let dir = tempfile::tempdir().unwrap();
        for slot in 0..=2 {
            store_slot(dir.path(), "77", slot, 0, &ktx2_fixture(64, 64, 7, Some(0))).unwrap();
        }
        store_slot(dir.path(), "77", 1, 4, &ktx2_fixture(128, 128, 8, Some(1))).unwrap();
        store_slot(dir.path(), "78", 0, 0, &ktx2_fixture(64, 64, 7, Some(0))).unwrap();
        assert_eq!(
            archived_slot_paths(dir.path(), "77", None).unwrap().len(),
            4
        );
        assert_eq!(delete_slot_files(dir.path(), "77").unwrap(), 7);
        assert!(archived_slot_paths(dir.path(), "77", None)
            .unwrap()
            .is_empty());
        assert_eq!(
            archived_slot_paths(dir.path(), "78", None).unwrap().len(),
            1
        );
    }
}
