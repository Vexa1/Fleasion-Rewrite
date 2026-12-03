//! Static Roblox Player FastVariable records, read without launching Roblox.
//!
//! Ports `modifications/fflag_static.py`: Mach-O section discovery and
//! registration-table extraction, PE32+ section discovery with the older
//! string-evidence fallback, Android ELF64 packed-relocation descriptors,
//! published/preset name resolution, client-binary detection, and the
//! `fflag_scans/<client>.json` cache with validation and currency checks.
//!
//! Only static data is read. Nothing is executed, unpacked, decrypted or
//! modified, and every out-of-range offset returns an error instead of
//! panicking.
//!
//! Deliberate scope: the Python module additionally consults platform-specific
//! instruction decoders (`fflag_macho_arm64`, `fflag_elf_thunks`,
//! `fflag_x86_initializers`, ...) to prove compiled types, namespaces and
//! default values from accessor thunks. Those decoders are separate modules
//! and are not part of this port, so records recovered from registration
//! tables/metadata carry `variant = None`/`unknown` here and are resolved only
//! through published-name evidence, exactly like Python's own fallback path
//! when a build exposes no typed registration metadata.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use crate::config_dir;

/// Largest Player binary that will be loaded into memory.
pub const MAX_BINARY_SIZE: u64 = 320 * 1024 * 1024;
/// Longest compiled string default accepted.
pub const MAX_INITIAL_VALUE_LENGTH: usize = 8192;
/// Upper bound on recovered registration records.
pub const MAX_RECORDS: usize = 150_000;
/// FastFlag family prefixes, in Python's order.
pub const FLAG_PREFIXES: [&str; 10] = [
    "DFFlag", "DFInt", "DFString", "DFLog", "DFFloat", "FFlag", "FInt", "FString", "FLog", "FFloat",
];
const MAX_PE_SECTIONS: usize = 96;
const MAX_PE_IMAGE: u64 = 320 * 1024 * 1024;
const MAX_MACHO_COMMANDS: u32 = 256;
const MAX_ELF_SECTIONS: u16 = 256;
const MAX_RELOC_BYTES: u64 = 12 * 1024 * 1024;

const PE_EXECUTE: u32 = 0x2000_0000;
const PE_READ: u32 = 0x4000_0000;
const PE_WRITE: u32 = 0x8000_0000;

/// A failure while reading or interpreting a Player binary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StaticScanError {
    /// Human-readable reason.
    pub message: String,
}

impl StaticScanError {
    fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl std::fmt::Display for StaticScanError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.message)
    }
}

impl std::error::Error for StaticScanError {}

impl From<std::io::Error> for StaticScanError {
    fn from(error: std::io::Error) -> Self {
        Self::new(error.to_string())
    }
}

type ScanResult<T> = Result<T, StaticScanError>;

/// The installed, read-only Player binary or archive member to inspect.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientBinary {
    /// Client key used for the scan cache (`macos`, `windows`, ...).
    pub client: String,
    /// Display label.
    pub label: String,
    /// Player executable or APK path.
    pub path: PathBuf,
    /// Archive member inside an APK.
    pub member: Option<String>,
    /// Companion DLL (Windows) used for protection metadata.
    pub companion_path: Option<PathBuf>,
}

impl ClientBinary {
    /// A plain executable with no archive member or companion.
    #[must_use]
    pub fn executable(client: &str, label: &str, path: impl Into<PathBuf>) -> Self {
        Self {
            client: client.to_owned(),
            label: label.to_owned(),
            path: path.into(),
            member: None,
            companion_path: None,
        }
    }
}

/// The value family a static record was proven or guessed to have.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RecordKind {
    /// Boolean flag.
    Bool,
    /// Integer.
    Numeric,
    /// String.
    String,
    /// Compiled log channel.
    Log,
    /// Floating-point value.
    Float,
    /// Numeric or log channel.
    NumericOrLog,
    /// String or log channel.
    StringOrLog,
    /// A qualified diagnostic log label.
    LogLabel,
    /// A read-only C string corroborated by published evidence.
    CstringOnly,
    /// A scalar that cannot be a boolean flag.
    NonBooleanScalar,
    /// Unproven type.
    Unknown,
}

impl RecordKind {
    /// Wire name stored in `fflag_scans/*.json`.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Bool => "bool",
            Self::Numeric => "numeric",
            Self::String => "string",
            Self::Log => "log",
            Self::Float => "float",
            Self::NumericOrLog => "numeric_or_log",
            Self::StringOrLog => "string_or_log",
            Self::LogLabel => "log_label",
            Self::CstringOnly => "cstring_only",
            Self::NonBooleanScalar => "non_boolean_scalar",
            Self::Unknown => "unknown",
        }
    }

    /// Parse a stored kind; unknown text is rejected.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        Some(match value {
            "bool" => Self::Bool,
            "numeric" => Self::Numeric,
            "string" => Self::String,
            "log" => Self::Log,
            "float" => Self::Float,
            "numeric_or_log" => Self::NumericOrLog,
            "string_or_log" => Self::StringOrLog,
            "log_label" => Self::LogLabel,
            "cstring_only" => Self::CstringOnly,
            "non_boolean_scalar" => Self::NonBooleanScalar,
            "unknown" => Self::Unknown,
            _ => return None,
        })
    }
}

/// A structured registration name, with optional type information.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct StaticRecord {
    /// Unprefixed registration name.
    pub name: String,
    /// `1` for the `F` namespace, `2` for `DF`.
    pub variant: Option<u8>,
    /// Proven or inferred value family.
    pub kind: RecordKind,
    /// Whether the type was proven by a typed registration.
    pub verified_type: bool,
    /// Compiled string default.
    pub initial_value: Option<String>,
    /// Raw 64-bit storage slot.
    pub raw_initial_u64: Option<u64>,
    /// Raw compiled 32-bit immediate.
    pub compiled_raw_u32: Option<u32>,
}

impl StaticRecord {
    fn new(name: &str) -> Self {
        Self {
            name: name.to_owned(),
            variant: None,
            kind: RecordKind::Unknown,
            verified_type: false,
            initial_value: None,
            raw_initial_u64: None,
            compiled_raw_u32: None,
        }
    }
}

/// Layout that produced a scan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanLayout {
    /// Registration tables or typed descriptors were found.
    Structured,
    /// Only corroborated read-only strings and log labels were found.
    StringEvidence,
}

impl ScanLayout {
    fn as_str(self) -> &'static str {
        match self {
            Self::Structured => "structured",
            Self::StringEvidence => "string-evidence",
        }
    }

    fn parse(value: &str) -> Option<Self> {
        match value {
            "structured" => Some(Self::Structured),
            "string-evidence" => Some(Self::StringEvidence),
            _ => None,
        }
    }
}

/// Typed names and quality measurements from one local Player build.
#[derive(Debug, Clone, PartialEq)]
pub struct StaticFlagCatalog {
    /// Client key.
    pub client: String,
    /// Display label.
    pub label: String,
    /// Source path as scanned.
    pub source: String,
    /// Qualified flags, with published defaults on Windows.
    pub flags: BTreeMap<String, Option<String>>,
    /// Names whose type was proven rather than inferred.
    pub verified: BTreeSet<String>,
    /// Number of registration records seen.
    pub records: usize,
    /// Records that resolved to no qualified flag.
    pub unresolved: usize,
    /// Unix scan timestamp.
    pub saved_at: f64,
    /// Source size when scanned.
    pub source_size: u64,
    /// Source modification time in nanoseconds when scanned.
    pub source_mtime_ns: u64,
    /// Archive member, for APK scans.
    pub member: Option<String>,
    /// SHA-256 of the source file.
    pub source_sha256: Option<String>,
    /// SHA-256 of the companion DLL.
    pub companion_sha256: Option<String>,
    /// Whether the companion's protection metadata was recognized.
    pub companion_metadata_recognized: Option<bool>,
    /// Raw registrations, kept for re-resolution against new published names.
    pub registrations: Vec<StaticRecord>,
    /// Read-only strings used for string-evidence scans.
    pub candidate_strings: Vec<String>,
    /// Which layout produced the records.
    pub layout: ScanLayout,
    /// Whether defaults were read from binary values (non-Windows scans).
    pub binary_values: bool,
}

/// Directory holding persisted scans.
#[must_use]
pub fn scans_dir() -> PathBuf {
    config_dir().join("fflag_scans")
}

fn now_seconds() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs_f64())
        .unwrap_or(0.0)
}

fn u16_at(data: &[u8], at: usize) -> Option<u16> {
    let bytes = data.get(at..at + 2)?;
    Some(u16::from_le_bytes([bytes[0], bytes[1]]))
}

fn u32_at(data: &[u8], at: usize) -> Option<u32> {
    let bytes = data.get(at..at + 4)?;
    Some(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

fn u64_at(data: &[u8], at: usize) -> Option<u64> {
    let bytes = data.get(at..at + 8)?;
    Some(u64::from_le_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ]))
}

fn i32_at(data: &[u8], at: usize) -> Option<i32> {
    u32_at(data, at).map(|value| value as i32)
}

fn fixed_text(data: &[u8], at: usize, length: usize) -> Option<String> {
    let bytes = data.get(at..at + length)?;
    let end = bytes
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(bytes.len());
    Some(String::from_utf8_lossy(&bytes[..end]).into_owned())
}

fn is_name_start(byte: u8) -> bool {
    byte.is_ascii_alphabetic() || byte == b'_'
}

fn is_name_continue(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}

fn valid_record_name(bytes: &[u8]) -> bool {
    (3..=112).contains(&bytes.len())
        && bytes.first().is_some_and(|byte| is_name_start(*byte))
        && bytes.iter().all(|byte| is_name_continue(*byte))
}

fn name_at(data: &[u8], at: usize, length: u64) -> Option<String> {
    let length = usize::try_from(length).ok()?;
    if !(3..=112).contains(&length) || at >= data.len().saturating_sub(length) {
        return None;
    }
    let value = data.get(at..at + length)?;
    if data.get(at + length).copied() != Some(0) || !valid_record_name(value) {
        return None;
    }
    std::str::from_utf8(value).ok().map(str::to_owned)
}

fn map_to_file_offset(value: u64, segments: &[(u64, usize, u64)]) -> Option<usize> {
    segments
        .iter()
        .find_map(|(virtual_address, file_offset, size)| {
            let size = *size;
            if *virtual_address <= value && value < virtual_address.saturating_add(size) {
                let delta = usize::try_from(value - virtual_address).ok()?;
                file_offset.checked_add(delta)
            } else {
                None
            }
        })
}

/// Recover name-pointer/length/value triplets from immutable Player tables.
fn metadata_records(
    data: &[u8],
    segments: &[(u64, usize, u64)],
    table_ranges: &[(usize, usize)],
    raw_value_offset: Option<usize>,
) -> ScanResult<HashMap<String, StaticRecord>> {
    let mut records: HashMap<String, StaticRecord> = HashMap::new();
    for (low, high) in table_ranges {
        let start = (low + 7) & !7;
        let end = (*high).min(data.len().saturating_sub(23));
        let mut at = start;
        while at < end {
            if let (Some(value), Some(length)) = (u64_at(data, at), u64_at(data, at + 8)) {
                if (3..=112).contains(&length) {
                    if let Some(name_offset) = map_to_file_offset(value, segments) {
                        if let Some(name) = name_at(data, name_offset, length) {
                            let raw = raw_value_offset
                                .filter(|offset| at.saturating_add(*offset + 8) <= *high)
                                .and_then(|offset| u64_at(data, at + offset));
                            records.entry(name.clone()).or_insert_with(|| StaticRecord {
                                raw_initial_u64: raw,
                                ..StaticRecord::new(&name)
                            });
                            if records.len() > MAX_RECORDS {
                                return Err(StaticScanError::new(
                                    "Excessive static registration records",
                                ));
                            }
                        }
                    }
                }
            }
            at = match at.checked_add(8) {
                Some(next) => next,
                None => break,
            };
        }
    }
    Ok(records)
}

/// Measure structural coherence, not just isolated string-pointer hits.
fn longest_record_run(offsets: &[usize], stride: usize) -> usize {
    let hits: BTreeSet<usize> = offsets.iter().copied().collect();
    let mut longest = 0;
    for location in &hits {
        if location
            .checked_sub(stride)
            .is_some_and(|previous| hits.contains(&previous))
        {
            continue;
        }
        let mut size = 1;
        while location
            .checked_add(stride * size)
            .is_some_and(|next| hits.contains(&next))
        {
            size += 1;
        }
        longest = longest.max(size);
    }
    longest
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PeSection {
    name: String,
    virtual_address: u64,
    file_offset: usize,
    file_size: usize,
    flags: u32,
}

impl PeSection {
    fn executable(&self) -> bool {
        self.flags & PE_EXECUTE != 0 || self.name == ".text"
    }

    fn writable(&self) -> bool {
        self.flags & PE_WRITE != 0 || self.name == ".data"
    }

    fn readable(&self) -> bool {
        self.flags & PE_READ != 0 || self.flags == 0
    }
}

#[derive(Debug, Clone)]
struct PeImage {
    sections: Vec<PeSection>,
}

impl PeImage {
    fn section(&self, name: &str) -> Option<&PeSection> {
        self.sections.iter().find(|section| section.name == name)
    }

    /// Read-only initialized data with plausible flag-name strings.
    fn strings(&self) -> Vec<(u64, usize, u64)> {
        self.sections
            .iter()
            .filter(|section| {
                section.readable()
                    && !section.executable()
                    && !section.writable()
                    && !matches!(
                        section.name.as_str(),
                        ".rsrc" | ".reloc" | ".pdata" | ".xdata"
                    )
                    && section.file_size >= 64
            })
            .map(|section| {
                (
                    section.virtual_address,
                    section.file_offset,
                    section.file_size as u64,
                )
            })
            .collect()
    }

    /// Writable, file-backed tables which can hold registration records.
    fn tables(&self) -> Vec<(usize, usize)> {
        self.sections
            .iter()
            .filter(|section| {
                section.writable() && !section.executable() && section.file_size >= 64
            })
            .map(|section| (section.file_offset, section.file_offset + section.file_size))
            .collect()
    }
}

/// Read PE32+ headers with bounded sections, offsets, and architectures.
fn inspect_pe(data: &[u8]) -> ScanResult<PeImage> {
    if data.len() < 0x100 || data.len() as u64 > MAX_PE_IMAGE || data.get(..2) != Some(b"MZ") {
        return Err(StaticScanError::new("Invalid or oversized PE executable"));
    }
    let pe_offset = usize::try_from(
        u32_at(data, 0x3C).ok_or_else(|| StaticScanError::new("Truncated PE DOS header"))?,
    )
    .map_err(|_| StaticScanError::new("Invalid PE header"))?;
    if pe_offset > data.len().saturating_sub(24)
        || data.get(pe_offset..pe_offset + 4) != Some(b"PE\0\0")
    {
        return Err(StaticScanError::new("Invalid PE header"));
    }
    let machine =
        u16_at(data, pe_offset + 4).ok_or_else(|| StaticScanError::new("Truncated PE header"))?;
    let section_count = u16_at(data, pe_offset + 6)
        .map(usize::from)
        .ok_or_else(|| StaticScanError::new("Truncated PE header"))?;
    let optional_size = u16_at(data, pe_offset + 20)
        .map(usize::from)
        .ok_or_else(|| StaticScanError::new("Truncated PE header"))?;
    let optional_offset = pe_offset + 24;
    if machine != 0x8664
        || section_count == 0
        || section_count > MAX_PE_SECTIONS
        || optional_size < 32
        || optional_offset + optional_size > data.len()
        || u16_at(data, optional_offset) != Some(0x20B)
    {
        return Err(StaticScanError::new(
            "Only valid x64 PE32+ images are supported",
        ));
    }
    let image_base = u64_at(data, optional_offset + 24)
        .ok_or_else(|| StaticScanError::new("Truncated PE optional header"))?;
    let section_offset = optional_offset + optional_size;
    if section_offset + section_count * 40 > data.len() {
        return Err(StaticScanError::new("Truncated PE sections"));
    }
    let mut sections = Vec::with_capacity(section_count);
    for index in 0..section_count {
        let at = section_offset + 40 * index;
        let name = fixed_text(data, at, 8).unwrap_or_default();
        let virtual_size = u32_at(data, at + 8).unwrap_or(0);
        let rva = u32_at(data, at + 12).unwrap_or(0);
        let file_size = u32_at(data, at + 16).unwrap_or(0);
        let file_offset = u32_at(data, at + 20).unwrap_or(0);
        let flags = u32_at(data, at + 36).unwrap_or(0);
        if file_size == 0 {
            continue;
        }
        let file_size = usize::try_from(file_size)
            .map_err(|_| StaticScanError::new(format!("Invalid PE section {name}")))?;
        let file_offset = usize::try_from(file_offset)
            .map_err(|_| StaticScanError::new(format!("Invalid PE section {name}")))?;
        if file_offset > data.len()
            || file_size > data.len() - file_offset
            || u64::from(rva).saturating_add(u64::from(
                virtual_size.max(u32::try_from(file_size).unwrap_or(u32::MAX)),
            )) > 0x1_0000_0000
        {
            return Err(StaticScanError::new(format!("Invalid PE section {name}")));
        }
        sections.push(PeSection {
            name,
            virtual_address: image_base.saturating_add(u64::from(rva)),
            file_offset,
            file_size,
            flags,
        });
    }
    if sections.is_empty() {
        return Err(StaticScanError::new("No file-backed PE sections"));
    }
    Ok(PeImage { sections })
}

/// Check DLL protection-section availability without running its code.
fn companion_has_protection_metadata(data: &[u8]) -> ScanResult<bool> {
    let image = inspect_pe(data)?;
    Ok(image
        .section(".byfron")
        .is_some_and(|section| section.file_size >= 1024 && section.executable()))
}

/// Retain exact read-only C strings as candidates, not registrations.
fn pe_cstring_names(data: &[u8], segments: &[(u64, usize, u64)]) -> ScanResult<BTreeSet<String>> {
    let mut result = BTreeSet::new();
    for (_virtual, fileoff, size) in segments {
        let start = *fileoff;
        let end = fileoff
            .saturating_add(usize::try_from(*size).unwrap_or(usize::MAX))
            .min(data.len());
        let mut at = start;
        while at < end {
            if !data.get(at).copied().is_some_and(is_name_start) {
                at += 1;
                continue;
            }
            if at > start && data.get(at - 1).copied() != Some(0) {
                at += 1;
                continue;
            }
            let mut length = 0;
            while length < 112 && data.get(at + length).copied().is_some_and(is_name_continue) {
                length += 1;
            }
            let terminator = at + length;
            if length >= 3 && terminator < end && data.get(terminator).copied() == Some(0) {
                if let Ok(name) = std::str::from_utf8(&data[at..terminator]) {
                    result.insert(name.to_owned());
                    if result.len() > MAX_RECORDS {
                        return Err(StaticScanError::new(
                            "Excessive read-only string candidates",
                        ));
                    }
                }
            }
            at += length.max(1);
        }
    }
    Ok(result)
}

/// Require external qualified evidence before using an embedded string.
fn string_flag_candidates(
    names: &BTreeSet<String>,
    published: &BTreeMap<String, Option<String>>,
) -> BTreeSet<String> {
    published
        .keys()
        .filter_map(|name| {
            ["FLog", "DFLog", "FString", "DFString"]
                .iter()
                .find_map(|prefix| {
                    name.strip_prefix(prefix)
                        .filter(|suffix| names.contains(*suffix))
                        .map(str::to_owned)
                })
        })
        .collect()
}

/// Treat qualified log labels as strong hints, not proof of registration.
fn pe_log_label_records(
    data: &[u8],
    segments: &[(u64, usize, u64)],
    names: &BTreeSet<String>,
) -> BTreeSet<(String, u8)> {
    let mut labels = BTreeSet::new();
    for (_virtual, fileoff, size) in segments {
        let start = *fileoff;
        let end = fileoff
            .saturating_add(usize::try_from(*size).unwrap_or(usize::MAX))
            .min(data.len());
        let mut at = start;
        while at < end {
            let rest = &data[at..end];
            let matched = if rest.starts_with(b"[DFLog::") {
                Some((rest.len() >= 8, 2u8, 8usize))
            } else if rest.starts_with(b"[FLog::") {
                Some((rest.len() >= 7, 1u8, 7usize))
            } else {
                None
            };
            let Some((_, variant, offset)) = matched else {
                at += 1;
                continue;
            };
            let mut length = 0;
            while length < 112
                && rest
                    .get(offset + length)
                    .copied()
                    .is_some_and(is_name_continue)
            {
                length += 1;
            }
            if length >= 3 && rest.get(offset + length).copied() == Some(b']') {
                if let Ok(name) = std::str::from_utf8(&rest[offset..offset + length]) {
                    if names.contains(name) {
                        labels.insert((name.to_owned(), variant));
                    }
                }
            }
            at += 1;
        }
    }
    labels
}

/// Retain names corroborated by exact strings and qualified hints.
fn pe_candidate_records(
    names: &BTreeSet<String>,
    published: &BTreeMap<String, Option<String>>,
) -> Vec<StaticRecord> {
    let known_suffixes: BTreeSet<&str> = published
        .keys()
        .filter_map(|full| {
            FLAG_PREFIXES.iter().find_map(|prefix| {
                full.strip_prefix(prefix)
                    .filter(|suffix| names.contains(*suffix))
            })
        })
        .collect();
    known_suffixes
        .into_iter()
        .map(|name| StaticRecord {
            kind: RecordKind::CstringOnly,
            ..StaticRecord::new(name)
        })
        .collect()
}

fn pe_records(
    data: &[u8],
    published: &BTreeMap<String, Option<String>>,
    collect_strings: bool,
) -> ScanResult<(Vec<StaticRecord>, ScanLayout, BTreeSet<String>)> {
    let image = inspect_pe(data)?;
    let strings = image.strings();
    let tables = image.tables();
    if strings.is_empty() || tables.is_empty() {
        return Err(StaticScanError::new(
            "Windows Player static metadata sections not found",
        ));
    }
    let mut matched_offsets: Vec<usize> = Vec::new();
    let mut matched_name_offsets: HashMap<String, (usize, usize)> = HashMap::new();
    for (low, high) in &tables {
        let start = (low + 7) & !7;
        let end = (*high).min(data.len().saturating_sub(23));
        let mut at = start;
        while at < end {
            if let (Some(value), Some(length)) = (u64_at(data, at), u64_at(data, at + 8)) {
                if (3..=112).contains(&length) {
                    if let Some(name_offset) = map_to_file_offset(value, &strings) {
                        if let Some(name) = name_at(data, name_offset, length) {
                            matched_offsets.push(at);
                            matched_name_offsets.entry(name).or_insert((at, *low));
                        }
                    }
                }
            }
            at += 8;
        }
    }
    if matched_name_offsets.len() > MAX_RECORDS {
        return Err(StaticScanError::new(
            "Excessive static registration records",
        ));
    }
    let mut records: HashMap<String, StaticRecord> = matched_name_offsets
        .keys()
        .map(|name| (name.clone(), StaticRecord::new(name)))
        .collect();
    if data.len() > 20 * 1024 * 1024 && longest_record_run(&matched_offsets, 24) < 24 {
        let names = pe_cstring_names(data, &strings)?;
        let labels = pe_log_label_records(data, &strings, &names);
        let hinted = pe_candidate_records(&names, published);
        if names.len() < 10_000 || labels.len() < 250 || (hinted.len() < 500 && labels.len() < 500)
        {
            return Err(StaticScanError::new(
                "Windows Player registration records fail structural validation",
            ));
        }
        let mut output: Vec<StaticRecord> = hinted;
        let mut embedded = BTreeSet::new();
        if collect_strings {
            embedded = names;
        }
        output.extend(labels.into_iter().map(|(name, variant)| StaticRecord {
            name,
            variant: Some(variant),
            kind: RecordKind::LogLabel,
            ..StaticRecord::new("")
        }));
        return Ok((output, ScanLayout::StringEvidence, embedded));
    }
    let hits: BTreeSet<usize> = matched_offsets.iter().copied().collect();
    for (name, (at, low)) in &matched_name_offsets {
        if at.saturating_sub(8) < *low
            || (!hits.contains(&at.saturating_sub(24)) && !hits.contains(&at.saturating_add(24)))
        {
            continue;
        }
        if u64_at(data, at.saturating_sub(8)).is_some_and(|value| value > 1) {
            records.insert(
                name.clone(),
                StaticRecord {
                    kind: RecordKind::NonBooleanScalar,
                    ..StaticRecord::new(name)
                },
            );
        }
    }
    if !published.is_empty() || collect_strings {
        let names = pe_cstring_names(data, &strings)?;
        let embedded = if collect_strings {
            names.clone()
        } else {
            BTreeSet::new()
        };
        for name in string_flag_candidates(&names, published) {
            records.entry(name.clone()).or_insert_with(|| StaticRecord {
                kind: RecordKind::StringOrLog,
                ..StaticRecord::new(&name)
            });
        }
        let mut output: Vec<StaticRecord> = records.into_values().collect();
        output.extend(
            pe_log_label_records(data, &strings, &names)
                .into_iter()
                .map(|(name, variant)| StaticRecord {
                    name,
                    variant: Some(variant),
                    kind: RecordKind::LogLabel,
                    ..StaticRecord::new("")
                }),
        );
        return Ok((output, ScanLayout::Structured, embedded));
    }
    Ok((
        records.into_values().collect(),
        ScanLayout::Structured,
        BTreeSet::new(),
    ))
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct MachSection {
    segment: String,
    section: String,
    address: u64,
    file_offset: usize,
    size: u64,
}

/// Read thin, little-endian 64-bit Mach-O section headers.
fn macho_sections(data: &[u8]) -> ScanResult<Vec<MachSection>> {
    if data.len() < 32 || data.get(..4) != Some(&[0xcf, 0xfa, 0xed, 0xfe]) {
        return Err(StaticScanError::new(
            "Only thin, little-endian 64-bit Mach-O Players are supported",
        ));
    }
    let ncmds = u32_at(data, 16).ok_or_else(|| StaticScanError::new("Truncated Mach-O header"))?;
    let sizeofcmds =
        u32_at(data, 20).ok_or_else(|| StaticScanError::new("Truncated Mach-O header"))?;
    if ncmds > MAX_MACHO_COMMANDS || 32usize.saturating_add(sizeofcmds as usize) > data.len() {
        return Err(StaticScanError::new("Invalid Mach-O load commands"));
    }
    let mut pos = 32usize;
    let mut sections = Vec::new();
    for _ in 0..ncmds {
        let cmd = u32_at(data, pos)
            .ok_or_else(|| StaticScanError::new("Truncated Mach-O load command"))?;
        let cmdsize = u32_at(data, pos + 4)
            .ok_or_else(|| StaticScanError::new("Truncated Mach-O load command"))?
            as usize;
        if cmdsize < 8 || pos.saturating_add(cmdsize) > data.len() {
            return Err(StaticScanError::new("Truncated Mach-O load command"));
        }
        if cmd == 0x19 && cmdsize >= 72 {
            let nsects = u32_at(data, pos + 64)
                .ok_or_else(|| StaticScanError::new("Invalid Mach-O section count"))?
                as usize;
            if 72usize.saturating_add(nsects.saturating_mul(80)) > cmdsize {
                return Err(StaticScanError::new("Invalid Mach-O section count"));
            }
            for index in 0..nsects {
                let at = pos + 72 + index * 80;
                let section = fixed_text(data, at, 16).unwrap_or_default();
                let segment = fixed_text(data, at + 16, 16).unwrap_or_default();
                let address = u64_at(data, at + 32).unwrap_or(0);
                let size = u64_at(data, at + 40).unwrap_or(0);
                let file_offset = usize::try_from(u32_at(data, at + 48).unwrap_or(0)).unwrap_or(0);
                if file_offset.saturating_add(usize::try_from(size).unwrap_or(usize::MAX))
                    <= data.len()
                {
                    sections.push(MachSection {
                        segment,
                        section,
                        address,
                        file_offset,
                        size,
                    });
                }
            }
        }
        pos = pos.saturating_add(cmdsize);
    }
    Ok(sections)
}

fn macho_records(data: &[u8]) -> ScanResult<Vec<StaticRecord>> {
    let sections = macho_sections(data)?;
    let strings: Vec<(u64, usize, u64)> = sections
        .iter()
        .filter(|section| {
            section.segment == "__TEXT"
                && matches!(section.section.as_str(), "__cstring" | "__const")
        })
        .map(|section| (section.address, section.file_offset, section.size))
        .collect();
    let tables: Vec<(usize, usize)> = sections
        .iter()
        .filter(|section| {
            section.segment.starts_with("__DATA")
                && matches!(
                    section.section.as_str(),
                    "__const" | "__data" | "__static_data"
                )
        })
        .map(|section| {
            (
                section.file_offset,
                section
                    .file_offset
                    .saturating_add(usize::try_from(section.size).unwrap_or(usize::MAX)),
            )
        })
        .collect();
    if strings.is_empty() || tables.is_empty() {
        return Err(StaticScanError::new(
            "Mach-O Player metadata sections not found",
        ));
    }
    let records = metadata_records(data, &strings, &tables, Some(16))?;
    Ok(records.into_values().collect())
}

fn read_sleb(data: &[u8], position: &mut usize, end: usize) -> ScanResult<i64> {
    let mut result: i128 = 0;
    let mut shift = 0u32;
    loop {
        if *position >= end {
            return Err(StaticScanError::new("Truncated Android relocation data"));
        }
        let byte = data[*position];
        *position += 1;
        result |= i128::from(byte & 0x7F) << shift;
        if byte < 0x80 {
            if byte & 0x40 != 0 {
                result -= 1i128 << (shift + 7);
            }
            return i64::try_from(result)
                .map_err(|_| StaticScanError::new("Invalid Android signed LEB128"));
        }
        shift += 7;
        if shift > 63 {
            return Err(StaticScanError::new("Invalid Android signed LEB128"));
        }
    }
}

#[derive(Debug, Clone)]
struct ElfSection {
    name_offset: u32,
    section_type: u32,
    address: u64,
    file_offset: usize,
    size: u64,
}

fn elf_section_name(names: &[u8], offset: u32) -> String {
    let start = offset as usize;
    if start >= names.len() {
        return String::new();
    }
    let end = names[start..]
        .iter()
        .position(|byte| *byte == 0)
        .map_or(names.len(), |length| start + length);
    String::from_utf8_lossy(&names[start..end]).into_owned()
}

fn scalar_initializer(
    data: &[u8],
    storage: Option<(u64, usize, u64)>,
    address: i64,
    kind: RecordKind,
) -> (Option<String>, Option<u64>) {
    let Some((virtual_address, file_offset, length)) = storage else {
        return (None, None);
    };
    let address = match u64::try_from(address) {
        Ok(value) => value,
        Err(_) => return (None, None),
    };
    if address < virtual_address
        || address > virtual_address.saturating_add(length).saturating_sub(8)
    {
        return (None, None);
    }
    let at = match usize::try_from(address - virtual_address) {
        Ok(delta) => file_offset.saturating_add(delta),
        Err(_) => return (None, None),
    };
    let Some(raw) = u64_at(data, at) else {
        return (None, None);
    };
    match kind {
        RecordKind::Bool => {
            let byte = data.get(at).copied().unwrap_or(2);
            (
                match byte {
                    0 => Some("False".to_owned()),
                    1 => Some("True".to_owned()),
                    _ => None,
                },
                Some(raw),
            )
        }
        RecordKind::Numeric | RecordKind::Log => {
            (i32_at(data, at).map(|value| value.to_string()), Some(raw))
        }
        RecordKind::Float => {
            let value = f32::from_bits(u32_at(data, at).unwrap_or(0));
            (value.is_finite().then(|| value.to_string()), Some(raw))
        }
        _ => (None, None),
    }
}

fn elf_records(data: &[u8]) -> ScanResult<Vec<StaticRecord>> {
    if data.len() < 64 || data.get(..6) != Some(&[0x7f, b'E', b'L', b'F', 2, 1]) {
        return Err(StaticScanError::new(
            "Only little-endian ELF64 Player libraries are supported",
        ));
    }
    let architecture =
        u16_at(data, 18).ok_or_else(|| StaticScanError::new("Truncated ELF header"))?;
    if !matches!(architecture, 62 | 183) {
        return Err(StaticScanError::new(
            "Unsupported Android Player architecture",
        ));
    }
    let relative_relocation: u32 = if architecture == 62 { 8 } else { 1027 };
    let sections_offset = usize::try_from(
        u64_at(data, 40).ok_or_else(|| StaticScanError::new("Truncated ELF header"))?,
    )
    .map_err(|_| StaticScanError::new("Invalid ELF section headers"))?;
    let section_size =
        u16_at(data, 58).ok_or_else(|| StaticScanError::new("Truncated ELF header"))? as usize;
    let section_count =
        u16_at(data, 60).ok_or_else(|| StaticScanError::new("Truncated ELF header"))?;
    let names_index =
        u16_at(data, 62).ok_or_else(|| StaticScanError::new("Truncated ELF header"))?;
    if section_count == 0
        || section_count > MAX_ELF_SECTIONS
        || section_size < 64
        || sections_offset.saturating_add(section_size.saturating_mul(usize::from(section_count)))
            > data.len()
    {
        return Err(StaticScanError::new("Invalid ELF section headers"));
    }
    let mut headers = Vec::with_capacity(usize::from(section_count));
    for index in 0..usize::from(section_count) {
        let at = sections_offset + index * section_size;
        let name_offset = u32_at(data, at).unwrap_or(0);
        let section_type = u32_at(data, at + 4).unwrap_or(0);
        let address = u64_at(data, at + 16).unwrap_or(0);
        let file_offset = usize::try_from(u64_at(data, at + 24).unwrap_or(0)).unwrap_or(usize::MAX);
        let size = u64_at(data, at + 32).unwrap_or(0);
        headers.push(ElfSection {
            name_offset,
            section_type,
            address,
            file_offset,
            size,
        });
    }
    if names_index >= section_count {
        return Err(StaticScanError::new("ELF section names are unavailable"));
    }
    let names_header = &headers[usize::from(names_index)];
    let names_blob = data
        .get(
            names_header.file_offset
                ..names_header
                    .file_offset
                    .saturating_add(usize::try_from(names_header.size).unwrap_or(0))
                    .min(data.len()),
        )
        .unwrap_or_default();

    let rodata = headers
        .iter()
        .find(|section| elf_section_name(names_blob, section.name_offset) == ".rodata")
        .map(|section| (section.address, section.file_offset, section.size));
    let descriptors = headers
        .iter()
        .find(|section| elf_section_name(names_blob, section.name_offset) == ".data.rel.ro")
        .map(|section| (section.address, section.file_offset, section.size));
    let packed = headers
        .iter()
        .find(|section| section.section_type == 0x6000_0002)
        .map(|section| (section.file_offset, section.size));
    let (
        Some((section_address, section_offset, section_length)),
        Some((string_address, string_offset, string_length)),
        Some((reloc_offset, reloc_size)),
    ) = (descriptors, rodata, packed)
    else {
        return Err(StaticScanError::new(
            "Android packed FastFlag metadata not found",
        ));
    };
    if reloc_size > MAX_RELOC_BYTES || reloc_size < 4 {
        return Err(StaticScanError::new(
            "Unsupported Android relocation encoding",
        ));
    }
    let reloc_offset = usize::try_from(reloc_offset)
        .map_err(|_| StaticScanError::new("Invalid Android relocation offset"))?;
    let reloc_end = reloc_offset.saturating_add(reloc_size as usize);
    if reloc_end > data.len() || data.get(reloc_offset..reloc_offset + 4) != Some(b"APS2") {
        return Err(StaticScanError::new(
            "Unsupported Android relocation encoding",
        ));
    }
    let mut position = reloc_offset + 4;
    let count = read_sleb(data, &mut position, reloc_end)?;
    let mut offset = read_sleb(data, &mut position, reloc_end)?;
    if !(0..=4_000_000).contains(&count) {
        return Err(StaticScanError::new("Invalid Android relocation count"));
    }
    let section_address = i64::try_from(section_address).unwrap_or(i64::MAX);
    let section_length = i64::try_from(section_length).unwrap_or(i64::MAX);
    let string_address = i64::try_from(string_address).unwrap_or(i64::MAX);
    let string_length = i64::try_from(string_length).unwrap_or(i64::MAX);

    let scalar_storage = headers
        .iter()
        .find(|section| {
            section.section_type == 1
                && elf_section_name(names_blob, section.name_offset) == ".data"
                && usize::try_from(section.size)
                    .ok()
                    .and_then(|size| section.file_offset.checked_add(size))
                    .is_some_and(|end| end <= data.len())
        })
        .map(|section| (section.address, section.file_offset, section.size));

    let mut pending: HashMap<i64, (String, u8, RecordKind)> = HashMap::new();
    let mut string_storage: HashMap<i64, Vec<(String, u8, RecordKind)>> = HashMap::new();
    let mut records: BTreeMap<(String, u8, RecordKind), StaticRecord> = BTreeMap::new();
    let mut addend: i64 = 0;
    let mut processed: i64 = 0;
    while processed < count {
        let group_size = read_sleb(data, &mut position, reloc_end)?;
        let group_flags = read_sleb(data, &mut position, reloc_end)?;
        if group_size <= 0 || group_size > count - processed || !(0..=15).contains(&group_flags) {
            return Err(StaticScanError::new("Invalid Android relocation group"));
        }
        let mut delta: i64 = 0;
        let mut info: i64 = 0;
        if group_flags & 2 != 0 {
            delta = read_sleb(data, &mut position, reloc_end)?;
        }
        if group_flags & 1 != 0 {
            info = read_sleb(data, &mut position, reloc_end)?;
        }
        if group_flags & 8 != 0 && group_flags & 4 != 0 {
            addend = addend.wrapping_add(read_sleb(data, &mut position, reloc_end)?);
        }
        for _ in 0..group_size {
            if group_flags & 2 == 0 {
                delta = read_sleb(data, &mut position, reloc_end)?;
            }
            offset = offset.wrapping_add(delta);
            if group_flags & 1 == 0 {
                info = read_sleb(data, &mut position, reloc_end)?;
            }
            if group_flags & 8 != 0 {
                if group_flags & 4 == 0 {
                    addend = addend.wrapping_add(read_sleb(data, &mut position, reloc_end)?);
                }
            } else {
                addend = 0;
            }
            processed += 1;
            if (info as u32) != relative_relocation {
                continue;
            }
            if let Some(key) = pending.remove(&offset) {
                if key.2 == RecordKind::String {
                    string_storage.entry(addend).or_default().push(key.clone());
                }
                let (initial, raw) = scalar_initializer(data, scalar_storage, addend, key.2);
                if let Some(initial) = initial {
                    if let Some(record) = records.get_mut(&key) {
                        record.initial_value = Some(initial);
                        record.raw_initial_u64 = raw;
                    }
                }
            }
            if offset < section_address
                || offset
                    > section_address
                        .saturating_add(section_length)
                        .saturating_sub(32)
                || addend < string_address
                || addend >= string_address.saturating_add(string_length)
            {
                continue;
            }
            let Some(fileoff) = usize::try_from(offset - section_address)
                .ok()
                .and_then(|delta| section_offset.checked_add(delta))
            else {
                continue;
            };
            let Some(prefix_and_type) = u64_at(data, fileoff + 24) else {
                continue;
            };
            let variant_bits = prefix_and_type & 0xFFFF_FFFF;
            if !matches!(variant_bits, 1 | 2) {
                continue;
            }
            let variant = variant_bits as u8;
            let kind_index = prefix_and_type >> 32;
            let kind = match kind_index {
                0 => {
                    if !matches!(u64_at(data, fileoff + 16), Some(0 | 1)) {
                        continue;
                    }
                    RecordKind::Bool
                }
                2 => RecordKind::Numeric,
                3 => RecordKind::String,
                4 => RecordKind::Float,
                _ => continue,
            };
            let name_length = u64_at(data, fileoff + 8).unwrap_or(0);
            let name_offset = usize::try_from(addend - string_address)
                .ok()
                .and_then(|delta| string_offset.checked_add(delta));
            let Some(name) = name_offset.and_then(|at| name_at(data, at, name_length)) else {
                continue;
            };
            let disk_value = u64_at(data, fileoff + 16);
            let key = (name.clone(), variant, kind);
            records.insert(
                key.clone(),
                StaticRecord {
                    name,
                    variant: Some(variant),
                    kind,
                    verified_type: true,
                    initial_value: None,
                    raw_initial_u64: disk_value.filter(|value| *value != 0),
                    compiled_raw_u32: None,
                },
            );
            pending.insert(offset + 16, key);
            if records.len() > MAX_RECORDS {
                return Err(StaticScanError::new("Excessive Android FastFlag records"));
            }
        }
    }
    Ok(records.into_values().collect())
}

fn typed_candidates(
    record: &StaticRecord,
    published: &BTreeMap<String, Option<String>>,
) -> Vec<(String, bool)> {
    let prefix = match record.variant {
        Some(1) => Some("F"),
        Some(2) => Some("DF"),
        _ => None,
    };
    if record.kind == RecordKind::LogLabel {
        if let Some(prefix) = prefix {
            return vec![(format!("{prefix}Log{}", record.name), false)];
        }
    }
    if record.verified_type {
        if let Some(prefix) = prefix {
            let suffix = match record.kind {
                RecordKind::Bool => Some("Flag"),
                RecordKind::Numeric => Some("Int"),
                RecordKind::Log => Some("Log"),
                RecordKind::String => Some("String"),
                RecordKind::Float => Some("Float"),
                _ => None,
            };
            if let Some(suffix) = suffix {
                return vec![(format!("{prefix}{suffix}{}", record.name), true)];
            }
        }
    }
    let mut families: &[&str] = &FLAG_PREFIXES;
    let narrowed: Vec<&str>;
    if record.kind == RecordKind::NumericOrLog {
        narrowed = FLAG_PREFIXES
            .iter()
            .copied()
            .filter(|family| family.ends_with("Int") || family.ends_with("Log"))
            .collect();
        families = &narrowed;
    } else if record.kind == RecordKind::StringOrLog {
        narrowed = FLAG_PREFIXES
            .iter()
            .copied()
            .filter(|family| family.ends_with("String") || family.ends_with("Log"))
            .collect();
        families = &narrowed;
    } else if record.kind == RecordKind::NonBooleanScalar {
        narrowed = FLAG_PREFIXES
            .iter()
            .copied()
            .filter(|family| !family.ends_with("Flag"))
            .collect();
        families = &narrowed;
    }
    let candidates: Vec<String> = match prefix {
        Some(prefix) => families
            .iter()
            .filter(|family| family.starts_with(prefix))
            .map(|family| format!("{family}{}", record.name))
            .collect(),
        None => families
            .iter()
            .map(|family| format!("{family}{}", record.name))
            .collect(),
    };
    let matched: Vec<&String> = candidates
        .iter()
        .filter(|candidate| published.contains_key(*candidate))
        .collect();
    if matched.len() != 1 {
        return Vec::new();
    }
    vec![(matched[0].clone(), false)]
}

/// Decode a disk slot only for scalar types, never C++ string objects.
fn display_raw_initializer(qualified: &str, raw: Option<u64>) -> Option<String> {
    let raw = raw?;
    if qualified.starts_with("FFlag") || qualified.starts_with("DFFlag") {
        return match raw {
            0 => Some("False".to_owned()),
            1 => Some("True".to_owned()),
            _ => None,
        };
    }
    if ["FInt", "DFInt", "FLog", "DFLog"]
        .iter()
        .any(|prefix| qualified.starts_with(prefix))
    {
        if raw >> 32 != 0 && raw >> 32 != 0xFFFF_FFFF {
            return None;
        }
        return Some((raw as u32 as i32).to_string());
    }
    if (qualified.starts_with("FFloat") || qualified.starts_with("DFFloat")) && raw >> 32 == 0 {
        let value = f32::from_bits(raw as u32);
        return value.is_finite().then(|| value.to_string());
    }
    None
}

/// Retain distinct qualified flags sharing the same unprefixed suffix.
fn resolve_records(
    records: &[StaticRecord],
    published: &BTreeMap<String, Option<String>>,
    binary_values: bool,
) -> (BTreeMap<String, Option<String>>, BTreeSet<String>) {
    let mut flags = BTreeMap::new();
    let mut verified = BTreeSet::new();
    for record in records {
        for (qualified, confirmed) in typed_candidates(record, published) {
            let value = if binary_values {
                record
                    .initial_value
                    .clone()
                    .or_else(|| {
                        display_raw_initializer(&qualified, record.compiled_raw_u32.map(u64::from))
                    })
                    .or_else(|| display_raw_initializer(&qualified, record.raw_initial_u64))
            } else {
                published.get(&qualified).cloned().flatten()
            };
            flags.insert(qualified.clone(), value);
            if confirmed {
                verified.insert(qualified);
            }
        }
    }
    (flags, verified)
}

fn sha256_file(path: &Path) -> ScanResult<Option<String>> {
    let mut file = fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut chunk = vec![0u8; 4 * 1024 * 1024];
    loop {
        let read = file.read(&mut chunk)?;
        if read == 0 {
            break;
        }
        hasher.update(&chunk[..read]);
    }
    Ok(Some(
        hasher
            .finalize()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect(),
    ))
}

fn sha256_hex(data: &[u8]) -> String {
    Sha256::digest(data)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// Minimal stored/deflated ZIP member reader for Android APK payloads.
fn zip_member_bytes(data: &[u8], member: &str) -> ScanResult<Vec<u8>> {
    let eocd = data
        .windows(4)
        .rposition(|window| window == b"PK\x05\x06")
        .ok_or_else(|| StaticScanError::new("Invalid APK: missing central directory"))?;
    let entries = u16_at(data, eocd + 10).ok_or_else(|| StaticScanError::new("Invalid APK"))?;
    let directory_offset = usize::try_from(
        u32_at(data, eocd + 16).ok_or_else(|| StaticScanError::new("Invalid APK"))?,
    )
    .map_err(|_| StaticScanError::new("Invalid APK"))?;
    let mut at = directory_offset;
    for _ in 0..entries {
        if data.get(at..at + 4) != Some(b"PK\x01\x02") {
            return Err(StaticScanError::new("Invalid APK central directory"));
        }
        let method = u16_at(data, at + 10).ok_or_else(|| StaticScanError::new("Invalid APK"))?;
        let compressed =
            u32_at(data, at + 20).ok_or_else(|| StaticScanError::new("Invalid APK"))?;
        let uncompressed =
            u32_at(data, at + 24).ok_or_else(|| StaticScanError::new("Invalid APK"))?;
        let name_length =
            usize::from(u16_at(data, at + 28).ok_or_else(|| StaticScanError::new("Invalid APK"))?);
        let extra_length =
            usize::from(u16_at(data, at + 30).ok_or_else(|| StaticScanError::new("Invalid APK"))?);
        let comment_length =
            usize::from(u16_at(data, at + 32).ok_or_else(|| StaticScanError::new("Invalid APK"))?);
        let local_offset = usize::try_from(
            u32_at(data, at + 42).ok_or_else(|| StaticScanError::new("Invalid APK"))?,
        )
        .map_err(|_| StaticScanError::new("Invalid APK"))?;
        let name = data
            .get(at + 46..at + 46 + name_length)
            .ok_or_else(|| StaticScanError::new("Invalid APK entry name"))?;
        if name == member.as_bytes() {
            if u64::from(uncompressed) > MAX_BINARY_SIZE {
                return Err(StaticScanError::new(
                    "Roblox Player APK member exceeds permitted size",
                ));
            }
            if data.get(local_offset..local_offset + 4) != Some(b"PK\x03\x04") {
                return Err(StaticScanError::new("Invalid APK local header"));
            }
            let local_name = usize::from(
                u16_at(data, local_offset + 26)
                    .ok_or_else(|| StaticScanError::new("Invalid APK local header"))?,
            );
            let local_extra = usize::from(
                u16_at(data, local_offset + 28)
                    .ok_or_else(|| StaticScanError::new("Invalid APK local header"))?,
            );
            let start = local_offset + 30 + local_name + local_extra;
            let end = start.saturating_add(compressed as usize);
            let payload = data
                .get(start..end)
                .ok_or_else(|| StaticScanError::new("Truncated APK member"))?;
            let bytes = match method {
                0 => payload.to_vec(),
                8 => {
                    let mut output = Vec::new();
                    flate2::read::DeflateDecoder::new(payload)
                        .take(MAX_BINARY_SIZE + 1)
                        .read_to_end(&mut output)
                        .map_err(|error| {
                            StaticScanError::new(format!("APK member cannot be inflated: {error}"))
                        })?;
                    output
                }
                _ => {
                    return Err(StaticScanError::new(
                        "Unsupported APK member compression method",
                    ));
                }
            };
            if bytes.len() as u64 > MAX_BINARY_SIZE {
                return Err(StaticScanError::new(
                    "Roblox Player APK member exceeds permitted size",
                ));
            }
            return Ok(bytes);
        }
        at = at.saturating_add(
            46usize
                .saturating_add(name_length)
                .saturating_add(extra_length)
                .saturating_add(comment_length),
        );
    }
    Err(StaticScanError::new(format!(
        "APK member not found: {member}"
    )))
}

fn read_binary(source: &ClientBinary) -> ScanResult<Vec<u8>> {
    let metadata = fs::metadata(&source.path)?;
    if metadata.len() < 64 || metadata.len() > MAX_BINARY_SIZE {
        return Err(StaticScanError::new(
            "Roblox Player binary exceeds permitted size",
        ));
    }
    let data = fs::read(&source.path)?;
    match &source.member {
        Some(member) => zip_member_bytes(&data, member),
        None => Ok(data),
    }
}

fn source_stat(source: &ClientBinary) -> ScanResult<(u64, u64)> {
    let metadata = fs::metadata(&source.path)?;
    let mtime_ns = std::os::unix::fs::MetadataExt::mtime(&metadata) as i128 * 1_000_000_000
        + i128::from(std::os::unix::fs::MetadataExt::mtime_nsec(&metadata));
    Ok((metadata.len(), u64::try_from(mtime_ns).unwrap_or(0)))
}

/// Return qualified flag records from a particular Player binary on disk.
pub fn scan_binary(
    source: &ClientBinary,
    published: Option<&BTreeMap<String, Option<String>>>,
) -> ScanResult<StaticFlagCatalog> {
    let published = published.cloned().unwrap_or_default();
    let (start_size, start_mtime) = source_stat(source)?;
    let data = read_binary(source)?;
    let mut companion_recognized: Option<bool> = None;
    let mut embedded_strings: BTreeSet<String> = BTreeSet::new();
    let (records, layout) = if data.get(..2) == Some(b"MZ") {
        if let Some(companion) = &source.companion_path {
            companion_recognized = Some(
                fs::read(companion)
                    .ok()
                    .and_then(|bytes| companion_has_protection_metadata(&bytes).ok())
                    .unwrap_or(false),
            );
        }
        let (records, layout, strings) = pe_records(&data, &published, true)?;
        embedded_strings = strings;
        (records, layout)
    } else if data.get(..4) == Some(&[0xcf, 0xfa, 0xed, 0xfe]) {
        (macho_records(&data)?, ScanLayout::Structured)
    } else if data.get(..4) == Some(&[0x7f, b'E', b'L', b'F']) {
        (elf_records(&data)?, ScanLayout::Structured)
    } else {
        return Err(StaticScanError::new(
            "Unrecognized Roblox Player binary format",
        ));
    };
    let string_evidence = layout == ScanLayout::StringEvidence;
    let minimum_records = if string_evidence { 500 } else { 1000 };
    if records.is_empty() || (data.len() > 20 * 1024 * 1024 && records.len() < minimum_records) {
        return Err(StaticScanError::new(
            "This Player build uses an unsupported FastFlag registration layout",
        ));
    }
    let binary_values = data.get(..2) != Some(b"MZ");
    let (flags, verified) = resolve_records(&records, &published, binary_values);
    if flags.is_empty() {
        return Err(StaticScanError::new(
            "No qualified FastFlags resolved; public type inventory may be needed",
        ));
    }
    let (end_size, end_mtime) = source_stat(source)?;
    if end_size != start_size || end_mtime != start_mtime {
        return Err(StaticScanError::new(
            "Roblox Player binary changed while it was being scanned",
        ));
    }
    let source_hash = sha256_file(&source.path)?;
    if source.member.is_none() && source_hash.as_deref() != Some(sha256_hex(&data).as_str()) {
        return Err(StaticScanError::new(
            "Roblox Player binary changed during the scan",
        ));
    }
    let companion_hash = match &source.companion_path {
        Some(companion) => sha256_file(companion)?,
        None => None,
    };
    let unresolved = records.len().saturating_sub(flags.len());
    Ok(StaticFlagCatalog {
        client: source.client.clone(),
        label: source.label.clone(),
        source: source.path.to_string_lossy().into_owned(),
        flags,
        verified,
        records: records.len(),
        unresolved,
        saved_at: now_seconds(),
        source_size: end_size,
        source_mtime_ns: end_mtime,
        member: source.member.clone(),
        source_sha256: source_hash,
        companion_sha256: companion_hash,
        companion_metadata_recognized: companion_recognized,
        registrations: records,
        candidate_strings: embedded_strings.into_iter().collect(),
        layout,
        binary_values,
    })
}

/// Find the native Roblox library inside a Roblox APK.
///
/// Linux client detection in Python asks its selected installation for the
/// APK; that installation state lives in `platform_linux`, so this helper is
/// public for that later integration to reuse.
#[must_use]
pub fn android_member(path: &Path) -> Option<String> {
    let data = fs::read(path).ok()?;
    for member in ["lib/x86_64/libroblox.so", "lib/arm64-v8a/libroblox.so"] {
        if zip_member_bytes(&data, member).is_ok() {
            return Some(member.to_owned());
        }
    }
    None
}

fn newest_by_mtime(paths: Vec<PathBuf>) -> Option<PathBuf> {
    paths.into_iter().max_by_key(|path| {
        fs::metadata(path)
            .and_then(|metadata| metadata.modified())
            .ok()
            .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
            .map(|elapsed| elapsed.as_nanos())
            .unwrap_or(0)
    })
}

/// Locate the installed Player for this platform.
///
/// macOS checks both common application folders. Windows scans the versioned
/// `RobloxPlayerBeta.exe` installs under `%LOCALAPPDATA%`. Linux clients need
/// the selected-installation state owned by `platform_linux` in Python, which
/// this core module does not have, so it returns `None` there.
#[must_use]
pub fn detect_client_binary() -> Option<ClientBinary> {
    if cfg!(target_os = "macos") {
        for bundle in [
            PathBuf::from("/Applications/Roblox.app"),
            crate::user_home().join("Applications").join("Roblox.app"),
        ] {
            let binary = bundle.join("Contents").join("MacOS").join("RobloxPlayer");
            if binary.is_file() {
                return Some(ClientBinary::executable(
                    "macos",
                    "Roblox for macOS",
                    binary,
                ));
            }
        }
        return None;
    }
    if cfg!(target_os = "windows") {
        let root = PathBuf::from(std::env::var_os("LOCALAPPDATA")?)
            .join("Roblox")
            .join("Versions");
        let mut candidates = Vec::new();
        for entry in fs::read_dir(root).ok()? {
            let executable = entry.ok()?.path().join("RobloxPlayerBeta.exe");
            if executable.is_file() {
                candidates.push(executable);
            }
        }
        let executable = newest_by_mtime(candidates)?;
        let companion = executable.with_file_name("RobloxPlayerBeta.dll");
        return Some(ClientBinary {
            client: "windows".to_owned(),
            label: "Roblox for Windows".to_owned(),
            path: executable,
            member: None,
            companion_path: companion.is_file().then_some(companion),
        });
    }
    None
}

fn cache_path_in(directory: &Path, client: &str) -> ScanResult<PathBuf> {
    if client.is_empty()
        || client.len() > 48
        || !client.chars().all(|character| {
            character.is_ascii_lowercase()
                || character.is_ascii_digit()
                || matches!(character, '_' | '-')
        })
    {
        return Err(StaticScanError::new("Invalid client key"));
    }
    Ok(directory.join(format!("{client}.json")))
}

fn catalog_to_value(catalog: &StaticFlagCatalog) -> Value {
    let registrations: Vec<Value> = catalog
        .registrations
        .iter()
        .map(|record| {
            if catalog.binary_values {
                json!([
                    record.name,
                    record.variant,
                    record.kind.as_str(),
                    record.verified_type,
                    record.initial_value,
                    record.raw_initial_u64,
                    record.compiled_raw_u32
                ])
            } else {
                json!([
                    record.name,
                    record.variant,
                    record.kind.as_str(),
                    record.verified_type
                ])
            }
        })
        .collect();
    let flags: Map<String, Value> = catalog
        .flags
        .iter()
        .map(|(name, value)| {
            (
                name.clone(),
                value.clone().map_or(Value::Null, Value::String),
            )
        })
        .collect();
    let mut value = json!({
        "version": if catalog.binary_values { 24 } else { 8 },
        "client": catalog.client,
        "label": catalog.label,
        "source": catalog.source,
        "member": catalog.member,
        "flags": flags,
        "verified": catalog.verified.iter().collect::<Vec<_>>(),
        "records": catalog.records,
        "unresolved": catalog.unresolved,
        "saved_at": catalog.saved_at,
        "source_size": catalog.source_size,
        "source_mtime_ns": catalog.source_mtime_ns,
        "source_sha256": catalog.source_sha256,
        "companion_sha256": catalog.companion_sha256,
        "companion_metadata_recognized": catalog.companion_metadata_recognized,
        "registrations": registrations,
        "candidate_strings": catalog.candidate_strings,
        "layout": catalog.layout.as_str(),
    });
    if catalog.binary_values {
        value["binary_values"] = Value::Bool(true);
    }
    value
}

/// Persist a scan indefinitely; only an explicit recache replaces it.
pub fn save_scan(catalog: &StaticFlagCatalog) -> ScanResult<()> {
    save_scan_in(&scans_dir(), catalog)
}

fn save_scan_in(directory: &Path, catalog: &StaticFlagCatalog) -> ScanResult<()> {
    let path = cache_path_in(directory, &catalog.client)?;
    fs::create_dir_all(directory)?;
    let temp = path.with_file_name(format!(
        ".{}.{}.tmp",
        path.file_name().unwrap_or_default().to_string_lossy(),
        std::process::id()
    ));
    let bytes = serde_json::to_vec(&catalog_to_value(catalog))
        .map_err(|error| StaticScanError::new(error.to_string()))?;
    let result = fs::write(&temp, bytes).and_then(|()| fs::rename(&temp, &path));
    let _ = fs::remove_file(&temp);
    result.map_err(StaticScanError::from)
}

fn valid_cached_name(name: &str, minimum: usize) -> bool {
    name.len() >= minimum
        && name.len() <= 112
        && name
            .as_bytes()
            .first()
            .is_some_and(|byte| is_name_start(*byte))
        && name.as_bytes().iter().all(|byte| is_name_continue(*byte))
}

fn validated_flags(value: Option<&Value>) -> Option<BTreeMap<String, Option<String>>> {
    let object = value?.as_object()?;
    if object.len() > MAX_RECORDS {
        return None;
    }
    let mut flags = BTreeMap::new();
    for (name, entry) in object {
        if !valid_cached_name(name, 3) {
            return None;
        }
        let value = match entry {
            Value::Null => None,
            Value::String(text) => Some(text.clone()),
            _ => return None,
        };
        flags.insert(name.clone(), value);
    }
    Some(flags)
}

fn validated_registrations(value: Option<&Value>) -> Option<Vec<StaticRecord>> {
    let items = value?.as_array()?;
    if items.len() > MAX_RECORDS {
        return None;
    }
    let mut records = Vec::with_capacity(items.len());
    for item in items {
        let fields = item.as_array()?;
        if !(4..=7).contains(&fields.len()) {
            return None;
        }
        let name = fields[0].as_str()?;
        if !valid_cached_name(name, 2) {
            return None;
        }
        let variant = match &fields[1] {
            Value::Null => None,
            Value::Number(number) => {
                let variant = number.as_u64()?;
                if !matches!(variant, 1 | 2) {
                    return None;
                }
                Some(variant as u8)
            }
            _ => return None,
        };
        let kind = RecordKind::parse(fields[2].as_str()?)?;
        let verified_type = fields[3].as_bool()?;
        let initial_value = match fields.get(4) {
            None | Some(Value::Null) => None,
            Some(Value::String(text)) if text.chars().count() <= MAX_INITIAL_VALUE_LENGTH => {
                Some(text.clone())
            }
            Some(_) => return None,
        };
        let raw_initial_u64 = match fields.get(5) {
            None | Some(Value::Null) => None,
            Some(Value::Number(number)) => Some(number.as_u64()?),
            Some(_) => return None,
        };
        let compiled_raw_u32 = match fields.get(6) {
            None | Some(Value::Null) => None,
            Some(Value::Number(number)) => Some(u32::try_from(number.as_u64()?).ok()?),
            Some(_) => return None,
        };
        records.push(StaticRecord {
            name: name.to_owned(),
            variant,
            kind,
            verified_type,
            initial_value,
            raw_initial_u64,
            compiled_raw_u32,
        });
    }
    Some(records)
}

fn validated_candidate_strings(value: Option<&Value>) -> Option<Vec<String>> {
    let items = value?.as_array()?;
    if items.len() > MAX_RECORDS {
        return None;
    }
    let mut names = Vec::with_capacity(items.len());
    for item in items {
        let name = item.as_str()?;
        if !valid_cached_name(name, 3) {
            return None;
        }
        names.push(name.to_owned());
    }
    Some(names)
}

fn parse_cached_scan(client: &str, payload: &Value) -> Option<StaticFlagCatalog> {
    let mapping = payload.as_object()?;
    let expected_versions: &[u64] = if client == "windows" {
        &[6, 7, 8]
    } else {
        &[24]
    };
    if mapping.get("client")?.as_str()? != client
        || !expected_versions.contains(&mapping.get("version")?.as_u64()?)
    {
        return None;
    }
    let flags = validated_flags(mapping.get("flags"))?;
    let raw_verified = mapping.get("verified")?.as_array()?;
    let registrations = validated_registrations(mapping.get("registrations"))?;
    let candidate_strings = validated_candidate_strings(mapping.get("candidate_strings"))?;
    let layout = ScanLayout::parse(
        mapping
            .get("layout")
            .and_then(Value::as_str)
            .unwrap_or("structured"),
    )?;
    let binary_values = mapping
        .get("binary_values")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if binary_values != (client != "windows") {
        return None;
    }
    let mut verified = BTreeSet::new();
    for name in raw_verified {
        let name = name.as_str()?;
        if !flags.contains_key(name) {
            return None;
        }
        verified.insert(name.to_owned());
    }
    let label = mapping.get("label")?.as_str()?;
    let source = mapping.get("source")?.as_str()?;
    let member = match mapping.get("member") {
        None | Some(Value::Null) => None,
        Some(Value::String(text)) => Some(text.clone()),
        Some(_) => return None,
    };
    let records = usize::try_from(mapping.get("records")?.as_u64()?).ok()?;
    let unresolved = usize::try_from(mapping.get("unresolved")?.as_u64()?).ok()?;
    let saved_at = mapping.get("saved_at")?.as_f64()?;
    let source_size = mapping.get("source_size")?.as_u64()?;
    let source_mtime_ns = mapping.get("source_mtime_ns")?.as_u64()?;
    if unresolved > records || records > MAX_RECORDS {
        return None;
    }
    let digest = |key: &str| -> Option<Option<String>> {
        match mapping.get(key) {
            None | Some(Value::Null) => Some(None),
            Some(Value::String(text))
                if text.len() == 64
                    && text.chars().all(|character| character.is_ascii_hexdigit()) =>
            {
                Some(Some(text.clone()))
            }
            Some(_) => None,
        }
    };
    let source_sha256 = digest("source_sha256")?;
    let companion_sha256 = digest("companion_sha256")?;
    let companion_metadata_recognized = match mapping.get("companion_metadata_recognized") {
        None | Some(Value::Null) => None,
        Some(Value::Bool(value)) => Some(*value),
        Some(_) => return None,
    };
    Some(StaticFlagCatalog {
        client: client.to_owned(),
        label: label.to_owned(),
        source: source.to_owned(),
        flags,
        verified,
        records,
        unresolved,
        saved_at,
        source_size,
        source_mtime_ns,
        member,
        source_sha256,
        companion_sha256,
        companion_metadata_recognized,
        registrations,
        candidate_strings,
        layout,
        binary_values,
    })
}

/// Read a persisted static scan without imposing a time-based expiration.
#[must_use]
pub fn load_scan(client: &str) -> Option<StaticFlagCatalog> {
    load_scan_in(&scans_dir(), client)
}

fn load_scan_in(directory: &Path, client: &str) -> Option<StaticFlagCatalog> {
    let path = cache_path_in(directory, client).ok()?;
    let bytes = fs::read(path).ok()?;
    let payload: Value = serde_json::from_slice(&bytes).ok()?;
    parse_cached_scan(client, &payload)
}

/// Resolve new typed hints against cached binary evidence, without I/O.
#[must_use]
pub fn resolve_catalog_from_snapshot(
    catalog: &StaticFlagCatalog,
    published: &BTreeMap<String, Option<String>>,
) -> StaticFlagCatalog {
    if catalog.registrations.is_empty() {
        return catalog.clone();
    }
    let mut records = if catalog.layout == ScanLayout::StringEvidence {
        let names: BTreeSet<String> = catalog.candidate_strings.iter().cloned().collect();
        let labels: Vec<StaticRecord> = catalog
            .registrations
            .iter()
            .filter(|record| record.kind == RecordKind::LogLabel)
            .cloned()
            .collect();
        let label_names: BTreeSet<&str> =
            labels.iter().map(|record| record.name.as_str()).collect();
        let mut records: Vec<StaticRecord> = pe_candidate_records(&names, published)
            .into_iter()
            .filter(|record| !label_names.contains(record.name.as_str()))
            .collect();
        records.extend(labels);
        records
    } else {
        catalog.registrations.clone()
    };
    if catalog.layout == ScanLayout::Structured && !catalog.candidate_strings.is_empty() {
        let names: BTreeSet<String> = catalog.candidate_strings.iter().cloned().collect();
        let present: BTreeSet<String> = records
            .iter()
            .filter(|record| record.kind != RecordKind::LogLabel)
            .map(|record| record.name.clone())
            .collect();
        records.extend(
            string_flag_candidates(&names, published)
                .into_iter()
                .filter(|name| !present.contains(name))
                .map(|name| StaticRecord {
                    kind: RecordKind::StringOrLog,
                    ..StaticRecord::new(&name)
                }),
        );
    }
    let (flags, verified) = resolve_records(&records, published, catalog.binary_values);
    let mut resolved = catalog.clone();
    resolved.flags = flags;
    resolved.verified = verified;
    resolved.records = records.len();
    resolved.unresolved = records.len().saturating_sub(resolved.flags.len());
    resolved.registrations = records;
    resolved
}

/// Type hints from other clients' caches, used only to seed published lookups.
#[must_use]
pub fn cached_cross_client_type_hints(selected_client: &str) -> BTreeSet<String> {
    cached_cross_client_type_hints_in(&scans_dir(), selected_client)
}

fn cached_cross_client_type_hints_in(directory: &Path, selected_client: &str) -> BTreeSet<String> {
    let mut hints = BTreeSet::new();
    let Ok(entries) = fs::read_dir(directory) else {
        return hints;
    };
    let mut paths: Vec<PathBuf> = entries
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| {
            path.extension()
                .is_some_and(|extension| extension == "json")
        })
        .collect();
    paths.sort();
    for path in paths.into_iter().take(24) {
        let Some(client) = path.file_stem().and_then(|stem| stem.to_str()) else {
            continue;
        };
        if client == selected_client {
            continue;
        }
        if let Some(catalog) = load_scan_in(directory, client) {
            hints.extend(catalog.verified);
        }
    }
    hints
}

/// Whether a cached scan still describes the installed binary.
#[must_use]
pub fn scan_is_current(catalog: &StaticFlagCatalog, source: Option<&ClientBinary>) -> bool {
    let Some(source) = source else {
        return false;
    };
    let Ok((size, mtime)) = source_stat(source) else {
        return false;
    };
    let identity_matches = catalog.source == source.path.to_string_lossy()
        && catalog.member == source.member
        && catalog.source_size == size
        && catalog.source_mtime_ns == mtime;
    if !identity_matches
        || catalog.source_sha256.is_none()
        || catalog.source_sha256 != sha256_file(&source.path).ok().flatten()
    {
        return false;
    }
    match &source.companion_path {
        None => catalog.companion_sha256.is_none(),
        Some(companion) => {
            catalog.companion_sha256.is_some()
                && catalog.companion_sha256 == sha256_file(companion).ok().flatten()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn published(name: &str) -> BTreeMap<String, Option<String>> {
        let mut map = BTreeMap::new();
        map.insert(name.to_owned(), Some("True".to_owned()));
        map
    }

    fn put_u32(data: &mut [u8], at: usize, value: u32) {
        data[at..at + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn put_u64(data: &mut [u8], at: usize, value: u64) {
        data[at..at + 8].copy_from_slice(&value.to_le_bytes());
    }

    fn macho_fixture() -> Vec<u8> {
        // Header + one LC_SEGMENT_64 with two sections: __TEXT.__cstring and
        // __DATA.__data. The data section holds one [name, length, value]
        // registration triplet pointing at the cstring.
        let mut data = vec![0u8; 0x500];
        data[..4].copy_from_slice(&[0xcf, 0xfa, 0xed, 0xfe]);
        put_u32(&mut data, 4, 0x0100_0007);
        put_u32(&mut data, 16, 1);
        put_u32(&mut data, 20, 232);
        put_u32(&mut data, 32, 0x19);
        put_u32(&mut data, 36, 232);
        put_u32(&mut data, 32 + 64, 2);
        // Section 0: __TEXT,__cstring at VA 0x2000, file 0x200, size 0x100.
        data[32 + 72..32 + 88].copy_from_slice(b"__cstring\0\0\0\0\0\0\0");
        data[32 + 88..32 + 104].copy_from_slice(b"__TEXT\0\0\0\0\0\0\0\0\0\0");
        put_u64(&mut data, 32 + 72 + 32, 0x2000);
        put_u64(&mut data, 32 + 72 + 40, 0x100);
        put_u32(&mut data, 32 + 72 + 48, 0x200);
        // Section 1: __DATA,__data at VA 0x1000, file 0x300, size 0x20.
        let second = 32 + 72 + 80;
        data[second..second + 16].copy_from_slice(b"__data\0\0\0\0\0\0\0\0\0\0");
        data[second + 16..second + 32].copy_from_slice(b"__DATA\0\0\0\0\0\0\0\0\0\0");
        put_u64(&mut data, second + 32, 0x1000);
        put_u64(&mut data, second + 40, 0x20);
        put_u32(&mut data, second + 48, 0x300);
        data[0x200..0x205].copy_from_slice(b"TestF");
        put_u64(&mut data, 0x300, 0x2000);
        put_u64(&mut data, 0x308, 5);
        put_u64(&mut data, 0x310, 1);
        data
    }

    fn pe_fixture() -> Vec<u8> {
        let mut data = vec![0u8; 0x1000];
        data[..2].copy_from_slice(b"MZ");
        put_u32(&mut data, 0x3C, 0x80);
        data[0x80..0x84].copy_from_slice(b"PE\0\0");
        data[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes());
        data[0x86..0x88].copy_from_slice(&2u16.to_le_bytes());
        data[0x94..0x96].copy_from_slice(&0xF0u16.to_le_bytes());
        let optional = 0x80 + 24;
        data[optional..optional + 2].copy_from_slice(&0x20Bu16.to_le_bytes());
        put_u64(&mut data, optional + 24, 0x1_4000_0000);
        let sections = optional + 0xF0;
        data[sections..sections + 6].copy_from_slice(b".rdata");
        put_u32(&mut data, sections + 8, 0x400);
        put_u32(&mut data, sections + 12, 0x1000);
        put_u32(&mut data, sections + 16, 0x400);
        put_u32(&mut data, sections + 20, 0x400);
        put_u32(&mut data, sections + 36, PE_READ);
        let second = sections + 40;
        data[second..second + 5].copy_from_slice(b".data");
        put_u32(&mut data, second + 8, 0x400);
        put_u32(&mut data, second + 12, 0x2000);
        put_u32(&mut data, second + 16, 0x400);
        put_u32(&mut data, second + 20, 0x800);
        put_u32(&mut data, second + 36, PE_READ | PE_WRITE);
        data[0x400..0x405].copy_from_slice(b"TestF");
        put_u64(&mut data, 0x800, 0x1_4000_1000);
        put_u64(&mut data, 0x808, 5);
        data
    }

    #[test]
    fn names_need_terminators_and_identifier_characters() {
        assert_eq!(name_at(b"FlagName\0", 0, 8).as_deref(), Some("FlagName"));
        assert_eq!(name_at(b"FlagNameX", 0, 8), None);
        assert_eq!(name_at(b"9Flag\0", 0, 5), None);
        assert_eq!(name_at(b"ab\0", 0, 2), None);
        assert!(!valid_record_name(b"bad-name"));
        assert!(valid_record_name(b"Valid_Name9"));
    }

    #[test]
    fn macho_sections_and_registration_records_resolve() {
        let data = macho_fixture();
        let sections = macho_sections(&data).expect("sections");
        assert_eq!(sections.len(), 2);
        assert_eq!(sections[0].segment, "__TEXT");
        let records = macho_records(&data).expect("records");
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].name, "TestF");
        let (flags, verified) = resolve_records(&records, &published("FFlagTestF"), true);
        assert_eq!(flags.get("FFlagTestF"), Some(&Some("True".to_owned())));
        assert!(verified.is_empty());
    }

    #[test]
    fn pe_records_resolve_from_the_registration_table() {
        let data = pe_fixture();
        let image = inspect_pe(&data).expect("pe image");
        assert_eq!(image.strings().len(), 1);
        assert_eq!(image.tables().len(), 1);
        assert!(!companion_has_protection_metadata(&data).expect("companion"));
        let (records, layout, strings) =
            pe_records(&data, &published("FFlagTestF"), true).expect("records");
        assert_eq!(layout, ScanLayout::Structured);
        assert!(!records.is_empty());
        assert!(strings.contains("TestF"));
        let (flags, _verified) = resolve_records(&records, &published("FFlagTestF"), false);
        assert_eq!(flags.get("FFlagTestF"), Some(&Some("True".to_owned())));
    }

    fn sleb(value: i64, output: &mut Vec<u8>) {
        let mut value = i128::from(value);
        loop {
            let mut byte = (value & 0x7F) as u8;
            value >>= 7;
            let done = (value == 0 && byte & 0x40 == 0) || (value == -1 && byte & 0x40 != 0);
            if !done {
                byte |= 0x80;
            }
            output.push(byte);
            if done {
                break;
            }
        }
    }

    fn elf_fixture() -> Vec<u8> {
        let mut data = vec![0u8; 0x800];
        data[..6].copy_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1]);
        data[18..20].copy_from_slice(&62u16.to_le_bytes());
        put_u64(&mut data, 40, 0x100);
        data[58..60].copy_from_slice(&64u16.to_le_bytes());
        data[60..62].copy_from_slice(&6u16.to_le_bytes());
        data[62..64].copy_from_slice(&1u16.to_le_bytes());
        let names = b"\0.shstrtab\0.rodata\0.data.rel.ro\0.data\0";
        data[0x700..0x700 + names.len()].copy_from_slice(names);
        let names_offset = |name: &[u8]| -> u32 {
            (1..names.len())
                .find(|start| {
                    names.get(*start..*start + name.len()) == Some(name)
                        && names[*start - 1] == 0
                        && names.get(*start + name.len()).copied() == Some(0)
                })
                .unwrap_or(0) as u32
        };
        let section = |data: &mut [u8],
                       index: usize,
                       name: u32,
                       kind: u32,
                       address: u64,
                       offset: u64,
                       size: u64| {
            let at = 0x100 + index * 64;
            put_u32(data, at, name);
            put_u32(data, at + 4, kind);
            put_u64(data, at + 16, address);
            put_u64(data, at + 24, offset);
            put_u64(data, at + 32, size);
        };
        section(
            &mut data,
            1,
            names_offset(b".shstrtab"),
            3,
            0,
            0x700,
            names.len() as u64,
        );
        section(
            &mut data,
            2,
            names_offset(b".rodata"),
            1,
            0x2000,
            0x300,
            0x100,
        );
        section(
            &mut data,
            3,
            names_offset(b".data.rel.ro"),
            1,
            0x4000,
            0x400,
            32,
        );
        section(
            &mut data,
            4,
            names_offset(b".data"),
            1,
            0x6000,
            0x600,
            0x100,
        );
        section(&mut data, 5, 0, 0x6000_0002, 0, 0x500, 0x40);
        data[0x300..0x305].copy_from_slice(b"TestF");
        // Descriptor: name pointer, length, storage placeholder, metadata
        // where the low word is the F/DF variant and the high word the kind.
        put_u64(&mut data, 0x400, 0x2000);
        put_u64(&mut data, 0x408, 5);
        put_u64(&mut data, 0x410, 0);
        put_u64(&mut data, 0x418, 1 | (2u64 << 32));
        put_u32(&mut data, 0x600, (-7i32) as u32);
        let mut packed = b"APS2".to_vec();
        sleb(2, &mut packed);
        sleb(0x4000, &mut packed);
        sleb(1, &mut packed);
        sleb(8, &mut packed);
        sleb(0, &mut packed);
        sleb(8, &mut packed);
        sleb(0x2000, &mut packed);
        sleb(1, &mut packed);
        sleb(8, &mut packed);
        sleb(0x10, &mut packed);
        sleb(8, &mut packed);
        sleb(0x4000, &mut packed);
        data[0x500..0x500 + packed.len()].copy_from_slice(&packed);
        data
    }

    #[test]
    fn elf_descriptors_and_packed_relocations_are_decoded() {
        let data = elf_fixture();
        let records = elf_records(&data).expect("elf records");
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].name, "TestF");
        assert_eq!(records[0].variant, Some(1));
        assert_eq!(records[0].kind, RecordKind::Numeric);
        assert!(records[0].verified_type);
        assert_eq!(records[0].initial_value.as_deref(), Some("-7"));
        let (flags, verified) = resolve_records(&records, &BTreeMap::new(), true);
        assert_eq!(flags.get("FIntTestF"), Some(&Some("-7".to_owned())));
        assert!(verified.contains("FIntTestF"));
        let mut broken = elf_fixture();
        broken[0x500..0x504].copy_from_slice(b"APS1");
        assert!(elf_records(&broken).is_err());
    }

    #[test]
    fn malformed_binaries_are_rejected_without_panicking() {
        assert!(macho_sections(b"short").is_err());
        assert!(inspect_pe(&[0u8; 0x200]).is_err());
        let mut macho = macho_fixture();
        put_u32(&mut macho, 16, 255);
        assert!(macho_sections(&macho).is_err());
        let mut pe = pe_fixture();
        put_u32(&mut pe, 0x84, 0x8664);
        data_assert_truncated(&pe);
    }

    fn data_assert_truncated(data: &[u8]) {
        let truncated = &data[..0x80];
        assert!(inspect_pe(truncated).is_err());
    }

    #[test]
    fn typed_verified_records_use_their_namespace_and_suffix() {
        let record = StaticRecord {
            name: "Thing".to_owned(),
            variant: Some(2),
            kind: RecordKind::Bool,
            verified_type: true,
            initial_value: None,
            raw_initial_u64: None,
            compiled_raw_u32: None,
        };
        assert_eq!(
            typed_candidates(&record, &BTreeMap::new()),
            vec![("DFFlagThing".to_owned(), true)]
        );
        let unknown = StaticRecord::new("Thing");
        let mut map = BTreeMap::new();
        map.insert("FIntThing".to_owned(), None);
        assert_eq!(
            typed_candidates(&unknown, &map),
            vec![("FIntThing".to_owned(), false)]
        );
        let mut ambiguous = map.clone();
        ambiguous.insert("DFIntThing".to_owned(), None);
        assert!(typed_candidates(&unknown, &ambiguous).is_empty());
    }

    #[test]
    fn raw_initializers_decode_only_scalar_kinds() {
        assert_eq!(
            display_raw_initializer("FFlagA", Some(1)).as_deref(),
            Some("True")
        );
        assert_eq!(
            display_raw_initializer("FIntA", Some(0xFFFF_FFFF_FFFF_FFF9)).as_deref(),
            Some("-7")
        );
        assert_eq!(
            display_raw_initializer("FFloatA", Some(0x3F80_0000)).as_deref(),
            Some("1")
        );
        assert_eq!(display_raw_initializer("FStringA", Some(1)), None);
        assert_eq!(display_raw_initializer("FFlagA", Some(2)), None);
        assert_eq!(display_raw_initializer("FIntA", Some(1 << 40)), None);
    }

    fn catalog_fixture() -> StaticFlagCatalog {
        let mut flags = BTreeMap::new();
        flags.insert("FFlagTestF".to_owned(), None);
        let mut verified = BTreeSet::new();
        verified.insert("FFlagTestF".to_owned());
        StaticFlagCatalog {
            client: "macos".to_owned(),
            label: "Roblox for macOS".to_owned(),
            source: "/tmp/RobloxPlayer".to_owned(),
            flags,
            verified,
            records: 1,
            unresolved: 0,
            saved_at: 123.5,
            source_size: 0x500,
            source_mtime_ns: 7,
            member: None,
            source_sha256: Some("0".repeat(64)),
            companion_sha256: None,
            companion_metadata_recognized: None,
            registrations: vec![StaticRecord {
                name: "TestF".to_owned(),
                variant: Some(1),
                kind: RecordKind::Bool,
                verified_type: true,
                initial_value: None,
                raw_initial_u64: Some(1),
                compiled_raw_u32: None,
            }],
            candidate_strings: Vec::new(),
            layout: ScanLayout::Structured,
            binary_values: true,
        }
    }

    #[test]
    fn scans_round_trip_and_validate_the_cache() {
        let dir = tempfile::tempdir().expect("temp");
        let catalog = catalog_fixture();
        save_scan_in(dir.path(), &catalog).expect("save");
        let loaded = load_scan_in(dir.path(), "macos").expect("load");
        assert_eq!(loaded.flags, catalog.flags);
        assert_eq!(loaded.registrations, catalog.registrations);
        assert_eq!(loaded.verified, catalog.verified);
        assert_eq!(loaded.layout, ScanLayout::Structured);
        assert!(load_scan_in(dir.path(), "missing").is_none());
        assert!(load_scan_in(dir.path(), "UPPER").is_none());

        let mut payload = catalog_to_value(&catalog);
        payload["flags"] = json!({"bad name": null});
        let path = dir.path().join("macos.json");
        fs::write(&path, serde_json::to_vec(&payload).unwrap()).unwrap();
        assert!(load_scan_in(dir.path(), "macos").is_none());
    }

    #[test]
    fn cross_client_hints_skip_the_selected_client() {
        let dir = tempfile::tempdir().expect("temp");
        let catalog = catalog_fixture();
        save_scan_in(dir.path(), &catalog).expect("save macos");
        let mut other = catalog.clone();
        other.client = "windows".to_owned();
        other.binary_values = false;
        save_scan_in(dir.path(), &other).expect("save windows");
        let hints = cached_cross_client_type_hints_in(dir.path(), "macos");
        assert!(hints.contains("FFlagTestF"));
        let own = cached_cross_client_type_hints_in(dir.path(), "windows");
        assert!(own.contains("FFlagTestF"));
    }

    #[test]
    fn candidate_strings_are_re_resolved_without_io() {
        let mut catalog = catalog_fixture();
        catalog.layout = ScanLayout::StringEvidence;
        catalog.registrations = vec![StaticRecord {
            name: "Thing".to_owned(),
            variant: Some(1),
            kind: RecordKind::LogLabel,
            ..StaticRecord::new("Thing")
        }];
        catalog.candidate_strings = vec!["Thing".to_owned(), "Other".to_owned()];
        let mut published = BTreeMap::new();
        published.insert("FStringOther".to_owned(), Some("x".to_owned()));
        published.insert("FLogThing".to_owned(), None);
        let resolved = resolve_catalog_from_snapshot(&catalog, &published);
        assert!(resolved.flags.contains_key("FStringOther"));
        assert!(resolved.flags.contains_key("FLogThing"));
        assert_eq!(resolved.registrations.len(), 2);
    }

    #[test]
    fn stored_zip_members_are_read_and_others_rejected() {
        let mut data = Vec::new();
        let payload = b"ELFpayload";
        // Local header: name length at 26, extra length at 28, name at 30.
        data.extend_from_slice(b"PK\x03\x04");
        data.extend_from_slice(&[0u8; 22]);
        data.extend_from_slice(&5u16.to_le_bytes());
        data.extend_from_slice(&0u16.to_le_bytes());
        data.extend_from_slice(b"inner");
        data.extend_from_slice(payload);
        let directory = data.len();
        // Central directory entry: sizes at 20/24, name at 46.
        data.extend_from_slice(b"PK\x01\x02");
        data.extend_from_slice(&[0u8; 6]);
        data.extend_from_slice(&0u16.to_le_bytes()); // method
        data.extend_from_slice(&[0u8; 8]); // time, date, crc
        data.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        data.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        data.extend_from_slice(&5u16.to_le_bytes());
        data.extend_from_slice(&[0u8; 12]); // extra, comment, disk, internal, external
        data.extend_from_slice(&0u32.to_le_bytes());
        data.extend_from_slice(b"inner");
        let directory_size = data.len() - directory;
        // End of central directory.
        data.extend_from_slice(b"PK\x05\x06");
        data.extend_from_slice(&[0u8; 4]);
        data.extend_from_slice(&1u16.to_le_bytes());
        data.extend_from_slice(&1u16.to_le_bytes());
        data.extend_from_slice(&(directory_size as u32).to_le_bytes());
        data.extend_from_slice(&(directory as u32).to_le_bytes());
        data.extend_from_slice(&0u16.to_le_bytes());
        assert_eq!(
            zip_member_bytes(&data, "inner").expect("member"),
            payload.to_vec()
        );
        assert!(zip_member_bytes(&data, "missing").is_err());
    }

    #[test]
    fn current_check_compares_identity_and_hashes() {
        let dir = tempfile::tempdir().expect("temp");
        let path = dir.path().join("RobloxPlayer");
        fs::write(&path, b"not a real binary").unwrap();
        let source = ClientBinary::executable("macos", "Roblox for macOS", &path);
        let (size, mtime) = source_stat(&source).unwrap();
        let mut catalog = catalog_fixture();
        catalog.source = path.to_string_lossy().into_owned();
        catalog.source_size = size;
        catalog.source_mtime_ns = mtime;
        catalog.source_sha256 = sha256_file(&path).unwrap();
        assert!(scan_is_current(&catalog, Some(&source)));
        fs::write(&path, b"changed").unwrap();
        assert!(!scan_is_current(&catalog, Some(&source)));
        assert!(!scan_is_current(&catalog, None));
    }
}
