//! Asset cache, ported from `src/fleasion/cache/cache_manager.py`.
//!
//! The on-disk layout matches Python exactly:
//!
//! ```text
//! <config>/FleasionNT/Cache/index.json      {"assets": {...}, "version": "1.0"}
//! <config>/FleasionNT/Cache/<Type>/<id>.bin  payload (gzip above 10 KB)
//! <config>/FleasionNT/Cache/<Type>/<id>.raw  raw pre-conversion sidecar
//! <config>/FleasionNT/Exports/{raw,bin,converted}/<Type>/<file>
//! ```
//!
//! Index entries keep every key Python writes, including ones this port does not
//! read (`detected_type`, `resolved_name`, creator and Roblox timestamp fields),
//! so a cache written by either implementation stays usable by the other.

mod index_commit;
pub mod manager;
pub mod names;
pub mod roblox_cache;
pub mod texturepack_slots;

pub use manager::{
    AssetFilter, CacheError, CacheManager, CacheStats, ExportError, COMPRESSION_THRESHOLD,
    MEMORY_CACHE_SIZE,
};
pub use names::{AssetMetadata, NameResolution, NameResolver, NamesError};
pub use roblox_cache::{clear_roblox_cache, RobloxCachePaths, RobloxProcessControl};
pub use texturepack_slots::{
    CanonicalUpdate, Ktx2Header, SlotStoreOutcome, TexturePackSlotError, KTX2_MAGIC,
};
