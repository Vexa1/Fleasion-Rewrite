//! Asset replacement pipeline, ported from `proxy/addons/cache_scraper.py`,
//! `proxy/addons/texture_stripper.py` and `proxy/asset_delivery.py`.
//!
//! The Python code owns four jobs that are kept separate here:
//!
//! * [`asset_delivery`]: endpoint recognition and batch-response JSON helpers.
//! * [`cache_scraper`]: learn asset IDs, CDN URLs and asset types from
//!   `assetdelivery` batch traffic, then store the CDN bytes with the metadata
//!   that was known before the payload arrived.
//! * [`rules`]: replacement/removal matching (asset ID, type name/ID, CDN URL,
//!   local file) with Python's specificity and precedence rules.
//! * [`texture_stripper`]: rewrite batch requests, commit batch responses to
//!   CDN routes, synthesise CDN URLs for private assets and answer CDN requests.
//! * [`animation`]: R6/R15/non-player rig detection from the upstream fts bytes.
//! * [`store`]: cache payload storage (metadata before data).
//! * [`username`]: profile and gamejoin name/badge/creator spoofing.
//! * [`profile_picture`]: avatar-thumbnail URL rewriting and local pictures.

pub mod animation;
pub mod asset_delivery;
pub mod cache_scraper;
pub mod custom_fflags;
pub mod profile_picture;
pub mod rules;
pub mod store;
pub mod texture_stripper;
pub mod types;
pub mod username;

pub use animation::{
    detect_rig, is_curve_animation, pick_rig_matched, RequiredRig, Rig, RigChoice,
};
pub use asset_delivery::{
    batch_locations, direct_asset_id, is_asset_batch_path, is_direct_asset_path, strip_query,
};
pub use cache_scraper::{CacheLog, CacheScraper, CachedAsset};
pub use custom_fflags::{
    ClientSettingsMerge, CustomFflagConfig, CustomFflagModifier, DeliveredSignature,
};
pub use profile_picture::{
    clean_local_path, is_pfp_route, normalize_entries, normalize_target, LocalImageRoutes,
    PfpEntry, PfpError, ProfilePictureSpoofer, AVATAR_PATH_FRAGMENTS, PFP_MAX_IMAGE_BYTES,
    PFP_ROUTE_HOST, PFP_ROUTE_PREFIX, SELF_TARGET, THUMBNAILS_HOST,
};
pub use rules::{ReplacementConfig, Resolution, Resolved, ResolvedTarget};
pub use store::{AssetStore, CacheMetadata, DirectoryAssetStore};
pub use texture_stripper::{
    AnimTarget, BatchRequestResult, CdnRoute, RouteTarget, TextureStripper, SYNTHETIC_ASSET_PREFIX,
    SYNTHETIC_CDN_HOST,
};
pub use types::{normalize_asset_id, type_keys, RuleKey, ASSET_TYPES};
pub use username::{
    set_game_creator_fields, UsernameSpoofer, UsernameSpooferState, EMPTY_NAME_SENTINEL,
    GAMEJOIN_ENDPOINT_FRAGMENTS, NAME_KEYS, PROFILE_ENDPOINT_FRAGMENT,
};
