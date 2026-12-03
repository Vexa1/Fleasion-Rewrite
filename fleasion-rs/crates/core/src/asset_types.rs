//! Roblox asset type table.
//!
//! The canonical copy for the workspace: `texture_stripper.ASSET_TYPES`,
//! `config/manager._ASSET_TYPE_IDS` and both cache modules use the same IDs.
//! `fleasion-proxy::addons::types` re-exports these helpers instead of keeping a
//! second copy.

use std::collections::HashMap;
use std::sync::LazyLock;

/// Roblox asset type IDs and their display names.
pub const ASSET_TYPES: [(i64, &str); 75] = [
    (1, "Image"),
    (2, "TShirt"),
    (3, "Audio"),
    (4, "Mesh"),
    (5, "Lua"),
    (6, "HTML"),
    (7, "Text"),
    (8, "Hat"),
    (9, "Place"),
    (10, "Model"),
    (11, "Shirt"),
    (12, "Pants"),
    (13, "Decal"),
    (16, "Avatar"),
    (17, "Head"),
    (18, "Face"),
    (19, "Gear"),
    (21, "Badge"),
    (22, "GroupEmblem"),
    (24, "Animation"),
    (25, "Arms"),
    (26, "Legs"),
    (27, "Torso"),
    (28, "RightArm"),
    (29, "LeftArm"),
    (30, "LeftLeg"),
    (31, "RightLeg"),
    (32, "Package"),
    (33, "YouTubeVideo"),
    (34, "GamePass"),
    (35, "App"),
    (37, "Code"),
    (38, "Plugin"),
    (39, "SolidModel"),
    (40, "MeshPart"),
    (41, "HairAccessory"),
    (42, "FaceAccessory"),
    (43, "NeckAccessory"),
    (44, "ShoulderAccessory"),
    (45, "FrontAccessory"),
    (46, "BackAccessory"),
    (47, "WaistAccessory"),
    (48, "ClimbAnimation"),
    (49, "DeathAnimation"),
    (50, "FallAnimation"),
    (51, "IdleAnimation"),
    (52, "JumpAnimation"),
    (53, "RunAnimation"),
    (54, "SwimAnimation"),
    (55, "WalkAnimation"),
    (56, "PoseAnimation"),
    (57, "EarAccessory"),
    (58, "EyeAccessory"),
    (59, "LocalizationTableManifest"),
    (60, "LocalizationTableTranslation"),
    (61, "EmoteAnimation"),
    (62, "Video"),
    (63, "TexturePack"),
    (64, "TShirtAccessory"),
    (65, "ShirtAccessory"),
    (66, "PantsAccessory"),
    (67, "JacketAccessory"),
    (68, "SweaterAccessory"),
    (69, "ShortsAccessory"),
    (70, "LeftShoeAccessory"),
    (71, "RightShoeAccessory"),
    (72, "DressSkirtAccessory"),
    (73, "FontFamily"),
    (74, "FontFace"),
    (75, "MeshHiddenSurfaceRemoval"),
    (76, "EyebrowAccessory"),
    (77, "EyelashAccessory"),
    (78, "MoodAnimation"),
    (79, "DynamicHead"),
    (80, "CodeSnippet"),
];

static TYPE_NAMES: LazyLock<HashMap<i64, &'static str>> =
    LazyLock::new(|| ASSET_TYPES.iter().copied().collect());

static TYPE_IDS: LazyLock<HashMap<String, i64>> = LazyLock::new(|| {
    ASSET_TYPES
        .iter()
        .map(|(id, name)| (name.to_ascii_lowercase(), *id))
        .collect()
});

/// Display name for a type ID; unknown IDs render as `Unknown(<id>)`.
#[must_use]
pub fn asset_type_name(type_id: i64) -> String {
    TYPE_NAMES
        .get(&type_id)
        .map_or_else(|| format!("Unknown({type_id})"), |name| (*name).to_owned())
}

/// Case-insensitive reverse lookup of a type name.
#[must_use]
pub fn asset_type_id(type_name: &str) -> Option<i64> {
    TYPE_IDS.get(&type_name.to_ascii_lowercase()).copied()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn table_matches_python() {
        assert_eq!(asset_type_name(1), "Image");
        assert_eq!(asset_type_name(60), "LocalizationTableTranslation");
        assert_eq!(asset_type_name(63), "TexturePack");
        assert_eq!(asset_type_name(1234), "Unknown(1234)");
        assert_eq!(asset_type_id("EmoteAnimation"), Some(61));
        assert_eq!(asset_type_id("nope"), None);
    }
}
