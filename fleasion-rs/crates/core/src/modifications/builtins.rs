//! The built-in modification catalog from the modifications tab.
//!
//! Each entry names a Roblox resource file and, for the mute entries, the
//! bundled silent asset that replaces it. Target paths are the logical
//! (Windows-style) paths Python persists; [`super::normalise_target_path`]
//! turns them into relative resource paths on this platform.

/// How a built-in entry is edited in the GUI.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BuiltinKind {
    /// Avatar mesh replacement.
    Avatar,
    /// Outdoor skybox face.
    Skybox,
    /// Indoor skybox face.
    Indoor,
    /// Sound replacement (bundled silence by default).
    Sound,
    /// Texture or cursor replacement.
    Texture,
}

/// File picker filter the entry uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BuiltinFilter {
    /// `.mesh` files.
    Mesh,
    /// Image files.
    Image,
    /// DDS textures (a PNG renamed to `.dds` also works).
    Dds,
    /// JPG textures (a PNG renamed to `.jpg` also works).
    Jpg,
    /// Audio files.
    Audio,
}

/// One built-in modification row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BuiltinModification {
    /// Stable key (also the translation identifier).
    pub key: &'static str,
    /// Translation key for the row label.
    pub label_key: &'static str,
    /// Logical target path inside the Roblox resource root.
    pub target_path: &'static str,
    /// Bundled default source (`bundled:empty.mp3`), when the row mutes a file.
    pub bundled: Option<&'static str>,
    /// Picker filter.
    pub filter: BuiltinFilter,
    /// Catalog section.
    pub kind: BuiltinKind,
}

const fn entry(
    key: &'static str,
    target_path: &'static str,
    filter: BuiltinFilter,
    kind: BuiltinKind,
) -> BuiltinModification {
    BuiltinModification {
        key,
        label_key: key,
        target_path,
        bundled: None,
        filter,
        kind,
    }
}

const fn sound(
    key: &'static str,
    target_path: &'static str,
    bundled: &'static str,
) -> BuiltinModification {
    BuiltinModification {
        key,
        label_key: key,
        target_path,
        bundled: Some(bundled),
        filter: BuiltinFilter::Audio,
        kind: BuiltinKind::Sound,
    }
}

/// Avatar meshes (`content\avatar\...`).
pub const AVATAR_MESHES: [BuiltinModification; 6] = [
    entry(
        "modifications.builtin.avatar.left_arm",
        r"content\avatar\meshes\leftarm.mesh",
        BuiltinFilter::Mesh,
        BuiltinKind::Avatar,
    ),
    entry(
        "modifications.builtin.avatar.left_leg",
        r"content\avatar\meshes\leftleg.mesh",
        BuiltinFilter::Mesh,
        BuiltinKind::Avatar,
    ),
    entry(
        "modifications.builtin.avatar.right_arm",
        r"content\avatar\meshes\rightarm.mesh",
        BuiltinFilter::Mesh,
        BuiltinKind::Avatar,
    ),
    entry(
        "modifications.builtin.avatar.right_leg",
        r"content\avatar\meshes\rightleg.mesh",
        BuiltinFilter::Mesh,
        BuiltinKind::Avatar,
    ),
    entry(
        "modifications.builtin.avatar.torso",
        r"content\avatar\meshes\torso.mesh",
        BuiltinFilter::Mesh,
        BuiltinKind::Avatar,
    ),
    entry(
        "modifications.builtin.avatar.head",
        r"content\avatar\heads\head.mesh",
        BuiltinFilter::Mesh,
        BuiltinKind::Avatar,
    ),
];

/// Named head mesh variants (`headA.mesh` … `headP.mesh`).
#[must_use]
pub fn head_variants() -> Vec<String> {
    (b'A'..=b'P')
        .map(|letter| format!("head{}.mesh", char::from(letter)))
        .collect()
}

/// Outdoor skybox faces.
pub const SKYBOX_FACES: [BuiltinModification; 6] = [
    entry(
        "modifications.builtin.sky.back",
        r"PlatformContent\pc\textures\sky\sky512_bk.tex",
        BuiltinFilter::Image,
        BuiltinKind::Skybox,
    ),
    entry(
        "modifications.builtin.sky.down",
        r"PlatformContent\pc\textures\sky\sky512_dn.tex",
        BuiltinFilter::Image,
        BuiltinKind::Skybox,
    ),
    entry(
        "modifications.builtin.sky.front",
        r"PlatformContent\pc\textures\sky\sky512_ft.tex",
        BuiltinFilter::Image,
        BuiltinKind::Skybox,
    ),
    entry(
        "modifications.builtin.sky.left",
        r"PlatformContent\pc\textures\sky\sky512_lf.tex",
        BuiltinFilter::Image,
        BuiltinKind::Skybox,
    ),
    entry(
        "modifications.builtin.sky.right",
        r"PlatformContent\pc\textures\sky\sky512_rt.tex",
        BuiltinFilter::Image,
        BuiltinKind::Skybox,
    ),
    entry(
        "modifications.builtin.sky.up",
        r"PlatformContent\pc\textures\sky\sky512_up.tex",
        BuiltinFilter::Image,
        BuiltinKind::Skybox,
    ),
];

/// Indoor skybox faces.
pub const INDOOR_FACES: [BuiltinModification; 6] = [
    entry(
        "modifications.builtin.indoor.back",
        r"PlatformContent\pc\textures\sky\indoor512_bk.tex",
        BuiltinFilter::Image,
        BuiltinKind::Indoor,
    ),
    entry(
        "modifications.builtin.indoor.down",
        r"PlatformContent\pc\textures\sky\indoor512_dn.tex",
        BuiltinFilter::Image,
        BuiltinKind::Indoor,
    ),
    entry(
        "modifications.builtin.indoor.front",
        r"PlatformContent\pc\textures\sky\indoor512_ft.tex",
        BuiltinFilter::Image,
        BuiltinKind::Indoor,
    ),
    entry(
        "modifications.builtin.indoor.left",
        r"PlatformContent\pc\textures\sky\indoor512_lf.tex",
        BuiltinFilter::Image,
        BuiltinKind::Indoor,
    ),
    entry(
        "modifications.builtin.indoor.right",
        r"PlatformContent\pc\textures\sky\indoor512_rt.tex",
        BuiltinFilter::Image,
        BuiltinKind::Indoor,
    ),
    entry(
        "modifications.builtin.indoor.up",
        r"PlatformContent\pc\textures\sky\indoor512_up.tex",
        BuiltinFilter::Image,
        BuiltinKind::Indoor,
    ),
];

/// Sound replacements; the bundled source is silence.
pub const SOUNDS: [BuiltinModification; 11] = [
    sound(
        "modifications.builtin.sound.footsteps_plastic",
        r"content\sounds\action_footsteps_plastic.mp3",
        "bundled:empty.mp3",
    ),
    sound(
        "modifications.builtin.sound.falling",
        r"content\sounds\action_falling.ogg",
        "bundled:empty.ogg",
    ),
    sound(
        "modifications.builtin.sound.get_up",
        r"content\sounds\action_get_up.mp3",
        "bundled:empty.mp3",
    ),
    sound(
        "modifications.builtin.sound.jump",
        r"content\sounds\action_jump.mp3",
        "bundled:empty.mp3",
    ),
    sound(
        "modifications.builtin.sound.jump_land",
        r"content\sounds\action_jump_land.mp3",
        "bundled:empty.mp3",
    ),
    sound(
        "modifications.builtin.sound.swim",
        r"content\sounds\action_swim.mp3",
        "bundled:empty.mp3",
    ),
    sound(
        "modifications.builtin.sound.explosion",
        r"content\sounds\impact_explosion_03.mp3",
        "bundled:empty.mp3",
    ),
    sound(
        "modifications.builtin.sound.water_impact",
        r"content\sounds\impact_water.mp3",
        "bundled:empty.mp3",
    ),
    sound(
        "modifications.builtin.sound.oof",
        r"content\sounds\oof.ogg",
        "bundled:empty.ogg",
    ),
    sound(
        "modifications.builtin.sound.ouch",
        r"content\sounds\ouch.ogg",
        "bundled:empty.ogg",
    ),
    sound(
        "modifications.builtin.sound.volume_slider",
        r"content\sounds\volume_slider.ogg",
        "bundled:empty.ogg",
    ),
];

/// Textures and cursors.
pub const TEXTURES: [BuiltinModification; 10] = [
    entry(
        "modifications.builtin.texture.hq_studs_diffuse",
        r"PlatformContent\pc\textures\plastic\diffuse.dds",
        BuiltinFilter::Dds,
        BuiltinKind::Texture,
    ),
    entry(
        "modifications.builtin.texture.hq_studs_normal",
        r"PlatformContent\pc\textures\plastic\normal.dds",
        BuiltinFilter::Dds,
        BuiltinKind::Texture,
    ),
    entry(
        "modifications.builtin.texture.hq_studs_detail",
        r"PlatformContent\pc\textures\plastic\normaldetail.dds",
        BuiltinFilter::Dds,
        BuiltinKind::Texture,
    ),
    entry(
        "modifications.builtin.texture.low_quality_studs",
        r"PlatformContent\pc\textures\studs.dds",
        BuiltinFilter::Dds,
        BuiltinKind::Texture,
    ),
    entry(
        "modifications.builtin.texture.shiftlock_cursor",
        r"content\textures\MouseLockedCursor.png",
        BuiltinFilter::Image,
        BuiltinKind::Texture,
    ),
    entry(
        "modifications.builtin.texture.cursor_pointing",
        r"content\textures\Cursors\KeyboardMouse\ArrowCursor.png",
        BuiltinFilter::Image,
        BuiltinKind::Texture,
    ),
    entry(
        "modifications.builtin.texture.cursor_arrow",
        r"content\textures\Cursors\KeyboardMouse\ArrowFarCursor.png",
        BuiltinFilter::Image,
        BuiltinKind::Texture,
    ),
    entry(
        "modifications.builtin.texture.cursor_ibeam",
        r"content\textures\Cursors\KeyboardMouse\IBeamCursor.png",
        BuiltinFilter::Image,
        BuiltinKind::Texture,
    ),
    entry(
        "modifications.builtin.texture.moon",
        r"content\sky\moon.jpg",
        BuiltinFilter::Jpg,
        BuiltinKind::Texture,
    ),
    entry(
        "modifications.builtin.texture.sun",
        r"content\sky\sun.jpg",
        BuiltinFilter::Jpg,
        BuiltinKind::Texture,
    ),
];

/// Every built-in entry, in tab order.
#[must_use]
pub fn all() -> Vec<&'static BuiltinModification> {
    AVATAR_MESHES
        .iter()
        .chain(SKYBOX_FACES.iter())
        .chain(INDOOR_FACES.iter())
        .chain(SOUNDS.iter())
        .chain(TEXTURES.iter())
        .collect()
}

/// Find one entry by its stable key.
#[must_use]
pub fn get(key: &str) -> Option<&'static BuiltinModification> {
    all().into_iter().find(|entry| entry.key == key)
}

/// Bundled silent asset bytes, if this port ships that file.
#[must_use]
pub fn bundled_bytes(source: &str) -> Option<&'static [u8]> {
    let name = source.strip_prefix("bundled:").unwrap_or(source);
    match name {
        "empty.mp3" => Some(include_bytes!("../../assets/modifications/empty.mp3")),
        "empty.ogg" => Some(include_bytes!("../../assets/modifications/empty.ogg")),
        "empty.mesh" => Some(include_bytes!("../../assets/modifications/empty.mesh")),
        "empty.tex" => Some(include_bytes!("../../assets/modifications/empty.tex")),
        "zero" => Some(&[]),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalog_has_the_python_rows() {
        assert_eq!(all().len(), 39);
        assert_eq!(AVATAR_MESHES.len(), 6);
        assert_eq!(SKYBOX_FACES.len(), 6);
        assert_eq!(INDOOR_FACES.len(), 6);
        assert_eq!(SOUNDS.len(), 11);
        assert_eq!(TEXTURES.len(), 10);
    }

    #[test]
    fn keys_and_targets_are_unique() {
        let mut keys: Vec<&str> = all().iter().map(|entry| entry.key).collect();
        keys.sort_unstable();
        keys.dedup();
        assert_eq!(keys.len(), 39);

        let mut targets: Vec<&str> = all().iter().map(|entry| entry.target_path).collect();
        targets.sort_unstable();
        targets.dedup();
        assert_eq!(targets.len(), 39);
    }

    #[test]
    fn sound_entries_default_to_bundled_silence() {
        let oof = get("modifications.builtin.sound.oof").expect("oof entry");
        assert_eq!(oof.bundled, Some("bundled:empty.ogg"));
        assert_eq!(oof.filter, BuiltinFilter::Audio);
        assert!(!bundled_bytes("bundled:empty.ogg").unwrap().is_empty());
        assert_eq!(bundled_bytes("bundled:zero"), Some(&[][..]));
        assert_eq!(bundled_bytes("bundled:missing.mp3"), None);
    }

    #[test]
    fn head_variants_cover_a_to_p() {
        let variants = head_variants();
        assert_eq!(variants.len(), 16);
        assert_eq!(variants.first().map(String::as_str), Some("headA.mesh"));
        assert_eq!(variants.last().map(String::as_str), Some("headP.mesh"));
    }
}
