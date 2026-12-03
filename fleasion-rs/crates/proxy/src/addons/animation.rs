//! Animation rig detection, ported from `utils/anim_converter.py`.
//!
//! `detect_rig` keeps Python's three outcomes: `R6`, `R15` and `Unknown`
//! (Python's `'unknown'`, which is also what `NonPlayerAnimation` maps to).
//!
//! XML/RBXL animation documents are classified exactly like Python: every pose
//! name that falls outside the union of player body parts makes the animation
//! non-player, then R6 signs win over R15 signs. Binary RBXM documents cannot
//! be parsed here, so they use Python's own byte-level shortcut
//! (`detect_rig_fast`): R15 part names, otherwise `Torso`, otherwise unknown.

use std::collections::BTreeSet;
use std::fmt;

/// Detected animation rig.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Rig {
    /// Classic six-part rig.
    R6,
    /// Modern fifteen-part rig.
    R15,
    /// Non-player or mixed animation (Python: `'unknown'`).
    Unknown,
}

impl Rig {
    /// Python spelling of the rig.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::R6 => "R6",
            Self::R15 => "R15",
            Self::Unknown => "unknown",
        }
    }
}

impl fmt::Display for Rig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Rigs a replacement is allowed to serve.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RequiredRig {
    /// Any rig (`'any'`).
    Any,
    /// Only the listed rigs.
    Only(BTreeSet<Rig>),
}

impl RequiredRig {
    /// Build from a list of rigs, collapsing the full set to [`Self::Any`].
    #[must_use]
    pub fn from_rigs(rigs: BTreeSet<Rig>) -> Self {
        let full: BTreeSet<Rig> = [Rig::R6, Rig::R15, Rig::Unknown].into_iter().collect();
        if rigs.is_empty() || rigs.is_superset(&full) {
            Self::Any
        } else {
            Self::Only(rigs)
        }
    }

    /// Whether the original's rig is allowed.
    #[must_use]
    pub fn matches(&self, rig: Rig) -> bool {
        match self {
            Self::Any => true,
            Self::Only(rigs) => rigs.contains(&rig),
        }
    }
}

/// Timed-out outcome of rig matching for one CDN response.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RigChoice {
    /// Serve the replacement file unchanged.
    ServeReplacement,
    /// Keep the original bytes: the rig filter did not match.
    ServeOriginal,
    /// The original is a CurveAnimation; the replacement must be converted to
    /// the detected rig before it can be served.
    NeedsCurveConversion,
}

const R6_SIGNS: [&str; 5] = ["Left Arm", "Right Arm", "Left Leg", "Right Leg", "Torso"];
const R15_SIGNS: [&str; 5] = [
    "LeftUpperArm",
    "RightUpperArm",
    "LowerTorso",
    "UpperTorso",
    "LeftUpperLeg",
];

/// Complete set of valid player body part names for both rigs.
const ALL_PLAYER_PARTS: [&str; 21] = [
    "HumanoidRootPart",
    "Head",
    "Torso",
    "Left Arm",
    "Right Arm",
    "Left Leg",
    "Right Leg",
    "UpperTorso",
    "LowerTorso",
    "LeftUpperArm",
    "LeftLowerArm",
    "LeftHand",
    "RightUpperArm",
    "RightLowerArm",
    "RightHand",
    "LeftUpperLeg",
    "LeftLowerLeg",
    "LeftFoot",
    "RightUpperLeg",
    "RightLowerLeg",
    "RightFoot",
];

/// Byte-level R15 signatures (`_R15_BYTES`).
const R15_BYTES: [&[u8]; 4] = [
    b"LeftUpperArm",
    b"LowerTorso",
    b"UpperTorso",
    b"LeftUpperLeg",
];

/// Classify an animation payload as R6, R15 or non-player.
#[must_use]
pub fn detect_rig(data: &[u8]) -> Rig {
    if let Some(names) = xml_pose_names(data) {
        if names
            .iter()
            .any(|name| !ALL_PLAYER_PARTS.iter().any(|part| part == name))
        {
            return Rig::Unknown;
        }
        if names
            .iter()
            .any(|name| R6_SIGNS.iter().any(|sign| sign == name))
        {
            return Rig::R6;
        }
        if names
            .iter()
            .any(|name| R15_SIGNS.iter().any(|sign| sign == name))
        {
            return Rig::R15;
        }
        return Rig::Unknown;
    }
    if R15_BYTES.iter().any(|signature| contains(data, signature)) {
        return Rig::R15;
    }
    if contains(data, b"Torso") {
        return Rig::R6;
    }
    Rig::Unknown
}

/// Whether the payload is a CurveAnimation (its class name appears in the bytes).
#[must_use]
pub fn is_curve_animation(data: &[u8]) -> bool {
    contains(data, b"CurveAnimation")
}

/// Decide what to serve for a rig-filtered replacement.
///
/// Mirrors `pick_rig_matched_file`: a rig filter that rejects the original keeps
/// the original bytes, a CurveAnimation original needs conversion, everything
/// else serves the replacement unchanged.
#[must_use]
pub fn pick_rig_matched(original: &[u8], required: &RequiredRig) -> RigChoice {
    let rig = detect_rig(original);
    if !required.matches(rig) {
        return RigChoice::ServeOriginal;
    }
    if is_curve_animation(original) {
        return RigChoice::NeedsCurveConversion;
    }
    RigChoice::ServeReplacement
}

/// Pose names from an XML/RBXL animation document, or `None` for binary data.
fn xml_pose_names(data: &[u8]) -> Option<Vec<String>> {
    if !contains(data, b"<roblox") {
        return None;
    }
    let text = String::from_utf8_lossy(data);
    let mut names = Vec::new();
    let mut cursor = 0;
    while let Some(offset) = text[cursor..].find("<string name=\"Name\">") {
        let start = cursor + offset + "<string name=\"Name\">".len();
        let Some(end_offset) = text[start..].find("</string>") else {
            break;
        };
        names.push(text[start..start + end_offset].to_string());
        cursor = start + end_offset;
    }
    Some(names)
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && haystack
            .windows(needle.len())
            .any(|window| window == needle)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn xml(pose_names: &[&str]) -> Vec<u8> {
        let mut body = String::from("<roblox version=\"4\"><Item class=\"KeyframeSequence\">");
        for name in pose_names {
            body.push_str("<Item class=\"Pose\"><Properties><string name=\"Name\">");
            body.push_str(name);
            body.push_str("</string></Properties></Item>");
        }
        body.push_str("</Item></roblox>");
        body.into_bytes()
    }

    #[test]
    fn xml_r6_and_r15_are_classified() {
        assert_eq!(detect_rig(&xml(&["Torso", "Left Arm"])), Rig::R6);
        assert_eq!(detect_rig(&xml(&["UpperTorso", "LeftUpperArm"])), Rig::R15);
    }

    #[test]
    fn xml_non_player_pose_wins_over_rig_signs() {
        assert_eq!(detect_rig(&xml(&["Torso", "Gun"])), Rig::Unknown);
        assert_eq!(detect_rig(&xml(&["UpperTorso", "Wing"])), Rig::Unknown);
        assert_eq!(detect_rig(&xml(&[])), Rig::Unknown);
    }

    #[test]
    fn binary_uses_byte_signatures() {
        assert_eq!(detect_rig(b"\x00\x01LowerTorso\x02"), Rig::R15);
        assert_eq!(detect_rig(b"\x00\x01Torso\x02"), Rig::R6);
        assert_eq!(detect_rig(b"\x00\x01Gun\x02"), Rig::Unknown);
    }

    #[test]
    fn rig_filter_and_curve_choice() {
        let r6 = RequiredRig::Only([Rig::R6].into_iter().collect());
        assert!(r6.matches(Rig::R6));
        assert!(!r6.matches(Rig::R15));
        assert!(RequiredRig::Any.matches(Rig::Unknown));
        assert_eq!(
            RequiredRig::from_rigs([Rig::R6, Rig::R15, Rig::Unknown].into_iter().collect()),
            RequiredRig::Any
        );

        let r6_xml = xml(&["Torso"]);
        assert_eq!(pick_rig_matched(&r6_xml, &r6), RigChoice::ServeReplacement);
        assert_eq!(
            pick_rig_matched(
                &r6_xml,
                &RequiredRig::Only([Rig::R15].into_iter().collect())
            ),
            RigChoice::ServeOriginal
        );
        let mut curve = xml(&["Torso"]);
        curve.extend_from_slice(b"<Item class=\"CurveAnimation\"/>");
        assert_eq!(
            pick_rig_matched(&curve, &RequiredRig::Any),
            RigChoice::NeedsCurveConversion
        );
        assert!(is_curve_animation(&curve));
    }

    #[test]
    fn binary_curve_clip_is_detected() {
        let mut clip = b"\x00CurveAnimation\x00".to_vec();
        clip.extend_from_slice(b"LowerTorso");
        assert_eq!(detect_rig(&clip), Rig::R15);
        assert!(is_curve_animation(&clip));
    }
}
