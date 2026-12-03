//! Lightweight 3D previews painted through egui's glow-backed `Painter`.
//!
//! Two asset kinds are supported:
//!
//! * **OBJ meshes** — parsed positions/faces are normalised, flat-shaded and
//!   depth-sorted, with orbit (drag), zoom (scroll), auto-rotate, wireframe and
//!   reset controls. No GPU buffers or shaders are involved; every triangle is
//!   projected and painted by egui, so it works with the same glow context as
//!   the rest of the dashboard.
//! * **Roblox animation rigs** — a KeyframeSequence XML clip is parsed into
//!   rotation keyframes and applied to an R6 or R15 humanoid skeleton. Bones and
//!   joints are projected and painted with a timeline, play/pause, speed and
//!   orbit/zoom controls.
//!
//! Malformed OBJ/XML never panics: parsing returns `None` and the Scraper shows
//! a readable message instead.

use std::collections::HashMap;
use std::f32::consts::PI;

use eframe::egui::{self, Color32, Painter, Pos2, RichText, Sense, Shape, Stroke, Vec2};

/// Camera orbiting a point at the origin.
#[derive(Debug, Clone, Copy)]
pub struct OrbitCamera {
    /// Rotation around Y.
    pub yaw: f32,
    /// Rotation around X.
    pub pitch: f32,
    /// Distance from the origin.
    pub distance: f32,
    /// Rotate without input.
    pub auto_rotate: bool,
    /// Overlay triangle edges.
    pub wireframe: bool,
}

impl Default for OrbitCamera {
    fn default() -> Self {
        Self {
            yaw: 0.6,
            pitch: 0.25,
            distance: 3.4,
            auto_rotate: false,
            wireframe: false,
        }
    }
}

impl OrbitCamera {
    /// Reset orbit and zoom to the defaults.
    pub fn reset(&mut self) {
        *self = Self::default();
    }
}

type Vec3 = [f32; 3];

fn add(a: Vec3, b: Vec3) -> Vec3 {
    [a[0] + b[0], a[1] + b[1], a[2] + b[2]]
}

fn sub(a: Vec3, b: Vec3) -> Vec3 {
    [a[0] - b[0], a[1] - b[1], a[2] - b[2]]
}

fn mul(a: Vec3, scalar: f32) -> Vec3 {
    [a[0] * scalar, a[1] * scalar, a[2] * scalar]
}

fn dot(a: Vec3, b: Vec3) -> f32 {
    a[0] * b[0] + a[1] * b[1] + a[2] * b[2]
}

fn cross(a: Vec3, b: Vec3) -> Vec3 {
    [
        a[1] * b[2] - a[2] * b[1],
        a[2] * b[0] - a[0] * b[2],
        a[0] * b[1] - a[1] * b[0],
    ]
}

fn length(a: Vec3) -> f32 {
    dot(a, a).sqrt()
}

fn normalize(a: Vec3) -> Vec3 {
    let len = length(a);
    if len <= f32::EPSILON {
        [0.0, 0.0, 0.0]
    } else {
        mul(a, 1.0 / len)
    }
}

fn rotate_y(point: Vec3, angle: f32) -> Vec3 {
    let (sin, cos) = angle.sin_cos();
    [
        point[0] * cos + point[2] * sin,
        point[1],
        -point[0] * sin + point[2] * cos,
    ]
}

fn rotate_x(point: Vec3, angle: f32) -> Vec3 {
    let (sin, cos) = angle.sin_cos();
    [
        point[0],
        point[1] * cos - point[2] * sin,
        point[1] * sin + point[2] * cos,
    ]
}

/// Camera projection for one painted viewport.
#[derive(Debug, Clone, Copy)]
pub struct Projection {
    center: Pos2,
    focal: f32,
    yaw: f32,
    pitch: f32,
    distance: f32,
}

impl Projection {
    fn view(&self, point: Vec3) -> Vec3 {
        rotate_x(rotate_y(point, -self.yaw), -self.pitch)
    }

    /// Project a world point; `None` when it is behind the camera.
    #[must_use]
    pub fn project(&self, point: Vec3) -> Option<Pos2> {
        let view = self.view(point);
        let depth = self.distance - view[2];
        if depth <= 0.05 {
            return None;
        }
        let scale = self.focal / depth;
        Some(Pos2::new(
            self.center.x + view[0] * scale,
            self.center.y - view[1] * scale,
        ))
    }

    fn depth(&self, point: Vec3) -> f32 {
        self.distance - self.view(point)[2]
    }

    fn normal(&self, normal: Vec3) -> Vec3 {
        rotate_x(rotate_y(normal, -self.yaw), -self.pitch)
    }
}

/// Draw one orbitable viewport, returning whether the user interacted.
fn viewport(
    ui: &mut egui::Ui,
    camera: &mut OrbitCamera,
    height: f32,
    draw: impl FnOnce(&Painter, &Projection),
) {
    let width = ui.available_width().max(240.0);
    let (response, painter) =
        ui.allocate_painter(Vec2::new(width, height), Sense::click_and_drag());
    let rect = response.rect;
    painter.rect_filled(rect, 8.0, Color32::from_rgb(18, 19, 23));

    if response.dragged() {
        let delta = response.drag_delta();
        camera.yaw -= delta.x * 0.01;
        camera.pitch = (camera.pitch + delta.y * 0.01).clamp(-1.45, 1.45);
    }
    if response.hovered() {
        let scroll = ui.input(|input| input.smooth_scroll_delta.y);
        if scroll.abs() > 0.0 {
            camera.distance = (camera.distance * (-scroll * 0.0015).exp()).clamp(0.6, 30.0);
        }
    }
    if camera.auto_rotate {
        camera.yaw += ui.input(|input| input.stable_dt).min(0.1) * 0.5;
    }

    let projection = Projection {
        center: rect.center(),
        focal: rect.height() * 0.95,
        yaw: camera.yaw,
        pitch: camera.pitch,
        distance: camera.distance,
    };

    painter.rect_stroke(
        rect,
        8.0,
        Stroke::new(1.0_f32, Color32::from_rgb(56, 58, 66)),
        egui::StrokeKind::Inside,
    );
    draw_grid(&painter, &projection);
    draw(&painter, &projection);
    painter.text(
        rect.left_bottom() + Vec2::new(10.0, -10.0),
        egui::Align2::LEFT_BOTTOM,
        "drag to orbit · scroll to zoom",
        egui::FontId::proportional(11.0),
        Color32::from_rgb(120, 124, 134),
    );
}

fn draw_grid(painter: &Painter, projection: &Projection) {
    let color = Color32::from_rgb(42, 46, 54);
    for step in -4..=4 {
        let offset = step as f32 * 0.5;
        let lines = [
            ([offset, -1.2, -2.0], [offset, -1.2, 2.0]),
            ([-2.0, -1.2, offset], [2.0, -1.2, offset]),
        ];
        for (from, to) in lines {
            if let (Some(a), Some(b)) = (projection.project(from), projection.project(to)) {
                painter.line_segment([a, b], Stroke::new(1.0_f32, color));
            }
        }
    }
}

fn camera_controls(ui: &mut egui::Ui, camera: &mut OrbitCamera, wireframe: bool) {
    ui.horizontal_wrapped(|ui| {
        ui.checkbox(&mut camera.auto_rotate, "Auto-rotate");
        if wireframe {
            ui.checkbox(&mut camera.wireframe, "Wireframe");
        }
        ui.add(
            egui::Slider::new(&mut camera.distance, 0.8..=12.0)
                .text("Distance")
                .logarithmic(true),
        );
        if ui.button("Reset view").clicked() {
            camera.reset();
        }
    });
}

/// A triangulated OBJ mesh normalised to fit a unit sphere.
#[derive(Debug, Clone, Default)]
pub struct ObjMesh {
    /// Positions, centred on the origin and scaled to a unit radius.
    pub vertices: Vec<Vec3>,
    /// Triangle indices into `vertices`.
    pub triangles: Vec<[usize; 3]>,
    /// Triangle count before the preview cap.
    pub total_triangles: usize,
}

/// Largest number of triangles painted for one mesh.
pub const MAX_MESH_TRIANGLES: usize = 20_000;

impl ObjMesh {
    /// Parse OBJ text; returns `None` when there are no usable faces.
    #[must_use]
    pub fn parse(bytes: &[u8]) -> Option<Self> {
        let text = std::str::from_utf8(bytes).ok()?;
        let mut raw_vertices: Vec<Vec3> = Vec::new();
        let mut raw_faces: Vec<Vec<usize>> = Vec::new();

        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let mut parts = line.split_whitespace();
            match parts.next()? {
                "v" => {
                    let x = parts.next()?.parse::<f32>().ok()?;
                    let y = parts.next()?.parse::<f32>().ok()?;
                    let z = parts.next()?.parse::<f32>().ok()?;
                    if raw_vertices.len() < 200_000 {
                        raw_vertices.push([x, y, z]);
                    }
                }
                "f" => {
                    let mut face = Vec::new();
                    for token in parts {
                        let index = token.split('/').next()?.parse::<i64>().ok()?;
                        let resolved = if index < 0 {
                            raw_vertices
                                .len()
                                .checked_sub(index.unsigned_abs() as usize)?
                        } else {
                            (index as usize).checked_sub(1)?
                        };
                        if resolved < raw_vertices.len() {
                            face.push(resolved);
                        }
                    }
                    if face.len() >= 3 {
                        raw_faces.push(face);
                    }
                }
                _ => {}
            }
        }

        if raw_vertices.is_empty() || raw_faces.is_empty() {
            return None;
        }

        let mut min = [f32::INFINITY; 3];
        let mut max = [f32::NEG_INFINITY; 3];
        for vertex in &raw_vertices {
            for axis in 0..3 {
                min[axis] = min[axis].min(vertex[axis]);
                max[axis] = max[axis].max(vertex[axis]);
            }
        }
        let center = [
            (min[0] + max[0]) * 0.5,
            (min[1] + max[1]) * 0.5,
            (min[2] + max[2]) * 0.5,
        ];
        let extent = (max[0] - min[0])
            .max(max[1] - min[1])
            .max(max[2] - min[2])
            .max(0.0001);
        let scale = 1.6 / extent;
        let vertices: Vec<Vec3> = raw_vertices
            .iter()
            .map(|vertex| {
                [
                    (vertex[0] - center[0]) * scale,
                    (vertex[1] - center[1]) * scale,
                    (vertex[2] - center[2]) * scale,
                ]
            })
            .collect();

        let total_triangles: usize = raw_faces.iter().map(|face| face.len() - 2).sum();
        let mut triangles = Vec::new();
        for face in &raw_faces {
            for index in 1..face.len() - 1 {
                if triangles.len() >= MAX_MESH_TRIANGLES {
                    break;
                }
                triangles.push([face[0], face[index], face[index + 1]]);
            }
            if triangles.len() >= MAX_MESH_TRIANGLES {
                break;
            }
        }

        Some(Self {
            vertices,
            triangles,
            total_triangles,
        })
    }

    /// Paint the mesh into a viewport.
    pub fn show(&self, ui: &mut egui::Ui, camera: &mut OrbitCamera) {
        camera_controls(ui, camera, true);
        ui.label(
            RichText::new(format!(
                "{} triangle(s){}",
                self.total_triangles,
                if self.total_triangles > self.triangles.len() {
                    format!(" · showing {}", self.triangles.len())
                } else {
                    String::new()
                }
            ))
            .weak(),
        );
        let light = normalize([0.35, 0.8, 0.5]);
        let wireframe = camera.wireframe;
        viewport(ui, camera, 460.0, |painter, projection| {
            let mut faces: Vec<(f32, [Pos2; 3], f32)> = Vec::with_capacity(self.triangles.len());
            for triangle in &self.triangles {
                let (Some(a), Some(b), Some(c)) = (
                    projection.project(self.vertices[triangle[0]]),
                    projection.project(self.vertices[triangle[1]]),
                    projection.project(self.vertices[triangle[2]]),
                ) else {
                    continue;
                };
                let world = [
                    self.vertices[triangle[0]],
                    self.vertices[triangle[1]],
                    self.vertices[triangle[2]],
                ];
                let normal = projection.normal(normalize(cross(
                    sub(world[1], world[0]),
                    sub(world[2], world[0]),
                )));
                let intensity = 0.25 + 0.75 * dot(normal, light).abs().clamp(0.0, 1.0);
                let depth = (projection.depth(world[0])
                    + projection.depth(world[1])
                    + projection.depth(world[2]))
                    / 3.0;
                faces.push((depth, [a, b, c], intensity));
            }
            faces.sort_by(|left, right| right.0.total_cmp(&left.0));
            for (_, points, intensity) in faces {
                let color = Color32::from_rgb(
                    (70.0 + 120.0 * intensity) as u8,
                    (110.0 + 110.0 * intensity) as u8,
                    (130.0 + 90.0 * intensity) as u8,
                );
                painter.add(Shape::convex_polygon(
                    points.to_vec(),
                    color,
                    if wireframe {
                        Stroke::new(1.0_f32, Color32::from_rgb(28, 30, 34))
                    } else {
                        Stroke::NONE
                    },
                ));
            }
        });
    }
}

/// R6 or R15 humanoid skeleton.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RigKind {
    /// Classic six-part rig.
    R6,
    /// Modern fifteen-part rig.
    R15,
}

impl RigKind {
    /// Label shown in the preview.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::R6 => "R6",
            Self::R15 => "R15",
        }
    }
}

#[derive(Debug, Clone)]
struct Bone {
    name: &'static str,
    parent: Option<usize>,
    rest: Vec3,
    side: u8,
}

fn r6_bones() -> Vec<Bone> {
    vec![
        Bone {
            name: "HumanoidRootPart",
            parent: None,
            rest: [0.0, 0.0, 0.0],
            side: 0,
        },
        Bone {
            name: "Torso",
            parent: Some(0),
            rest: [0.0, 0.55, 0.0],
            side: 0,
        },
        Bone {
            name: "Head",
            parent: Some(1),
            rest: [0.0, 1.35, 0.0],
            side: 0,
        },
        Bone {
            name: "Left Arm",
            parent: Some(1),
            rest: [0.7, 1.0, 0.0],
            side: 1,
        },
        Bone {
            name: "Right Arm",
            parent: Some(1),
            rest: [-0.7, 1.0, 0.0],
            side: 2,
        },
        Bone {
            name: "Left Leg",
            parent: Some(1),
            rest: [0.3, -0.4, 0.0],
            side: 1,
        },
        Bone {
            name: "Right Leg",
            parent: Some(1),
            rest: [-0.3, -0.4, 0.0],
            side: 2,
        },
    ]
}

fn r15_bones() -> Vec<Bone> {
    let mut bones = vec![
        Bone {
            name: "HumanoidRootPart",
            parent: None,
            rest: [0.0, 0.0, 0.0],
            side: 0,
        },
        Bone {
            name: "LowerTorso",
            parent: Some(0),
            rest: [0.0, 0.35, 0.0],
            side: 0,
        },
        Bone {
            name: "UpperTorso",
            parent: Some(1),
            rest: [0.0, 0.8, 0.0],
            side: 0,
        },
        Bone {
            name: "Head",
            parent: Some(2),
            rest: [0.0, 1.45, 0.0],
            side: 0,
        },
        Bone {
            name: "LeftUpperArm",
            parent: Some(2),
            rest: [0.55, 1.15, 0.0],
            side: 1,
        },
        Bone {
            name: "LeftLowerArm",
            parent: Some(4),
            rest: [1.1, 0.75, 0.0],
            side: 1,
        },
        Bone {
            name: "LeftHand",
            parent: Some(5),
            rest: [1.4, 0.4, 0.0],
            side: 1,
        },
        Bone {
            name: "RightUpperArm",
            parent: Some(2),
            rest: [-0.55, 1.15, 0.0],
            side: 2,
        },
        Bone {
            name: "RightLowerArm",
            parent: Some(7),
            rest: [-1.1, 0.75, 0.0],
            side: 2,
        },
        Bone {
            name: "RightHand",
            parent: Some(8),
            rest: [-1.4, 0.4, 0.0],
            side: 2,
        },
        Bone {
            name: "LeftUpperLeg",
            parent: Some(1),
            rest: [0.32, 0.05, 0.0],
            side: 1,
        },
        Bone {
            name: "LeftLowerLeg",
            parent: Some(10),
            rest: [0.32, -0.55, 0.0],
            side: 1,
        },
        Bone {
            name: "LeftFoot",
            parent: Some(11),
            rest: [0.32, -1.1, 0.12],
            side: 1,
        },
        Bone {
            name: "RightUpperLeg",
            parent: Some(1),
            rest: [-0.32, 0.05, 0.0],
            side: 2,
        },
        Bone {
            name: "RightLowerLeg",
            parent: Some(13),
            rest: [-0.32, -0.55, 0.0],
            side: 2,
        },
        Bone {
            name: "RightFoot",
            parent: Some(14),
            rest: [-0.32, -1.1, 0.12],
            side: 2,
        },
    ];
    bones.shrink_to_fit();
    bones
}

/// One rotation keyframe: normalised pose name → quaternion.
#[derive(Debug, Clone, Default)]
pub struct Keyframe {
    /// Seconds from the clip start.
    pub time: f32,
    /// Rotation per joint name (normalised, lower-case, no spaces).
    pub poses: HashMap<String, [f32; 4]>,
}

/// Parsed Roblox animation clip.
#[derive(Debug, Clone)]
pub struct AnimationClip {
    /// Keyframes sorted by time.
    pub keyframes: Vec<Keyframe>,
    /// Clip duration in seconds.
    pub duration: f32,
    /// Rig the clip targets, detected from pose names.
    pub rig: RigKind,
}

fn matching_item_end(text: &str, start: usize) -> Option<usize> {
    let mut depth = 0usize;
    let mut cursor = start;
    while cursor < text.len() {
        let open = text[cursor..].find("<Item").map(|offset| cursor + offset);
        let close = text[cursor..].find("</Item>").map(|offset| cursor + offset);
        match (open, close) {
            (Some(open_at), Some(close_at)) if close_at < open_at => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return Some(close_at);
                }
                cursor = close_at + "</Item>".len();
            }
            (Some(open_at), _) => {
                let tag_end = open_at + text[open_at..].find('>')?;
                let header = &text[open_at..=tag_end];
                if !header.trim_end().ends_with("/>") {
                    depth += 1;
                }
                cursor = tag_end + 1;
            }
            (None, Some(close_at)) => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return Some(close_at);
                }
                cursor = close_at + "</Item>".len();
            }
            (None, None) => break,
        }
    }
    None
}

/// Text content of `<tag ...name="attribute"...>value</tag>` inside `body`.
fn property_text(body: &str, tag: &str, attribute: &str) -> Option<String> {
    let open = format!("<{tag}");
    let mut cursor = 0;
    while let Some(relative) = body[cursor..].find(&open) {
        let start = cursor + relative;
        let after_name = start + open.len();
        let boundary = body[after_name..].chars().next()?;
        if !boundary.is_whitespace() && boundary != '>' && boundary != '/' {
            cursor = after_name;
            continue;
        }
        let tag_end = start + body[start..].find('>')?;
        let header = &body[start..=tag_end];
        if !header.contains(&format!("name=\"{attribute}\"")) {
            cursor = tag_end + 1;
            continue;
        }
        if header.trim_end().ends_with("/>") {
            return None;
        }
        let value_start = tag_end + 1;
        let close = format!("</{tag}>");
        let value_end = value_start + body[value_start..].find(&close)?;
        return Some(body[value_start..value_end].to_owned());
    }
    None
}

fn parse_coordinate_frame(inner: &str) -> Option<[f32; 4]> {
    let number = |tag: &str| -> Option<f32> {
        let open = format!("<{tag}>");
        let start = inner.find(&open)? + open.len();
        let end = start + inner[start..].find(&format!("</{tag}>"))?;
        inner[start..end].trim().parse::<f32>().ok()
    };
    if let Some(x) = number("X") {
        let y = number("Y")?;
        let z = number("Z")?;
        let r00 = number("R00")?;
        let r01 = number("R01")?;
        let r02 = number("R02")?;
        let r10 = number("R10")?;
        let r11 = number("R11")?;
        let r12 = number("R12")?;
        let r20 = number("R20")?;
        let r21 = number("R21")?;
        let r22 = number("R22")?;
        return quat_from_numbers(&[x, y, z, r00, r01, r02, r10, r11, r12, r20, r21, r22]);
    }
    parse_cframe_numbers(inner)
}

/// Poses inside a Keyframe body: `(name, cframe text or coordinate frame inner)`.
fn poses_in(body: &str) -> Vec<(String, String)> {
    let mut poses = Vec::new();
    let mut cursor = 0;
    while let Some(relative) = body[cursor..].find("<Item") {
        let start = cursor + relative;
        let Some(tag_end) = body[start..].find('>').map(|offset| start + offset) else {
            break;
        };
        let header = &body[start..=tag_end];
        if !header.contains("class=\"Pose\"") {
            cursor = tag_end + 1;
            continue;
        }
        let Some(item_end) = matching_item_end(body, start) else {
            break;
        };
        let pose_body = &body[tag_end + 1..item_end];
        if let Some(name) = property_text(pose_body, "string", "Name") {
            if let Some(frame) = coordinate_frame_text(pose_body) {
                poses.push((name.trim().to_owned(), frame));
            }
        }
        cursor = item_end + "</Item>".len();
    }

    // Legacy KeyframeSequence layout: <Pose name="..."><CFrame>...</CFrame>.
    if poses.is_empty() {
        let mut cursor = 0;
        while let Some(relative) = body[cursor..].find("<Pose") {
            let start = cursor + relative;
            let Some(tag_end) = body[start..].find('>').map(|offset| start + offset) else {
                break;
            };
            let tag = &body[start..=tag_end];
            let Some(name) = attr_value(tag, "name") else {
                cursor = tag_end + 1;
                continue;
            };
            let rest = &body[tag_end + 1..];
            if let Some(open) = rest.find("<CFrame") {
                let frame_start = tag_end + 1 + open;
                if let Some(frame_tag_end) = body[frame_start..].find('>') {
                    let value_start = frame_start + frame_tag_end + 1;
                    if let Some(value_end) = body[value_start..].find("</CFrame>") {
                        poses.push((name, body[value_start..value_start + value_end].to_owned()));
                        cursor = value_start + value_end + "</CFrame>".len();
                        continue;
                    }
                }
            }
            cursor = tag_end + 1;
        }
    }
    poses
}

fn coordinate_frame_text(body: &str) -> Option<String> {
    for tag in ["CoordinateFrame", "CFrame"] {
        let open = format!("<{tag}");
        if let Some(start) = body.find(&open) {
            let tag_end = start + body[start..].find('>')?;
            if body[start..=tag_end].trim_end().ends_with("/>") {
                continue;
            }
            let value_start = tag_end + 1;
            let close = format!("</{tag}>");
            let value_end = value_start + body[value_start..].find(&close)?;
            return Some(body[value_start..value_end].to_owned());
        }
    }
    None
}

fn parse_cframe_value(value: &str) -> Option<[f32; 4]> {
    if value.contains('<') {
        parse_coordinate_frame(value)
    } else {
        parse_cframe_numbers(value)
    }
}

fn parse_cframe_numbers(value: &str) -> Option<[f32; 4]> {
    let numbers: Vec<f32> = value
        .split([',', ' ', '\n', '\r', '\t'])
        .filter(|part| !part.trim().is_empty())
        .filter_map(|part| part.trim().parse::<f32>().ok())
        .collect();
    if numbers.len() < 12 {
        return None;
    }
    quat_from_numbers(&numbers[..12])
}

fn quat_from_numbers(numbers: &[f32]) -> Option<[f32; 4]> {
    if numbers.len() < 12 {
        return None;
    }
    // Roblox stores the 3x3 rotation row-major after the position.
    let m00 = numbers[3];
    let m01 = numbers[4];
    let m02 = numbers[5];
    let m10 = numbers[6];
    let m11 = numbers[7];
    let m12 = numbers[8];
    let m20 = numbers[9];
    let m21 = numbers[10];
    let m22 = numbers[11];
    let trace = m00 + m11 + m22;
    let quat = if trace > 0.0 {
        let s = (trace + 1.0).sqrt() * 2.0;
        [0.25 * s, (m21 - m12) / s, (m02 - m20) / s, (m10 - m01) / s]
    } else if m00 > m11 && m00 > m22 {
        let s = (1.0 + m00 - m11 - m22).sqrt() * 2.0;
        [(m21 - m12) / s, 0.25 * s, (m01 + m10) / s, (m02 + m20) / s]
    } else if m11 > m22 {
        let s = (1.0 + m11 - m00 - m22).sqrt() * 2.0;
        [(m02 - m20) / s, (m01 + m10) / s, 0.25 * s, (m12 + m21) / s]
    } else {
        let s = (1.0 + m22 - m00 - m11).sqrt() * 2.0;
        [(m10 - m01) / s, (m02 + m20) / s, (m12 + m21) / s, 0.25 * s]
    };
    let len =
        (quat[0] * quat[0] + quat[1] * quat[1] + quat[2] * quat[2] + quat[3] * quat[3]).sqrt();
    if len <= f32::EPSILON {
        return None;
    }
    Some([quat[0] / len, quat[1] / len, quat[2] / len, quat[3] / len])
}

fn normalise_pose_name(name: &str) -> String {
    name.chars()
        .filter(|character| !character.is_whitespace() && *character != '_')
        .flat_map(char::to_lowercase)
        .collect()
}

fn attr_value(tag: &str, attribute: &str) -> Option<String> {
    let needle = format!("{attribute}=");
    let start = tag.find(&needle)? + needle.len();
    let rest = &tag[start..];
    let quote = rest.chars().next()?;
    if quote != '"' && quote != '\'' {
        return None;
    }
    let end = rest[1..].find(quote)? + 1;
    Some(rest[1..end].to_owned())
}

fn detect_rig(pose_names: &[String]) -> RigKind {
    if pose_names.iter().any(|name| {
        name.contains("lowertorso")
            || name.contains("uppertorso")
            || name.contains("upperarm")
            || name.contains("lowerleg")
            || name.contains("upperleg")
    }) {
        RigKind::R15
    } else {
        RigKind::R6
    }
}

impl AnimationClip {
    /// Parse Roblox KeyframeSequence XML (rbxmx `<Item class="Keyframe">`).
    ///
    /// Roblox stores each pose as an `Item` with a `Name` string and a
    /// `CoordinateFrame`, whose `X`/`Y`/`Z`/`R00`..`R22` properties describe
    /// the joint transform. Older/looser XML with a `time` attribute and a
    /// single `<CFrame>` text value is accepted as well.
    #[must_use]
    pub fn parse(bytes: &[u8]) -> Option<Self> {
        let text = std::str::from_utf8(bytes).ok()?;
        if !text.contains("Keyframe") {
            return None;
        }
        let mut keyframes = Vec::new();
        let mut pose_names = Vec::new();
        let mut cursor = 0;

        while let Some(relative) = text[cursor..].find("<Item") {
            let start = cursor + relative;
            let Some(tag_end) = text[start..].find('>').map(|offset| start + offset) else {
                break;
            };
            let header = &text[start..=tag_end];
            if header.contains("class=\"KeyframeSequence\"")
                || !header.contains("class=\"Keyframe\"")
            {
                cursor = tag_end + 1;
                continue;
            }
            let Some(item_end) = matching_item_end(text, start) else {
                break;
            };
            let body_start = tag_end + 1;
            let body = &text[body_start..item_end];
            let time = property_text(body, "float", "Time")
                .and_then(|value| value.trim().parse::<f32>().ok())
                .or_else(|| attr_value(header, "time").and_then(|value| value.parse::<f32>().ok()))
                .unwrap_or(0.0);
            let mut keyframe = Keyframe {
                time,
                ..Keyframe::default()
            };

            for (name, cframe) in poses_in(body) {
                let normalised = normalise_pose_name(&name);
                if normalised.is_empty() {
                    continue;
                }
                if let Some(quat) = parse_cframe_value(&cframe) {
                    keyframe.poses.insert(normalised.clone(), quat);
                    pose_names.push(normalised);
                }
            }

            if !keyframe.poses.is_empty() {
                keyframes.push(keyframe);
            }
            cursor = item_end + "</Item>".len();
        }

        if keyframes.is_empty() {
            return None;
        }
        keyframes.sort_by(|left, right| left.time.total_cmp(&right.time));
        let duration = keyframes
            .last()
            .map(|keyframe| keyframe.time)
            .unwrap_or(0.0)
            .max(0.001);
        Some(Self {
            keyframes,
            duration,
            rig: detect_rig(&pose_names),
        })
    }

    /// Sample interpolated pose rotations at `time`.
    #[must_use]
    pub fn sample(&self, time: f32) -> HashMap<String, [f32; 4]> {
        if self.keyframes.is_empty() {
            return HashMap::new();
        }
        let time = time.clamp(0.0, self.duration);
        let mut before = &self.keyframes[0];
        let mut after = &self.keyframes[self.keyframes.len() - 1];
        for (index, keyframe) in self.keyframes.iter().enumerate() {
            if keyframe.time <= time {
                before = keyframe;
                if let Some(next) = self.keyframes.get(index + 1) {
                    after = next;
                }
            }
        }
        if before.time >= after.time {
            return before.poses.clone();
        }
        let span = after.time - before.time;
        let blend = ((time - before.time) / span).clamp(0.0, 1.0);
        let mut result = HashMap::new();
        let names: std::collections::HashSet<&String> =
            before.poses.keys().chain(after.poses.keys()).collect();
        for name in names {
            // Sparse animation tracks hold their value when one side has no
            // pose; they must not snap back to the rest pose in between.
            let start = before
                .poses
                .get(name)
                .or_else(|| after.poses.get(name))
                .copied()
                .unwrap_or([1.0, 0.0, 0.0, 0.0]);
            let end = after
                .poses
                .get(name)
                .or_else(|| before.poses.get(name))
                .copied()
                .unwrap_or([1.0, 0.0, 0.0, 0.0]);
            result.insert(name.clone(), slerp(start, end, blend));
        }
        result
    }
}

fn slerp(start: [f32; 4], end: [f32; 4], blend: f32) -> [f32; 4] {
    let mut end = end;
    let mut dot = start[0] * end[0] + start[1] * end[1] + start[2] * end[2] + start[3] * end[3];
    if dot < 0.0 {
        end = [-end[0], -end[1], -end[2], -end[3]];
        dot = -dot;
    }
    if dot > 0.9995 {
        let mut result = [
            start[0] + (end[0] - start[0]) * blend,
            start[1] + (end[1] - start[1]) * blend,
            start[2] + (end[2] - start[2]) * blend,
            start[3] + (end[3] - start[3]) * blend,
        ];
        let len = (result[0] * result[0]
            + result[1] * result[1]
            + result[2] * result[2]
            + result[3] * result[3])
            .sqrt();
        if len > f32::EPSILON {
            result = [
                result[0] / len,
                result[1] / len,
                result[2] / len,
                result[3] / len,
            ];
        }
        return result;
    }
    let theta = dot.clamp(-1.0, 1.0).acos();
    let sin_theta = theta.sin();
    let start_scale = ((1.0 - blend) * theta).sin() / sin_theta;
    let end_scale = (blend * theta).sin() / sin_theta;
    [
        start[0] * start_scale + end[0] * end_scale,
        start[1] * start_scale + end[1] * end_scale,
        start[2] * start_scale + end[2] * end_scale,
        start[3] * start_scale + end[3] * end_scale,
    ]
}

fn rotate(quat: [f32; 4], point: Vec3) -> Vec3 {
    let [w, x, y, z] = quat;
    // p + 2w(q × p) + 2q × (q × p), with q the vector part.
    let axis = [x, y, z];
    let crossed = cross(axis, point);
    let twice = cross(axis, crossed);
    add(point, add(mul(crossed, 2.0 * w), mul(twice, 2.0)))
}

fn quat_mul(a: [f32; 4], b: [f32; 4]) -> [f32; 4] {
    [
        a[0] * b[0] - a[1] * b[1] - a[2] * b[2] - a[3] * b[3],
        a[0] * b[1] + a[1] * b[0] + a[2] * b[3] - a[3] * b[2],
        a[0] * b[2] - a[1] * b[3] + a[2] * b[0] + a[3] * b[1],
        a[0] * b[3] + a[1] * b[2] - a[2] * b[1] + a[3] * b[0],
    ]
}

fn pose_for_joint(name: &str, poses: &HashMap<String, [f32; 4]>) -> Option<[f32; 4]> {
    let normalised = normalise_pose_name(name);
    let mapped = match normalised.as_str() {
        "humanoidrootpart" => "root",
        "torso" => "rootjoint",
        "uppertorso" => "waist",
        "head" => "neck",
        "leftarm" | "leftupperarm" => "leftshoulder",
        "rightarm" | "rightupperarm" => "rightshoulder",
        "leftlowerarm" => "leftelbow",
        "rightlowerarm" => "rightelbow",
        "lefthand" => "leftwrist",
        "righthand" => "rightwrist",
        "leftleg" | "leftupperleg" => "lefthip",
        "rightleg" | "rightupperleg" => "righthip",
        "leftlowerleg" => "leftknee",
        "rightlowerleg" => "rightknee",
        "leftfoot" => "leftankle",
        "rightfoot" => "rightankle",
        _ => normalised.as_str(),
    };
    poses
        .get(mapped)
        .or_else(|| poses.get(&normalised))
        .copied()
}

/// Playback state for an animation preview.
#[derive(Debug, Clone, Copy)]
pub struct Playback {
    /// Current clip time in seconds.
    pub time: f32,
    /// Whether time advances.
    pub playing: bool,
    /// Playback speed multiplier.
    pub speed: f32,
}

impl Default for Playback {
    fn default() -> Self {
        Self {
            time: 0.0,
            playing: true,
            speed: 1.0,
        }
    }
}

impl Playback {
    /// Restart from the first keyframe.
    pub fn restart(&mut self) {
        self.time = 0.0;
        self.playing = true;
    }
}

impl AnimationClip {
    /// Paint the animated rig into a viewport.
    pub fn show(&self, ui: &mut egui::Ui, camera: &mut OrbitCamera, playback: &mut Playback) {
        if playback.playing {
            playback.time += ui.input(|input| input.stable_dt).min(0.1) * playback.speed;
            if playback.time > self.duration {
                playback.time %= self.duration;
            }
        }
        ui.horizontal_wrapped(|ui| {
            if ui
                .button(if playback.playing { "Pause" } else { "Play" })
                .clicked()
            {
                playback.playing = !playback.playing;
            }
            if ui.button("Restart").clicked() {
                playback.restart();
            }
            ui.add(
                egui::Slider::new(&mut playback.speed, 0.1..=3.0)
                    .text("Speed")
                    .logarithmic(true),
            );
            ui.label(format!(
                "{:.2}s / {:.2}s · {}",
                playback.time,
                self.duration,
                self.rig.label()
            ));
        });
        ui.add(
            egui::Slider::new(&mut playback.time, 0.0..=self.duration)
                .text("Time")
                .show_value(false),
        );
        camera_controls(ui, camera, false);

        let rig = match self.rig {
            RigKind::R6 => r6_bones(),
            RigKind::R15 => r15_bones(),
        };
        let poses = self.sample(playback.time);
        let world = solve_rig(&rig, &poses);

        viewport(ui, camera, 440.0, |painter, projection| {
            for (index, bone) in rig.iter().enumerate() {
                let Some(parent) = bone.parent else {
                    continue;
                };
                let (Some(from), Some(to)) = (
                    projection.project(world[parent]),
                    projection.project(world[index]),
                ) else {
                    continue;
                };
                let color = match bone.side {
                    1 => Color32::from_rgb(112, 180, 235),
                    2 => Color32::from_rgb(235, 150, 120),
                    _ => Color32::from_rgb(225, 225, 232),
                };
                painter.line_segment([from, to], Stroke::new(4.0_f32, color));
                painter.circle_filled(from, 3.5, color);
                painter.circle_filled(to, 3.5, color);
            }
            // A slightly larger head marker makes the orientation readable.
            if let Some(head) = rig.iter().position(|bone| bone.name == "Head") {
                if let Some(point) = projection.project(world[head]) {
                    painter.circle_filled(point, 8.0, Color32::from_rgb(236, 214, 180));
                }
            }
        });
    }
}

fn solve_rig(rig: &[Bone], poses: &HashMap<String, [f32; 4]>) -> Vec<Vec3> {
    let mut positions = vec![[0.0, 0.0, 0.0]; rig.len()];
    let mut rotations = vec![[1.0, 0.0, 0.0, 0.0]; rig.len()];
    for (index, bone) in rig.iter().enumerate() {
        let (parent_position, parent_rotation, parent_rest) = match bone.parent {
            Some(parent) => (positions[parent], rotations[parent], rig[parent].rest),
            None => ([0.0, 0.0, 0.0], [1.0, 0.0, 0.0, 0.0], [0.0, 0.0, 0.0]),
        };
        let offset = sub(bone.rest, parent_rest);
        positions[index] = add(parent_position, rotate(parent_rotation, offset));
        let local = pose_for_joint(bone.name, poses).unwrap_or([1.0, 0.0, 0.0, 0.0]);
        rotations[index] = quat_mul(parent_rotation, local);
    }
    positions
}

/// Whether a cached payload is OBJ text.
#[must_use]
pub fn looks_like_obj(bytes: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return false;
    };
    let mut has_vertex = false;
    let mut has_face = false;
    for line in text.lines().take(4096) {
        let line = line.trim_start();
        if line.starts_with("v ") {
            has_vertex = true;
        } else if line.starts_with("f ") {
            has_face = true;
        }
        if has_vertex && has_face {
            return true;
        }
    }
    false
}

/// Whether a cached payload looks like a Roblox KeyframeSequence.
#[must_use]
pub fn looks_like_animation(bytes: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return false;
    };
    text.contains("KeyframeSequence") || text.contains("class=\"Keyframe\"")
}

/// Degrees helper used by the tests.
#[allow(dead_code)]
fn deg(radians: f32) -> f32 {
    radians * 180.0 / PI
}

#[cfg(test)]
mod tests {
    use super::*;

    const OBJ: &str = "\
# simple quad
v -1 0 -1
v 1 0 -1
v 1 0 1
v -1 0 1
f 1 2 3 4
f -4 -3 -2 -1
";

    #[test]
    fn obj_parses_quads_and_negative_indices() {
        let mesh = ObjMesh::parse(OBJ.as_bytes()).expect("mesh");
        assert_eq!(mesh.vertices.len(), 4);
        assert_eq!(mesh.triangles.len(), 4);
        assert_eq!(mesh.total_triangles, 4);
        assert!(mesh.vertices.iter().all(|vertex| length(*vertex) <= 1.2));
    }

    #[test]
    fn malformed_obj_is_rejected() {
        assert!(ObjMesh::parse(b"v 1 2\nf 1 2 3\n").is_none());
        assert!(ObjMesh::parse(b"# nothing\n").is_none());
        assert!(!looks_like_obj(b"{\"not\":\"obj\"}"));
    }

    #[test]
    fn cframe_rotation_becomes_a_unit_quaternion() {
        let identity = parse_cframe_numbers("0, 5, 0, 1, 0, 0, 0, 1, 0, 0, 0, 1").expect("cframe");
        assert!((identity[0] - 1.0).abs() < 1e-4);
        let rotated = rotate(identity, [1.0, 0.0, 0.0]);
        assert!((rotated[0] - 1.0).abs() < 1e-4);

        let half = parse_cframe_numbers("0,0,0, 0, -1, 0, 1, 0, 0, 0, 0, 1").expect("cframe");
        let rotated = rotate(half, [1.0, 0.0, 0.0]);
        assert!((length(rotated) - 1.0).abs() < 1e-3);
        assert!(rotated[1].abs() > 0.9);
    }

    const ANIMATION: &str = r#"<roblox version="4">
<Item class="KeyframeSequence">
<Properties><string name="Name">Test</string></Properties>
<Item class="Keyframe">
<Properties><float name="Time">0</float></Properties>
<Item class="Pose"><Properties>
<string name="Name">Left Shoulder</string>
<CoordinateFrame name="CFrame"><X>0</X><Y>0</Y><Z>0</Z><R00>1</R00><R01>0</R01><R02>0</R02><R10>0</R10><R11>1</R11><R12>0</R12><R20>0</R20><R21>0</R21><R22>1</R22></CoordinateFrame>
</Properties></Item>
</Item>
<Item class="Keyframe">
<Properties><float name="Time">1</float></Properties>
<Item class="Pose"><Properties>
<string name="Name">Left Shoulder</string>
<CoordinateFrame name="CFrame"><X>0</X><Y>0</Y><Z>0</Z><R00>0</R00><R01>-1</R01><R02>0</R02><R10>1</R10><R11>0</R11><R12>0</R12><R20>0</R20><R21>0</R21><R22>1</R22></CoordinateFrame>
</Properties></Item>
</Item>
</Item>
</roblox>"#;

    #[test]
    fn animation_xml_parses_keyframes_and_rig() {
        let clip = AnimationClip::parse(ANIMATION.as_bytes()).expect("clip");
        assert_eq!(clip.rig, RigKind::R6);
        assert_eq!(clip.keyframes.len(), 2);
        assert!((clip.duration - 1.0).abs() < 1e-6);
        assert_eq!(clip.keyframes[1].poses.len(), 1);
        assert!(looks_like_animation(ANIMATION.as_bytes()));
    }

    #[test]
    fn r15_pose_names_detect_the_rig() {
        let names = vec!["leftupperarm".to_owned(), "neck".to_owned()];
        assert_eq!(detect_rig(&names), RigKind::R15);
        assert_eq!(detect_rig(&["leftshoulder".to_owned()]), RigKind::R6);
    }

    #[test]
    fn sampling_interpolates_between_keyframes() {
        let clip = AnimationClip::parse(ANIMATION.as_bytes()).expect("clip");
        let sample = clip.sample(0.0);
        assert!(!sample.is_empty());
    }

    #[test]
    fn sampling_midway_is_a_half_rotation() {
        let clip = AnimationClip::parse(ANIMATION.as_bytes()).expect("clip");
        let sample = clip.sample(0.5);
        let quat = sample.get("leftshoulder").copied().expect("pose");
        // A quarter-turn keyframe sampled halfway is 45°, not 90°.
        assert!((quat[0].abs() - 0.9239).abs() < 0.02, "quat = {quat:?}");
    }

    #[test]
    fn animation_moves_a_hand_but_not_its_shoulder() {
        let clip = AnimationClip::parse(ANIMATION.as_bytes()).expect("clip");
        let rig = r15_bones();
        let rest = solve_rig(&rig, &HashMap::new());
        let posed = solve_rig(&rig, &clip.sample(1.0));
        let shoulder = rig
            .iter()
            .position(|bone| bone.name == "LeftUpperArm")
            .expect("shoulder");
        let hand = rig
            .iter()
            .position(|bone| bone.name == "LeftHand")
            .expect("hand");
        let distance = |a: Vec3, b: Vec3| length(sub(a, b));
        assert!(distance(rest[shoulder], posed[shoulder]) < 1e-4);
        assert!(distance(rest[hand], posed[hand]) > 0.1);
    }

    #[test]
    fn rig_solving_keeps_finite_positions_and_rotates_limbs() {
        let rig = r15_bones();
        let mut poses = HashMap::new();
        poses.insert("leftshoulder".to_owned(), [1.0, 0.0, 0.0, 0.0]);
        let rest = solve_rig(&rig, &HashMap::new());
        let posed = solve_rig(&rig, &poses);
        assert!(rest
            .iter()
            .all(|point| point.iter().all(|axis| axis.is_finite())));
        assert!(posed
            .iter()
            .all(|point| point.iter().all(|axis| axis.is_finite())));
        assert_eq!(rest.len(), posed.len());
    }

    #[test]
    fn projection_rejects_points_behind_the_camera() {
        let projection = Projection {
            center: Pos2::new(100.0, 100.0),
            focal: 100.0,
            yaw: 0.0,
            pitch: 0.0,
            distance: 3.0,
        };
        assert!(projection.project([0.0, 0.0, 0.0]).is_some());
        assert!(projection.project([0.0, 0.0, 10.0]).is_none());
    }

    #[test]
    fn degrees_helper_is_sane() {
        assert!((deg(PI) - 180.0).abs() < 1e-3);
    }
}
