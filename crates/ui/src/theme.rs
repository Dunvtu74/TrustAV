//! TrustAV visual system: "Системный минимализм". Cool graphite neutrals, one
//! steel-blue accent, restrained semantic colors, Fira Sans + JetBrains Mono.

use std::sync::Arc;

use egui::{
    Color32, Context, CornerRadius, FontData, FontDefinitions, FontFamily, FontId, Stroke, TextStyle, Visuals,
};

pub const SIDEBAR_WIDTH: f32 = 232.0;
pub const PAGE_PAD_X: f32 = 32.0;
pub const PAGE_PAD_Y: f32 = 28.0;
pub const CARD_RADIUS: u8 = 12;
pub const CONTROL_RADIUS: u8 = 8;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ThemeMode {
    System,
    Light,
    Dark,
}

impl ThemeMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            ThemeMode::System => "system",
            ThemeMode::Light => "light",
            ThemeMode::Dark => "dark",
        }
    }
    pub fn from_str(s: &str) -> Self {
        match s {
            "light" => ThemeMode::Light,
            "dark" => ThemeMode::Dark,
            _ => ThemeMode::System,
        }
    }
    pub fn label_ru(&self) -> &'static str {
        match self {
            ThemeMode::System => "Как в системе",
            ThemeMode::Light => "Светлая",
            ThemeMode::Dark => "Тёмная",
        }
    }
}

#[derive(Clone, Copy)]
pub struct Palette {
    pub dark: bool,
    pub window: Color32,
    pub sidebar: Color32,
    pub surface: Color32,
    pub surface_alt: Color32,
    pub surface_raised: Color32,
    pub border: Color32,
    pub border_strong: Color32,
    pub text: Color32,
    pub text_secondary: Color32,
    pub text_muted: Color32,
    pub accent: Color32,
    pub accent_hover: Color32,
    pub accent_soft: Color32,
    pub primary_bg: Color32,
    pub primary_hover: Color32,
    pub primary_text: Color32,
    pub success: Color32,
    pub warning: Color32,
    pub danger: Color32,
    pub success_bg: Color32,
    pub warning_bg: Color32,
    pub danger_bg: Color32,
    pub selection: Color32,
    pub hover: Color32,
    pub input_bg: Color32,
    pub overlay: Color32,
}

impl Palette {
    pub fn light() -> Self {
        Self {
            dark: false,
            window: Color32::from_rgb(0xF3, 0xF5, 0xF7),
            sidebar: Color32::from_rgb(0xEC, 0xEF, 0xF3),
            surface: Color32::from_rgb(0xFF, 0xFF, 0xFF),
            surface_alt: Color32::from_rgb(0xF7, 0xF8, 0xFA),
            surface_raised: Color32::from_rgb(0xFF, 0xFF, 0xFF),
            border: Color32::from_rgb(0xDD, 0xE2, 0xE8),
            border_strong: Color32::from_rgb(0xC5, 0xCE, 0xD8),
            text: Color32::from_rgb(0x16, 0x1D, 0x26),
            text_secondary: Color32::from_rgb(0x4C, 0x59, 0x69),
            text_muted: Color32::from_rgb(0x7D, 0x89, 0x97),
            accent: Color32::from_rgb(0x2F, 0x5F, 0xD0),
            accent_hover: Color32::from_rgb(0x26, 0x52, 0xBA),
            accent_soft: Color32::from_rgb(0xE8, 0xEE, 0xFA),
            primary_bg: Color32::from_rgb(0x2F, 0x5F, 0xD0),
            primary_hover: Color32::from_rgb(0x26, 0x52, 0xBA),
            primary_text: Color32::from_rgb(0xFF, 0xFF, 0xFF),
            success: Color32::from_rgb(0x1C, 0x7C, 0x4A),
            warning: Color32::from_rgb(0x9A, 0x5C, 0x0A),
            danger: Color32::from_rgb(0xB0, 0x36, 0x36),
            success_bg: Color32::from_rgb(0xE9, 0xF4, 0xEE),
            warning_bg: Color32::from_rgb(0xFA, 0xF2, 0xE3),
            danger_bg: Color32::from_rgb(0xFA, 0xEC, 0xEC),
            selection: Color32::from_rgb(0xE8, 0xEE, 0xFA),
            hover: Color32::from_rgb(0xE3, 0xE7, 0xED),
            input_bg: Color32::from_rgb(0xFF, 0xFF, 0xFF),
            overlay: Color32::from_black_alpha(70),
        }
    }

    pub fn dark() -> Self {
        Self {
            dark: true,
            window: Color32::from_rgb(0x10, 0x14, 0x19),
            sidebar: Color32::from_rgb(0x0C, 0x10, 0x15),
            surface: Color32::from_rgb(0x16, 0x1B, 0x22),
            surface_alt: Color32::from_rgb(0x1B, 0x21, 0x29),
            surface_raised: Color32::from_rgb(0x1F, 0x26, 0x30),
            border: Color32::from_rgb(0x27, 0x30, 0x3B),
            border_strong: Color32::from_rgb(0x3A, 0x46, 0x54),
            text: Color32::from_rgb(0xE7, 0xEC, 0xF2),
            text_secondary: Color32::from_rgb(0xA3, 0xAE, 0xBC),
            text_muted: Color32::from_rgb(0x74, 0x80, 0x8F),
            accent: Color32::from_rgb(0x7D, 0xA6, 0xFF),
            accent_hover: Color32::from_rgb(0x95, 0xB6, 0xFF),
            accent_soft: Color32::from_rgb(0x1B, 0x28, 0x42),
            primary_bg: Color32::from_rgb(0xE7, 0xEC, 0xF2),
            primary_hover: Color32::from_rgb(0xF5, 0xF7, 0xFA),
            primary_text: Color32::from_rgb(0x0F, 0x14, 0x1A),
            success: Color32::from_rgb(0x5C, 0xBD, 0x8E),
            warning: Color32::from_rgb(0xDD, 0xA6, 0x52),
            danger: Color32::from_rgb(0xE4, 0x79, 0x79),
            success_bg: Color32::from_rgb(0x14, 0x26, 0x1E),
            warning_bg: Color32::from_rgb(0x29, 0x21, 0x15),
            danger_bg: Color32::from_rgb(0x2C, 0x18, 0x1A),
            selection: Color32::from_rgb(0x1C, 0x29, 0x42),
            hover: Color32::from_rgb(0x1A, 0x20, 0x28),
            input_bg: Color32::from_rgb(0x11, 0x16, 0x1C),
            overlay: Color32::from_black_alpha(120),
        }
    }

    pub fn neutral_stroke(&self) -> Stroke {
        Stroke::new(1.0, self.border)
    }

    pub fn verdict_color(&self, verdict: trustav_core::Verdict) -> Color32 {
        use trustav_core::Verdict;
        match verdict {
            Verdict::Threat => self.danger,
            Verdict::Suspicious => self.warning,
            Verdict::Notice => self.text_secondary,
            Verdict::Clean => self.success,
        }
    }

    pub fn verdict_bg(&self, verdict: trustav_core::Verdict) -> Color32 {
        use trustav_core::Verdict;
        match verdict {
            Verdict::Threat => self.danger_bg,
            Verdict::Suspicious => self.warning_bg,
            Verdict::Notice => self.surface_alt,
            Verdict::Clean => self.success_bg,
        }
    }
}

pub fn family_regular() -> FontFamily {
    FontFamily::Proportional
}
pub fn family_medium() -> FontFamily {
    FontFamily::Name("fira_medium".into())
}
pub fn family_semibold() -> FontFamily {
    FontFamily::Name("fira_semibold".into())
}
pub fn family_mono() -> FontFamily {
    FontFamily::Monospace
}
pub fn family_icon() -> FontFamily {
    FontFamily::Name("lucide".into())
}

pub fn font_regular(size: f32) -> FontId {
    FontId::new(size, family_regular())
}
pub fn font_medium(size: f32) -> FontId {
    FontId::new(size, family_medium())
}
pub fn font_semibold(size: f32) -> FontId {
    FontId::new(size, family_semibold())
}
pub fn font_mono(size: f32) -> FontId {
    FontId::new(size, family_mono())
}
pub fn font_icon(size: f32) -> FontId {
    FontId::new(size, family_icon())
}

pub fn install_fonts(ctx: &Context) {
    let mut fonts = FontDefinitions::default();
    fonts.font_data.insert(
        "fira".into(),
        Arc::new(FontData::from_static(include_bytes!(
            "../../../assets/fonts/FiraSans-Regular.ttf"
        ))),
    );
    fonts.font_data.insert(
        "fira_medium".into(),
        Arc::new(FontData::from_static(include_bytes!(
            "../../../assets/fonts/FiraSans-Medium.ttf"
        ))),
    );
    fonts.font_data.insert(
        "fira_semibold".into(),
        Arc::new(FontData::from_static(include_bytes!(
            "../../../assets/fonts/FiraSans-SemiBold.ttf"
        ))),
    );
    fonts.font_data.insert(
        "jbmono".into(),
        Arc::new(FontData::from_static(include_bytes!(
            "../../../assets/fonts/JetBrainsMono.ttf"
        ))),
    );
    fonts.font_data.insert(
        "lucide".into(),
        Arc::new(FontData::from_static(include_bytes!(
            "../../../assets/fonts/lucide.ttf"
        ))),
    );

    // Default emoji fonts stay as fallback for special glyphs.
    let fallback_prop = fonts
        .families
        .get(&FontFamily::Proportional)
        .cloned()
        .unwrap_or_default();
    let fallback_mono = fonts
        .families
        .get(&FontFamily::Monospace)
        .cloned()
        .unwrap_or_default();

    let with_fallback = |primary: &str, fb: &Vec<String>| -> Vec<String> {
        let mut v = vec![primary.to_string(), "lucide".to_string()];
        v.extend(fb.iter().filter(|f| f.as_str() != primary).cloned());
        v
    };

    fonts
        .families
        .insert(FontFamily::Proportional, with_fallback("fira", &fallback_prop));
    fonts
        .families
        .insert(FontFamily::Monospace, with_fallback("jbmono", &fallback_mono));
    fonts.families.insert(
        FontFamily::Name("fira_medium".into()),
        with_fallback("fira_medium", &fallback_prop),
    );
    fonts.families.insert(
        FontFamily::Name("fira_semibold".into()),
        with_fallback("fira_semibold", &fallback_prop),
    );
    fonts
        .families
        .insert(FontFamily::Name("lucide".into()), vec!["lucide".to_string()]);
    ctx.set_fonts(fonts);
}

pub fn apply_style(ctx: &Context, p: &Palette) {
    let mut style = (*ctx.style()).clone();
    let mut visuals = if p.dark { Visuals::dark() } else { Visuals::light() };
    visuals.panel_fill = p.window;
    visuals.window_fill = p.surface;
    visuals.window_stroke = Stroke::new(1.0, p.border);
    visuals.window_corner_radius = CornerRadius::same(14);
    visuals.menu_corner_radius = CornerRadius::same(10);
    visuals.extreme_bg_color = p.input_bg;
    visuals.faint_bg_color = p.surface_alt;
    visuals.override_text_color = Some(p.text);
    visuals.selection.bg_fill = p.accent_soft;
    visuals.selection.stroke = Stroke::new(1.0, p.accent);
    visuals.hyperlink_color = p.accent;
    visuals.warn_fg_color = p.warning;
    visuals.error_fg_color = p.danger;
    visuals.widgets.noninteractive.bg_fill = p.surface;
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0, p.border);
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0, p.text_secondary);
    visuals.widgets.noninteractive.corner_radius = CornerRadius::same(CARD_RADIUS);
    visuals.widgets.inactive.bg_fill = p.surface;
    visuals.widgets.inactive.weak_bg_fill = p.surface;
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0, p.border);
    visuals.widgets.inactive.fg_stroke = Stroke::new(1.0, p.text);
    visuals.widgets.inactive.corner_radius = CornerRadius::same(CONTROL_RADIUS);
    visuals.widgets.hovered.bg_fill = p.hover;
    visuals.widgets.hovered.weak_bg_fill = p.hover;
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0, p.border_strong);
    visuals.widgets.hovered.fg_stroke = Stroke::new(1.0, p.text);
    visuals.widgets.hovered.corner_radius = CornerRadius::same(CONTROL_RADIUS);
    visuals.widgets.active.bg_fill = p.selection;
    visuals.widgets.active.weak_bg_fill = p.selection;
    visuals.widgets.active.bg_stroke = Stroke::new(1.0, p.accent);
    visuals.widgets.active.fg_stroke = Stroke::new(1.0, p.text);
    visuals.widgets.active.corner_radius = CornerRadius::same(CONTROL_RADIUS);
    visuals.widgets.open.bg_fill = p.surface_alt;
    visuals.widgets.open.weak_bg_fill = p.surface_alt;
    visuals.widgets.open.bg_stroke = Stroke::new(1.0, p.border);
    visuals.widgets.open.fg_stroke = Stroke::new(1.0, p.text);
    visuals.widgets.open.corner_radius = CornerRadius::same(CONTROL_RADIUS);
    style.visuals = visuals;

    style.spacing.item_spacing = egui::vec2(8.0, 8.0);
    style.spacing.button_padding = egui::vec2(12.0, 8.0);
    style.spacing.interact_size = egui::vec2(36.0, 32.0);
    style.spacing.combo_width = 160.0;
    style.spacing.scroll.bar_width = 8.0;
    style.spacing.scroll.floating = true;
    style.spacing.window_margin = egui::Margin::same(20);
    style.text_styles.insert(TextStyle::Body, font_regular(14.0));
    style.text_styles.insert(TextStyle::Button, font_medium(14.0));
    style.text_styles.insert(TextStyle::Small, font_regular(12.0));
    style.text_styles.insert(TextStyle::Monospace, font_mono(12.5));
    style.text_styles.insert(TextStyle::Heading, font_semibold(22.0));
    style.animation_time = 0.12;

    ctx.set_style(style);
}
