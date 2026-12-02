//! lisette's look: its colors (a plum accent, after the icon's plum
//! blossom), its icons (drawn here as SVG, tinted when shown) and the
//! pieces the pages are built of (buttons, cards, item tiles).

use base64::Engine;
use nsh_base::button;
use nsh_core::{element::AdaptiveColor, prelude::*};

/// Colors, each with its light and dark value.
pub(crate) mod color {
    use nsh_core::element::AdaptiveColor;

    pub const BACKGROUND: AdaptiveColor = AdaptiveColor::rgb(0xFFFFFF, 0x1D1C1F);
    pub const SIDEBAR: AdaptiveColor = AdaptiveColor::rgb(0xF5F3F4, 0x18171A);
    pub const LIST: AdaptiveColor = AdaptiveColor::rgb(0xFBFAFA, 0x1A191C);
    pub const CARD: AdaptiveColor = AdaptiveColor::rgb(0xFFFFFF, 0x252428);
    pub const DETAIL: AdaptiveColor = AdaptiveColor::rgb(0xF7F6F7, 0x1F1E21);
    pub const BORDER: AdaptiveColor = AdaptiveColor::rgb(0xE6E3E5, 0x302E33);
    pub const FIELD: AdaptiveColor = AdaptiveColor::rgb(0xEFEDEE, 0x2A292D);
    pub const TEXT: AdaptiveColor = AdaptiveColor::rgb(0x1C1A1D, 0xF2F0F2);
    pub const MUTED: AdaptiveColor = AdaptiveColor::rgb(0x77727A, 0x9D98A0);
    pub const FAINT: AdaptiveColor = AdaptiveColor::rgb(0xA19CA3, 0x6F6A72);
    pub const ACCENT: AdaptiveColor = AdaptiveColor::rgb(0xA3346A, 0xE27FAB);
    pub const ON_ACCENT: AdaptiveColor = AdaptiveColor::rgb(0xFFFFFF, 0x1D1C1F);
    pub const SELECTED: AdaptiveColor = AdaptiveColor::rgb(0xF3E1EA, 0x3B2733);
    pub const HOVER: AdaptiveColor = AdaptiveColor::rgb(0xEDEAEC, 0x2B2A2E);
    /// A sidebar row something dragged would land on.
    pub const DROP: AdaptiveColor = AdaptiveColor::rgb(0xE9C6D7, 0x5A3349);
    pub const WARNING_BG: AdaptiveColor = AdaptiveColor::rgb(0xFBEAE7, 0x3A2522);
    pub const DANGER: AdaptiveColor = AdaptiveColor::rgb(0xC42B2B, 0xF07A73);
}

/// The icons, as SVG paths on a 24-point grid, stroked.
#[derive(Clone, Copy)]
pub(crate) enum Icon {
    Search,
    Plus,
    Sync,
    Lock,
    All,
    Star,
    Login,
    Note,
    Card,
    Identity,
    SshKey,
    Other,
    Folder,
    NoFolder,
    Collection,
    Copy,
    Eye,
    EyeOff,
    Edit,
    Open,
    Clock,
    Shield,
    Fingerprint,
    Trash,
}

impl Icon {
    fn body(self) -> &'static str {
        match self {
            Icon::Search => "<circle cx='11' cy='11' r='7'/><path d='M16.5 16.5L21 21'/>",
            Icon::Plus => "<path d='M12 5v14M5 12h14'/>",
            Icon::Sync => {
                "<path d='M20 12a8 8 0 0 1-14 5.3M4 12a8 8 0 0 1 14-5.3'/>\
                 <path d='M18 3v4h-4M6 21v-4h4'/>"
            }
            Icon::Lock => {
                "<rect x='5' y='11' width='14' height='10' rx='2'/><path d='M8 11V7a4 4 0 0 1 8 0v4'/>"
            }
            Icon::All => {
                "<rect x='4' y='4' width='6.5' height='6.5' rx='1.5'/>\
                 <rect x='13.5' y='4' width='6.5' height='6.5' rx='1.5'/>\
                 <rect x='4' y='13.5' width='6.5' height='6.5' rx='1.5'/>\
                 <rect x='13.5' y='13.5' width='6.5' height='6.5' rx='1.5'/>"
            }
            Icon::Star => {
                "<path d='M12 3.5l2.6 5.3 5.9.9-4.3 4.1 1 5.8L12 16.9l-5.2 2.7 1-5.8-4.3-4.1 5.9-.9z'/>"
            }
            Icon::Login => {
                "<circle cx='8' cy='15' r='4'/><path d='M11 12l9-9M16.5 6.5l2.5 2.5M14 9l2 2'/>"
            }
            Icon::Note => {
                "<rect x='5' y='3' width='14' height='18' rx='2'/><path d='M9 8h6M9 12h6M9 16h3'/>"
            }
            Icon::Card => {
                "<rect x='2.5' y='5' width='19' height='14' rx='2'/><path d='M2.5 10h19M6 15h4'/>"
            }
            Icon::Identity => {
                "<circle cx='12' cy='8' r='4'/><path d='M4.5 20.5a7.5 7.5 0 0 1 15 0'/>"
            }
            Icon::SshKey => {
                "<rect x='3' y='4' width='18' height='16' rx='2'/><path d='M7 10l3 2.5L7 15M12 15h5'/>"
            }
            Icon::Other => {
                "<circle cx='12' cy='12' r='8.5'/><path d='M8 12h.01M12 12h.01M16 12h.01'/>"
            }
            Icon::Folder => {
                "<path d='M3 7.5A1.5 1.5 0 0 1 4.5 6H9l2 2h8.5A1.5 1.5 0 0 1 21 9.5v8a1.5 1.5 0 0 1-1.5 1.5h-15A1.5 1.5 0 0 1 3 17.5z'/>"
            }
            Icon::NoFolder => {
                "<path d='M3 13h5l1.5 3h5L16 13h5'/><path d='M5.5 5h13L21 13v5a1.5 1.5 0 0 1-1.5 1.5h-15A1.5 1.5 0 0 1 3 18v-5z'/>"
            }
            Icon::Collection => {
                "<circle cx='9' cy='8' r='3.5'/><path d='M2.5 20a6.5 6.5 0 0 1 13 0'/>\
                 <path d='M16 4.5a3.5 3.5 0 0 1 0 7M21.5 20a6.5 6.5 0 0 0-4-6'/>"
            }
            Icon::Copy => {
                "<rect x='8.5' y='8.5' width='12' height='12' rx='2'/>\
                 <path d='M15.5 5.5V5a1.5 1.5 0 0 0-1.5-1.5H5A1.5 1.5 0 0 0 3.5 5v9A1.5 1.5 0 0 0 5 15.5h.5'/>"
            }
            Icon::Eye => {
                "<path d='M2 12s3.6-7 10-7 10 7 10 7-3.6 7-10 7S2 12 2 12z'/><circle cx='12' cy='12' r='3'/>"
            }
            Icon::EyeOff => {
                "<path d='M2 12s3.6-7 10-7 10 7 10 7-3.6 7-10 7S2 12 2 12z'/><circle cx='12' cy='12' r='3'/>\
                 <path d='M4 4l16 16'/>"
            }
            Icon::Edit => "<path d='M16 4l4 4L9 19l-5 1 1-5z'/><path d='M13.5 6.5l4 4'/>",
            Icon::Open => {
                "<path d='M14 4h6v6M20 4l-9 9'/><path d='M18 14v4.5a1.5 1.5 0 0 1-1.5 1.5h-11A1.5 1.5 0 0 1 4 18.5v-11A1.5 1.5 0 0 1 5.5 6H10'/>"
            }
            Icon::Trash => {
                "<path d='M4 7h16M10 11v6M14 11v6'/><path d='M6 7l1 12a2 2 0 0 0 2 2h6a2 2 0 0 0 2-2l1-12'/><path d='M9 7V4.5A1.5 1.5 0 0 1 10.5 3h3A1.5 1.5 0 0 1 15 4.5V7'/>"
            }
            Icon::Clock => "<circle cx='12' cy='12' r='8.5'/><path d='M12 7.5V12l3 2'/>",
            Icon::Shield => {
                "<path d='M12 3l7.5 3v5.5c0 4.5-3.2 8-7.5 9.5-4.3-1.5-7.5-5-7.5-9.5V6z'/><path d='M9 12l2 2 4-4'/>"
            }
            Icon::Fingerprint => {
                "<path d='M6.5 18.5A9 9 0 0 1 5 13.5a7 7 0 0 1 14 0v1'/>\
                 <path d='M9 20a12 12 0 0 1-1-6.5 4 4 0 0 1 8 0c0 2.5-.3 4.5-1 6.5'/><path d='M12 13.5c0 2.5-.4 5-1.5 7'/>"
            }
        }
    }

    /// The icon as an image source (black: shown tinted).
    fn src(self) -> String {
        let svg = format!(
            "<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' width='24' height='24' \
             fill='none' stroke='black' stroke-width='1.8' stroke-linecap='round' \
             stroke-linejoin='round'>{}</svg>",
            self.body()
        );
        format!(
            "data:image/svg+xml;base64,{}",
            base64::engine::general_purpose::STANDARD.encode(svg)
        )
    }
}

/// `icon` at `size` points in `color`.
pub(crate) fn icon(
    icon: Icon,
    size: f32,
    color: impl Fn() -> AdaptiveColor + 'static,
) -> impl IntoElement {
    image(icon.src())
        .w(px(size))
        .h(px(size))
        .flex_none()
        .tint_color(color)
}

/// The accent-filled button of a page or a form.
pub(crate) fn primary(
    label: &'static str,
    on_press: impl Fn() + 'static,
) -> nsh_base::ButtonElement {
    button()
        .on_press(on_press)
        .flex_row()
        .items_center()
        .justify_center()
        .gap_2()
        .px_4()
        .py_2()
        .rounded(px(7.0))
        .bg(color::ACCENT)
        .active(|s| s.opacity(0.75))
        .child(
            text(label)
                .text_color(color::ON_ACCENT)
                .font_weight(FontWeight::MEDIUM),
        )
}

/// A quiet button: a border, no fill until hovered.
pub(crate) fn secondary(
    label: &'static str,
    on_press: impl Fn() + 'static,
) -> nsh_base::ButtonElement {
    button()
        .on_press(on_press)
        .flex_row()
        .items_center()
        .justify_center()
        .gap_2()
        .px_4()
        .py_2()
        .rounded(px(7.0))
        .border_1()
        .border_color(color::BORDER)
        .bg(color::CARD)
        .hover(|s| s.bg(color::HOVER))
        .active(|s| s.opacity(0.75))
        .child(text(label).text_color(color::TEXT))
}

/// [`secondary`] with an icon before its label.
pub(crate) fn secondary_icon(
    glyph: Icon,
    label: &'static str,
    on_press: impl Fn() + 'static,
) -> nsh_base::ButtonElement {
    button()
        .on_press(on_press)
        .flex_row()
        .items_center()
        .justify_center()
        .gap_2()
        .px_4()
        .py_2()
        .rounded(px(7.0))
        .border_1()
        .border_color(color::BORDER)
        .bg(color::CARD)
        .hover(|s| s.bg(color::HOVER))
        .active(|s| s.opacity(0.75))
        .child(icon(glyph, 16.0, || color::ACCENT))
        .child(text(label).text_color(color::TEXT))
}

/// A bordered button with an icon before its label.
pub(crate) fn with_icon(
    glyph: Icon,
    label: &'static str,
    on_press: impl Fn() + 'static,
) -> nsh_base::ButtonElement {
    button()
        .on_press(on_press)
        .flex_row()
        .items_center()
        .gap_1()
        .px_3()
        .py_1()
        .rounded(px(7.0))
        .border_1()
        .border_color(color::BORDER)
        .bg(color::CARD)
        .hover(|s| s.bg(color::HOVER))
        .active(|s| s.opacity(0.75))
        .child(icon(glyph, 14.0, || color::MUTED))
        .child(text(label).text_sm().text_color(color::TEXT))
}

/// A toolbar button: an icon and a label, no border.
pub(crate) fn tool(
    glyph: Icon,
    label: &'static str,
    test: &'static str,
    on_press: impl Fn() + 'static,
) -> impl IntoElement {
    button()
        .on_press(on_press)
        .test_id(test)
        .flex_row()
        .items_center()
        .gap_1()
        .px_2()
        .py_1()
        .rounded(px(6.0))
        .hover(|s| s.bg(color::HOVER))
        .active(|s| s.opacity(0.75))
        .child(icon(glyph, 16.0, || color::MUTED))
        .child(text(label).text_sm().text_color(color::TEXT))
}

/// A field's small action: an icon in a square, its name for tests.
pub(crate) fn action(
    glyph: Icon,
    test: &'static str,
    on_press: impl Fn() + 'static,
) -> nsh_base::ButtonElement {
    button()
        .on_press(on_press)
        .test_id(test)
        .items_center()
        .justify_center()
        .w(px(28.0))
        .h(px(28.0))
        .rounded(px(6.0))
        .hover(|s| s.bg(color::HOVER))
        .active(|s| s.opacity(0.6))
        .child(icon(glyph, 16.0, || color::MUTED))
}

/// A small text button inside a card ("Show", "Edit").
pub(crate) fn chip(
    label: impl Fn() -> String + 'static,
    test: &'static str,
    on_press: impl Fn() + 'static,
) -> nsh_base::ButtonElement {
    button()
        .on_press(on_press)
        .test_id(test)
        .flex_row()
        .items_center()
        .gap_1()
        .px_2()
        .py_1()
        .rounded(px(6.0))
        .border_1()
        .border_color(color::BORDER)
        .bg(color::CARD)
        .hover(|s| s.bg(color::HOVER))
        .active(|s| s.opacity(0.6))
        .child(text(label).text_sm().text_color(color::TEXT))
}

/// A card of fields: rounded, bordered, on the details pane's ground.
pub(crate) fn card() -> nsh_core::element::View {
    view()
        .rounded(px(10.0))
        .border_1()
        .border_color(color::BORDER)
        .bg(color::CARD)
        .px_4()
        .py_1()
}

/// A field of a card: its label above its value, actions to the right.
pub(crate) fn field_row(
    label: impl Into<String>,
    value: impl IntoElement,
    actions: impl IntoElement,
) -> impl IntoElement {
    view()
        .flex_row()
        .items_center()
        .gap_2()
        .py_2()
        .child(
            view()
                .flex_1()
                .min_w(px(0.0))
                .gap_1()
                .child(
                    text(label.into())
                        .text_xs()
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(color::ACCENT),
                )
                .child(value),
        )
        .child(view().flex_row().items_center().gap_1().child(actions))
}

/// The tile an item shows in the list, the details and quick access: its
/// website's icon when there is one, else a kind's icon, or for a login its
/// name's first letter, on a color its name picks. It follows icons
/// arriving.
pub(crate) fn tile(
    kind: lisette_client::items::Kind,
    name: &str,
    host: Option<&str>,
    size: f32,
) -> impl IntoElement {
    let name = name.to_owned();
    let host = host.map(str::to_owned);
    dynamic(move || {
        let icon_uri = host.as_deref().and_then(crate::icons::uri);
        match (icon_uri, host.as_deref()) {
            (Some(uri), Some(h)) => site_tile(uri, h, size).into_element(),
            _ => plain_tile(kind, &name, size).into_element(),
        }
    })
}

/// A website's icon on a white tile (in dark mode too, as icons expect).
fn site_tile(uri: String, host: &str, size: f32) -> impl IntoElement {
    view()
        .w(px(size))
        .h(px(size))
        .flex_none()
        .items_center()
        .justify_center()
        .rounded(px(size * 0.24))
        .bg(AdaptiveColor::rgb(0xFFFFFF, 0xFFFFFF))
        .border_1()
        .border_color(color::BORDER)
        .child(
            image(uri)
                .test_id(crate::static_id(format!("icon-{host}")))
                .w(px(size * 0.66))
                .h(px(size * 0.66)),
        )
}

fn plain_tile(kind: lisette_client::items::Kind, name: &str, size: f32) -> impl IntoElement {
    use lisette_client::items::Kind;
    const HUES: [u32; 8] = [
        0x5B6CCF, 0x2E8B6E, 0xC0603A, 0x8A55C2, 0x3B87B8, 0xB0446E, 0x6E7F2E, 0x9C6B2F,
    ];
    let hash = name.bytes().fold(0u32, |h, b| {
        h.wrapping_mul(31)
            .wrapping_add(b.to_ascii_lowercase() as u32)
    });
    let hue = HUES[hash as usize % HUES.len()];
    let glyph = match kind {
        Kind::Login => None,
        Kind::Note => Some(Icon::Note),
        Kind::Card => Some(Icon::Card),
        Kind::Identity => Some(Icon::Identity),
        Kind::SshKey => Some(Icon::SshKey),
        Kind::Other => Some(Icon::Other),
    };
    let letter = name
        .chars()
        .find(|c| c.is_alphanumeric())
        .map(|c| c.to_uppercase().to_string())
        .unwrap_or_else(|| "·".into());
    let base = view()
        .w(px(size))
        .h(px(size))
        .flex_none()
        .items_center()
        .justify_center()
        .rounded(px(size * 0.24))
        .bg(AdaptiveColor::rgb(hue, hue));
    match glyph {
        Some(g) => base
            .child(icon(g, size * 0.55, || {
                AdaptiveColor::rgb(0xFFFFFF, 0xFFFFFF)
            }))
            .into_element(),
        None => base
            .child(
                text(letter)
                    .text_color(AdaptiveColor::rgb(0xFFFFFF, 0xFFFFFF))
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_size(px(size * 0.46)),
            )
            .into_element(),
    }
}
