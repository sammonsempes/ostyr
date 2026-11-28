use crate::action::is_mark;
use unicode_normalization::UnicodeNormalization;


/// Non-ASCII scalars that can read as `.` or `/`: NFKC holds either, or UTS #39 confusables 18.0.0 maps them to either, minus the accepted list.
pub const SEPARATOR_LOOKALIKES: &[char] = &[
    '\u{0701}',
    '\u{0702}',
    '\u{1735}',
    '\u{2024}',
    '\u{2025}',
    '\u{2026}',
    '\u{2041}',
    '\u{2044}',
    '\u{2100}',
    '\u{2101}',
    '\u{2105}',
    '\u{2106}',
    '\u{215F}',
    '\u{2215}',
    '\u{2488}',
    '\u{2489}',
    '\u{248A}',
    '\u{248B}',
    '\u{248C}',
    '\u{248D}',
    '\u{248E}',
    '\u{248F}',
    '\u{2490}',
    '\u{2491}',
    '\u{2492}',
    '\u{2493}',
    '\u{2494}',
    '\u{2495}',
    '\u{2496}',
    '\u{2497}',
    '\u{2498}',
    '\u{2499}',
    '\u{249A}',
    '\u{249B}',
    '\u{2571}',
    '\u{27C9}',
    '\u{27CB}',
    '\u{29F6}',
    '\u{29F8}',
    '\u{2AFB}',
    '\u{2AFD}',
    '\u{2F03}',
    '\u{31D2}',
    '\u{31D3}',
    '\u{33A7}',
    '\u{33AE}',
    '\u{33C2}',
    '\u{33C6}',
    '\u{33C7}',
    '\u{33D8}',
    '\u{33DE}',
    '\u{33DF}',
    '\u{A4FE}',
    '\u{A60E}',
    '\u{FE19}',
    '\u{FE30}',
    '\u{FE52}',
    '\u{FF0E}',
    '\u{FF0F}',
    '\u{10A50}',
    '\u{1D23A}',
    '\u{1ECAE}',
    '\u{1F100}',
];


/// Dot-like scalars (UTS #39 confusables 18.0.0), refused only when a whole component is made of them.
pub const DOT_LIKES: &[char] = &[
    '\u{00B7}',
    '\u{02D1}',
    '\u{02F3}',
    '\u{0660}',
    '\u{06F0}',
    '\u{0830}',
    '\u{0A76}',
    '\u{1427}',
    '\u{16EB}',
    '\u{2022}',
    '\u{2027}',
    '\u{2219}',
    '\u{22C5}',
    '\u{2E31}',
    '\u{3002}',
    '\u{30FB}',
    '\u{A4F8}',
    '\u{A4FA}',
    '\u{A78F}',
    '\u{ABEC}',
    '\u{FF61}',
    '\u{FF65}',
    '\u{10101}',
    '\u{1091F}',
    '\u{11174}',
    '\u{111C7}',
    '\u{115C4}',
    '\u{116B9}',
    '\u{12562}',
    '\u{1D16D}',
];


/// Scalars that stay accepted by design: percent and per-mille signs, vulgar fractions (U+215F stays refused), slash-like letters.
pub const ACCEPTED_LOOKALIKES: &[char] = &[
    '\u{066A}', '\u{FF05}', '\u{FE6A}', '\u{2030}', '\u{0609}', '\u{2031}', '\u{060A}', '\u{2052}', '\u{00BC}', '\u{00BD}', '\u{00BE}', '\u{2150}',
    '\u{2151}', '\u{2152}', '\u{2153}', '\u{2154}', '\u{2155}', '\u{2156}', '\u{2157}', '\u{2158}', '\u{2159}', '\u{215A}', '\u{215B}', '\u{215C}',
    '\u{215D}', '\u{215E}', '\u{2189}', '\u{30CE}', '\u{FF89}', '\u{4E3F}', '\u{3033}', '\u{2CC6}', '\u{2CC7}',
];


/// Separators outside confusables and NFKC: U+1F67C VERY HEAVY SOLIDUS, U+2E4A DOTTED SOLIDUS (T946LS review).
pub const EXTRA_SEPARATORS: &[char] = &['\u{1F67C}', '\u{2E4A}'];


/// Dot-likes outside confusables and NFKC: U+2E33 RAISED DOT (T946LS review).
pub const EXTRA_DOT_LIKES: &[char] = &['\u{2E33}'];


fn folds_to_separator(character: char) -> bool {
    std::iter::once(character)
        .nfkc()
        .any(|folded| folded == '.' || folded == '/' || SEPARATOR_LOOKALIKES.contains(&folded))
}


/// A non-ASCII scalar outside `ACCEPTED_LOOKALIKES` that is listed, or whose NFKC holds `.`, `/` or a listed separator.
pub fn is_separator_lookalike(character: char) -> bool {
    !character.is_ascii()
        && !ACCEPTED_LOOKALIKES.contains(&character)
        && (folds_to_separator(character) || SEPARATOR_LOOKALIKES.contains(&character) || EXTRA_SEPARATORS.contains(&character))
}


/// A component with a non-ASCII scalar whose NFKC form, marks removed, is only `.`, space and dot-likes (empty included).
pub fn is_dot_like_component(component: &str) -> bool {
    !component.is_ascii()
        && component
            .nfkc()
            .filter(|character| !is_mark(*character))
            .all(|character| character == '.' || character == ' ' || DOT_LIKES.contains(&character) || EXTRA_DOT_LIKES.contains(&character))
}


/// A mark directly after a space, which would hide the space in a rendering.
pub fn has_mark_after_space(component: &str) -> bool {
    component
        .chars()
        .zip(component.chars().skip(1))
        .any(|(first, second)| first == ' ' && is_mark(second))
}
