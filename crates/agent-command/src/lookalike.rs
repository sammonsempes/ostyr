use crate::action::is_mark;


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


/// A scalar of `SEPARATOR_LOOKALIKES`.
pub fn is_separator_lookalike(character: char) -> bool {
    SEPARATOR_LOOKALIKES.contains(&character)
}


/// A component whose scalars, marks removed, are all `.`, space or `DOT_LIKES`, with at least one non-ASCII scalar.
pub fn is_dot_like_component(unmarked: &str) -> bool {
    !unmarked.is_ascii()
        && unmarked
            .chars()
            .all(|character| character == '.' || character == ' ' || DOT_LIKES.contains(&character))
}


/// A mark directly after a space, which would hide the space in a rendering.
pub fn has_mark_after_space(component: &str) -> bool {
    component
        .chars()
        .zip(component.chars().skip(1))
        .any(|(first, second)| first == ' ' && is_mark(second))
}
