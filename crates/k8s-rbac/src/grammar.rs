pub const LABEL_NAME_MAX: usize = 63;


pub const LABEL_PREFIX_MAX: usize = 253;


/// Alphanumeric first and last character (false for an empty text).
pub fn alphanumeric_edges(text: &str) -> bool {
    text.chars()
        .next()
        .zip(text.chars().next_back())
        .is_some_and(|(first, last)| first.is_ascii_alphanumeric() && last.is_ascii_alphanumeric())
}


/// Kubernetes `IsDNS1123Subdomain`: at most 253 characters, dot-separated parts of lowercase ASCII alphanumerics and `-` starting and ending alphanumeric.
pub fn valid_subdomain(name: &str) -> bool {
    name.len() <= LABEL_PREFIX_MAX
        && name
            .split('.')
            .all(|part| alphanumeric_edges(part) && part.chars().all(|next| next.is_ascii_lowercase() || next.is_ascii_digit() || next == '-'))
}


/// Kubernetes `IsDNS1123Label` (namespaces): a subdomain without dots, at most 63 characters.
pub fn valid_dns_label(name: &str) -> bool {
    name.len() <= LABEL_NAME_MAX && valid_subdomain(name) && !name.contains('.')
}
