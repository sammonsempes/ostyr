use crate::common::types::TestResult;
use std::collections::BTreeSet;
use std::path::Path;
use syn::{Fields, File, Item, Visibility};


const FRAME_SOURCE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/src/shell_frame.rs");


const TYPES_SOURCE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/src/types.rs");


const SOURCE_DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/src");


const CRATES_DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/..");


const EXPECTED_PUBLIC: [&str; 31] = [
    "const FRAME_LABEL",
    "const MAX_SHELL_FRAME_BYTES",
    "const SEQUENCE_BYTES",
    "const KIND_BYTES",
    "const TAG_BYTES",
    "const MAX_SHELL_DATA_BYTES",
    "const MAX_FRAMES_PER_KEY",
    "const MAX_TERMINAL_DIMENSION",
    "const FRAME_KEY_BYTES",
    "const IDENTITY_COUNT",
    "enum Role",
    "enum Outgoing",
    "enum Message",
    "struct SendState",
    "struct ReceiveState",
    "struct Channel",
    "struct Faults",
    "field Channel.send",
    "field Channel.receive",
    "field Faults.derive",
    "field Faults.seal",
    "fn open_channel",
    "fn open_channel_limited",
    "fn open_channel_with",
    "fn seal",
    "fn open",
    "fn send_next",
    "fn receive_next",
    "fn send_ended",
    "fn receive_ended",
    "fn frame_limit",
];


fn parse(path: &str) -> Result<File, Box<dyn std::error::Error>> {
    Ok(syn::parse_file(&std::fs::read_to_string(path)?)?)
}


fn is_public(visibility: &Visibility) -> bool {
    !matches!(visibility, Visibility::Inherited)
}


fn public_fields(owner: &str, fields: &Fields) -> Vec<String> {
    fields
        .iter()
        .filter(|field| is_public(&field.vis))
        .filter_map(|field| field.ident.as_ref().map(|name| format!("field {owner}.{name}")))
        .collect()
}


fn public_items(file: &File) -> BTreeSet<String> {
    file.items
        .iter()
        .flat_map(|item| match item {
            Item::Const(found) if is_public(&found.vis) => vec![format!("const {}", found.ident)],
            Item::Enum(found) if is_public(&found.vis) => vec![format!("enum {}", found.ident)],
            Item::Fn(found) if is_public(&found.vis) => vec![format!("fn {}", found.sig.ident)],
            Item::Struct(found) => {
                let owner = found.ident.to_string();
                let mut names = public_fields(&owner, &found.fields);
                if is_public(&found.vis) {
                    names.push(format!("struct {owner}"));
                }
                names
            }
            Item::Type(found) if is_public(&found.vis) => vec![format!("type {}", found.ident)],
            Item::Static(found) if is_public(&found.vis) => vec![format!("static {}", found.ident)],
            Item::Mod(found) if is_public(&found.vis) => vec![format!("mod {}", found.ident)],
            Item::Use(found) if is_public(&found.vis) => vec!["use".to_owned()],
            Item::Trait(found) if is_public(&found.vis) => vec![format!("trait {}", found.ident)],
            Item::Union(found) if is_public(&found.vis) => vec![format!("union {}", found.ident)],
            _ => Vec::new(),
        })
        .collect()
}


fn derives_of(file: &File, name: &str) -> Vec<String> {
    file.items
        .iter()
        .filter_map(|item| match item {
            Item::Struct(found) if found.ident == name => Some(&found.attrs),
            _ => None,
        })
        .flatten()
        .filter(|attribute| attribute.path().is_ident("derive"))
        .filter_map(|attribute| attribute.meta.require_list().ok().map(|list| list.tokens.to_string()))
        .collect()
}


#[test]
fn the_public_surface_of_the_frame_codec_is_exactly_the_sealed_list() -> TestResult {
    let file = parse(FRAME_SOURCE)?;
    let expected = EXPECTED_PUBLIC.iter().map(|name| (*name).to_owned()).collect::<BTreeSet<String>>();
    assert_eq!(public_items(&file), expected);
    Ok(())
}


#[test]
fn the_frame_codec_has_no_impl_and_no_macro() -> TestResult {
    let file = parse(FRAME_SOURCE)?;
    let offenders = file.items.iter().filter(|item| matches!(item, Item::Impl(_) | Item::Macro(_))).count();
    assert_eq!(offenders, 0);
    Ok(())
}


#[test]
fn the_states_derive_nothing_and_the_faults_only_copy() -> TestResult {
    let file = parse(FRAME_SOURCE)?;
    ["SendState", "ReceiveState", "Channel", "Keys"].iter().try_for_each(|name| {
        if derives_of(&file, name).is_empty() {
            Ok(())
        } else {
            Err(format!("{name} derives"))
        }
    })?;
    assert_eq!(derives_of(&file, "Faults"), vec!["Clone , Copy".to_owned()]);
    Ok(())
}


#[test]
fn the_fault_aliases_are_public_and_the_old_injection_aliases_are_gone() -> TestResult {
    let names = public_items(&parse(TYPES_SOURCE)?);
    assert!(names.contains("type SealFault"));
    assert!(names.contains("type DeriveFault"));
    assert!(!names.contains("type ExpandFn"));
    assert!(!names.contains("type EncryptFn"));
    Ok(())
}


#[test]
fn no_module_re_exports_the_frame_codec() -> TestResult {
    let offenders = std::fs::read_dir(Path::new(SOURCE_DIR))?
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| path.extension().is_some_and(|extension| extension == "rs"))
        .filter(|path| {
            std::fs::read_to_string(path).is_ok_and(|text| {
                text.lines()
                    .any(|line| line.trim_start().starts_with("pub use") && line.contains("shell_frame"))
            })
        })
        .count();
    assert_eq!(offenders, 0);
    Ok(())
}


#[test]
fn production_secrets_come_only_from_the_os_fill_or_the_injected_responder_fill() -> TestResult {
    let output = std::process::Command::new("grep")
        .args(["-rn", "--include=*.rs", "new_shell_secret(", CRATES_DIR])
        .output()?;
    let listing = String::from_utf8(output.stdout)?;
    let sources = listing
        .lines()
        .filter(|line| line.contains("/src/") && !line.contains("/agent-command/src/shell_claim.rs"))
        .collect::<Vec<_>>();
    assert!(!sources.is_empty());
    let offenders = sources
        .iter()
        .filter(|line| !(line.contains("new_shell_secret(os_random)") || line.contains("new_shell_secret(ctx.fill)")))
        .count();
    assert_eq!(offenders, 0);
    Ok(())
}
