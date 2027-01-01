use std::error::Error;


const SEPARATORS: [char; 3] = [',', ' ', '\n'];


pub fn chain_texts(error: &(dyn Error + 'static)) -> Vec<String> {
    let mut texts = vec![error.to_string(), format!("{error:?}"), format!("{error:#?}")];
    let mut source = error.source();
    texts.extend(std::iter::from_fn(|| {
        source.map(|cause| {
            source = cause.source();
            format!("{cause} {cause:?} {cause:#?}")
        })
    }));
    texts
}


pub fn marker_forms(marker: &str) -> Vec<String> {
    let decimal: String = marker.bytes().map(|byte| byte.to_string()).collect();
    let lower: String = marker.bytes().map(|byte| format!("{byte:02x}")).collect();
    let upper = lower.to_ascii_uppercase();
    vec![marker.to_string(), decimal, lower, upper]
}


pub fn leaks(texts: &[String], marker: &str) -> Vec<String> {
    let forms = marker_forms(marker);
    texts
        .iter()
        .filter(|text| {
            let squeezed: String = text.chars().filter(|character| !SEPARATORS.contains(character)).collect();
            forms.iter().any(|form| text.contains(form.as_str()) || squeezed.contains(form.as_str()))
        })
        .cloned()
        .collect()
}


pub fn leaks_in_chain(error: &(dyn Error + 'static), marker: &str) -> Vec<String> {
    leaks(&chain_texts(error), marker)
}


#[test]
fn every_form_a_debug_can_print_is_found() -> crate::types::TestResult {
    let marker = "SECRETMARK-9f3a";
    let bytes: Vec<u8> = marker.bytes().collect();
    let hex: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
    let samples = [
        format!("x {marker} y"),
        format!("MissingSectionEnd {{ end_marker: {bytes:?} }}"),
        format!("{bytes:#?}"),
        format!("h {hex}"),
        format!("h {}", hex.to_ascii_uppercase()),
    ];
    assert!(
        samples.iter().all(|sample| leaks(std::slice::from_ref(sample), marker).len() == 1),
        "{samples:?}"
    );
    assert!(leaks(&["fixed text 83 69".to_string()], marker).is_empty());
    Ok(())
}
