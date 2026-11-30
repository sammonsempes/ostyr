#[path = "common/types.rs"]
mod types;


use core_config::strict::{
    feature_reason_with, refuse_features, refuse_features_sops, refuse_features_with, Rules, ANCHORS_REFUSED, BLOCKS_REFUSED, FLOW_REFUSED,
};
use serde_saphyr::granit_parser::{Event, Parser};
use types::TestResult;


const FILE: &str = "sops.yaml";


const RULES: Rules<'static> = Rules {
    list_key: "sops",
    invalid_text: "invalid",
    allow_flow: false,
    show_line: false,
};


const FLOW_RULES: Rules<'static> = Rules { allow_flow: true, ..RULES };


const BLOCK_DOCUMENT: &str = "enc: |\n    abc\n";


const FOLDED_DOCUMENT: &str = "enc: >\n    abc\n";


const EMPTY_LIST: &str = "kms: []\n";


fn refused(text: &str, sops: bool, rules: Rules<'_>) -> bool {
    refuse_features_with(text, FILE, rules, sops).is_err()
}


#[test]
fn block_scalars_are_data_only_in_sops_mode() -> TestResult {
    assert!(refuse_features(BLOCK_DOCUMENT, FILE, RULES).is_err());
    assert!(refuse_features_sops(BLOCK_DOCUMENT, FILE, RULES).is_ok());
    assert!(refused(BLOCK_DOCUMENT, false, RULES));
    assert!(!refused(BLOCK_DOCUMENT, true, RULES));
    assert!(refused(FOLDED_DOCUMENT, false, RULES));
    assert!(!refused(FOLDED_DOCUMENT, true, RULES));
    Ok(())
}


#[test]
fn an_empty_flow_list_is_admitted_only_in_sops_mode_and_only_as_written_by_sops() -> TestResult {
    assert!(refused(EMPTY_LIST, false, RULES));
    assert!(!refused(EMPTY_LIST, true, RULES));
    assert!(!refused(EMPTY_LIST, false, FLOW_RULES));
    let refused_in_sops = [
        "kms: [ ]\n",
        "kms: {}\n",
        "kms: [a]\n",
        "kms: [\n]\n",
        "kms: [[]]\n",
        "kms: [], x: [a]\n",
        "a: {b: []}\n",
    ];
    refused_in_sops.iter().try_for_each(|text| {
        assert!(refused(text, true, RULES), "{text}");
        Ok::<(), Box<dyn std::error::Error>>(())
    })?;
    assert!(!refused("kms: []\npgp: []\n", true, RULES));
    Ok(())
}


#[test]
fn tags_anchors_and_aliases_stay_refused_in_sops_mode() -> TestResult {
    let samples = [
        "a: !!str x\n",
        "a: &x y\n",
        "a: &x y\nb: *x\n",
        "a: &l []\n",
        "<<: x\n",
        "a: !t []\n",
        "a: &m {}\n",
    ];
    samples.iter().try_for_each(|text| {
        assert!(refused(text, true, RULES), "{text}");
        assert!(refused(text, false, RULES), "{text}");
        Ok::<(), Box<dyn std::error::Error>>(())
    })
}


#[test]
fn the_reason_of_one_event_depends_on_the_mode() -> TestResult {
    let text = "a: |\n    x\nb: []\nc: {}\n";
    let events: Vec<(Event<'_>, _)> = Parser::new_from_str(text).collect::<Result<_, _>>()?;
    let reasons = |allow_flow: bool, sops: bool| -> Vec<Option<&'static str>> {
        events
            .iter()
            .map(|(event, span)| feature_reason_with(event, span, text, allow_flow, sops))
            .filter(Option::is_some)
            .collect()
    };
    assert_eq!(reasons(false, false), [Some(BLOCKS_REFUSED), Some(FLOW_REFUSED), Some(FLOW_REFUSED)]);
    assert_eq!(reasons(false, true), [Some(FLOW_REFUSED)]);
    assert_eq!(reasons(true, false), [Some(BLOCKS_REFUSED)]);
    assert!(reasons(true, true).is_empty());
    assert_eq!(ANCHORS_REFUSED, "anchors, aliases and merge keys are not allowed");
    Ok(())
}
