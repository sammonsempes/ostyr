#[path = "common/fixtures.rs"]
mod fixtures;
#[path = "common/types.rs"]
mod types;


use fixtures::{list, node, pod, set, uid};
use k8s_inventory::diff::diff;
use k8s_inventory::inventory::{build_inventory, Inventory};
use k8s_inventory::limits::Limits;
use k8s_inventory::model::{ItemKind, UnreadableRef};
use k8s_inventory::parse::{parse_nodes, parse_pods};
use serde_json::{json, Map, Value};
use types::TestResult;


const LABELS_OVER_CAP: usize = 1_100;


const OWNERS_OVER_CAP: usize = 65;


const CONTAINERS_OVER_CAP: usize = 513;


const ADDRESSES_OVER_CAP: usize = 129;


const NUMERIC_UID: u32 = 7;


const THREE: usize = 3;


const TWO: usize = 2;


const FOUR: usize = 4;


fn labelled(name: &str, uid: &str, count: usize) -> Result<Value, Box<dyn std::error::Error>> {
    let mut item = pod(name, uid);
    let labels = (0..count).map(|i| (format!("k{i}"), json!("v"))).collect::<Map<String, Value>>();
    set(&mut item, "/metadata/labels", Value::Object(labels))?;
    Ok(item)
}


fn inventory(pods: Vec<Value>, nodes: Vec<Value>) -> Result<Inventory, Box<dyn std::error::Error>> {
    let limits = Limits::default();
    Ok(build_inventory(
        "acme",
        "prod-1",
        parse_pods(list("PodList", pods).as_slice(), &limits)?,
        parse_nodes(list("NodeList", nodes).as_slice(), &limits)?,
    )?)
}


fn unreadable(kind: ItemKind, tag: &str) -> UnreadableRef {
    UnreadableRef { kind, uid: uid(tag) }
}


fn crowded_node(uid: &str) -> Result<Value, Box<dyn std::error::Error>> {
    let mut item = node("n", uid);
    set(
        &mut item,
        "/status/addresses",
        json!(vec![json!({"type": "Hostname", "address": "h"}); ADDRESSES_OVER_CAP]),
    )?;
    Ok(item)
}


#[test]
fn a_pod_readable_then_unreadable_then_deleted_is_retired_without_a_name() -> TestResult {
    let t0 = inventory(vec![pod("big", "u-big"), pod("keep", "u-keep")], vec![crowded_node("n-1")?])?;
    let t1 = inventory(
        vec![labelled("big", "u-big", LABELS_OVER_CAP)?, pod("keep", "u-keep")],
        vec![crowded_node("n-1")?],
    )?;
    let t2 = inventory(vec![pod("keep", "u-keep")], vec![])?;
    let first = diff(&t0, &t1)?;
    assert!(first.retired.is_empty() && first.retired_unreadable.is_empty());
    let second = diff(&t1, &t2)?;
    assert!(second.retired.is_empty() && second.unreadable.is_empty());
    assert_eq!(
        second.retired_unreadable,
        vec![unreadable(ItemKind::Pod, "u-big"), unreadable(ItemKind::Node, "n-1")]
    );
    Ok(())
}


#[test]
fn an_item_unreadable_twice_is_never_retired_and_listed_once() -> TestResult {
    let still = || {
        inventory(
            vec![labelled("big", "u-big", LABELS_OVER_CAP)?, labelled("big", "u-big", LABELS_OVER_CAP)?],
            vec![],
        )
    };
    let changes = diff(&still()?, &still()?)?;
    assert!(changes.retired.is_empty() && changes.retired_unreadable.is_empty());
    assert_eq!(changes.unreadable, vec![unreadable(ItemKind::Pod, "u-big")]);
    Ok(())
}


#[test]
fn an_item_readable_again_comes_out_created() -> TestResult {
    let before = inventory(vec![labelled("big", "u-big", LABELS_OVER_CAP)?], vec![])?;
    let after = inventory(vec![pod("big", "u-big")], vec![])?;
    let changes = diff(&before, &after)?;
    assert_eq!(changes.created.len(), 1);
    assert!(changes.retired.is_empty() && changes.retired_unreadable.is_empty() && changes.unreadable.is_empty());
    Ok(())
}


#[test]
fn a_node_over_the_address_cap_then_deleted_is_retired_as_a_node() -> TestResult {
    let before = inventory(vec![], vec![crowded_node("n-1")?])?;
    let after = inventory(vec![], vec![])?;
    let changes = diff(&before, &after)?;
    assert_eq!(changes.retired_unreadable, vec![unreadable(ItemKind::Node, "n-1")]);
    Ok(())
}


#[test]
fn a_refused_uid_also_kept_in_the_previous_list_is_retired_once() -> TestResult {
    let before = inventory(vec![pod("a", "u-1"), labelled("a", "u-1", LABELS_OVER_CAP)?], vec![])?;
    let after = inventory(vec![], vec![])?;
    let changes = diff(&before, &after)?;
    assert_eq!(changes.retired.len(), 1);
    assert!(changes.retired_unreadable.is_empty());
    Ok(())
}


#[test]
fn a_pod_over_every_collection_cap_is_unreadable_never_retired() -> TestResult {
    let previous = inventory(vec![pod("big", "u-big"), pod("gone", "u-gone")], vec![node("n", "n-1")])?;
    let mut crowded = pod("big", "u-big");
    set(
        &mut crowded,
        "/metadata/ownerReferences",
        json!(vec![json!({"kind": "A", "name": "b"}); OWNERS_OVER_CAP]),
    )?;
    let mut many_containers = pod("big2", "u-c");
    set(
        &mut many_containers,
        "/spec/containers",
        json!(vec![json!({"image": "a"}); CONTAINERS_OVER_CAP]),
    )?;
    let mut crowded_node = node("n", "n-1");
    set(
        &mut crowded_node,
        "/status/addresses",
        json!(vec![json!({"type": "Hostname", "address": "h"}); ADDRESSES_OVER_CAP]),
    )?;
    let current = inventory(
        vec![labelled("big", "u-big", LABELS_OVER_CAP)?, many_containers, crowded],
        vec![crowded_node],
    )?;
    let changes = diff(&previous, &current)?;
    let retired = changes.retired.iter().map(|item| item.uid.as_str()).collect::<Vec<_>>();
    assert_eq!(retired, vec![uid("u-gone")]);
    assert_eq!(
        changes.unreadable,
        vec![
            unreadable(ItemKind::Pod, "u-c"),
            unreadable(ItemKind::Pod, "u-big"),
            unreadable(ItemKind::Node, "n-1")
        ]
    );
    assert!(changes.retired_unreadable.is_empty());
    assert!(changes.created.is_empty());
    assert!(changes.changed.is_empty());
    Ok(())
}


#[test]
fn a_refused_element_without_a_usable_uid_is_counted_not_listed() -> TestResult {
    let mut no_uid = labelled("a", "x", LABELS_OVER_CAP)?;
    set(&mut no_uid, "/metadata/uid", Value::Null)?;
    let mut hostile = labelled("b", "-x", LABELS_OVER_CAP)?;
    set(&mut hostile, "/metadata/uid", json!("-x"))?;
    let mut hidden = labelled("c", "x", LABELS_OVER_CAP)?;
    set(&mut hidden, "/metadata/uid", json!("a\u{202e}b"))?;
    let mut numeric = labelled("d", "x", LABELS_OVER_CAP)?;
    set(&mut numeric, "/metadata/uid", json!(NUMERIC_UID))?;
    let parsed = parse_pods(
        list("PodList", vec![no_uid, hostile, hidden, numeric, json!(1)]).as_slice(),
        &Limits::default(),
    )?;
    assert_eq!((parsed.skipped.bad_field, parsed.skipped.unparsable), (THREE, TWO));
    assert!(parsed.skipped.refused_uids.is_empty());
    assert_eq!(parsed.skipped.uid_lost, FOUR + 1);
    Ok(())
}


#[test]
fn look_alike_uids_and_names_are_refused_and_lose_the_refusal() -> TestResult {
    let honest = uid("u-honest");
    let forged = format!("{honest}\u{3164}");
    let mut twin = pod("web", "x");
    set(&mut twin, "/metadata/uid", json!(forged))?;
    let mut crowded_twin = labelled("web", "x", LABELS_OVER_CAP)?;
    set(&mut crowded_twin, "/metadata/uid", json!(forged))?;
    let mut hidden_namespace = pod("web2", "u-ns");
    set(&mut hidden_namespace, "/metadata/namespace", json!("kube-system\u{200b}"))?;
    let parsed = parse_pods(
        list("PodList", vec![pod("web", "u-honest"), twin, crowded_twin, hidden_namespace]).as_slice(),
        &Limits::default(),
    )?;
    assert_eq!(parsed.items.len(), 1);
    assert_eq!(parsed.skipped.bad_field, THREE);
    assert_eq!(parsed.skipped.refused_uids, vec![uid("u-ns")]);
    assert_eq!(parsed.skipped.uid_lost, TWO);
    assert_eq!(parsed.items.first().map(|item| item.uid.clone()), Some(honest));
    Ok(())
}


#[test]
fn look_alike_nodes_are_refused_and_lose_the_refusal() -> TestResult {
    let forged_uid = format!("{}\u{3164}", uid("n-honest"));
    let mut twin = node("node-a", "x");
    set(&mut twin, "/metadata/uid", json!(forged_uid))?;
    let forged_name = node("Node\u{3164}", "n-other");
    let parsed = parse_nodes(
        list("NodeList", vec![node("node-a", "n-honest"), twin, forged_name]).as_slice(),
        &Limits::default(),
    )?;
    assert_eq!(parsed.items.len(), 1);
    assert_eq!(parsed.skipped.bad_field, TWO);
    assert_eq!(parsed.skipped.uid_lost, 1);
    assert_eq!(parsed.skipped.refused_uids, vec![uid("n-other")]);
    Ok(())
}


#[test]
fn newly_hidden_text_refuses_its_node_alone_through_the_list_path() -> TestResult {
    let hostile = ["\u{3164}", "\u{e000}", "\u{378}", "\u{fe0f}", "\u{16fe4}"];
    let mut items = vec![node("node-ok", "n-ok")];
    hostile.iter().enumerate().try_for_each(|(index, marker)| -> TestResult {
        let mut bad = node(&format!("node-{index}"), &format!("n-bad{index}"));
        set(&mut bad, "/status/nodeInfo/osImage", json!(format!("Ubuntu{marker}")))?;
        items.push(bad);
        Ok(())
    })?;
    let parsed = parse_nodes(list("NodeList", items).as_slice(), &Limits::default())?;
    assert_eq!(parsed.items.len(), 1);
    assert_eq!(parsed.skipped.bad_field, hostile.len());
    Ok(())
}


#[test]
fn the_refused_uids_stay_within_the_item_limit() -> TestResult {
    let limits = Limits {
        max_items: THREE,
        ..Limits::default()
    };
    let refused = (0..THREE)
        .map(|i| labelled("p", &format!("u{i}"), LABELS_OVER_CAP))
        .collect::<Result<Vec<_>, _>>()?;
    let parsed = parse_pods(list("PodList", refused).as_slice(), &limits)?;
    assert_eq!(parsed.skipped.refused_uids.len(), limits.max_items);
    let over = (0..FOUR)
        .map(|i| labelled("p", &format!("u{i}"), LABELS_OVER_CAP))
        .collect::<Result<Vec<_>, _>>()?;
    assert!(parse_pods(list("PodList", over).as_slice(), &limits).is_err());
    Ok(())
}


#[test]
fn the_controller_owner_is_kept_else_the_first() -> TestResult {
    let mut owned = pod("web", "u1");
    set(
        &mut owned,
        "/metadata/ownerReferences",
        json!([{"kind": "Helper", "name": "h"}, {"kind": "Deployment", "name": "d", "controller": true}, {"kind": "Forged", "name": "f", "controller": true}]),
    )?;
    let mut plain = pod("web2", "u2");
    set(
        &mut plain,
        "/metadata/ownerReferences",
        json!([{"kind": "A", "name": "a", "controller": false}, {"kind": "B", "name": "b"}]),
    )?;
    let mut none = pod("web3", "u3");
    set(&mut none, "/metadata/ownerReferences", json!([]))?;
    let parsed = parse_pods(list("PodList", vec![owned, plain, none]).as_slice(), &Limits::default())?;
    let owners = parsed.items.iter().map(|item| item.owner_kind.as_deref()).collect::<Vec<_>>();
    assert_eq!(owners, vec![Some("Deployment"), Some("A"), None]);
    Ok(())
}


#[test]
fn extra_labels_count_the_entries_before_merging_like_containers() -> TestResult {
    let limits = Limits {
        max_labels: 1,
        max_containers: 1,
        ..Limits::default()
    };
    let body = r#"{"kind":"PodList","items":[{"metadata":{"name":"w","namespace":"d","uid":"00000000-0000-4000-8000-000000000001","labels":{"a":"1","a":"2"}},"spec":{"containers":[{"image":"i"},{"image":"j"}]}}]}"#;
    let parsed = parse_pods(body.as_bytes(), &limits)?;
    let item = parsed.items.first().ok_or("no item")?;
    assert_eq!((item.labels.len(), item.extra_labels, item.extra_containers), (1, 1, 1));
    Ok(())
}


#[test]
fn a_refused_element_sharing_a_kept_uid_is_a_duplicate_in_either_order() -> TestResult {
    let refused_first = vec![labelled("big", "u1", LABELS_OVER_CAP)?, pod("keep", "u1")];
    let kept_first = vec![pod("keep", "u1"), labelled("big", "u1", LABELS_OVER_CAP)?];
    [refused_first, kept_first].into_iter().try_for_each(|items| -> TestResult {
        let parsed = parse_pods(list("PodList", items).as_slice(), &Limits::default())?;
        assert_eq!(parsed.items.len(), 1);
        assert!(parsed.skipped.refused_uids.is_empty());
        assert_eq!(parsed.skipped.duplicate, 1);
        Ok(())
    })
}


#[test]
fn a_built_by_hand_shared_uid_in_the_previous_list_is_retired_only() -> TestResult {
    let limits = Limits::default();
    let mut shared = parse_pods(list("PodList", vec![pod("keep", "u1")]).as_slice(), &limits)?;
    shared.skipped.refused_uids.push(uid("u1"));
    let nodes = parse_nodes(list("NodeList", vec![]).as_slice(), &limits)?;
    let previous = build_inventory("acme", "prod-1", shared, nodes)?;
    let current = inventory(vec![], vec![])?;
    let changes = diff(&previous, &current)?;
    assert_eq!(changes.retired.len(), 1);
    assert!(changes.retired_unreadable.is_empty());
    Ok(())
}
