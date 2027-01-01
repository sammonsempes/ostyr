//! Usage: pack_parity <pack-dir> <out-dir>, writes the corpus as flat rows plus the SQL and in-memory matches of every base rule.

use serde_json::{Map, Value};
use sigma_sql::compile::{compile_rule, SqlOptions};
use sigma_sql::mapping::parse_mapping;
use std::collections::BTreeSet;
use std::error::Error;
use std::fs;
use std::path::Path;
use stream_correlation::base::base_matches;
use stream_correlation::pack_reload::{build_pack, parse_manifest};


const TENANT: &str = "parity";


const MAX_DEPTH: usize = 4;


fn flatten_once(map: Map<String, Value>) -> Map<String, Value> {
    map.into_iter()
        .flat_map(|(key, value)| match value {
            Value::Object(inner) => inner
                .into_iter()
                .map(|(inner_key, inner_value)| (format!("{key}.{inner_key}"), inner_value))
                .collect::<Vec<_>>(),
            other => vec![(key, other)],
        })
        .collect()
}


fn flatten(event: &Value) -> Map<String, Value> {
    let start = event.as_object().cloned().unwrap_or_else(Map::new);
    (0..MAX_DEPTH).fold(start, |map, _| flatten_once(map))
}


fn run(pack_dir: &str, out_dir: &str) -> Result<(), Box<dyn Error>> {
    let report = build_pack(Path::new(pack_dir))?;
    let manifest = parse_manifest(&fs::read(Path::new(pack_dir).join("pack.yaml"))?)?;
    let mapping = parse_mapping(&fs::read_to_string(Path::new(pack_dir).join(&manifest.mapping))?)?;
    fs::create_dir_all(out_dir)?;
    let mut rows = String::new();
    let mut matched: Vec<BTreeSet<String>> = report.rules.bases.iter().map(|_| BTreeSet::new()).collect();
    for case in &manifest.corpus {
        let text = fs::read_to_string(Path::new(pack_dir).join(&case.events))?;
        for (index, line) in text.lines().enumerate() {
            let event: Value = serde_json::from_str(line)?;
            let id = format!("{}-{}", case.name, index + 1);
            let mut flat = flatten(&event);
            flat.insert("event.id".to_string(), Value::String(id.clone()));
            flat.insert("tenant".to_string(), Value::String(TENANT.to_string()));
            rows.push_str(&format!("{}\n", Value::Object(flat)));
            for (position, base) in report.rules.bases.iter().enumerate() {
                if base_matches(base, &event) {
                    if let Some(set) = matched.get_mut(position) {
                        set.insert(id.clone());
                    }
                }
            }
        }
    }
    fs::write(Path::new(out_dir).join("events.jsonl"), rows)?;
    for (position, base) in report.rules.bases.iter().enumerate() {
        let sql = compile_rule(&base.source, &mapping, &SqlOptions::default())?;
        fs::write(Path::new(out_dir).join(format!("base-{position}.sql")), format!("{sql}\n"))?;
        let ids: String = matched
            .get(position)
            .map_or_else(String::new, |set| set.iter().map(|id| format!("{id}\n")).collect());
        fs::write(Path::new(out_dir).join(format!("base-{position}.ids")), ids)?;
    }
    Ok(())
}


fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.as_slice() {
        [pack_dir, out_dir] => run(pack_dir, out_dir),
        _ => Err("usage: pack_parity <pack-dir> <out-dir>".into()),
    }
}
