use std::collections::BTreeMap;
use std::error::Error;
use std::io::{stdout, Write};
use std::path::Path;
use std::process::ExitCode;
use vuln_match::feed::{default_limits, load_feed};
use vuln_match::fleet::add_name;
use vuln_match::limits::MAX_FLEET_NAMES;
use vuln_match::model::{FeedSettings, FleetNames};


const USAGE: &str = "usage: feed_load <all.zip> <sha256> <names file: ecosystem TAB package per line> [<ecosystem>,...]";


const ARG_ARCHIVE: usize = 0;


const ARG_SHA256: usize = 1;


const ARG_NAMES: usize = 2;


const ARG_ECOSYSTEMS: usize = 3;


const LICENCE: &str = "CC-BY-4.0";


fn names_of(text: &str) -> Result<FleetNames, Box<dyn Error>> {
    let mut names = FleetNames::default();
    text.lines().filter(|line| !line.is_empty()).try_for_each(|line| {
        let (ecosystem, name) = line.split_once('\t').ok_or(USAGE)?;
        add_name(&mut names, ecosystem, name, MAX_FLEET_NAMES).then_some(()).ok_or(USAGE)
    })?;
    Ok(names)
}


fn run(args: &[String]) -> Result<(), Box<dyn Error>> {
    let archive = args.get(ARG_ARCHIVE).ok_or(USAGE)?;
    let sha256 = args.get(ARG_SHA256).ok_or(USAGE)?;
    let names_file = args.get(ARG_NAMES).ok_or(USAGE)?;
    let names = names_of(&std::fs::read_to_string(names_file)?)?;
    let ecosystems: Vec<String> = args.get(ARG_ECOSYSTEMS).map_or_else(Vec::new, |text| {
        text.split(',').filter(|name| !name.is_empty()).map(str::to_owned).collect()
    });
    let settings = FeedSettings {
        sha256: sha256.clone(),
        prefix_licences: BTreeMap::from([(String::new(), LICENCE.to_owned())]),
        allowed_licences: vec![LICENCE.to_owned()],
        ecosystems,
    };
    let report = load_feed(Path::new(archive), &settings, &default_limits(), &names)?;
    writeln!(
        stdout(),
        "kept={} bad_entries={} dropped_by_licence={} dropped_by_ecosystem={} dropped_by_fleet={} fleet_names={} retained_items={} unmatched_ecosystems={:?}",
        report.records.len(),
        report.bad_entries,
        report.dropped_by_licence,
        report.dropped_by_ecosystem,
        report.dropped_by_fleet,
        report.fleet_names,
        report.retained_items,
        report.unmatched_ecosystems
    )?;
    Ok(())
}


fn main() -> Result<ExitCode, Box<dyn Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    Ok(match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            writeln!(std::io::stderr(), "refused: {error}")?;
            ExitCode::FAILURE
        }
    })
}
