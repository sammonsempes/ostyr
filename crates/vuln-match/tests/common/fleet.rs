use vuln_match::fleet::add_name;
use vuln_match::limits::MAX_FLEET_NAMES;
use vuln_match::model::FleetNames;


/// The names of the given `(ecosystem, package)` pairs, as a fleet running exactly them.
pub fn fleet_of(pairs: &[(&str, &str)]) -> FleetNames {
    let mut names = FleetNames::default();
    pairs.iter().for_each(|(ecosystem, name)| {
        add_name(&mut names, ecosystem, name, MAX_FLEET_NAMES);
    });
    names
}
