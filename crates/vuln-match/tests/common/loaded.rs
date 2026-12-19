use std::error::Error;
use vuln_match::model::{FleetNames, OsvRecord};
use vuln_match::service::{FeedSource, Loaded, ServiceSettings};
use vuln_match::types::FeedKey;


pub fn first_feed(settings: &ServiceSettings) -> Result<&FeedSource, Box<dyn Error>> {
    settings.feeds.first().ok_or_else(|| "no feed entry".into())
}


pub fn names_of(loaded: &Loaded) -> FleetNames {
    loaded.sets.first().map_or_else(FleetNames::default, |set| set.names.clone())
}


pub fn built_from_of(loaded: &Loaded) -> Option<FeedKey> {
    loaded.sets.first().map(|set| set.built_from.clone())
}


pub fn records_of(loaded: &Loaded) -> Option<Vec<OsvRecord>> {
    loaded.sets.first().map(|set| set.records.clone())
}
