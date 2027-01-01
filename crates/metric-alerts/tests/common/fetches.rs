use metric_alerts::query::SetQuery;
use metric_alerts::round::Fetches;
use metric_alerts::types::{FetchFn, SetResult, SetSeries};


fn no_set(_query: &SetQuery) -> SetResult {
    Ok(SetSeries::new())
}


/// The fetches of a round whose rules have no `for_each`.
pub fn only(series: FetchFn<'_>) -> Fetches<'_> {
    Fetches { series, sets: &no_set }
}
