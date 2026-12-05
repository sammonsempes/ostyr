use crate::isolation_plan::{
    normalise, render_plan, FILTER_FLAG_CLEAR_ACTION_RIGHT, MAX_LISTED_FILTERS, PROVIDER_FLAG_DISABLED, PROVIDER_KEY, SUBLAYER_KEY, SUBLAYER_WEIGHT,
};
use crate::isolation_types::{
    Action, ConditionValue, Field, FilterSpec, Finding, IsolationError, IsolationPlan, IsolationStatus, Layer, ListedStatus, MismatchReason,
    ObjectFault, PortRange, PortRanges, ProviderInfo, RangeCheck, SubLayerInfo, Verdict,
};
use crate::port_range::{validate_range, PLACEHOLDER_RANGE};


/// True for a filter in Ostyr's sublayer or owned by Ostyr's provider.
pub fn is_ours(spec: &FilterSpec) -> bool {
    spec.sublayer == SUBLAYER_KEY || spec.provider == Some(PROVIDER_KEY)
}


fn listing_fault(expected: &[FilterSpec], listing: &[FilterSpec]) -> Option<MismatchReason> {
    if listing.len() > MAX_LISTED_FILTERS {
        Some(MismatchReason::ListingTooLarge {
            count: listing.len(),
            max: MAX_LISTED_FILTERS,
        })
    } else {
        let ours = normalise(listing.iter().filter(|spec| is_ours(spec)).cloned().collect());
        let (missing, leftover) = normalise(expected.to_vec()).iter().fold((0, ours), |(missing, mut pool), spec| {
            match pool.iter().position(|candidate| candidate == spec) {
                Some(index) => {
                    pool.swap_remove(index);
                    (missing, pool)
                }
                None => (missing + 1, pool),
            }
        });
        (missing != 0 || !leftover.is_empty()).then_some(MismatchReason::Differs {
            missing,
            extra: leftover.len(),
        })
    }
}


/// Compares the Ostyr filters of a full listing, as a multiset, with the rendered plan; the listing is bounded first and only counts are reported.
pub fn compare_listing(expected: &[FilterSpec], listing: &[FilterSpec]) -> Result<(), IsolationError> {
    listing_fault(expected, listing).map_or(Ok(()), |reason| Err(IsolationError::Mismatch(reason)))
}


fn existing_fault(provider: Option<&ProviderInfo>, sublayer: Option<&SubLayerInfo>) -> Option<ObjectFault> {
    let provider_fault = provider.and_then(|found| {
        if !found.persistent {
            Some(ObjectFault::ProviderNotPersistent)
        } else if found.flags & PROVIDER_FLAG_DISABLED != 0 {
            Some(ObjectFault::ProviderDisabled)
        } else if found.has_service_name {
            Some(ObjectFault::ProviderService)
        } else {
            None
        }
    });
    let sublayer_fault = sublayer.and_then(|found| {
        if found.weight != SUBLAYER_WEIGHT {
            Some(ObjectFault::SublayerWeight(found.weight))
        } else if !found.persistent {
            Some(ObjectFault::SublayerNotPersistent)
        } else if found.provider != Some(PROVIDER_KEY) {
            Some(ObjectFault::SublayerProvider)
        } else {
            None
        }
    });
    provider_fault.or(sublayer_fault)
}


/// Refuses an existing provider or sublayer whose fields differ from what isolation creates; an absent one is fine (it will be created).
pub fn check_existing(provider: Option<&ProviderInfo>, sublayer: Option<&SubLayerInfo>) -> Result<(), IsolationError> {
    existing_fault(provider, sublayer).map_or(Ok(()), |fault| Err(IsolationError::Object(fault)))
}


fn objects_fault(provider: Option<&ProviderInfo>, sublayer: Option<&SubLayerInfo>) -> Option<ObjectFault> {
    if provider.is_none() {
        Some(ObjectFault::ProviderMissing)
    } else if sublayer.is_none() {
        Some(ObjectFault::SublayerMissing)
    } else {
        existing_fault(provider, sublayer)
    }
}


fn judge(expected: &[FilterSpec], provider: Option<&ProviderInfo>, sublayers: &[SubLayerInfo], listing: &[FilterSpec]) -> Verdict {
    let sublayer = sublayers.iter().find(|found| found.key == SUBLAYER_KEY);
    let nothing_installed = provider.is_none() && sublayer.is_none() && !listing.iter().any(is_ours);
    if listing.len() > MAX_LISTED_FILTERS {
        Verdict::Mismatch(MismatchReason::ListingTooLarge {
            count: listing.len(),
            max: MAX_LISTED_FILTERS,
        })
    } else if nothing_installed {
        Verdict::Absent
    } else if let Some(fault) = objects_fault(provider, sublayer) {
        Verdict::Object(fault)
    } else {
        listing_fault(expected, listing).map_or(Verdict::Isolated, Verdict::Mismatch)
    }
}


fn is_isolation_layer(layer: Layer) -> bool {
    !matches!(layer, Layer::Other(_))
}


fn finding_of(spec: &FilterSpec) -> Option<Finding> {
    let hard_permit = spec.action == Action::Permit && spec.flags & FILTER_FLAG_CLEAR_ACTION_RIGHT != 0;
    if is_ours(spec) || !is_isolation_layer(spec.layer) {
        None
    } else if hard_permit {
        Some(Finding::HardPermit {
            layer: spec.layer,
            sublayer: spec.sublayer,
        })
    } else if spec.action == Action::Callout {
        Some(Finding::CalloutFilter {
            layer: spec.layer,
            sublayer: spec.sublayer,
        })
    } else {
        None
    }
}


/// Every other top-weight sublayer, every foreign hard permit and every foreign callout filter at the six layers.
pub fn findings(sublayers: &[SubLayerInfo], listing: &[FilterSpec]) -> Vec<Finding> {
    sublayers
        .iter()
        .filter(|found| found.key != SUBLAYER_KEY && found.weight == SUBLAYER_WEIGHT)
        .map(|found| Finding::ForeignTopSublayer { key: found.key })
        .chain(listing.iter().filter_map(finding_of))
        .collect()
}


/// The status of the isolation from one read of the provider, every sublayer and every filter; findings are skipped when the listing is over the bound.
pub fn isolation_status(
    expected: &[FilterSpec],
    provider: Option<&ProviderInfo>,
    sublayers: &[SubLayerInfo],
    listing: &[FilterSpec],
) -> IsolationStatus {
    let verdict = judge(expected, provider, sublayers, listing);
    let bounded = listing.len() <= MAX_LISTED_FILTERS;
    IsolationStatus {
        verdict,
        findings: if bounded { findings(sublayers, listing) } else { Vec::new() },
    }
}


fn installed_range(listing: &[FilterSpec], layer: Layer) -> Option<PortRange> {
    listing
        .iter()
        .filter(|spec| is_ours(spec) && spec.layer == layer)
        .flat_map(|spec| spec.conditions.iter())
        .find_map(|condition| match (condition.field, &condition.value) {
            (Field::LocalPort, ConditionValue::Range(low, high)) => Some(PortRange { low: *low, high: *high }),
            _other => None,
        })
}


/// The ranges the installed transport endpoint permits name; a family with no such permit (a plan without an endpoint of that family) keeps `current`.
pub fn installed_ranges(listing: &[FilterSpec], current: &PortRanges) -> PortRanges {
    PortRanges {
        v4: installed_range(listing, Layer::InboundTransportV4).unwrap_or(current.v4),
        v6: installed_range(listing, Layer::InboundTransportV6).unwrap_or(current.v6),
    }
}


/// A `Differs` verdict that disappears when the plan is rendered with the installed ranges is `PortRangeChanged`: the machine's dynamic range moved after `isolate`.
pub fn name_range_change(
    status: IsolationStatus,
    plan: &IsolationPlan,
    current: &PortRanges,
    listing: &[FilterSpec],
) -> Result<IsolationStatus, IsolationError> {
    let installed = installed_ranges(listing, current);
    let differs = matches!(status.verdict, Verdict::Mismatch(MismatchReason::Differs { .. }));
    if differs && installed != *current && compare_listing(&render_plan(plan, &installed)?, listing).is_ok() {
        Ok(IsolationStatus {
            verdict: Verdict::Mismatch(MismatchReason::PortRangeChanged),
            findings: status.findings,
        })
    } else {
        Ok(status)
    }
}


fn plausible(range: Option<PortRange>) -> Option<PortRange> {
    range.filter(|found| {
        let count = (u32::from(found.high) + 1).saturating_sub(u32::from(found.low));
        validate_range(u32::from(found.low), count).is_ok()
    })
}


fn unverified_ranges(listing: &[FilterSpec]) -> PortRanges {
    let v4 = plausible(installed_range(listing, Layer::InboundTransportV4));
    let v6 = plausible(installed_range(listing, Layer::InboundTransportV6));
    PortRanges {
        v4: v4.unwrap_or(PLACEHOLDER_RANGE),
        v6: match (v4, v6) {
            (Some(first), Some(second)) if first != second => first,
            (_family, other) => other.unwrap_or(PLACEHOLDER_RANGE),
        },
    }
}


/// The status without the machine's range: an installed range counts only if `netsh` admits it, so a widened permit is a `Mismatch`, never `Isolated`.
pub fn unverified_status(
    plan: &IsolationPlan,
    provider: Option<&ProviderInfo>,
    sublayers: &[SubLayerInfo],
    listing: &[FilterSpec],
) -> Result<IsolationStatus, IsolationError> {
    let expected = render_plan(plan, &unverified_ranges(listing))?;
    Ok(isolation_status(&expected, provider, sublayers, listing))
}


/// Judges one read of the provider, sublayers and filters: with the machine's ranges (`Checked`, a moved range is named) or without (`Unverified`).
pub fn judge_listing(
    plan: &IsolationPlan,
    ranges: Option<&PortRanges>,
    provider: Option<&ProviderInfo>,
    sublayers: &[SubLayerInfo],
    listing: &[FilterSpec],
) -> Result<ListedStatus, IsolationError> {
    match ranges {
        Some(current) => {
            let expected = render_plan(plan, current)?;
            let status = name_range_change(isolation_status(&expected, provider, sublayers, listing), plan, current, listing)?;
            Ok(ListedStatus {
                status,
                range: RangeCheck::Checked,
            })
        }
        None => Ok(ListedStatus {
            status: unverified_status(plan, provider, sublayers, listing)?,
            range: RangeCheck::Unverified,
        }),
    }
}
