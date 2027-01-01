use crate::ranges::{DOCUMENTATION_SECOND_SEGMENT, DOCUMENTATION_SEGMENT, RANGES, TINY_HIGH, TINY_LOW, V4_RANGE, V6_RANGE};
use crate::types::TestResult;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use sys_windows::isolation_plan::*;
use sys_windows::isolation_status::*;
use sys_windows::isolation_types::{
    Action, Condition, ConditionValue, Field, FilterSpec, Finding, IsolationError, IsolationPlan, IsolationStatus, Layer, MatchType, MismatchReason,
    ObjectFault, PortRange, PortRanges, ProviderInfo, RangeCheck, SubLayerInfo, Verdict,
};


const DOCUMENTATION_V4: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);


const PER_ENDPOINT: usize = 2;


const PORT: u16 = 8443;


const OTHER_PORT: u16 = 9443;


const FOREIGN_SUBLAYER: u128 = 0x1234;


const FOREIGN_PROVIDER: u128 = 0x5678;


const LOW_WEIGHT: u16 = 100;


const PERSISTENT_FLAG: u32 = 1;


const DISABLED_FLAG: u32 = 0x10;


fn expected() -> Result<Vec<FilterSpec>, IsolationError> {
    render_plan(
        &IsolationPlan {
            endpoints: vec![SocketAddr::new(IpAddr::V4(DOCUMENTATION_V4), PORT)],
        },
        &RANGES,
    )
}


fn foreign(layer: Layer, action: Action, flags: u32) -> FilterSpec {
    FilterSpec {
        layer,
        sublayer: FOREIGN_SUBLAYER,
        provider: Some(FOREIGN_PROVIDER),
        action,
        weight: PERMIT_WEIGHT,
        flags,
        conditions: Vec::new(),
    }
}


fn provider() -> ProviderInfo {
    ProviderInfo {
        key: PROVIDER_KEY,
        persistent: true,
        flags: PERSISTENT_FLAG,
        has_service_name: false,
    }
}


fn sublayer() -> SubLayerInfo {
    SubLayerInfo {
        key: SUBLAYER_KEY,
        provider: Some(PROVIDER_KEY),
        weight: SUBLAYER_WEIGHT,
        persistent: true,
    }
}


fn mismatch(result: Result<(), IsolationError>) -> Option<MismatchReason> {
    match result {
        Err(IsolationError::Mismatch(reason)) => Some(reason),
        _other => None,
    }
}


#[test]
fn an_identical_listing_matches_whatever_the_foreign_filters_around_it() -> TestResult {
    let mut listing = expected()?;
    listing.reverse();
    listing.push(foreign(Layer::ConnectV4, Action::Permit, 0));
    compare_listing(&expected()?, &listing)?;
    Ok(())
}


#[test]
fn a_missing_filter_is_a_mismatch_with_counts() -> TestResult {
    let mut listing = expected()?;
    listing.pop();
    assert_eq!(
        mismatch(compare_listing(&expected()?, &listing)),
        Some(MismatchReason::Differs { missing: 1, extra: 0 })
    );
    Ok(())
}


#[test]
fn a_filter_added_by_hand_in_the_sublayer_is_a_mismatch() -> TestResult {
    let mut listing = expected()?;
    let mut added = foreign(Layer::ConnectV4, Action::Permit, 0);
    added.sublayer = SUBLAYER_KEY;
    listing.push(added);
    assert_eq!(
        mismatch(compare_listing(&expected()?, &listing)),
        Some(MismatchReason::Differs { missing: 0, extra: 1 })
    );
    Ok(())
}


#[test]
fn a_filter_of_the_provider_in_another_sublayer_is_a_mismatch() -> TestResult {
    let mut listing = expected()?;
    let mut added = foreign(Layer::ConnectV4, Action::Permit, 0);
    added.provider = Some(PROVIDER_KEY);
    listing.push(added);
    assert_eq!(
        mismatch(compare_listing(&expected()?, &listing)),
        Some(MismatchReason::Differs { missing: 0, extra: 1 })
    );
    Ok(())
}


#[test]
fn a_replaced_filter_of_the_same_count_is_a_mismatch() -> TestResult {
    let mut listing = expected()?;
    let target = listing.iter_mut().find(|spec| spec.action == Action::Permit).ok_or("none")?;
    target.weight += 1;
    assert_eq!(
        mismatch(compare_listing(&expected()?, &listing)),
        Some(MismatchReason::Differs { missing: 1, extra: 1 })
    );
    Ok(())
}


#[test]
fn a_changed_condition_value_is_a_mismatch() -> TestResult {
    let other = render_plan(
        &IsolationPlan {
            endpoints: vec![SocketAddr::new(IpAddr::V4(DOCUMENTATION_V4), OTHER_PORT)],
        },
        &RANGES,
    )?;
    assert_eq!(
        mismatch(compare_listing(&expected()?, &other)),
        Some(MismatchReason::Differs {
            missing: PER_ENDPOINT,
            extra: PER_ENDPOINT
        })
    );
    Ok(())
}


#[test]
fn a_filter_without_the_persistent_flag_is_a_mismatch() -> TestResult {
    let mut listing = expected()?;
    listing.iter_mut().for_each(|spec| spec.flags = 0);
    assert!(mismatch(compare_listing(&expected()?, &listing)).is_some());
    Ok(())
}


#[test]
fn a_duplicated_filter_is_an_extra() -> TestResult {
    let mut listing = expected()?;
    listing.push(listing.first().ok_or("none")?.clone());
    assert_eq!(
        mismatch(compare_listing(&expected()?, &listing)),
        Some(MismatchReason::Differs { missing: 0, extra: 1 })
    );
    Ok(())
}


#[test]
fn a_listing_over_the_bound_is_a_named_mismatch() -> TestResult {
    let listing = vec![foreign(Layer::ConnectV4, Action::Permit, 0); MAX_LISTED_FILTERS + 1];
    assert_eq!(
        mismatch(compare_listing(&expected()?, &listing)),
        Some(MismatchReason::ListingTooLarge {
            count: MAX_LISTED_FILTERS + 1,
            max: MAX_LISTED_FILTERS
        })
    );
    Ok(())
}


#[test]
fn a_listing_at_the_bound_is_compared() -> TestResult {
    let mut listing = vec![foreign(Layer::ConnectV4, Action::Permit, 0); MAX_LISTED_FILTERS - expected()?.len()];
    listing.extend(expected()?);
    compare_listing(&expected()?, &listing)?;
    Ok(())
}


fn fault_of(result: Result<(), IsolationError>) -> Option<ObjectFault> {
    match result {
        Err(IsolationError::Object(fault)) => Some(fault),
        _other => None,
    }
}


#[test]
fn existing_objects_must_match_what_isolation_creates() -> TestResult {
    assert!(check_existing(None, None).is_ok());
    assert!(check_existing(Some(&provider()), Some(&sublayer())).is_ok());
    let loose = ProviderInfo {
        persistent: false,
        ..provider()
    };
    assert_eq!(fault_of(check_existing(Some(&loose), None)), Some(ObjectFault::ProviderNotPersistent));
    let disabled = ProviderInfo {
        flags: PERSISTENT_FLAG | DISABLED_FLAG,
        ..provider()
    };
    assert_eq!(fault_of(check_existing(Some(&disabled), None)), Some(ObjectFault::ProviderDisabled));
    let serviced = ProviderInfo {
        has_service_name: true,
        ..provider()
    };
    assert_eq!(fault_of(check_existing(Some(&serviced), None)), Some(ObjectFault::ProviderService));
    let light = SubLayerInfo {
        weight: LOW_WEIGHT,
        ..sublayer()
    };
    assert_eq!(
        fault_of(check_existing(None, Some(&light))),
        Some(ObjectFault::SublayerWeight(LOW_WEIGHT))
    );
    let volatile = SubLayerInfo {
        persistent: false,
        ..sublayer()
    };
    assert_eq!(fault_of(check_existing(None, Some(&volatile))), Some(ObjectFault::SublayerNotPersistent));
    let foreign_owner = SubLayerInfo {
        provider: Some(FOREIGN_PROVIDER),
        ..sublayer()
    };
    assert_eq!(fault_of(check_existing(None, Some(&foreign_owner))), Some(ObjectFault::SublayerProvider));
    let ownerless = SubLayerInfo {
        provider: None,
        ..sublayer()
    };
    assert_eq!(fault_of(check_existing(None, Some(&ownerless))), Some(ObjectFault::SublayerProvider));
    Ok(())
}


#[test]
fn nothing_installed_is_absent() -> TestResult {
    let status = isolation_status(&expected()?, None, &[], &[foreign(Layer::ConnectV4, Action::Permit, 0)]);
    assert_eq!(status.verdict, Verdict::Absent);
    assert!(status.findings.is_empty());
    Ok(())
}


#[test]
fn a_full_install_is_isolated() -> TestResult {
    let status = isolation_status(&expected()?, Some(&provider()), &[sublayer()], &expected()?);
    assert_eq!(status.verdict, Verdict::Isolated);
    Ok(())
}


#[test]
fn a_deleted_object_or_filter_is_named() -> TestResult {
    let all = expected()?;
    assert_eq!(
        isolation_status(&all, None, &[sublayer()], &all).verdict,
        Verdict::Object(ObjectFault::ProviderMissing)
    );
    assert_eq!(
        isolation_status(&all, Some(&provider()), &[], &all).verdict,
        Verdict::Object(ObjectFault::SublayerMissing)
    );
    assert_eq!(
        isolation_status(&all, Some(&provider()), &[sublayer()], &[]).verdict,
        Verdict::Mismatch(MismatchReason::Differs {
            missing: all.len(),
            extra: 0
        })
    );
    let light = SubLayerInfo {
        weight: LOW_WEIGHT,
        ..sublayer()
    };
    assert_eq!(
        isolation_status(&all, Some(&provider()), &[light], &all).verdict,
        Verdict::Object(ObjectFault::SublayerWeight(LOW_WEIGHT))
    );
    Ok(())
}


#[test]
fn leftover_filters_without_objects_are_not_absent() -> TestResult {
    let status = isolation_status(&expected()?, None, &[], &expected()?);
    assert_eq!(status.verdict, Verdict::Object(ObjectFault::ProviderMissing));
    Ok(())
}


#[test]
fn a_listing_over_the_bound_gives_no_findings() -> TestResult {
    let listing = vec![foreign(Layer::ConnectV4, Action::Callout, 0); MAX_LISTED_FILTERS + 1];
    let status = isolation_status(&expected()?, Some(&provider()), &[sublayer()], &listing);
    assert!(matches!(status.verdict, Verdict::Mismatch(MismatchReason::ListingTooLarge { .. })));
    assert!(status.findings.is_empty());
    Ok(())
}


#[test]
fn a_hard_permit_a_callout_and_a_second_top_sublayer_are_named() -> TestResult {
    let top = SubLayerInfo {
        key: FOREIGN_SUBLAYER,
        provider: None,
        weight: SUBLAYER_WEIGHT,
        persistent: false,
    };
    let lower = SubLayerInfo {
        key: FOREIGN_PROVIDER,
        weight: LOW_WEIGHT,
        ..top
    };
    let mut listing = expected()?;
    listing.extend([
        foreign(Layer::ConnectV4, Action::Permit, FILTER_FLAG_CLEAR_ACTION_RIGHT),
        foreign(Layer::ForwardV6, Action::Callout, 0),
        foreign(Layer::ConnectV4, Action::Permit, 0),
        foreign(Layer::ConnectV4, Action::Block, FILTER_FLAG_CLEAR_ACTION_RIGHT),
        foreign(Layer::Other(1), Action::Permit, FILTER_FLAG_CLEAR_ACTION_RIGHT),
        foreign(Layer::Other(1), Action::Callout, 0),
        foreign(Layer::InboundTransportV4, Action::Permit, FILTER_FLAG_CLEAR_ACTION_RIGHT),
        foreign(Layer::InboundTransportV6, Action::Permit, 0),
    ]);
    let status = isolation_status(&expected()?, Some(&provider()), &[sublayer(), top, lower], &listing);
    assert_eq!(
        status.findings,
        vec![
            Finding::ForeignTopSublayer { key: FOREIGN_SUBLAYER },
            Finding::HardPermit {
                layer: Layer::ConnectV4,
                sublayer: FOREIGN_SUBLAYER
            },
            Finding::CalloutFilter {
                layer: Layer::ForwardV6,
                sublayer: FOREIGN_SUBLAYER
            },
            Finding::HardPermit {
                layer: Layer::InboundTransportV4,
                sublayer: FOREIGN_SUBLAYER
            },
        ]
    );
    assert!(matches!(status.verdict, Verdict::Isolated | Verdict::Mismatch(_)));
    Ok(())
}


#[test]
fn our_own_filters_are_never_findings() -> TestResult {
    assert!(findings(&[sublayer()], &expected()?).is_empty());
    Ok(())
}


#[test]
fn only_ostyr_objects_count_as_ours() -> TestResult {
    let mut spec = foreign(Layer::ConnectV4, Action::Permit, 0);
    assert!(!is_ours(&spec));
    spec.provider = None;
    assert!(!is_ours(&spec));
    spec.sublayer = SUBLAYER_KEY;
    assert!(is_ours(&spec));
    Ok(())
}


const MOVED_RANGES: PortRanges = PortRanges {
    v4: PortRange { low: 30_000, high: 32_999 },
    v6: PortRange { low: 20_000, high: 24_999 },
};


fn plan_both() -> IsolationPlan {
    IsolationPlan {
        endpoints: vec![
            SocketAddr::new(IpAddr::V4(DOCUMENTATION_V4), PORT),
            SocketAddr::new(
                IpAddr::V6(Ipv6Addr::new(DOCUMENTATION_SEGMENT, DOCUMENTATION_SECOND_SEGMENT, 0, 0, 0, 0, 0, 1)),
                OTHER_PORT,
            ),
        ],
    }
}


fn named(status: &IsolationStatus) -> bool {
    status.verdict == Verdict::Mismatch(MismatchReason::PortRangeChanged)
}


fn judged(plan: &IsolationPlan, installed: &PortRanges, now: &PortRanges) -> Result<IsolationStatus, IsolationError> {
    let listing = render_plan(plan, installed)?;
    let status = isolation_status(&render_plan(plan, now)?, Some(&provider()), &[sublayer()], &listing);
    name_range_change(status, plan, now, &listing)
}


#[test]
fn a_changed_range_is_named() -> TestResult {
    let plan = plan_both();
    assert!(named(&judged(&plan, &RANGES, &MOVED_RANGES)?));
    let only_v6 = PortRanges {
        v4: V4_RANGE,
        v6: MOVED_RANGES.v6,
    };
    assert!(named(&judged(&plan, &RANGES, &only_v6)?));
    let only_v4 = PortRanges {
        v4: MOVED_RANGES.v4,
        v6: V6_RANGE,
    };
    assert!(named(&judged(&plan, &RANGES, &only_v4)?));
    Ok(())
}


#[test]
fn an_unchanged_range_stays_isolated_and_a_real_difference_stays_a_difference() -> TestResult {
    let plan = plan_both();
    assert_eq!(judged(&plan, &RANGES, &RANGES)?.verdict, Verdict::Isolated);
    let mut listing = render_plan(&plan, &RANGES)?;
    listing.pop();
    let status = isolation_status(&render_plan(&plan, &MOVED_RANGES)?, Some(&provider()), &[sublayer()], &listing);
    let after = name_range_change(status, &plan, &MOVED_RANGES, &listing)?;
    assert!(matches!(after.verdict, Verdict::Mismatch(MismatchReason::Differs { .. })));
    let same_status = isolation_status(&render_plan(&plan, &RANGES)?, Some(&provider()), &[sublayer()], &listing);
    let same_range = name_range_change(same_status, &plan, &RANGES, &listing)?;
    assert!(matches!(same_range.verdict, Verdict::Mismatch(MismatchReason::Differs { .. })));
    Ok(())
}


#[test]
fn a_range_change_keeps_the_findings_and_a_refused_plan_is_an_error() -> TestResult {
    let plan = plan_both();
    let mut listing = render_plan(&plan, &RANGES)?;
    listing.push(foreign(Layer::InboundTransportV4, Action::Permit, FILTER_FLAG_CLEAR_ACTION_RIGHT));
    let moved_status = isolation_status(&render_plan(&plan, &MOVED_RANGES)?, Some(&provider()), &[sublayer()], &listing);
    let named_status = name_range_change(moved_status, &plan, &MOVED_RANGES, &listing)?;
    assert!(named(&named_status));
    assert_eq!(named_status.findings.len(), 1);
    let empty = IsolationPlan { endpoints: Vec::new() };
    let status = isolation_status(&render_plan(&plan, &MOVED_RANGES)?, Some(&provider()), &[sublayer()], &listing);
    assert!(matches!(
        name_range_change(status, &empty, &MOVED_RANGES, &listing),
        Err(IsolationError::EmptyPlan)
    ));
    Ok(())
}


#[test]
fn installed_ranges_come_from_our_transport_permits_only() -> TestResult {
    let plan = plan_both();
    let listing = render_plan(&plan, &RANGES)?;
    assert_eq!(installed_ranges(&listing, &MOVED_RANGES), RANGES);
    let only_v4 = render_plan(&one_v4_plan(), &RANGES)?;
    assert_eq!(
        installed_ranges(&only_v4, &MOVED_RANGES),
        PortRanges {
            v4: V4_RANGE,
            v6: MOVED_RANGES.v6
        }
    );
    let mut foreign_range = foreign(Layer::InboundTransportV4, Action::Permit, 0);
    foreign_range.conditions.push(Condition {
        field: Field::LocalPort,
        match_type: MatchType::Range,
        value: ConditionValue::Range(TINY_LOW, TINY_HIGH),
    });
    assert_eq!(installed_ranges(&[foreign_range], &MOVED_RANGES), MOVED_RANGES);
    assert_eq!(installed_ranges(&[], &MOVED_RANGES), MOVED_RANGES);
    Ok(())
}


fn one_v4_plan() -> IsolationPlan {
    IsolationPlan {
        endpoints: vec![SocketAddr::new(IpAddr::V4(DOCUMENTATION_V4), PORT)],
    }
}


const ONE_RANGE: PortRanges = PortRanges { v4: V4_RANGE, v6: V4_RANGE };


const WIDE: PortRange = PortRange { low: 1, high: 65_535 };


const WIDE_AT_THE_FLOOR: PortRange = PortRange { low: 1_025, high: 65_535 };


const JUST_UNDER_THE_COUNT: PortRange = PortRange { low: 60_000, high: 60_253 };


const AT_THE_COUNT: PortRange = PortRange { low: 60_000, high: 60_254 };


const REVERSED: PortRange = PortRange { low: 50_000, high: 49_000 };


fn unverified(plan: &IsolationPlan, installed: &PortRanges) -> Result<IsolationStatus, IsolationError> {
    unverified_status(plan, Some(&provider()), &[sublayer()], &render_plan(plan, installed)?)
}


fn differs(status: &IsolationStatus) -> bool {
    matches!(status.verdict, Verdict::Mismatch(MismatchReason::Differs { .. }))
}


#[test]
fn an_installed_range_the_grammar_admits_reads_isolated_without_the_machine_range() -> TestResult {
    assert_eq!(unverified(&plan_both(), &ONE_RANGE)?.verdict, Verdict::Isolated);
    assert_eq!(unverified(&one_v4_plan(), &MOVED_RANGES)?.verdict, Verdict::Isolated);
    let moved = PortRanges {
        v4: MOVED_RANGES.v4,
        v6: MOVED_RANGES.v4,
    };
    assert_eq!(unverified(&plan_both(), &moved)?.verdict, Verdict::Isolated);
    Ok(())
}


#[test]
fn a_widened_permit_reads_mismatch_never_isolated() -> TestResult {
    let wide = PortRanges { v4: WIDE, v6: WIDE };
    assert!(differs(&unverified(&plan_both(), &wide)?));
    assert!(differs(&unverified(&one_v4_plan(), &wide)?));
    let v4_only = PortRanges { v4: WIDE, v6: V4_RANGE };
    assert!(differs(&unverified(&plan_both(), &v4_only)?));
    let v6_only = PortRanges { v4: V4_RANGE, v6: WIDE };
    assert!(differs(&unverified(&plan_both(), &v6_only)?));
    Ok(())
}


#[test]
fn a_range_below_the_grammar_is_never_taken_as_installed() -> TestResult {
    [JUST_UNDER_THE_COUNT, REVERSED].iter().try_for_each(|range| {
        let both = PortRanges { v4: *range, v6: *range };
        assert!(differs(&unverified(&plan_both(), &both)?));
        let only = PortRanges { v4: V4_RANGE, v6: *range };
        assert!(differs(&unverified(&plan_both(), &only)?));
        Ok::<(), IsolationError>(())
    })?;
    let at_count = PortRanges {
        v4: AT_THE_COUNT,
        v6: AT_THE_COUNT,
    };
    assert_eq!(unverified(&plan_both(), &at_count)?.verdict, Verdict::Isolated);
    Ok(())
}


#[test]
fn a_valid_widened_range_cannot_be_told_from_a_real_one_and_stays_unverified() -> TestResult {
    let wide = PortRanges {
        v4: WIDE_AT_THE_FLOOR,
        v6: WIDE_AT_THE_FLOOR,
    };
    assert_eq!(unverified(&plan_both(), &wide)?.verdict, Verdict::Isolated);
    Ok(())
}


#[test]
fn two_different_installed_ranges_are_a_difference_whatever_each_is() -> TestResult {
    assert!(differs(&unverified(&plan_both(), &RANGES)?));
    assert!(differs(&unverified(&plan_both(), &MOVED_RANGES)?));
    Ok(())
}


#[test]
fn an_unverified_status_keeps_absence_objects_findings_and_a_refused_plan() -> TestResult {
    let plan = plan_both();
    assert_eq!(unverified_status(&one_v4_plan(), None, &[], &[])?.verdict, Verdict::Absent);
    let mut listing = render_plan(&plan, &ONE_RANGE)?;
    listing.push(foreign(Layer::InboundTransportV4, Action::Permit, FILTER_FLAG_CLEAR_ACTION_RIGHT));
    let status = unverified_status(&plan, Some(&provider()), &[sublayer()], &listing)?;
    assert_eq!(status.verdict, Verdict::Isolated);
    assert_eq!(status.findings.len(), 1);
    let no_provider = unverified_status(&plan, None, &[sublayer()], &listing)?;
    assert_eq!(no_provider.verdict, Verdict::Object(ObjectFault::ProviderMissing));
    let empty = IsolationPlan { endpoints: Vec::new() };
    assert!(matches!(unverified_status(&empty, None, &[], &[]), Err(IsolationError::EmptyPlan)));
    Ok(())
}


#[test]
fn a_judged_listing_says_whether_the_range_was_checked() -> TestResult {
    let plan = plan_both();
    let listing = render_plan(&plan, &RANGES)?;
    let checked = judge_listing(&plan, Some(&RANGES), Some(&provider()), &[sublayer()], &listing)?;
    assert_eq!((checked.status.verdict, checked.range), (Verdict::Isolated, RangeCheck::Checked));
    let moved = judge_listing(&plan, Some(&MOVED_RANGES), Some(&provider()), &[sublayer()], &listing)?;
    assert_eq!(
        (moved.status.verdict, moved.range),
        (Verdict::Mismatch(MismatchReason::PortRangeChanged), RangeCheck::Checked)
    );
    let blind = judge_listing(&plan, None, Some(&provider()), &[sublayer()], &listing)?;
    assert_eq!(blind.range, RangeCheck::Unverified);
    assert!(differs(&blind.status));
    let same = render_plan(&plan, &ONE_RANGE)?;
    let one = judge_listing(&plan, None, Some(&provider()), &[sublayer()], &same)?;
    assert_eq!((one.status.verdict, one.range), (Verdict::Isolated, RangeCheck::Unverified));
    let absent = judge_listing(&plan, None, None, &[], &[])?;
    assert_eq!((absent.status.verdict, absent.range), (Verdict::Absent, RangeCheck::Unverified));
    let empty = IsolationPlan { endpoints: Vec::new() };
    assert!(matches!(
        judge_listing(&empty, Some(&RANGES), None, &[], &[]),
        Err(IsolationError::EmptyPlan)
    ));
    assert!(matches!(judge_listing(&empty, None, None, &[], &[]), Err(IsolationError::EmptyPlan)));
    Ok(())
}
