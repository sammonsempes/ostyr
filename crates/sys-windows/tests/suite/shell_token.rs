use sys_windows::shell_token_judge::{check_child_token, judge_account, judge_token, none_group_sid, privilege_name};
use sys_windows::shell_token_layout::{
    parse_group_list, parse_list_count, parse_privileges, parse_single_sid, parse_u32, s4u_submission, MAX_TOKEN_ENTRIES,
};
use sys_windows::shell_token_types::{AccountFacts, GroupEntry, ShellTokenError, TokenExpectation, TokenFacts, TokenStage};


const DOMAIN: &str = "S-1-5-21-1-2-3";


const USER: &str = "S-1-5-21-1-2-3-1002";


const SYSTEM_SID: &str = "S-1-5-18";


const ADMINISTRATORS: &str = "S-1-5-32-544";


const FIXED: [&str; 8] = [
    "S-1-1-0",
    "S-1-5-32-545",
    "S-1-5-2",
    "S-1-5-11",
    "S-1-5-15",
    "S-1-5-113",
    "S-1-5-64-10",
    "S-1-18-2",
];


const LOGON_ID: &str = "S-1-5-5-0-4242";


const SECOND_LOGON_ID: &str = "S-1-5-5-0-9";


const LABEL: &str = "S-1-16-8192";


const ENABLED: u32 = 0x7;


const ENABLED_BIT: u32 = 0x4;


const DENY_ONLY: u32 = 0x10;


const LOGON_ID_ATTRIBUTES: u32 = 0xC000_0007;


const LABEL_ATTRIBUTES: u32 = 0x60;


const SHUTDOWN: u64 = 19;


const DEBUG: u64 = 20;


const CHANGE_NOTIFY: u64 = 23;


const CHANGE_NOTIFY_LOW: u32 = 23;


const UNDOCK: u64 = 25;


const WORKING_SET: u64 = 33;


const TIME_ZONE: u64 = 34;


const UNKNOWN_PRIVILEGE: u64 = 77;


const FORBIDDEN_PRIVILEGES: [u64; 7] = [3, 7, 17, 18, DEBUG, 29, 99];


const DEFAULT_ELEVATION: u32 = 1;


const FILTERED_ELEVATION: u32 = 3;


const FULL_ELEVATION: u32 = 2;


const IDENTIFICATION: u32 = 1;


const IMPERSONATION: u32 = 2;


const DELEGATION: u32 = 3;


const OTHER_SESSION: u32 = 1;


const SID_TYPE_USER: u32 = 1;


const SID_TYPE_GROUP: u32 = 4;


const BUILT_IN_RIDS: [u32; 4] = [500, 501, 503, 504];


const DOMAIN_REASON: &str = "group of a domain or machine other than the None group";


const TWO: usize = 2;


const THREE: usize = 3;


const BASE: usize = 0x1000;


const FAR_BASE: usize = 0x10000;


const SID_REVISION: u8 = 1;


const NT_AUTHORITY: u8 = 5;


const AUTHORITY_ZEROS: usize = 5;


const COUNT_BYTES: usize = 4;


const HEADER_BYTES: usize = 8;


const SYSTEM_AUTHORITY: u32 = 18;


const USERS_AUTHORITY: u32 = 32;


const USERS_RID: u32 = 545;


const VALUE: u32 = 7;


const LOW_LUID: u32 = 5;


const HIGH_LUID: u32 = 1;


const S4U_TYPE: i32 = 12;


const USER_TEXT: &str = "ostyr-shell";


const USER_BYTES: usize = 22;


const DOMAIN_TEXT_BYTES: usize = 4;


const NUL_BYTES: usize = 2;


const UNICODE_STRING_BYTES: usize = 16;


const STRINGS_AT: usize = 40;


const TOO_MANY_CHARACTERS: usize = 40_000;


const UNICODE_LIMIT_CHARACTERS: usize = 32_767;


fn group(sid: &str, attributes: u32) -> GroupEntry {
    GroupEntry {
        sid: sid.to_string(),
        attributes,
    }
}


fn raw_groups() -> Vec<GroupEntry> {
    let mut groups: Vec<GroupEntry> = FIXED.iter().map(|sid| group(sid, ENABLED)).collect();
    groups.push(group(&none_group_sid(DOMAIN), ENABLED));
    groups.push(group(LOGON_ID, LOGON_ID_ATTRIBUTES));
    groups.push(group(LABEL, LABEL_ATTRIBUTES));
    groups
}


fn raw_facts() -> TokenFacts {
    TokenFacts {
        user: USER.to_string(),
        owner: USER.to_string(),
        groups: raw_groups(),
        restricted_sids: 0,
        privileges: vec![SHUTDOWN, CHANGE_NOTIFY, UNDOCK, WORKING_SET, TIME_ZONE],
        elevation_type: DEFAULT_ELEVATION,
        elevated: false,
        session_id: 0,
        app_container: false,
        capabilities: 0,
        ui_access: false,
        device_groups: 0,
        impersonation_level: Some(IMPERSONATION),
    }
}


fn final_facts() -> TokenFacts {
    let mut facts = raw_facts();
    facts.groups = raw_groups()
        .into_iter()
        .map(|entry| {
            if entry.sid == none_group_sid(DOMAIN) {
                group(&entry.sid, DENY_ONLY)
            } else {
                entry
            }
        })
        .collect();
    facts.privileges = vec![CHANGE_NOTIFY];
    facts.impersonation_level = None;
    facts
}


fn expectation(stage: TokenStage) -> TokenExpectation {
    TokenExpectation {
        user: USER.to_string(),
        domain: DOMAIN.to_string(),
        stage,
    }
}


fn account() -> AccountFacts {
    AccountFacts {
        sid: USER.to_string(),
        domain: DOMAIN.to_string(),
        name_use: SID_TYPE_USER,
        domain_controller: false,
    }
}


fn raw_verdict(facts: &TokenFacts) -> Result<(), ShellTokenError> {
    judge_token(facts, &expectation(TokenStage::Raw))
}


fn final_verdict(facts: &TokenFacts) -> Result<(), ShellTokenError> {
    judge_token(facts, &expectation(TokenStage::Final))
}


#[test]
fn the_real_token_shapes_are_accepted() -> Result<(), ShellTokenError> {
    raw_verdict(&raw_facts())?;
    final_verdict(&final_facts())
}


#[test]
fn a_final_token_without_the_none_group_is_accepted() -> Result<(), ShellTokenError> {
    let mut facts = final_facts();
    facts.groups.retain(|entry| entry.sid != none_group_sid(DOMAIN));
    final_verdict(&facts)
}


#[test]
fn an_identification_token_is_refused_by_name() -> Result<(), Box<dyn std::error::Error>> {
    let mut facts = raw_facts();
    facts.impersonation_level = Some(IDENTIFICATION);
    assert!(matches!(raw_verdict(&facts), Err(ShellTokenError::Identification)));
    Ok(())
}


#[test]
fn a_primary_raw_token_and_a_delegation_token_are_accepted() -> Result<(), ShellTokenError> {
    let mut facts = raw_facts();
    facts.impersonation_level = None;
    raw_verdict(&facts)?;
    facts.impersonation_level = Some(DELEGATION);
    raw_verdict(&facts)
}


#[test]
fn a_final_token_must_be_primary() -> Result<(), Box<dyn std::error::Error>> {
    let mut facts = final_facts();
    facts.impersonation_level = Some(IMPERSONATION);
    assert!(matches!(final_verdict(&facts), Err(ShellTokenError::NotPrimary)));
    Ok(())
}


#[test]
fn the_user_and_owner_must_be_the_account() -> Result<(), Box<dyn std::error::Error>> {
    let mut facts = raw_facts();
    facts.user = SYSTEM_SID.to_string();
    assert!(matches!(raw_verdict(&facts), Err(ShellTokenError::WrongUser { .. })));
    let mut other = raw_facts();
    other.owner = ADMINISTRATORS.to_string();
    assert!(matches!(raw_verdict(&other), Err(ShellTokenError::WrongOwner { .. })));
    Ok(())
}


#[test]
fn only_the_default_unelevated_token_is_accepted() -> Result<(), Box<dyn std::error::Error>> {
    [
        (FILTERED_ELEVATION, false),
        (FULL_ELEVATION, false),
        (DEFAULT_ELEVATION, true),
        (FULL_ELEVATION, true),
    ]
    .iter()
    .for_each(|(kind, elevated)| {
        let mut facts = raw_facts();
        facts.elevation_type = *kind;
        facts.elevated = *elevated;
        assert!(matches!(raw_verdict(&facts), Err(ShellTokenError::Elevated { .. })));
    });
    Ok(())
}


#[test]
fn a_session_other_than_zero_is_refused() -> Result<(), Box<dyn std::error::Error>> {
    let mut facts = raw_facts();
    facts.session_id = OTHER_SESSION;
    assert!(matches!(
        raw_verdict(&facts),
        Err(ShellTokenError::WrongSession { session: OTHER_SESSION })
    ));
    Ok(())
}


#[test]
fn restrictions_capabilities_and_ui_access_are_refused() -> Result<(), Box<dyn std::error::Error>> {
    let mut restricted = raw_facts();
    restricted.restricted_sids = 1;
    let mut container = raw_facts();
    container.app_container = true;
    let mut capable = raw_facts();
    capable.capabilities = TWO;
    let mut ui = raw_facts();
    ui.ui_access = true;
    let mut device = raw_facts();
    device.device_groups = THREE;
    let results: Vec<_> = [restricted, container, capable, ui, device].iter().map(raw_verdict).collect();
    assert!(matches!(results.first(), Some(Err(ShellTokenError::RestrictedSids { count: 1 }))));
    assert!(matches!(results.get(1), Some(Err(ShellTokenError::AppContainer))));
    assert!(matches!(results.get(TWO), Some(Err(ShellTokenError::Capabilities { count: TWO }))));
    assert!(matches!(results.get(THREE), Some(Err(ShellTokenError::UiAccess))));
    assert!(matches!(
        results.get(TWO + TWO),
        Some(Err(ShellTokenError::DeviceGroups { count: THREE }))
    ));
    Ok(())
}


fn refused_group(sid: &str, attributes: u32) -> Option<(String, &'static str)> {
    let mut facts = raw_facts();
    facts.groups.push(group(sid, attributes));
    match raw_verdict(&facts) {
        Err(ShellTokenError::ForbiddenGroup { sid: refused, reason }) => Some((refused, reason)),
        _ => None,
    }
}


#[test]
fn every_forbidden_group_is_refused_by_name_whatever_its_attributes() -> Result<(), Box<dyn std::error::Error>> {
    let named = [
        ("S-1-5-114", "local account and member of Administrators"),
        (ADMINISTRATORS, "Administrators"),
        ("S-1-5-32-546", "Guests"),
        ("S-1-5-32-551", "Backup Operators"),
        ("S-1-5-32-555", "Remote Desktop Users"),
        ("S-1-5-32-578", "Hyper-V Administrators"),
        ("S-1-18-1", "authentication authority asserted identity"),
        ("S-1-2-0", "local"),
        ("S-1-5-4", "interactive"),
        ("S-1-2-1", "console logon"),
        ("S-1-5-6", "service"),
        ("S-1-16-12288", "mandatory level other than Medium"),
        ("S-1-5-21-9-9-9-513", DOMAIN_REASON),
        ("S-1-5-21-1-2-3-500", DOMAIN_REASON),
        ("S-1-5-21-1-2-3-1003", DOMAIN_REASON),
        ("S-1-5-99", "not on the allowlist"),
    ];
    named.iter().for_each(|(sid, reason)| {
        [ENABLED, DENY_ONLY, 0].iter().for_each(|attributes| {
            assert_eq!(refused_group(sid, *attributes), Some((sid.to_string(), *reason)));
        });
    });
    Ok(())
}


#[test]
fn a_malformed_logon_id_is_not_a_logon_id() -> Result<(), Box<dyn std::error::Error>> {
    ["S-1-5-5-0", "S-1-5-5-0-x", "S-1-5-5-x-1", "S-1-5-5-0-1-2"].iter().for_each(|sid| {
        assert!(refused_group(sid, LOGON_ID_ATTRIBUTES).is_some(), "{sid}");
    });
    Ok(())
}


#[test]
fn the_judge_reads_deny_only_groups_too() -> Result<(), Box<dyn std::error::Error>> {
    let mut facts = raw_facts();
    facts.groups.push(group(ADMINISTRATORS, DENY_ONLY));
    assert!(matches!(raw_verdict(&facts), Err(ShellTokenError::ForbiddenGroup { .. })));
    Ok(())
}


#[test]
fn a_group_listed_twice_is_refused() -> Result<(), Box<dyn std::error::Error>> {
    let mut facts = raw_facts();
    facts.groups.push(group("S-1-1-0", ENABLED));
    assert!(matches!(raw_verdict(&facts), Err(ShellTokenError::DuplicateGroup { .. })));
    Ok(())
}


#[test]
fn exactly_one_logon_id_and_one_label_are_required() -> Result<(), Box<dyn std::error::Error>> {
    let mut none = raw_facts();
    none.groups.retain(|entry| entry.sid != LOGON_ID);
    let mut two = raw_facts();
    two.groups.push(group(SECOND_LOGON_ID, LOGON_ID_ATTRIBUTES));
    let mut no_label = raw_facts();
    no_label.groups.retain(|entry| entry.sid != LABEL);
    assert!(matches!(raw_verdict(&none), Err(ShellTokenError::LogonIdGroups { count: 0 })));
    assert!(matches!(raw_verdict(&two), Err(ShellTokenError::LogonIdGroups { count: TWO })));
    assert!(matches!(raw_verdict(&no_label), Err(ShellTokenError::LabelGroups { count: 0 })));
    Ok(())
}


#[test]
fn a_logon_id_without_its_marker_is_refused() -> Result<(), Box<dyn std::error::Error>> {
    let mut facts = raw_facts();
    facts.groups = facts
        .groups
        .into_iter()
        .map(|entry| if entry.sid == LOGON_ID { group(LOGON_ID, ENABLED) } else { entry })
        .collect();
    assert!(matches!(raw_verdict(&facts), Err(ShellTokenError::LogonIdAttributes { .. })));
    Ok(())
}


#[test]
fn the_none_group_must_be_deny_only_in_the_final_token() -> Result<(), Box<dyn std::error::Error>> {
    [ENABLED, 0, DENY_ONLY | ENABLED_BIT].iter().for_each(|attributes| {
        let mut facts = final_facts();
        facts.groups = facts
            .groups
            .into_iter()
            .map(|entry| {
                if entry.sid == none_group_sid(DOMAIN) {
                    group(&entry.sid, *attributes)
                } else {
                    entry
                }
            })
            .collect();
        assert!(matches!(final_verdict(&facts), Err(ShellTokenError::NoneGroup { .. })));
    });
    Ok(())
}


#[test]
fn the_raw_token_may_hold_only_the_listed_privileges() -> Result<(), Box<dyn std::error::Error>> {
    FORBIDDEN_PRIVILEGES.iter().for_each(|luid| {
        let mut facts = raw_facts();
        facts.privileges.push(*luid);
        assert!(matches!(raw_verdict(&facts), Err(ShellTokenError::ForbiddenPrivilege { .. })));
    });
    Ok(())
}


#[test]
fn the_final_token_holds_exactly_the_change_notify_privilege() -> Result<(), Box<dyn std::error::Error>> {
    let mut wider = final_facts();
    wider.privileges = vec![CHANGE_NOTIFY, SHUTDOWN];
    let mut empty = final_facts();
    empty.privileges = Vec::new();
    let mut other = final_facts();
    other.privileges = vec![SHUTDOWN];
    assert!(matches!(final_verdict(&wider), Err(ShellTokenError::ForbiddenPrivilege { .. })));
    assert!(matches!(final_verdict(&empty), Err(ShellTokenError::MissingChangeNotify)));
    assert!(matches!(final_verdict(&other), Err(ShellTokenError::ForbiddenPrivilege { .. })));
    Ok(())
}


#[test]
fn a_privilege_has_a_name_or_its_number() -> Result<(), Box<dyn std::error::Error>> {
    assert_eq!(privilege_name(DEBUG), "SeDebugPrivilege");
    assert_eq!(privilege_name(CHANGE_NOTIFY), "SeChangeNotifyPrivilege");
    assert_eq!(privilege_name(UNKNOWN_PRIVILEGE), "LUID 77");
    Ok(())
}


#[test]
fn an_ordinary_local_user_is_an_account() -> Result<(), ShellTokenError> {
    judge_account(&account())
}


#[test]
fn built_in_accounts_are_refused_by_rid() -> Result<(), Box<dyn std::error::Error>> {
    BUILT_IN_RIDS.iter().for_each(|rid| {
        let mut facts = account();
        facts.sid = format!("{DOMAIN}-{rid}");
        assert!(matches!(
            judge_account(&facts),
            Err(ShellTokenError::Account {
                reason: "a built-in account"
            })
        ));
    });
    Ok(())
}


#[test]
fn a_domain_controller_a_group_and_a_foreign_sid_are_refused() -> Result<(), Box<dyn std::error::Error>> {
    let mut controller = account();
    controller.domain_controller = true;
    let mut group_name = account();
    group_name.name_use = SID_TYPE_GROUP;
    let mut foreign = account();
    foreign.sid = "S-1-5-21-9-9-9-1002".to_string();
    let mut nested = account();
    nested.sid = format!("{USER}-{VALUE}");
    let mut text = account();
    text.sid = format!("{DOMAIN}-abc");
    assert!(matches!(judge_account(&controller), Err(ShellTokenError::Account { .. })));
    assert!(matches!(
        judge_account(&group_name),
        Err(ShellTokenError::Account {
            reason: "the name is not a user"
        })
    ));
    [foreign, nested, text].iter().for_each(|facts| {
        assert!(matches!(
            judge_account(facts),
            Err(ShellTokenError::Account {
                reason: "the SID is not directly under the machine's account domain"
            })
        ));
    });
    Ok(())
}


fn sid_bytes(parts: &[u32]) -> Vec<u8> {
    let count = u8::try_from(parts.len()).unwrap_or(u8::MAX);
    let mut bytes = vec![SID_REVISION, count];
    bytes.extend([u8::default(); AUTHORITY_ZEROS]);
    bytes.push(NT_AUTHORITY);
    parts.iter().for_each(|part| bytes.extend(part.to_le_bytes()));
    bytes
}


fn put(bytes: &mut [u8], at: usize, value: &[u8]) {
    bytes.iter_mut().skip(at).zip(value).for_each(|(target, source)| *target = *source);
}


fn group_buffer(base: usize, sids: &[(&[u32], u32)]) -> Vec<u8> {
    let pointer = std::mem::size_of::<usize>();
    let header = pointer * TWO + sids.len() * pointer * TWO;
    let mut bytes = vec![u8::default(); header];
    put(&mut bytes, 0, &u32::try_from(sids.len()).unwrap_or(0).to_le_bytes());
    let mut tail = Vec::new();
    sids.iter().enumerate().for_each(|(i, (parts, attributes))| {
        let entry = pointer + i * pointer * TWO;
        put(&mut bytes, entry, &(base + header + tail.len()).to_le_bytes());
        put(&mut bytes, entry + pointer, &attributes.to_le_bytes());
        tail.extend(sid_bytes(parts));
    });
    bytes.extend(tail);
    bytes
}


#[test]
fn a_group_list_is_read_with_its_pointers_inside_the_buffer() -> Result<(), Box<dyn std::error::Error>> {
    let buffer = group_buffer(BASE, &[(&[SYSTEM_AUTHORITY], ENABLED), (&[USERS_AUTHORITY, USERS_RID], DENY_ONLY)]);
    let groups = parse_group_list(&buffer, BASE)?;
    assert_eq!(groups, vec![group(SYSTEM_SID, ENABLED), group("S-1-5-32-545", DENY_ONLY)]);
    assert_eq!(parse_list_count(&buffer)?, TWO);
    Ok(())
}


#[test]
fn a_group_list_with_a_bad_pointer_or_a_short_buffer_is_malformed() -> Result<(), Box<dyn std::error::Error>> {
    let buffer = group_buffer(BASE, &[(&[SYSTEM_AUTHORITY], ENABLED)]);
    assert!(matches!(
        parse_group_list(&buffer, BASE + FAR_BASE),
        Err(ShellTokenError::Malformed("group SID outside its buffer"))
    ));
    assert!(parse_group_list(&buffer, BASE + 1).is_err());
    assert!(matches!(
        parse_group_list(buffer.get(..HEADER_BYTES).unwrap_or(&[]), BASE),
        Err(ShellTokenError::Malformed("truncated group entry"))
    ));
    let pointer = std::mem::size_of::<usize>();
    assert!(matches!(
        parse_group_list(buffer.get(..pointer * TWO).unwrap_or(&[]), BASE),
        Err(ShellTokenError::Malformed(_))
    ));
    assert!(matches!(parse_group_list(&[], BASE), Err(ShellTokenError::Malformed("truncated count"))));
    let mut bad_sid = buffer.clone();
    put(&mut bad_sid, pointer * TWO * TWO, &[SID_REVISION + 1]);
    assert!(matches!(parse_group_list(&bad_sid, BASE), Err(ShellTokenError::Sid(_))));
    Ok(())
}


#[test]
fn a_group_list_with_no_room_for_the_attributes_is_malformed() -> Result<(), Box<dyn std::error::Error>> {
    let pointer = std::mem::size_of::<usize>();
    let mut buffer = vec![u8::default(); pointer * TWO];
    put(&mut buffer, 0, &HIGH_LUID.to_le_bytes());
    assert!(matches!(
        parse_group_list(&buffer, 0),
        Err(ShellTokenError::Malformed("truncated group attributes"))
    ));
    Ok(())
}


#[test]
fn a_count_above_the_cap_is_refused_before_any_entry_is_read() -> Result<(), Box<dyn std::error::Error>> {
    let mut buffer = vec![u8::default(); HEADER_BYTES];
    put(&mut buffer, 0, &u32::try_from(MAX_TOKEN_ENTRIES + 1).unwrap_or(0).to_le_bytes());
    assert!(matches!(
        parse_group_list(&buffer, 0),
        Err(ShellTokenError::Malformed("too many entries"))
    ));
    assert!(matches!(parse_privileges(&buffer), Err(ShellTokenError::Malformed("too many entries"))));
    assert!(matches!(parse_list_count(&buffer), Err(ShellTokenError::Malformed("too many entries"))));
    Ok(())
}


#[test]
fn privileges_are_read_as_64_bit_luids() -> Result<(), Box<dyn std::error::Error>> {
    let mut buffer = Vec::new();
    buffer.extend(u32::try_from(TWO)?.to_le_bytes());
    [(CHANGE_NOTIFY_LOW, 0), (LOW_LUID, HIGH_LUID)].iter().for_each(|(low, high)| {
        buffer.extend(low.to_le_bytes());
        buffer.extend(high.to_le_bytes());
        buffer.extend(u32::default().to_le_bytes());
    });
    assert_eq!(
        parse_privileges(&buffer)?,
        vec![CHANGE_NOTIFY, (u64::from(HIGH_LUID) << u32::BITS) | u64::from(LOW_LUID)]
    );
    assert!(matches!(
        parse_privileges(buffer.get(..COUNT_BYTES + TWO * TWO).unwrap_or(&[])),
        Err(ShellTokenError::Malformed("truncated privilege entry"))
    ));
    Ok(())
}


#[test]
fn a_single_sid_and_a_u32_are_read() -> Result<(), Box<dyn std::error::Error>> {
    let pointer = std::mem::size_of::<usize>();
    let base = BASE * TWO;
    let mut buffer = (base + pointer).to_le_bytes().to_vec();
    buffer.extend(sid_bytes(&[SYSTEM_AUTHORITY]));
    assert_eq!(parse_single_sid(&buffer, base)?, SYSTEM_SID);
    assert!(matches!(parse_single_sid(&buffer, base + 1), Err(ShellTokenError::Sid(_))));
    assert_eq!(parse_u32(&VALUE.to_le_bytes())?, VALUE);
    assert!(matches!(parse_u32(&[1, 1]), Err(ShellTokenError::Malformed("truncated value"))));
    Ok(())
}


fn word_at(bytes: &[u8], at: usize) -> Option<u16> {
    bytes.get(at..at + TWO).and_then(|pair| pair.try_into().ok()).map(u16::from_le_bytes)
}


fn pointer_at(bytes: &[u8], at: usize) -> Option<usize> {
    bytes
        .get(at..at + std::mem::size_of::<usize>())
        .and_then(|raw| raw.try_into().ok())
        .map(usize::from_le_bytes)
}


#[test]
fn the_s4u_submission_is_one_contiguous_buffer_with_absolute_pointers() -> Result<(), Box<dyn std::error::Error>> {
    let bytes = s4u_submission(BASE, USER_TEXT, "WS")?;
    assert_eq!(bytes.get(..COUNT_BYTES), Some(&S4U_TYPE.to_le_bytes()[..]));
    assert_eq!(bytes.get(COUNT_BYTES..HEADER_BYTES), Some(&[u8::default(); COUNT_BYTES][..]));
    assert_eq!(word_at(&bytes, HEADER_BYTES), u16::try_from(USER_BYTES).ok());
    assert_eq!(word_at(&bytes, HEADER_BYTES + TWO), u16::try_from(USER_BYTES + NUL_BYTES).ok());
    assert_eq!(pointer_at(&bytes, HEADER_BYTES * TWO), Some(BASE + STRINGS_AT));
    assert_eq!(
        word_at(&bytes, HEADER_BYTES + UNICODE_STRING_BYTES),
        u16::try_from(DOMAIN_TEXT_BYTES).ok()
    );
    assert_eq!(
        pointer_at(&bytes, HEADER_BYTES + UNICODE_STRING_BYTES + HEADER_BYTES),
        Some(BASE + STRINGS_AT + USER_BYTES + NUL_BYTES)
    );
    assert_eq!(word_at(&bytes, STRINGS_AT), Some(u16::from(b'o')));
    assert_eq!(bytes.len(), STRINGS_AT + USER_BYTES + NUL_BYTES + DOMAIN_TEXT_BYTES + NUL_BYTES);
    Ok(())
}


#[test]
fn a_name_too_long_for_a_unicode_string_is_refused() -> Result<(), Box<dyn std::error::Error>> {
    let long = "a".repeat(TOO_MANY_CHARACTERS);
    assert!(matches!(s4u_submission(0, &long, "WS"), Err(ShellTokenError::NameTooLong)));
    assert!(matches!(s4u_submission(0, "u", &long), Err(ShellTokenError::NameTooLong)));
    let edge = "a".repeat(UNICODE_LIMIT_CHARACTERS);
    assert!(matches!(s4u_submission(0, &edge, "WS"), Err(ShellTokenError::NameTooLong)));
    Ok(())
}


#[test]
fn errors_name_their_cause() -> Result<(), Box<dyn std::error::Error>> {
    let text = ShellTokenError::LogonNotGranted.to_string();
    assert!(text.contains("1385"));
    assert!(ShellTokenError::Windows { operation: "x", code: VALUE }
        .to_string()
        .contains("0x00000007"));
    Ok(())
}


#[test]
fn a_child_token_with_the_judged_user_and_logon_id_is_accepted() -> Result<(), ShellTokenError> {
    check_child_token(&final_facts(), &final_facts())
}


#[test]
fn a_child_token_of_another_user_is_refused_by_name() -> Result<(), Box<dyn std::error::Error>> {
    let mut child = final_facts();
    child.user = SYSTEM_SID.to_string();
    let verdict = check_child_token(&final_facts(), &child);
    assert!(matches!(verdict, Err(ShellTokenError::ChildToken { what: "user" })), "{verdict:?}");
    Ok(())
}


#[test]
fn a_child_token_of_another_logon_session_is_refused_by_name() -> Result<(), Box<dyn std::error::Error>> {
    let mut child = final_facts();
    child.groups = final_facts()
        .groups
        .into_iter()
        .map(|entry| {
            if entry.sid == LOGON_ID {
                group(SECOND_LOGON_ID, LOGON_ID_ATTRIBUTES)
            } else {
                entry
            }
        })
        .collect();
    let verdict = check_child_token(&final_facts(), &child);
    assert!(matches!(verdict, Err(ShellTokenError::ChildToken { what: "logon id" })), "{verdict:?}");
    Ok(())
}


#[test]
fn a_token_without_exactly_one_logon_id_is_refused_on_either_side() -> Result<(), Box<dyn std::error::Error>> {
    let mut none = final_facts();
    none.groups.retain(|entry| entry.sid != LOGON_ID);
    let mut two = final_facts();
    two.groups.push(group(SECOND_LOGON_ID, LOGON_ID_ATTRIBUTES));
    for (judged, child) in [
        (final_facts(), none.clone()),
        (none, final_facts()),
        (final_facts(), two.clone()),
        (two, final_facts()),
    ] {
        let verdict = check_child_token(&judged, &child);
        assert!(matches!(verdict, Err(ShellTokenError::LogonIdGroups { .. })), "{verdict:?}");
    }
    Ok(())
}


#[test]
fn the_child_token_refusal_describes_itself() -> Result<(), Box<dyn std::error::Error>> {
    assert!(ShellTokenError::ChildToken { what: "user" }.to_string().contains("user"));
    Ok(())
}
