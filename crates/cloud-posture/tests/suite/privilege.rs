use crate::fake::scratch;
use crate::types::TestResult;
use cloud_posture::error::PrivilegeError;
use cloud_posture::privilege::{
    check_privilege, field_of, parse_status, read_privilege, read_privilege_from, require_unprivileged, Privilege, MAX_STATUS_BYTES,
};


const SERVICE_UID: u32 = 65_534;


const UID_COUNT: usize = 4;


const SERVICE_GROUP: u32 = 100;


const NOT_UTF8: [u8; 2] = [0xff, 0xfe];


const STATUS: &str = "Name:\tposture\nUid:\t65534\t65534\t65534\t65534\nGid:\t65534\t65534\t65534\t65534\nGroups:\t65534 100\n\
CapInh:\t0000000000000000\nCapPrm:\t0000000000000000\nCapEff:\t0000000000000000\nCapBnd:\t000001ffffffffff\nCapAmb:\t0000000000000000\n";


fn plain() -> Privilege {
    Privilege {
        uids: [SERVICE_UID; UID_COUNT],
        gids: [SERVICE_UID; UID_COUNT],
        groups: vec![SERVICE_UID, SERVICE_GROUP],
        effective: 0,
        permitted: 0,
        ambient: 0,
    }
}


#[test]
fn a_service_user_with_no_capability_passes() -> TestResult {
    let parsed = parse_status(STATUS)?;
    assert_eq!(parsed, plain());
    assert!(check_privilege(&parsed).is_ok());
    assert_eq!(field_of(STATUS, "CapEff"), Some("0000000000000000"));
    assert_eq!(field_of(STATUS, "Cap"), None);
    Ok(())
}


#[test]
fn a_zero_id_in_any_of_the_four_positions_is_refused_as_root() -> TestResult {
    (0..UID_COUNT).for_each(|position| {
        let mut uids = [SERVICE_UID; UID_COUNT];
        uids.iter_mut().skip(position).take(1).for_each(|uid| *uid = 0);
        assert!(matches!(check_privilege(&Privilege { uids, ..plain() }), Err(PrivilegeError::Root)));
    });
    Ok(())
}


const GID_POSITIONS: [&str; UID_COUNT] = ["real", "effective", "saved", "filesystem"];


#[test]
fn a_zero_group_in_any_of_the_four_positions_is_refused_by_position() -> TestResult {
    (0..UID_COUNT).for_each(|position| {
        let mut gids = [SERVICE_UID; UID_COUNT];
        gids.iter_mut().skip(position).take(1).for_each(|gid| *gid = 0);
        let expected = GID_POSITIONS.get(position).copied();
        assert!(matches!(
            check_privilege(&Privilege { gids, ..plain() }),
            Err(PrivilegeError::RootGroup { position: found }) if Some(found) == expected
        ));
    });
    Ok(())
}


#[test]
fn a_zero_supplementary_group_is_refused_wherever_it_sits() -> TestResult {
    [vec![0], vec![SERVICE_GROUP, 0], vec![0, SERVICE_GROUP]].into_iter().for_each(|groups| {
        assert!(matches!(
            check_privilege(&Privilege { groups, ..plain() }),
            Err(PrivilegeError::RootGroup { position: "supplementary" })
        ));
    });
    assert!(check_privilege(&Privilege {
        groups: Vec::new(),
        ..plain()
    })
    .is_ok());
    let parsed = parse_status(&STATUS.replace("Groups:\t65534 100", "Groups:\t"))?;
    assert!(parsed.groups.is_empty());
    let zero = parse_status(&STATUS.replace("Groups:\t65534 100", "Groups:\t100 0"))?;
    assert!(matches!(
        check_privilege(&zero),
        Err(PrivilegeError::RootGroup { position: "supplementary" })
    ));
    Ok(())
}


#[test]
fn a_capability_set_that_is_not_empty_is_refused_by_name() -> TestResult {
    assert!(matches!(
        check_privilege(&Privilege { effective: 1, ..plain() }),
        Err(PrivilegeError::Capabilities { set: "effective" })
    ));
    assert!(matches!(
        check_privilege(&Privilege { permitted: 1, ..plain() }),
        Err(PrivilegeError::Capabilities { set: "permitted" })
    ));
    assert!(matches!(
        check_privilege(&Privilege { ambient: 1, ..plain() }),
        Err(PrivilegeError::Capabilities { set: "ambient" })
    ));
    Ok(())
}


#[test]
fn a_status_with_a_missing_or_garbled_line_is_refused() -> TestResult {
    let bad = [
        STATUS.replace("Uid:\t65534\t65534\t65534\t65534\n", ""),
        STATUS.replace("Uid:\t65534\t65534\t65534\t65534", "Uid:\t65534\t65534\t65534"),
        STATUS.replace("Uid:\t65534\t65534\t65534\t65534", "Uid:\t65534\t65534\t65534\tx"),
        STATUS.replace("CapEff:\t0000000000000000", "CapEff:\tzz"),
        STATUS.replace("Gid:\t65534\t65534\t65534\t65534\n", ""),
        STATUS.replace("Gid:\t65534\t65534\t65534\t65534", "Gid:\t65534\t65534\tx\t65534"),
        STATUS.replace("Groups:\t65534 100\n", ""),
        STATUS.replace("Groups:\t65534 100", "Groups:\t65534 x"),
        STATUS.replace("CapPrm:\t0000000000000000\n", ""),
        STATUS.replace("CapAmb:\t0000000000000000\n", ""),
    ];
    bad.iter()
        .for_each(|text| assert!(matches!(parse_status(text), Err(PrivilegeError::Malformed { .. })), "{text}"));
    Ok(())
}


#[test]
fn the_status_file_is_read_through_a_cap() -> TestResult {
    let directory = scratch()?;
    let file = directory.path().join("status");
    std::fs::write(&file, STATUS)?;
    assert_eq!(read_privilege_from(&file)?, plain());
    assert!(matches!(
        read_privilege_from(&directory.path().join("missing")),
        Err(PrivilegeError::Unreadable(_))
    ));
    let padding = "x".repeat(usize::try_from(MAX_STATUS_BYTES)?);
    std::fs::write(&file, format!("{padding}{STATUS}"))?;
    assert!(matches!(read_privilege_from(&file), Err(PrivilegeError::Malformed { .. })));
    std::fs::write(&file, NOT_UTF8)?;
    assert!(matches!(read_privilege_from(&file), Err(PrivilegeError::Unreadable(_))));
    Ok(())
}


#[test]
fn this_process_is_read_and_judged_from_its_own_status() -> TestResult {
    let own = read_privilege()?;
    assert_eq!(own.uids.first().copied(), Some(rustix::process::getuid().as_raw()));
    assert_eq!(require_unprivileged().is_ok(), check_privilege(&own).is_ok());
    Ok(())
}
