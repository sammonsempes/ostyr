#[path = "support/types.rs"]
mod types;


use core_auth::error::{AuthError, RolesError};
use core_auth::limiter::{
    account_key, clear_failures, locked_until, record_failure, source_key, ACCOUNT_MAX_FAILURES, FAILURE_WINDOW_SECONDS, LOCKOUT_SECONDS,
    SOURCE_MAX_FAILURES,
};
use core_auth::model::{Account, IdpBinding};
use core_auth::random::os_random;
use core_auth::rbac::{
    add_custom_roles, builtin_catalog, check_roles, is_allowed, load_catalog, parse_catalog, permission_set, requires_mfa, CustomRole,
    MAX_CUSTOM_ROLES, MAX_ROLES_FILE_BYTES, MAX_ROLE_NAME_BYTES, MAX_ROLE_PERMISSIONS, PERMISSION_ALERTS_READ, PERMISSION_ALERTS_TRIAGE,
    PERMISSION_ATTACK_PATHS_READ, PERMISSION_AUDIT_READ, PERMISSION_BACKUP_READ, PERMISSION_CASES_READ, PERMISSION_CASES_WRITE, PERMISSION_CMDB_READ,
    PERMISSION_CMDB_WRITE, PERMISSION_COMMAND_APPROVE, PERMISSION_COMMAND_AV_SCAN, PERMISSION_COMMAND_CHANGE_POLICY,
    PERMISSION_COMMAND_COLLECT_STATUS, PERMISSION_COMMAND_PING, PERMISSION_COMMAND_UPDATE, PERMISSION_CONFIG_MANAGE, PERMISSION_DEPLOYMENT_READ,
    PERMISSION_DEPLOYMENT_RUN, PERMISSION_EVENTS_READ, PERMISSION_GRC_READ, PERMISSION_METRICS_READ, PERMISSION_ONCALL_ACKNOWLEDGE,
    PERMISSION_ONCALL_READ, PERMISSION_PLAYBOOKS_READ, PERMISSION_REMOTE_SHELL_OPEN, PERMISSION_RESPONSE_EXECUTE, PERMISSION_ROLES_MANAGE,
    PERMISSION_SOFTWARE_READ, PERMISSION_STATUS_WRITE, PERMISSION_USERS_MANAGE, POLICY_WEBAUTHN_REQUIRED, ROLE_ADMINISTRATOR, ROLE_ANALYST,
    ROLE_AUDITOR, ROLE_READER, ROLE_RESPONDER,
};
use core_auth::session::{
    bind_idp, create_session, hash_token, is_revoked, mark_sessions_revoked, revocation_marker, revoke_session, revoke_user_sessions,
    session_binding, validate_session, SESSION_ABSOLUTE_SECONDS, SESSION_IDLE_SECONDS,
};
use core_auth::types::{AccountMap, AttemptMap, RoleCatalog, RoleSet, SessionMap};
use secrecy::ExposeSecret;
use time::{Duration, OffsetDateTime};
use types::TestResult;


const TWO_SESSIONS: usize = 2;


const BASE_TIME: i64 = 1_700_000_000;


const TOKEN_HEX_LENGTH: usize = 64;


const REFRESH_INTERVAL_SECONDS: i64 = 800;


fn at(offset: i64) -> Result<OffsetDateTime, time::error::ComponentRange> {
    OffsetDateTime::from_unix_timestamp(BASE_TIME + offset)
}


fn roles(names: &[&str]) -> RoleSet {
    names.iter().map(|name| (*name).to_owned()).collect()
}


fn failing_random(_buffer: &mut [u8]) -> Result<(), getrandom::Error> {
    Err(getrandom::Error::UNSUPPORTED)
}


fn expected_catalog() -> RoleCatalog {
    let analyst = [
        PERMISSION_EVENTS_READ,
        PERMISSION_METRICS_READ,
        PERMISSION_ALERTS_READ,
        PERMISSION_ALERTS_TRIAGE,
        PERMISSION_CASES_READ,
        PERMISSION_CASES_WRITE,
        PERMISSION_CMDB_READ,
        PERMISSION_ATTACK_PATHS_READ,
        PERMISSION_GRC_READ,
        PERMISSION_PLAYBOOKS_READ,
        PERMISSION_SOFTWARE_READ,
        PERMISSION_BACKUP_READ,
        PERMISSION_ONCALL_READ,
        PERMISSION_ONCALL_ACKNOWLEDGE,
        PERMISSION_COMMAND_PING,
        PERMISSION_COMMAND_COLLECT_STATUS,
    ];
    let responder = [
        PERMISSION_EVENTS_READ,
        PERMISSION_ALERTS_READ,
        PERMISSION_ALERTS_TRIAGE,
        PERMISSION_CASES_READ,
        PERMISSION_CASES_WRITE,
        PERMISSION_CMDB_READ,
        PERMISSION_ONCALL_READ,
        PERMISSION_ONCALL_ACKNOWLEDGE,
        PERMISSION_STATUS_WRITE,
        PERMISSION_RESPONSE_EXECUTE,
        PERMISSION_COMMAND_PING,
        PERMISSION_COMMAND_COLLECT_STATUS,
    ];
    let administrator = [
        PERMISSION_EVENTS_READ,
        PERMISSION_METRICS_READ,
        PERMISSION_ALERTS_READ,
        PERMISSION_ALERTS_TRIAGE,
        PERMISSION_CASES_READ,
        PERMISSION_CASES_WRITE,
        PERMISSION_CMDB_READ,
        PERMISSION_CMDB_WRITE,
        PERMISSION_ATTACK_PATHS_READ,
        PERMISSION_GRC_READ,
        PERMISSION_PLAYBOOKS_READ,
        PERMISSION_SOFTWARE_READ,
        PERMISSION_BACKUP_READ,
        PERMISSION_ONCALL_READ,
        PERMISSION_ONCALL_ACKNOWLEDGE,
        PERMISSION_STATUS_WRITE,
        PERMISSION_RESPONSE_EXECUTE,
        PERMISSION_USERS_MANAGE,
        PERMISSION_CONFIG_MANAGE,
        PERMISSION_ROLES_MANAGE,
        PERMISSION_COMMAND_PING,
        PERMISSION_COMMAND_COLLECT_STATUS,
        PERMISSION_COMMAND_UPDATE,
        PERMISSION_COMMAND_CHANGE_POLICY,
        PERMISSION_COMMAND_APPROVE,
        PERMISSION_COMMAND_AV_SCAN,
        PERMISSION_DEPLOYMENT_READ,
        PERMISSION_DEPLOYMENT_RUN,
        PERMISSION_REMOTE_SHELL_OPEN,
    ];
    let auditor = [
        PERMISSION_EVENTS_READ,
        PERMISSION_METRICS_READ,
        PERMISSION_ALERTS_READ,
        PERMISSION_CASES_READ,
        PERMISSION_CMDB_READ,
        PERMISSION_ATTACK_PATHS_READ,
        PERMISSION_GRC_READ,
        PERMISSION_PLAYBOOKS_READ,
        PERMISSION_BACKUP_READ,
        PERMISSION_ONCALL_READ,
        PERMISSION_AUDIT_READ,
    ];
    [
        (ROLE_READER, permission_set(&[PERMISSION_EVENTS_READ, PERMISSION_METRICS_READ])),
        (ROLE_ANALYST, permission_set(&analyst)),
        (ROLE_RESPONDER, permission_set(&responder)),
        (ROLE_ADMINISTRATOR, permission_set(&administrator)),
        (ROLE_AUDITOR, permission_set(&auditor)),
    ]
    .into_iter()
    .map(|(name, permissions)| (name.to_owned(), permissions))
    .collect()
}


#[test]
fn built_in_roles_hold_exactly_the_expected_permission_sets() -> TestResult {
    assert_eq!(builtin_catalog(), expected_catalog());
    Ok(())
}


#[test]
fn no_built_in_role_carries_the_webauthn_policy() -> TestResult {
    let catalog = builtin_catalog();
    catalog
        .iter()
        .for_each(|(role, permissions)| assert!(!permissions.contains(POLICY_WEBAUTHN_REQUIRED), "{role}"));
    Ok(())
}


#[test]
fn the_new_permission_strings_are_exact() -> TestResult {
    assert_eq!(PERMISSION_ONCALL_READ, "oncall.read");
    assert_eq!(PERMISSION_ONCALL_ACKNOWLEDGE, "oncall.acknowledge");
    assert_eq!(PERMISSION_STATUS_WRITE, "status.write");
    assert_eq!(PERMISSION_COMMAND_PING, "command.ping");
    assert_eq!(PERMISSION_COMMAND_COLLECT_STATUS, "command.collect_status");
    assert_eq!(PERMISSION_COMMAND_UPDATE, "command.update");
    assert_eq!(PERMISSION_COMMAND_CHANGE_POLICY, "command.change_policy");
    assert_eq!(PERMISSION_COMMAND_APPROVE, "command.approve");
    assert_eq!(PERMISSION_COMMAND_AV_SCAN, "command.av_scan");
    assert_eq!(PERMISSION_GRC_READ, "grc.read");
    assert_eq!(PERMISSION_PLAYBOOKS_READ, "playbooks.read");
    assert_eq!(PERMISSION_BACKUP_READ, "backup.read");
    assert_eq!(PERMISSION_ATTACK_PATHS_READ, "attack_paths.read");
    assert_eq!(PERMISSION_CMDB_WRITE, "cmdb.write");
    assert_eq!(PERMISSION_METRICS_READ, "metrics.read");
    assert_eq!(PERMISSION_SOFTWARE_READ, "software.read");
    assert_eq!(PERMISSION_DEPLOYMENT_READ, "deployment.read");
    assert_eq!(PERMISSION_DEPLOYMENT_RUN, "deployment.run");
    assert_eq!(PERMISSION_REMOTE_SHELL_OPEN, "remote_shell.open");
    Ok(())
}


#[test]
fn cmdb_write_is_granted_to_the_administrator_only() -> TestResult {
    let catalog = builtin_catalog();
    let holders: Vec<&str> = [ROLE_READER, ROLE_ANALYST, ROLE_RESPONDER, ROLE_AUDITOR, ROLE_ADMINISTRATOR]
        .into_iter()
        .filter(|role| is_allowed(&catalog, &roles(&[role]), PERMISSION_CMDB_WRITE))
        .collect();
    assert_eq!(holders, [ROLE_ADMINISTRATOR]);
    Ok(())
}


#[test]
fn update_and_change_policy_are_granted_to_the_administrator_only() -> TestResult {
    let catalog = builtin_catalog();
    [
        PERMISSION_COMMAND_UPDATE,
        PERMISSION_COMMAND_CHANGE_POLICY,
        PERMISSION_COMMAND_APPROVE,
        PERMISSION_COMMAND_AV_SCAN,
    ]
    .into_iter()
    .for_each(|permission| {
        let holders: Vec<&str> = [ROLE_READER, ROLE_ANALYST, ROLE_RESPONDER, ROLE_AUDITOR, ROLE_ADMINISTRATOR]
            .into_iter()
            .filter(|role| is_allowed(&catalog, &roles(&[role]), permission))
            .collect();
        assert_eq!(holders, [ROLE_ADMINISTRATOR], "{permission}");
    });
    Ok(())
}


#[test]
fn deployments_and_the_shell_are_the_administrators_only_and_their_approve_names_are_nobodys() -> TestResult {
    let catalog = builtin_catalog();
    let holders = |permission: &str| -> Vec<String> {
        catalog
            .iter()
            .filter(|(_role, permissions)| permissions.contains(permission))
            .map(|(role, _permissions)| role.clone())
            .collect()
    };
    for permission in ["deployment.read", "deployment.run", "remote_shell.open"] {
        assert_eq!(holders(permission), [ROLE_ADMINISTRATOR], "{permission}");
    }
    for permission in ["deployment.approve", "remote_shell.approve"] {
        assert!(holders(permission).is_empty(), "{permission}");
    }
    Ok(())
}


#[test]
fn built_in_roles_never_require_mfa_for_the_new_permissions_alone() -> TestResult {
    let catalog = builtin_catalog();
    [ROLE_READER, ROLE_ANALYST, ROLE_RESPONDER, ROLE_AUDITOR]
        .iter()
        .for_each(|role| assert!(!requires_mfa(&catalog, &roles(&[role])), "{role}"));
    assert!(requires_mfa(&catalog, &roles(&[ROLE_ADMINISTRATOR])));
    Ok(())
}


#[test]
fn access_is_denied_by_default() -> TestResult {
    let catalog = builtin_catalog();
    assert!(!is_allowed(&catalog, &RoleSet::new(), PERMISSION_EVENTS_READ));
    assert!(!is_allowed(&catalog, &roles(&["ghost"]), PERMISSION_EVENTS_READ));
    assert!(!is_allowed(&catalog, &roles(&[ROLE_ADMINISTRATOR]), "unknown.permission"));
    assert!(!is_allowed(&catalog, &roles(&[ROLE_ADMINISTRATOR]), ""));
    Ok(())
}


#[test]
fn several_roles_add_their_permissions() -> TestResult {
    let catalog = builtin_catalog();
    let both = roles(&[ROLE_READER, ROLE_AUDITOR]);
    assert!(is_allowed(&catalog, &both, PERMISSION_AUDIT_READ));
    assert!(!is_allowed(&catalog, &both, PERMISSION_USERS_MANAGE));
    Ok(())
}


#[test]
fn custom_roles_are_data() -> TestResult {
    let text = r#"[{"name":"hunter","permissions":["events.read","hunt.run"]}]"#;
    let catalog = load_catalog(text.as_bytes())?;
    assert!(is_allowed(&catalog, &roles(&["hunter"]), "hunt.run"));
    assert!(!is_allowed(&catalog, &roles(&["hunter"]), PERMISSION_AUDIT_READ));
    assert!(is_allowed(&catalog, &roles(&[ROLE_READER]), PERMISSION_EVENTS_READ));
    check_roles(&catalog, &roles(&["hunter", ROLE_READER]))?;
    Ok(())
}


#[test]
fn custom_roles_cannot_redefine_built_ins() -> TestResult {
    let text = r#"[{"name":"administrator","permissions":[]}]"#;
    assert!(matches!(load_catalog(text.as_bytes()), Err(AuthError::BuiltInRole(name)) if name == ROLE_ADMINISTRATOR));
    let scan = r#"[{"name":"administrator","permissions":["command.av_scan"]}]"#;
    assert!(matches!(load_catalog(scan.as_bytes()), Err(AuthError::BuiltInRole(name)) if name == ROLE_ADMINISTRATOR));
    let fewer = r#"[{"name":"administrator","permissions":["deployment.read"]}]"#;
    assert!(matches!(load_catalog(fewer.as_bytes()), Err(AuthError::BuiltInRole(name)) if name == ROLE_ADMINISTRATOR));
    Ok(())
}


#[test]
fn a_misspelled_scan_right_refuses_the_whole_roles_file() -> TestResult {
    ["command.av_scan ", " command.av_scan", "Command.av_scan", "command.*"]
        .iter()
        .for_each(|permission| {
            let text = serde_json::json!([{"name": "scanner", "permissions": ["events.read", permission]}]).to_string();
            assert!(
                matches!(
                    load_catalog(text.as_bytes()),
                    Err(AuthError::Roles(RolesError::InvalidPermissionName { index: 0 }))
                ),
                "{permission:?}"
            );
        });
    Ok(())
}


#[test]
fn a_near_spelled_scan_right_grants_nothing() -> TestResult {
    ["command", "command.av", "command.avscan", "command.av-scan", "command.av_scan2"]
        .iter()
        .try_for_each(|permission| {
            let text = serde_json::json!([{"name": "near", "permissions": [permission]}]).to_string();
            let catalog = load_catalog(text.as_bytes())?;
            assert!(is_allowed(&catalog, &roles(&["near"]), permission), "{permission}");
            assert!(!is_allowed(&catalog, &roles(&["near"]), PERMISSION_COMMAND_AV_SCAN), "{permission}");
            Ok::<(), AuthError>(())
        })?;
    Ok(())
}


#[test]
fn malformed_role_data_is_refused_with_fixed_text() -> TestResult {
    let marker = "SECRET-MARKER";
    let broken = load_catalog("[{".as_bytes());
    assert!(matches!(broken, Err(AuthError::Roles(RolesError::Syntax { .. }))));
    let wrong_type = load_catalog(format!(r#"[{{"name":"{marker}","permissions":"{marker}"}}]"#).as_bytes());
    let extra = load_catalog(format!(r#"[{{"name":"x","permissions":[],"{marker}":1}}]"#).as_bytes());
    [wrong_type, extra].iter().for_each(|result| {
        assert!(matches!(result, Err(AuthError::Roles(RolesError::Syntax { .. }))));
        let shown = format!("{result:?}");
        assert!(!shown.contains(marker), "{shown}");
    });
    let error = broken.err().ok_or("no error")?;
    let cause = std::error::Error::source(&error).ok_or("no cause")?;
    assert!(cause.source().is_none());
    assert!(matches!(load_catalog("{}".as_bytes()), Err(AuthError::Roles(RolesError::Syntax { .. }))));
    Ok(())
}


fn permissions_text(count: usize) -> String {
    (0..count).map(|index| format!("\"p{index}\"")).collect::<Vec<_>>().join(",")
}


fn roles_text(count: usize) -> String {
    let roles: Vec<String> = (0..count).map(|index| format!(r#"{{"name":"r{index}","permissions":[]}}"#)).collect();
    format!("[{}]", roles.join(","))
}


const SECOND_LINE: usize = 2;


const THIRD_LINE: usize = 3;


#[test]
fn the_roles_file_is_printable_ascii_without_any_escape() -> TestResult {
    let cases: Vec<(&[u8], usize)> = vec![
        (br#"[{"name":"v","permissions":["events\u002eread"]}]"#, 1),
        (br#"[{"name":"v\"w","permissions":[]}]"#, 1),
        ("[\n{\"name\":\"v\u{e9}\",\"permissions\":[]}]".as_bytes(), SECOND_LINE),
        (b"[]\r\n", 1),
        (b"[\n\n\r]", THIRD_LINE),
        (b"[\t]", 1),
    ];
    cases.iter().try_for_each(|(text, line)| -> TestResult {
        assert!(matches!(
            load_catalog(*text),
            Err(AuthError::Roles(RolesError::ForbiddenByte { line: found })) if found == *line
        ));
        assert!(matches!(parse_catalog(text), Err(AuthError::Roles(RolesError::ForbiddenByte { .. }))));
        Ok(())
    })?;
    assert!(load_catalog(b"[\n{\"name\":\"v\",\"permissions\":[\"a.b\"]}\n]\n".as_slice()).is_ok());
    Ok(())
}


#[test]
fn the_roles_file_is_capped_in_size_roles_and_permissions() -> TestResult {
    let oversize = format!("[{}]", " ".repeat(usize::try_from(MAX_ROLES_FILE_BYTES)?));
    assert!(matches!(
        load_catalog(oversize.as_bytes()),
        Err(AuthError::Roles(RolesError::TooLarge { .. }))
    ));
    let many_roles = roles_text(MAX_CUSTOM_ROLES + 1);
    assert!(matches!(
        load_catalog(many_roles.as_bytes()),
        Err(AuthError::Roles(RolesError::TooManyRoles { .. }))
    ));
    let full_roles = roles_text(MAX_CUSTOM_ROLES);
    assert_eq!(load_catalog(full_roles.as_bytes())?.len(), builtin_catalog().len() + MAX_CUSTOM_ROLES);
    let many_permissions = format!(r#"[{{"name":"big","permissions":[{}]}}]"#, permissions_text(MAX_ROLE_PERMISSIONS + 1));
    assert!(matches!(
        load_catalog(many_permissions.as_bytes()),
        Err(AuthError::Roles(RolesError::TooManyPermissions { .. }))
    ));
    let full_permissions = format!(r#"[{{"name":"big","permissions":[{}]}}]"#, permissions_text(MAX_ROLE_PERMISSIONS));
    load_catalog(full_permissions.as_bytes())?;
    let direct = vec![CustomRole {
        name: "big".to_owned(),
        permissions: (0..=MAX_ROLE_PERMISSIONS).map(|index| format!("p{index}")).collect(),
    }];
    assert!(matches!(
        add_custom_roles(&mut builtin_catalog(), direct),
        Err(AuthError::Roles(RolesError::TooManyPermissions { .. }))
    ));
    Ok(())
}


#[test]
fn names_follow_the_ascii_grammar() -> TestResult {
    let long = "a".repeat(MAX_ROLE_NAME_BYTES + 1);
    let longest = "a".repeat(MAX_ROLE_NAME_BYTES);
    ["", "-x", "Admin", "admin\u{200b}istrator", "a b", "\u{ff41}", long.as_str()]
        .iter()
        .for_each(|name| {
            let text = serde_json::json!([{"name": name, "permissions": []}]).to_string();
            assert!(
                matches!(
                    load_catalog(text.as_bytes()),
                    Err(AuthError::Roles(
                        RolesError::InvalidRoleName { index: 0 } | RolesError::ForbiddenByte { line: 1 }
                    ))
                ),
                "{name:?}"
            );
        });
    ["a", "a-b.c_d9", longest.as_str()].iter().for_each(|name| {
        let text = serde_json::json!([{"name": name, "permissions": []}]).to_string();
        assert!(load_catalog(text.as_bytes()).is_ok(), "{name:?}");
    });
    ["", "-x", "Events.Read", "events read", long.as_str()].iter().for_each(|permission| {
        let text = serde_json::json!([{"name": "ok", "permissions": [permission]}]).to_string();
        assert!(
            matches!(
                load_catalog(text.as_bytes()),
                Err(AuthError::Roles(RolesError::InvalidPermissionName { index: 0 }))
            ),
            "{permission:?}"
        );
    });
    Ok(())
}


#[test]
fn only_the_known_policy_is_accepted() -> TestResult {
    let typo = r#"[{"name":"ok","permissions":["events.read"]},{"name":"strict","permissions":["policy.webauthn_requried"]}]"#;
    assert!(matches!(
        load_catalog(typo.as_bytes()),
        Err(AuthError::Roles(RolesError::UnknownPolicy { index: 1 }))
    ));
    let other = r#"[{"name":"strict","permissions":["policy.other"]}]"#;
    assert!(matches!(
        load_catalog(other.as_bytes()),
        Err(AuthError::Roles(RolesError::UnknownPolicy { .. }))
    ));
    let good = format!(r#"[{{"name":"strict","permissions":["{POLICY_WEBAUTHN_REQUIRED}"]}}]"#);
    assert!(load_catalog(good.as_bytes()).is_ok());
    Ok(())
}


#[test]
fn a_duplicate_custom_role_has_its_own_error() -> TestResult {
    let text = r#"[{"name":"ops","permissions":[]},{"name":"ops","permissions":[]}]"#;
    assert!(matches!(load_catalog(text.as_bytes()), Err(AuthError::Roles(RolesError::DuplicateRole(name))) if name == "ops"));
    Ok(())
}


#[test]
fn unknown_roles_are_refused() -> TestResult {
    let catalog = builtin_catalog();
    assert!(matches!(check_roles(&catalog, &roles(&["ghost"])), Err(AuthError::UnknownRole(name)) if name == "ghost"));
    Ok(())
}


#[test]
fn mfa_follows_privileged_permissions_not_role_names() -> TestResult {
    let text = r#"[
        {"name":"ops","permissions":["config.manage"]},
        {"name":"keeper","permissions":["roles.manage"]},
        {"name":"exporter","permissions":["audit.export"]},
        {"name":"people","permissions":["users.manage"]},
        {"name":"viewer","permissions":["events.read"]}
    ]"#;
    let catalog = load_catalog(text.as_bytes())?;
    assert!(requires_mfa(&catalog, &roles(&[ROLE_READER, ROLE_ADMINISTRATOR])));
    ["ops", "keeper", "exporter", "people"]
        .iter()
        .for_each(|name| assert!(requires_mfa(&catalog, &roles(&[ROLE_READER, name])), "{name}"));
    assert!(!requires_mfa(&catalog, &roles(&[ROLE_RESPONDER, ROLE_AUDITOR, "viewer"])));
    assert!(!requires_mfa(&catalog, &roles(&["ghost"])));
    assert!(!requires_mfa(&catalog, &RoleSet::new()));
    Ok(())
}


#[test]
fn sessions_store_only_the_token_hash() -> TestResult {
    let mut sessions = SessionMap::new();
    let token = create_session(&mut sessions, "alice", at(0)?, os_random)?;
    let secret = token.expose_secret();
    assert_eq!(secret.len(), TOKEN_HEX_LENGTH);
    assert!(sessions.contains_key(&hash_token(secret)));
    assert!(sessions.keys().all(|key| key != secret));
    assert_eq!(validate_session(&mut sessions, secret, at(1)?)?, "alice");
    assert!(matches!(
        create_session(&mut sessions, "alice", at(0)?, failing_random),
        Err(AuthError::Random(_))
    ));
    Ok(())
}


#[test]
fn tokens_are_unique() -> TestResult {
    let mut sessions = SessionMap::new();
    let first = create_session(&mut sessions, "alice", at(0)?, os_random)?;
    let second = create_session(&mut sessions, "alice", at(0)?, os_random)?;
    assert_ne!(first.expose_secret(), second.expose_secret());
    assert_eq!(sessions.len(), TWO_SESSIONS);
    Ok(())
}


#[test]
fn a_binding_lives_and_dies_with_its_session() -> TestResult {
    let mut sessions = SessionMap::new();
    let token = create_session(&mut sessions, "alice", at(0)?, os_random)?;
    let other = create_session(&mut sessions, "bob", at(0)?, os_random)?;
    assert_eq!(session_binding(&sessions, token.expose_secret()), None);
    let binding = IdpBinding {
        session_id: "555".to_owned(),
        subject: "alice".to_owned(),
        runtime_fingerprint: "fp".to_owned(),
        last_checked: at(0)?,
    };
    bind_idp(&mut sessions, "unknown", binding.clone());
    bind_idp(&mut sessions, token.expose_secret(), binding.clone());
    assert_eq!(session_binding(&sessions, token.expose_secret()), Some(binding));
    assert_eq!(session_binding(&sessions, other.expose_secret()), None);
    assert_eq!(revoke_user_sessions(&mut sessions, "alice"), 1);
    assert_eq!(session_binding(&sessions, token.expose_secret()), None);
    let again = create_session(&mut sessions, "alice", at(0)?, os_random)?;
    bind_idp(
        &mut sessions,
        again.expose_secret(),
        IdpBinding {
            session_id: "9".to_owned(),
            subject: "alice".to_owned(),
            runtime_fingerprint: "fp".to_owned(),
            last_checked: at(0)?,
        },
    );
    assert!(validate_session(&mut sessions, again.expose_secret(), at(SESSION_IDLE_SECONDS)?).is_err());
    assert_eq!(session_binding(&sessions, again.expose_secret()), None);
    Ok(())
}


#[test]
fn idle_expiry_is_exact() -> TestResult {
    let mut sessions = SessionMap::new();
    let token = create_session(&mut sessions, "alice", at(0)?, os_random)?;
    assert_eq!(
        validate_session(&mut sessions, token.expose_secret(), at(SESSION_IDLE_SECONDS - 1)?)?,
        "alice"
    );
    let last_seen = SESSION_IDLE_SECONDS - 1;
    assert!(matches!(
        validate_session(&mut sessions, token.expose_secret(), at(last_seen + SESSION_IDLE_SECONDS)?),
        Err(AuthError::SessionInvalid)
    ));
    assert!(sessions.is_empty());
    Ok(())
}


#[test]
fn activity_extends_the_idle_timer_until_the_absolute_limit() -> TestResult {
    let mut sessions = SessionMap::new();
    let token = create_session(&mut sessions, "alice", at(0)?, os_random)?;
    let mut elapsed = 0;
    while elapsed + REFRESH_INTERVAL_SECONDS < SESSION_ABSOLUTE_SECONDS {
        elapsed += REFRESH_INTERVAL_SECONDS;
        assert_eq!(validate_session(&mut sessions, token.expose_secret(), at(elapsed)?)?, "alice");
    }
    assert!(matches!(
        validate_session(&mut sessions, token.expose_secret(), at(SESSION_ABSOLUTE_SECONDS)?),
        Err(AuthError::SessionInvalid)
    ));
    Ok(())
}


#[test]
fn revocation_is_immediate() -> TestResult {
    let mut sessions = SessionMap::new();
    let token = create_session(&mut sessions, "alice", at(0)?, os_random)?;
    assert_eq!(revoke_session(&mut sessions, token.expose_secret()), Some("alice".to_owned()));
    assert!(matches!(
        validate_session(&mut sessions, token.expose_secret(), at(1)?),
        Err(AuthError::SessionInvalid)
    ));
    assert_eq!(revoke_session(&mut sessions, token.expose_secret()), None);
    Ok(())
}


#[test]
fn all_sessions_of_a_user_are_revoked_at_once() -> TestResult {
    let mut sessions = SessionMap::new();
    let first = create_session(&mut sessions, "alice", at(0)?, os_random)?;
    let second = create_session(&mut sessions, "alice", at(0)?, os_random)?;
    let other = create_session(&mut sessions, "bob", at(0)?, os_random)?;
    assert_eq!(revoke_user_sessions(&mut sessions, "alice"), TWO_SESSIONS);
    assert!(validate_session(&mut sessions, first.expose_secret(), at(1)?).is_err());
    assert!(validate_session(&mut sessions, second.expose_secret(), at(1)?).is_err());
    assert_eq!(validate_session(&mut sessions, other.expose_secret(), at(1)?)?, "bob");
    assert_eq!(revoke_user_sessions(&mut sessions, "alice"), 0);
    Ok(())
}


#[test]
fn lockout_starts_at_the_threshold() -> TestResult {
    let mut attempts = AttemptMap::new();
    let key = account_key("alice");
    (0..ACCOUNT_MAX_FAILURES - 1).try_for_each(|_| {
        assert_eq!(record_failure(&mut attempts, &key, ACCOUNT_MAX_FAILURES, at(0)?), None);
        Ok::<(), time::error::ComponentRange>(())
    })?;
    assert_eq!(locked_until(&attempts, &key, at(0)?), None);
    let until = record_failure(&mut attempts, &key, ACCOUNT_MAX_FAILURES, at(0)?);
    assert_eq!(until, Some(at(LOCKOUT_SECONDS)?));
    assert_eq!(locked_until(&attempts, &key, at(LOCKOUT_SECONDS - 1)?), until);
    assert_eq!(locked_until(&attempts, &key, at(LOCKOUT_SECONDS)?), None);
    assert_eq!(locked_until(&attempts, &account_key("bob"), at(0)?), None);
    Ok(())
}


#[test]
fn old_failures_leave_the_window() -> TestResult {
    let mut attempts = AttemptMap::new();
    let key = source_key("10.0.0.1");
    (0..SOURCE_MAX_FAILURES - 1).try_for_each(|_| {
        record_failure(&mut attempts, &key, SOURCE_MAX_FAILURES, at(0)?);
        Ok::<(), time::error::ComponentRange>(())
    })?;
    assert_eq!(
        record_failure(&mut attempts, &key, SOURCE_MAX_FAILURES, at(FAILURE_WINDOW_SECONDS)?),
        None
    );
    let entry = attempts.get(&key).ok_or("missing entry")?;
    assert_eq!(entry.failures.len(), 1);
    assert_eq!(entry.failures.first(), Some(&at(FAILURE_WINDOW_SECONDS)?));
    Ok(())
}


#[test]
fn clearing_forgets_failures_and_keys_are_scoped() -> TestResult {
    let mut attempts = AttemptMap::new();
    record_failure(&mut attempts, &account_key("alice"), ACCOUNT_MAX_FAILURES, at(0)?);
    assert_ne!(account_key("alice"), source_key("alice"));
    clear_failures(&mut attempts, &account_key("alice"));
    assert!(attempts.is_empty());
    assert_eq!(Duration::seconds(LOCKOUT_SECONDS), Duration::seconds(FAILURE_WINDOW_SECONDS));
    Ok(())
}


#[test]
fn a_session_at_or_before_the_marker_is_revoked() -> TestResult {
    let mut sessions = SessionMap::new();
    let token = create_session(&mut sessions, "alice", at(0)?, os_random)?;
    let session = sessions.get(&hash_token(token.expose_secret())).ok_or("no session")?;
    let mut accounts = AccountMap::new();
    assert!(!is_revoked(&accounts, session));
    accounts.insert(
        "alice".to_owned(),
        Account {
            username: "alice".to_owned(),
            password_hash: "h".to_owned(),
            roles: RoleSet::new(),
            totp: None,
            sessions_valid_after: None,
        },
    );
    assert!(!is_revoked(&accounts, session));
    mark_sessions_revoked(&mut accounts, "ghost", at(0)?);
    assert!(!is_revoked(&accounts, session));
    assert!(!accounts.contains_key("ghost"));
    mark_sessions_revoked(&mut accounts, "oidc:sub", at(0)?);
    assert_eq!(
        accounts.get("oidc:sub").and_then(|account| account.sessions_valid_after),
        Some(revocation_marker(at(0)?))
    );
    mark_sessions_revoked(&mut accounts, "oidc:sub", at(1)?);
    assert_eq!(
        accounts.get("oidc:sub").and_then(|account| account.sessions_valid_after),
        Some(revocation_marker(at(1)?))
    );
    mark_sessions_revoked(&mut accounts, "alice", at(0)?);
    assert!(is_revoked(&accounts, session));
    mark_sessions_revoked(&mut accounts, "alice", at(-1)?);
    assert!(!is_revoked(&accounts, session));
    Ok(())
}


#[test]
fn an_out_of_range_time_saturates_the_marker() -> TestResult {
    assert_eq!(
        revocation_marker(OffsetDateTime::new_utc(time::Date::MAX, time::Time::MIDNIGHT)),
        i64::MAX
    );
    assert!(revocation_marker(at(0)?) < i64::MAX);
    Ok(())
}


#[test]
fn custom_roles_holding_only_a_privileged_permission_require_mfa() -> TestResult {
    let text = r#"[
        {"name":"pusher","permissions":["command.update"]},
        {"name":"policer","permissions":["command.change_policy"]},
        {"name":"approver","permissions":["command.approve"]},
        {"name":"deployer","permissions":["deployment.run"]},
        {"name":"scanner","permissions":["command.av_scan"]},
        {"name":"viewer","permissions":["deployment.read"]},
        {"name":"pinger","permissions":["command.ping"]}
    ]"#;
    let catalog = load_catalog(text.as_bytes())?;
    ["pusher", "policer", "approver", "deployer", "scanner"]
        .iter()
        .for_each(|name| assert!(requires_mfa(&catalog, &roles(&[name])), "{name}"));
    assert!(!requires_mfa(&catalog, &roles(&["pinger", "viewer"])));
    Ok(())
}
