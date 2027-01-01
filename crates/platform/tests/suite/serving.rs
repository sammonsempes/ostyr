use crate::fixture::{body_json, call, empty_permits, fixture, fixture_with_permits, login, ANALYST, AUDITOR, READER};
use crate::types::TestResult;
use axum::body::Body;
use axum::http::StatusCode;
use platform::merge::MAX_MODULES_CHARS;


const ALL_MODULES: &str =
    "alerts,cases,cmdb,risk,hunts,certificates,oncall,dhcp,compliance,vulnerabilities,remote_shell,posture,status,grc,attack_paths,playbooks,backups";


const ROUTES: [(&str, &str); 14] = [
    ("/alerts", "alerts"),
    ("/alert-groups", "alerts"),
    ("/cases", "cases"),
    ("/assets", "cmdb"),
    ("/risk/entities", "risk"),
    ("/hunts/findings", "hunts"),
    ("/certificates", "certificates"),
    ("/oncall/alerts", "oncall"),
    ("/oncall/silences", "oncall"),
    ("/oncall/maintenance", "oncall"),
    ("/dhcp/leases/at", "dhcp"),
    ("/compliance/state", "compliance"),
    ("/vulnerabilities/findings", "vulnerabilities"),
    ("/vulnerabilities/systems", "vulnerabilities"),
];


const FINGERPRINT_PATH: &str = "/certificates/0000000000000000000000000000000000000000000000000000000000000000";


const DHCP_QUERIES: [&str; 2] = [
    "/dhcp/leases/at?address=192.0.2.1&at=1700000000",
    "/dhcp/leases/mac?mac=00:11:22:33:44:55&from=1700000000&to=1700003600",
];


const COMPLIANCE_QUERIES: [&str; 2] = ["/compliance/state", "/compliance/assets/web01"];


const BACKUP_PATH: &str = "/backups/restore-tests";


const GRC_PATHS: [&str; 2] = ["/grc/reports", "/grc/reports/1"];


const PLAYBOOK_PATHS: [&str; 2] = [
    "/playbooks/runs",
    "/playbooks/runs/0000000000000000000000000000000000000000000000000000000000000000",
];


const ATTACK_PATHS: [&str; 2] = ["/attack-paths/reports", "/attack-paths/reports/1"];


const OBSERVATIONS_PATH: &str = "/assets/observations";


const POSTURE_PATH: &str = "/posture/accounts/abc/findings";


const SHELL_PATHS: [&str; 2] = ["/remote-shell/sessions", "/remote-shell/sessions/abc"];


const VULN_QUERIES: [&str; 3] = ["/vulnerabilities/findings", "/vulnerabilities/assets/web01", "/vulnerabilities/systems"];


const NEW_PATHS: [&str; 5] = ["/hunts/findings", "/certificates", FINGERPRINT_PATH, "/oncall/alerts", "/oncall/alerts/1"];


async fn status(router: &axum::Router, method: &str, path: &str, token: Option<&str>) -> Result<StatusCode, crate::types::TestError> {
    Ok(call(router, method, path, token, Body::empty()).await?.status())
}


fn denied(code: StatusCode) -> bool {
    code == StatusCode::UNAUTHORIZED || code == StatusCode::FORBIDDEN
}


#[tokio::test]
async fn one_session_reaches_every_selected_module() -> TestResult {
    let fx = fixture(ALL_MODULES)?;
    let token = login(&fx.router, ANALYST).await?;
    for (path, _module) in ROUTES {
        let code = status(&fx.router, "GET", path, Some(&token)).await?;
        assert!(!denied(code) && code != StatusCode::NOT_FOUND, "{path} {code}");
        assert_eq!(status(&fx.router, "GET", path, None).await?, StatusCode::UNAUTHORIZED, "{path}");
    }
    Ok(())
}


#[tokio::test]
async fn the_permission_survives_the_merge() -> TestResult {
    let fx = fixture(ALL_MODULES)?;
    let token = login(&fx.router, READER).await?;
    for (path, module) in ROUTES {
        let code = status(&fx.router, "GET", path, Some(&token)).await?;
        if module == "hunts" {
            assert!(!denied(code) && code != StatusCode::NOT_FOUND, "{path} {code}");
        } else {
            assert_eq!(code, StatusCode::FORBIDDEN, "{path}");
        }
    }
    assert_eq!(status(&fx.router, "GET", FINGERPRINT_PATH, Some(&token)).await?, StatusCode::FORBIDDEN);
    assert_eq!(status(&fx.router, "GET", "/oncall/alerts/1", Some(&token)).await?, StatusCode::FORBIDDEN);
    Ok(())
}


#[tokio::test]
async fn the_new_detail_routes_are_mounted_for_an_analyst() -> TestResult {
    for path in NEW_PATHS {
        let fx = fixture(ALL_MODULES)?;
        let token = login(&fx.router, ANALYST).await?;
        let code = status(&fx.router, "GET", path, Some(&token)).await?;
        assert!(!denied(code) && code != StatusCode::NOT_FOUND, "{path} {code}");
        assert_eq!(status(&fx.router, "GET", path, None).await?, StatusCode::UNAUTHORIZED, "{path}");
        for method in ["HEAD", "PUT", "POST", "DELETE"] {
            assert!(denied(status(&fx.router, method, path, Some(&token)).await?), "{method} {path}");
        }
    }
    Ok(())
}


#[tokio::test]
async fn the_new_modules_share_one_semaphore_and_answer_429_when_it_is_empty() -> TestResult {
    let permits = empty_permits(ALL_MODULES)?;
    let fx = fixture_with_permits(ALL_MODULES, &permits)?;
    let token = login(&fx.router, ANALYST).await?;
    for path in NEW_PATHS {
        assert_eq!(
            status(&fx.router, "GET", path, Some(&token)).await?,
            StatusCode::TOO_MANY_REQUESTS,
            "{path}"
        );
    }
    Ok(())
}


#[tokio::test]
async fn the_dhcp_routes_share_the_semaphore_and_answer_429_when_it_is_empty() -> TestResult {
    let permits = empty_permits(ALL_MODULES)?;
    let fx = fixture_with_permits(ALL_MODULES, &permits)?;
    let token = login(&fx.router, ANALYST).await?;
    for path in DHCP_QUERIES {
        assert_eq!(
            status(&fx.router, "GET", path, Some(&token)).await?,
            StatusCode::TOO_MANY_REQUESTS,
            "{path}"
        );
    }
    Ok(())
}


#[tokio::test]
async fn the_compliance_routes_share_the_semaphore_and_answer_429_when_it_is_empty() -> TestResult {
    let permits = empty_permits(ALL_MODULES)?;
    let fx = fixture_with_permits(ALL_MODULES, &permits)?;
    let token = login(&fx.router, ANALYST).await?;
    for path in COMPLIANCE_QUERIES {
        assert_eq!(
            status(&fx.router, "GET", path, Some(&token)).await?,
            StatusCode::TOO_MANY_REQUESTS,
            "{path}"
        );
    }
    Ok(())
}


#[tokio::test]
async fn the_vulnerabilities_routes_share_the_semaphore_and_answer_429_when_it_is_empty() -> TestResult {
    let permits = empty_permits(ALL_MODULES)?;
    let fx = fixture_with_permits(ALL_MODULES, &permits)?;
    let token = login(&fx.router, ANALYST).await?;
    for path in VULN_QUERIES {
        assert_eq!(
            status(&fx.router, "GET", path, Some(&token)).await?,
            StatusCode::TOO_MANY_REQUESTS,
            "{path}"
        );
    }
    Ok(())
}


#[tokio::test]
async fn the_longest_module_list_is_served_and_the_document_lists_every_path() -> TestResult {
    assert!(ALL_MODULES.len() <= MAX_MODULES_CHARS);
    let fx = fixture(ALL_MODULES)?;
    let fx_document_token = login(&fx.router, ANALYST).await?;
    let document = body_json(call(&fx.router, "GET", "/openapi.json", Some(&fx_document_token), Body::empty()).await?).await?;
    let paths = document.get("paths").ok_or("no paths")?;
    for (path, _module) in ROUTES {
        assert!(paths.get(path).is_some(), "{path}");
    }
    assert!(paths.get("/remote-shell/sessions").is_some());
    assert!(paths.get("/posture/accounts/{account}/findings").is_some());
    assert!(paths.get("/grc/reports").is_some());
    assert!(paths.get(BACKUP_PATH).is_some());
    assert!(paths.get("/grc/reports/{id}").is_some());
    assert!(paths.get("/attack-paths/reports").is_some());
    assert!(paths.get("/attack-paths/reports/{id}").is_some());
    Ok(())
}


const UNSELECTED_FIRST: [&str; 7] = [
    "/cases",
    "/cases/abc",
    "/assets",
    "/assets/abc",
    "/risk/entities",
    "/risk/entities/host/web01",
    "/hunts/findings",
];


const UNSELECTED_SECOND: [&str; 14] = [
    "/certificates",
    "/certificates/abc",
    "/oncall/alerts",
    "/oncall/alerts/abc",
    "/dhcp/leases/at",
    "/dhcp/leases/mac",
    "/compliance/state",
    "/compliance/assets/web01",
    "/vulnerabilities/findings",
    "/vulnerabilities/assets/web01",
    "/vulnerabilities/systems",
    "/remote-shell/sessions",
    "/remote-shell/sessions/abc",
    POSTURE_PATH,
];


const UNSELECTED_THIRD: [&str; 5] = [
    "/grc/reports",
    "/grc/reports/1",
    "/attack-paths/reports",
    "/attack-paths/reports/1",
    BACKUP_PATH,
];


async fn assert_denied_by_default(modules: &str, paths: &[&str]) -> TestResult {
    let fx = fixture(modules)?;
    let token = login(&fx.router, ANALYST).await?;
    assert!(!denied(status(&fx.router, "GET", "/alerts", Some(&token)).await?));
    for path in paths {
        assert_eq!(status(&fx.router, "GET", path, Some(&token)).await?, StatusCode::FORBIDDEN, "{path}");
        assert_eq!(status(&fx.router, "GET", path, None).await?, StatusCode::UNAUTHORIZED, "{path}");
    }
    Ok(())
}


#[tokio::test]
async fn an_unselected_module_is_denied_by_default() -> TestResult {
    assert_denied_by_default("alerts", &UNSELECTED_FIRST).await?;
    assert_denied_by_default("alerts", &UNSELECTED_SECOND).await?;
    assert_denied_by_default("alerts", &UNSELECTED_THIRD).await
}


#[tokio::test]
async fn other_methods_are_denied_on_every_module_route() -> TestResult {
    for (path, _module) in ROUTES {
        let fx = fixture(ALL_MODULES)?;
        let token = login(&fx.router, ANALYST).await?;
        for method in ["HEAD", "PUT", "POST", "DELETE"] {
            assert!(denied(status(&fx.router, method, path, Some(&token)).await?), "{method} {path}");
        }
    }
    Ok(())
}


#[tokio::test]
async fn the_document_lists_the_selected_modules_only() -> TestResult {
    let fx = fixture("alerts,cases")?;
    let fx_document_token = login(&fx.router, ANALYST).await?;
    let document = body_json(call(&fx.router, "GET", "/openapi.json", Some(&fx_document_token), Body::empty()).await?).await?;
    let paths = document.get("paths").ok_or("no paths")?;
    assert!(paths.get("/alerts").is_some() && paths.get("/cases").is_some());
    assert!(paths.get("/assets").is_none());
    Ok(())
}


#[tokio::test]
async fn risk_alone_is_mounted_and_an_unknown_risk_path_is_404() -> TestResult {
    let fx = fixture("risk")?;
    let token = login(&fx.router, ANALYST).await?;
    let code = status(&fx.router, "GET", "/risk/entities", Some(&token)).await?;
    assert!(!denied(code) && code != StatusCode::NOT_FOUND, "{code}");
    assert_eq!(
        status(&fx.router, "GET", "/risk/entities/nokind/x", Some(&token)).await?,
        StatusCode::NOT_FOUND
    );
    assert_eq!(status(&fx.router, "GET", "/alerts", Some(&token)).await?, StatusCode::FORBIDDEN);
    let reader = login(&fx.router, READER).await?;
    assert_eq!(status(&fx.router, "GET", "/risk/entities", Some(&reader)).await?, StatusCode::FORBIDDEN);
    Ok(())
}


#[tokio::test]
async fn the_document_lists_the_risk_paths_when_selected() -> TestResult {
    let fx = fixture("alerts,risk")?;
    let fx_document_token = login(&fx.router, ANALYST).await?;
    let document = body_json(call(&fx.router, "GET", "/openapi.json", Some(&fx_document_token), Body::empty()).await?).await?;
    let paths = document.get("paths").ok_or("no paths")?;
    assert!(paths.get("/risk/entities").is_some() && paths.get("/alerts").is_some());
    Ok(())
}


#[tokio::test]
async fn the_remote_shell_routes_need_audit_read_and_share_the_semaphore() -> TestResult {
    let fx = fixture(ALL_MODULES)?;
    let analyst = login(&fx.router, ANALYST).await?;
    for path in SHELL_PATHS {
        assert_eq!(status(&fx.router, "GET", path, Some(&analyst)).await?, StatusCode::FORBIDDEN, "{path}");
        assert_eq!(status(&fx.router, "GET", path, None).await?, StatusCode::UNAUTHORIZED, "{path}");
    }
    let holder = login(&fx.router, AUDITOR).await?;
    for path in SHELL_PATHS {
        let code = status(&fx.router, "GET", path, Some(&holder)).await?;
        assert!(!denied(code) && code != StatusCode::NOT_FOUND, "{path} {code}");
    }
    let permits = empty_permits(ALL_MODULES)?;
    let limited = fixture_with_permits(ALL_MODULES, &permits)?;
    let auditor = login(&limited.router, AUDITOR).await?;
    for path in SHELL_PATHS {
        assert_eq!(
            status(&limited.router, "GET", path, Some(&auditor)).await?,
            StatusCode::TOO_MANY_REQUESTS,
            "{path}"
        );
    }
    Ok(())
}


#[tokio::test]
async fn the_remote_shell_routes_reject_other_methods() -> TestResult {
    let fx = fixture(ALL_MODULES)?;
    let auditor = login(&fx.router, AUDITOR).await?;
    for path in SHELL_PATHS {
        for method in ["HEAD", "PUT", "POST", "DELETE"] {
            assert!(denied(status(&fx.router, method, path, Some(&auditor)).await?), "{method} {path}");
        }
    }
    Ok(())
}


#[tokio::test]
async fn the_posture_route_needs_cmdb_read_and_shares_the_semaphore() -> TestResult {
    let fx = fixture(ALL_MODULES)?;
    assert_eq!(status(&fx.router, "GET", POSTURE_PATH, None).await?, StatusCode::UNAUTHORIZED);
    let reader = login(&fx.router, READER).await?;
    assert_eq!(status(&fx.router, "GET", POSTURE_PATH, Some(&reader)).await?, StatusCode::FORBIDDEN);
    let analyst = login(&fx.router, ANALYST).await?;
    let code = status(&fx.router, "GET", POSTURE_PATH, Some(&analyst)).await?;
    assert!(!denied(code) && code != StatusCode::NOT_FOUND, "{code}");
    let permits = empty_permits(ALL_MODULES)?;
    let limited = fixture_with_permits(ALL_MODULES, &permits)?;
    let token = login(&limited.router, ANALYST).await?;
    assert_eq!(
        status(&limited.router, "GET", POSTURE_PATH, Some(&token)).await?,
        StatusCode::TOO_MANY_REQUESTS
    );
    Ok(())
}


#[tokio::test]
async fn the_cmdb_write_route_is_401_without_a_session_and_403_for_an_analyst() -> TestResult {
    let fx = fixture(ALL_MODULES)?;
    assert_eq!(status(&fx.router, "POST", OBSERVATIONS_PATH, None).await?, StatusCode::UNAUTHORIZED);
    let analyst = login(&fx.router, ANALYST).await?;
    assert_eq!(
        status(&fx.router, "POST", OBSERVATIONS_PATH, Some(&analyst)).await?,
        StatusCode::FORBIDDEN
    );
    let reader = login(&fx.router, READER).await?;
    assert_eq!(status(&fx.router, "POST", OBSERVATIONS_PATH, Some(&reader)).await?, StatusCode::FORBIDDEN);
    Ok(())
}


#[tokio::test]
async fn the_posture_route_rejects_other_methods() -> TestResult {
    let fx = fixture(ALL_MODULES)?;
    let analyst = login(&fx.router, ANALYST).await?;
    for method in ["HEAD", "PUT", "POST", "DELETE"] {
        assert!(denied(status(&fx.router, method, POSTURE_PATH, Some(&analyst)).await?), "{method}");
    }
    Ok(())
}


#[tokio::test]
async fn the_grc_and_attack_path_routes_need_their_permission_and_reach_their_backend() -> TestResult {
    let fx = fixture(ALL_MODULES)?;
    let reader = login(&fx.router, READER).await?;
    let analyst = login(&fx.router, ANALYST).await?;
    for path in GRC_PATHS.into_iter().chain(ATTACK_PATHS) {
        assert_eq!(status(&fx.router, "GET", path, None).await?, StatusCode::UNAUTHORIZED, "{path}");
        assert_eq!(status(&fx.router, "GET", path, Some(&reader)).await?, StatusCode::FORBIDDEN, "{path}");
        let code = status(&fx.router, "GET", path, Some(&analyst)).await?;
        assert!(!denied(code) && code != StatusCode::NOT_FOUND, "{path} {code}");
        for method in ["HEAD", "PUT", "POST", "DELETE"] {
            assert!(denied(status(&fx.router, method, path, Some(&analyst)).await?), "{path} {method}");
        }
    }
    Ok(())
}


#[tokio::test]
async fn the_backup_route_needs_backup_read_reaches_its_backend_and_has_its_own_semaphore() -> TestResult {
    let fx = fixture(ALL_MODULES)?;
    let reader = login(&fx.router, READER).await?;
    let analyst = login(&fx.router, ANALYST).await?;
    assert_eq!(status(&fx.router, "GET", BACKUP_PATH, None).await?, StatusCode::UNAUTHORIZED);
    assert_eq!(status(&fx.router, "GET", BACKUP_PATH, Some(&reader)).await?, StatusCode::FORBIDDEN);
    let code = status(&fx.router, "GET", BACKUP_PATH, Some(&analyst)).await?;
    assert!(!denied(code) && code != StatusCode::NOT_FOUND, "{code}");
    for method in ["HEAD", "PUT", "POST", "DELETE"] {
        assert!(denied(status(&fx.router, method, BACKUP_PATH, Some(&analyst)).await?), "{method}");
    }
    let permits = empty_permits(ALL_MODULES)?;
    let limited = fixture_with_permits(ALL_MODULES, &permits)?;
    let token = login(&limited.router, ANALYST).await?;
    assert_eq!(
        status(&limited.router, "GET", BACKUP_PATH, Some(&token)).await?,
        StatusCode::TOO_MANY_REQUESTS
    );
    Ok(())
}


#[tokio::test]
async fn the_grc_and_attack_path_routes_share_the_semaphore_and_answer_429_when_it_is_empty() -> TestResult {
    let permits = empty_permits(ALL_MODULES)?;
    let limited = fixture_with_permits(ALL_MODULES, &permits)?;
    let token = login(&limited.router, ANALYST).await?;
    for path in GRC_PATHS.iter().take(1).chain(ATTACK_PATHS.iter().take(1)).copied() {
        assert_eq!(
            status(&limited.router, "GET", path, Some(&token)).await?,
            StatusCode::TOO_MANY_REQUESTS,
            "{path}"
        );
    }
    Ok(())
}


#[tokio::test]
async fn the_alert_groups_route_follows_the_alerts_module() -> TestResult {
    let selected = fixture("alerts")?;
    let token = login(&selected.router, ANALYST).await?;
    let code = status(&selected.router, "GET", "/alert-groups", Some(&token)).await?;
    assert!(!denied(code) && code != StatusCode::NOT_FOUND, "{code}");
    let selected_document_token = login(&selected.router, ANALYST).await?;
    let document = body_json(call(&selected.router, "GET", "/openapi.json", Some(&selected_document_token), Body::empty()).await?).await?;
    assert!(document.get("paths").and_then(|paths| paths.get("/alert-groups")).is_some());
    let without = fixture("cases")?;
    let other = login(&without.router, ANALYST).await?;
    assert_eq!(
        status(&without.router, "GET", "/alert-groups", Some(&other)).await?,
        StatusCode::FORBIDDEN
    );
    assert_eq!(status(&without.router, "GET", "/alert-groups", None).await?, StatusCode::UNAUTHORIZED);
    let without_document_token = login(&without.router, ANALYST).await?;
    let absent = body_json(call(&without.router, "GET", "/openapi.json", Some(&without_document_token), Body::empty()).await?).await?;
    assert!(absent.get("paths").and_then(|paths| paths.get("/alert-groups")).is_none());
    Ok(())
}


#[tokio::test]
async fn the_playbook_run_routes_need_their_permission_and_reach_their_backend() -> TestResult {
    let fx = fixture(ALL_MODULES)?;
    let reader = login(&fx.router, READER).await?;
    let analyst = login(&fx.router, ANALYST).await?;
    for path in PLAYBOOK_PATHS {
        assert_eq!(status(&fx.router, "GET", path, None).await?, StatusCode::UNAUTHORIZED, "{path}");
        assert_eq!(status(&fx.router, "GET", path, Some(&reader)).await?, StatusCode::FORBIDDEN, "{path}");
        let code = status(&fx.router, "GET", path, Some(&analyst)).await?;
        assert!(!denied(code) && code != StatusCode::NOT_FOUND, "{path} {code}");
        for method in ["HEAD", "PUT", "POST", "DELETE"] {
            assert!(denied(status(&fx.router, method, path, Some(&analyst)).await?), "{path} {method}");
        }
    }
    Ok(())
}


#[tokio::test]
async fn the_playbook_run_routes_share_the_semaphore_and_answer_429_when_it_is_empty() -> TestResult {
    let permits = empty_permits(ALL_MODULES)?;
    let limited = fixture_with_permits(ALL_MODULES, &permits)?;
    let token = login(&limited.router, ANALYST).await?;
    for path in PLAYBOOK_PATHS {
        assert_eq!(
            status(&limited.router, "GET", path, Some(&token)).await?,
            StatusCode::TOO_MANY_REQUESTS,
            "{path}"
        );
    }
    Ok(())
}


#[tokio::test]
async fn the_playbook_run_routes_follow_the_playbooks_module() -> TestResult {
    let without = fixture("alerts")?;
    let token = login(&without.router, ANALYST).await?;
    for path in PLAYBOOK_PATHS {
        assert_eq!(status(&without.router, "GET", path, Some(&token)).await?, StatusCode::FORBIDDEN, "{path}");
        assert_eq!(status(&without.router, "GET", path, None).await?, StatusCode::UNAUTHORIZED, "{path}");
    }
    let without_document_token = login(&without.router, ANALYST).await?;
    let absent = body_json(call(&without.router, "GET", "/openapi.json", Some(&without_document_token), Body::empty()).await?).await?;
    assert!(absent.get("paths").and_then(|paths| paths.get("/playbooks/runs")).is_none());
    let selected = fixture("playbooks")?;
    let selected_document_token = login(&selected.router, ANALYST).await?;
    let document = body_json(call(&selected.router, "GET", "/openapi.json", Some(&selected_document_token), Body::empty()).await?).await?;
    assert!(document.get("paths").and_then(|paths| paths.get("/playbooks/runs")).is_some());
    Ok(())
}
