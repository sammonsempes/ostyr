use crate::harness::{fire, get, harness, harness_custom, login_body, login_csrf, post_form, Harness, Req, LIMITS};
use crate::stub::Mode;
use crate::types::{TestError, TestResult};
use axum::body::Body;
use axum::http::{Request, StatusCode};
use core_api::config::parse_forwarders;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::Ordering;
use std::sync::{Arc, PoisonError};
use tower::ServiceExt;
use web_ui::model::WebLimits;


const LISTED: &str = "127.0.0.0/24";


const LOGIN_MAX: u32 = 2;


const SOURCE_A: &str = "for=192.0.2.1";


const SOURCE_B: &str = "for=192.0.2.2";


const MAPPED_LOOPBACK: Ipv6Addr = Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0x7f00, 1);


const OUTSIDE: Ipv4Addr = Ipv4Addr::new(10, 9, 9, 9);


fn trust(rig: &Harness, text: &str) -> Result<(), TestError> {
    rig.state.forwarders.store(Arc::new(parse_forwarders(text)?));
    Ok(())
}


fn header_pairs(headers: &[(&str, &str)]) -> Vec<(String, String)> {
    headers.iter().map(|(name, value)| ((*name).to_owned(), (*value).to_owned())).collect()
}


fn named(headers: &[(&str, &str)]) -> Req {
    Req {
        headers: header_pairs(headers),
        ..get("/style.css")
    }
}


fn attempt(headers: &[(&str, &str)]) -> Req {
    Req {
        headers: header_pairs(headers),
        ..post_form("/login", Vec::new(), "")
    }
}


fn forwarded_seen(rig: &Harness) -> Vec<Option<String>> {
    rig.stub.state.forwarded.lock().unwrap_or_else(PoisonError::into_inner).clone()
}


async fn limited() -> Result<Harness, TestError> {
    let limits = WebLimits {
        login_max: LOGIN_MAX,
        ..LIMITS
    };
    harness_custom(Mode::Normal, core_auth::random::os_random, limits).await
}


#[tokio::test]
async fn one_source_at_its_cap_never_blocks_another_behind_the_same_forwarder() -> TestResult {
    let rig = limited().await?;
    trust(&rig, LISTED)?;
    for _attempt in 0..LOGIN_MAX {
        assert_eq!(fire(&rig, attempt(&[("forwarded", SOURCE_A)])).await?.status, StatusCode::FORBIDDEN);
    }
    assert_eq!(
        fire(&rig, attempt(&[("forwarded", SOURCE_A)])).await?.status,
        StatusCode::TOO_MANY_REQUESTS
    );
    assert_eq!(fire(&rig, attempt(&[("forwarded", SOURCE_B)])).await?.status, StatusCode::FORBIDDEN);
    rig.clock.store(LIMITS.login_window_seconds, Ordering::SeqCst);
    assert_eq!(fire(&rig, attempt(&[("forwarded", SOURCE_A)])).await?.status, StatusCode::FORBIDDEN);
    Ok(())
}


#[tokio::test]
async fn an_unlisted_peer_is_counted_under_its_own_address_and_its_headers_are_counted() -> TestResult {
    let rig = limited().await?;
    let ignored = u64::from(LOGIN_MAX) + 1;
    for header in ["for=10.0.0.1", "for=10.0.0.2"] {
        assert_eq!(fire(&rig, attempt(&[("forwarded", header)])).await?.status, StatusCode::FORBIDDEN);
    }
    assert_eq!(
        fire(&rig, attempt(&[("x-forwarded-for", "10.0.0.3")])).await?.status,
        StatusCode::TOO_MANY_REQUESTS
    );
    assert_eq!(rig.state.ignored_forwarding.load(Ordering::SeqCst), ignored);
    assert_eq!(fire(&rig, get("/style.css")).await?.status, StatusCode::OK);
    assert_eq!(rig.state.ignored_forwarding.load(Ordering::SeqCst), ignored);
    assert_eq!(rig.state.refused_forwarding.load(Ordering::SeqCst), 0);
    Ok(())
}


#[tokio::test]
async fn a_listed_peer_must_name_the_client_with_one_plain_element() -> TestResult {
    let rig = harness(Mode::Normal).await?;
    trust(&rig, LISTED)?;
    assert_eq!(fire(&rig, named(&[("forwarded", "for=0.0.0.0")])).await?.status, StatusCode::OK);
    let refused = [
        Vec::new(),
        vec![("forwarded", "for=::1")],
        vec![("forwarded", "for=_hidden")],
        vec![("forwarded", "for=192.0.2.1;for=192.0.2.2")],
        vec![("forwarded", "for=192.0.2.1"), ("forwarded", "for=192.0.2.2")],
        vec![("forwarded", "for=192.0.2.1, for=192.0.2.2")],
        vec![("x-forwarded-for", "192.0.2.1")],
    ];
    for headers in &refused {
        assert_eq!(fire(&rig, named(headers)).await?.status, StatusCode::BAD_REQUEST, "{headers:?}");
    }
    assert_eq!(rig.state.refused_forwarding.load(Ordering::SeqCst), refused.len() as u64);
    assert_eq!(rig.state.ignored_forwarding.load(Ordering::SeqCst), 0);
    assert_eq!(fire(&rig, named(&[("forwarded", "for=\"[2001:db8::1]\"")])).await?.status, StatusCode::OK);
    Ok(())
}


#[tokio::test]
async fn a_mapped_ipv4_peer_matches_an_ipv4_entry() -> TestResult {
    let rig = harness(Mode::Normal).await?;
    trust(&rig, LISTED)?;
    let mapped = Req {
        peer: Some(IpAddr::V6(MAPPED_LOOPBACK)),
        ..get("/style.css")
    };
    assert_eq!(fire(&rig, mapped).await?.status, StatusCode::BAD_REQUEST);
    let outside = Req {
        peer: Some(IpAddr::V4(OUTSIDE)),
        ..get("/style.css")
    };
    assert_eq!(fire(&rig, outside).await?.status, StatusCode::OK);
    Ok(())
}


#[tokio::test]
async fn the_api_receives_the_address_rendered_from_the_parsed_value() -> TestResult {
    let rig = harness(Mode::Normal).await?;
    let csrf = login_csrf(&rig).await?;
    trust(&rig, LISTED)?;
    let request = Req {
        headers: header_pairs(&[("forwarded", "for=\"192.0.2.9\"")]),
        ..post_form(
            "/login",
            vec![format!("__Host-ostyr_login={csrf}")],
            &login_body(&csrf, "alice", "secret"),
        )
    };
    assert_eq!(fire(&rig, request).await?.status, StatusCode::SEE_OTHER);
    assert_eq!(forwarded_seen(&rig), vec![Some("for=192.0.2.9".to_owned())]);
    Ok(())
}


#[tokio::test]
async fn a_request_without_a_connection_address_is_passed_on_unchanged() -> TestResult {
    let rig = harness(Mode::Normal).await?;
    trust(&rig, LISTED)?;
    let request = Request::builder().uri("/style.css").body(Body::empty())?;
    assert_eq!(rig.router.clone().oneshot(request).await?.status(), StatusCode::OK);
    Ok(())
}


#[tokio::test]
async fn a_trusted_forwarder_without_forwarded_gets_400_on_health() -> TestResult {
    let rig = harness(Mode::Normal).await?;
    trust(&rig, LISTED)?;
    let bare = Req {
        headers: Vec::new(),
        ..get("/health")
    };
    assert_eq!(fire(&rig, bare).await?.status, StatusCode::BAD_REQUEST);
    let named_health = Req {
        headers: header_pairs(&[("forwarded", SOURCE_A)]),
        ..get("/health")
    };
    assert_eq!(fire(&rig, named_health).await?.status, StatusCode::OK);
    Ok(())
}
