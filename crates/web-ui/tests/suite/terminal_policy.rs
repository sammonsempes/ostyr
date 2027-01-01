use crate::harness::terminal_switched;
use crate::step_up::{rig, send, shot, Reply, Rig, Shot};
use crate::terminal_open::{body_of, created, good_reply, header, page_with, rig_on, FIELDS, OPEN};
use crate::types::{TestError, TestResult};
use axum::body::Body;
use axum::http::StatusCode;
use sha2::{Digest, Sha256};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use web_ui::model::Language;
use web_ui::pages::{STYLESHEET, TERMINAL_SCRIPT, XTERM_SCRIPT, XTERM_STYLE};
use web_ui::routes::{policy_header, CSP, LOGIN_CSP, LOGIN_CSP_PATHS};
use web_ui::strings::text;
use web_ui::terminal::check_origin;
use web_ui::terminal_dial::MAX_WIRE_BYTES;
use web_ui::terminal_page::{socket_source, terminal_policy, TERMINAL_ENDS, TERMINAL_PASTES};
use web_ui::terminal_relay::{TAG_CLOSE, TAG_DATA, TAG_END, TAG_RESIZE};


const POLICY: &str = "content-security-policy";


const NOTICE: &str = include_str!("../../static/xterm-NOTICE.txt");


const ROUTES_SOURCE: &str = include_str!("../../src/routes.rs");


/// Name, content, size and digest of each vendored file, the last two as measured on the published package.
const VENDORED: [(&str, &str, usize, &str); 2] = [
    (
        "xterm.js",
        XTERM_SCRIPT,
        488_663,
        "14903579ff54664cd72f8e8699e6961a6272c21863ec1c3b118cdc8af5d4a972",
    ),
    (
        "xterm.css",
        XTERM_STYLE,
        7_112,
        "854a7c0fb70e8b1a083c16797ab827299fb18744f5ad34f227b48337e33293c6",
    ),
];


/// The whole policy of the terminal's address, written here a second time.
pub fn policy_for(connect: &str) -> String {
    [
        "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; connect-src ",
        connect,
        "; img-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
    ]
    .concat()
}


fn set_origin(rig: &Rig, origin: Option<&str>) {
    rig.state.public_origin.store(Arc::new(origin.map(str::to_owned)));
}


async fn open_page(rig: &Rig) -> Result<Reply, TestError> {
    send(rig, "POST", &shot(rig, OPEN), body_of(&rig.csrf, &FIELDS)).await
}


async fn read(rig: &Rig, path: &str) -> Result<Reply, TestError> {
    send(rig, "GET", &shot(rig, path), Body::empty()).await
}


/// One rig for both origins: the policy follows the setting of the moment, on the page, its refusals and its redirect.
#[tokio::test]
async fn the_address_of_the_terminal_has_its_own_policy_for_the_origin_of_the_moment() -> TestResult {
    let rig = rig_on(created(good_reply())).await?;
    for (origin, connect) in [
        ("https://web.example", "wss://web.example"),
        ("https://soc-1.example:9443", "wss://soc-1.example:9443"),
    ] {
        set_origin(&rig, Some(origin));
        let expected = policy_for(connect);
        let page = open_page(&rig).await?;
        assert_eq!((page.status, header(&page, POLICY)), (StatusCode::OK, expected.as_str()));
        assert_eq!(page.headers.get_all(POLICY).iter().count(), 1);
        let refused = send(&rig, "POST", &shot(&rig, OPEN), body_of("x", &FIELDS)).await?;
        assert_eq!((refused.status, header(&refused, POLICY)), (StatusCode::FORBIDDEN, expected.as_str()));
        let sent_back = read(&rig, OPEN).await?;
        assert_eq!((sent_back.status, header(&sent_back, POLICY)), (StatusCode::SEE_OTHER, expected.as_str()));
        assert_eq!(header(&read(&rig, "/terminal/open?x=1").await?, POLICY), expected);
    }
    set_origin(&rig, None);
    let off = open_page(&rig).await?;
    assert_eq!((off.status, header(&off, POLICY)), (StatusCode::NOT_FOUND, CSP));
    Ok(())
}


/// Every route and the addresses beside the one of the terminal, with the terminal on and off.
#[tokio::test]
async fn no_other_address_has_the_policy_of_the_terminal() -> TestResult {
    let rig = rig(created(good_reply())).await?;
    let routes: Vec<&str> = ROUTES_SOURCE
        .lines()
        .filter_map(|line| line.trim().strip_prefix(".route(\"")?.split_once("\", "))
        .map(|(path, _)| path)
        .filter(|path| *path != OPEN)
        .collect();
    assert!(routes.contains(&"/terminal") && routes.contains(&"/step-up/shell") && routes.contains(&"/xterm.js"));
    let beside = [
        "/terminal/ws",
        "/terminal/open/",
        "/terminal/openx",
        "/terminal/open/x",
        "/x/terminal/open",
        "/TERMINAL/open",
        "/terminal/%6fpen",
        "/nothing",
    ];
    for terminal in [true, false] {
        terminal_switched(&rig.state, terminal);
        for path in routes.iter().chain(&beside) {
            let address = path.replace(['{', '}'], "");
            let expected = if LOGIN_CSP_PATHS.contains(path) { LOGIN_CSP } else { CSP };
            for method in ["GET", "POST"] {
                let reply = send(&rig, method, &shot(&rig, &address), Body::empty()).await?;
                assert_eq!(header(&reply, POLICY), expected, "{method} {address}");
            }
        }
    }
    assert!(!CSP.contains("wss") && !LOGIN_CSP.contains("wss") && !LOGIN_CSP.contains("unsafe"));
    Ok(())
}


/// `check_origin` accepts each of these, and a policy would read more than one plain name in it.
#[tokio::test]
async fn a_host_that_is_more_than_a_name_opens_no_socket() -> TestResult {
    let rig = rig_on(created(good_reply())).await?;
    let odd = [
        "https://*.example",
        "https://*",
        "https://a;b",
        "https://a,b",
        "https://a'b",
        "https://a_b",
        "https://[2001:db8::1]:9443",
    ];
    for origin in odd {
        check_origin(origin)?;
        set_origin(&rig, Some(origin));
        assert_eq!(header(&open_page(&rig).await?, POLICY), policy_for("'none'"), "{origin}");
        rig.state.handles.lock().map_err(|_| "poisoned")?.clear();
    }
    for never in [
        "http://a",
        "a",
        "",
        "https://",
        "https://:1",
        "https://a:",
        "https://a:1:2",
        "https://a:*",
        "https://a b",
        "https://A",
        "https://a/b",
        "https://\u{e9}",
        "https://a\n",
    ] {
        assert_eq!(socket_source(never), None, "{never:?}");
        assert_eq!(terminal_policy(never), policy_for("'none'"), "{never:?}");
    }
    assert_eq!(socket_source("https://192.0.2.7:9443").as_deref(), Some("wss://192.0.2.7:9443"));
    Ok(())
}


#[test]
fn a_policy_no_header_can_hold_becomes_the_strict_one() -> TestResult {
    assert_eq!(policy_header("default-src 'none'\n"), CSP);
    assert_eq!(policy_header("default-src 'none'"), "default-src 'none'");
    Ok(())
}


#[test]
fn the_vendored_files_are_the_published_ones_and_the_notice_names_them() -> TestResult {
    for (name, content, bytes, digest) in VENDORED {
        assert_eq!(
            (content.len(), format!("{:x}", Sha256::digest(content.as_bytes()))),
            (bytes, digest.to_owned()),
            "{name}"
        );
        let line = NOTICE.lines().find(|line| line.starts_with(&format!("{name} "))).ok_or(name)?;
        assert!(line.ends_with(digest) && line.contains(&format!(" {bytes} ")), "{line}");
    }
    for words in [
        "@xterm/xterm 6.0.0 (MIT)",
        "https://registry.npmjs.org/@xterm/xterm/-/xterm-6.0.0.tgz",
        "sha512-TQwDdQGtwwDt+2cgKDLn0IRaSxYu1tSUjgKarSDkUM0ZNiSRXFpjxEsvc/Zgc5kq5omJ+V0a8/kIM2WD3sMOYg==",
        "Copyright (c) 2017-2019, The xterm.js authors",
        "Copyright (c) 2014-2016, SourceLair Private Company",
        "Copyright (c) 2012-2013, Christopher Jeffrey",
        "Copyright (c) Microsoft Corporation. All rights reserved.",
        "The above copyright notice and this permission notice shall be included in\nall copies or substantial portions of the Software.",
        "THE SOFTWARE IS PROVIDED \"AS IS\"",
    ] {
        assert!(NOTICE.contains(words), "{words}");
    }
    Ok(())
}


/// Without a session and whatever the two settings are, as the script of the passkey step.
#[tokio::test]
async fn the_library_is_served_with_its_type_and_the_usual_headers() -> TestResult {
    let rig = rig(created(good_reply())).await?;
    let anonymous = |path: &str| Shot {
        path: path.to_owned(),
        cookies: Vec::new(),
        tokens: Vec::new(),
    };
    for on in [false, true] {
        rig.state.passkey.store(on, Ordering::SeqCst);
        terminal_switched(&rig.state, on);
        for (path, kind, content) in [
            ("/xterm.js", "text/javascript; charset=utf-8", XTERM_SCRIPT),
            ("/xterm.css", "text/css; charset=utf-8", XTERM_STYLE),
            ("/terminal.js", "text/javascript; charset=utf-8", TERMINAL_SCRIPT),
        ] {
            let served = send(&rig, "GET", &anonymous(path), Body::empty()).await?;
            assert!(served.status == StatusCode::OK && served.body == content, "{path}");
            for (name, value) in [
                ("content-type", kind),
                ("x-content-type-options", "nosniff"),
                ("x-frame-options", "DENY"),
                ("cache-control", "no-store"),
                ("referrer-policy", "no-referrer"),
                ("strict-transport-security", "max-age=31536000; includeSubDomains"),
                (POLICY, CSP),
            ] {
                assert_eq!(header(&served, name), value, "{path} {name}");
            }
            let written = send(&rig, "POST", &anonymous(path), Body::empty()).await?;
            assert_eq!(written.status, StatusCode::METHOD_NOT_ALLOWED, "{path}");
        }
        for absent in ["/xterm.js.map", "/xterm-NOTICE.txt", "/static/xterm.js", "/xterm.js/"] {
            let reply = send(&rig, "GET", &anonymous(absent), Body::empty()).await?;
            assert_eq!(reply.status, StatusCode::NOT_FOUND, "{absent}");
        }
    }
    Ok(())
}


/// Every tag of the page with its attributes, without the texts between them.
fn tags_of(page: &str) -> Vec<&str> {
    page.split('<')
        .skip(1)
        .filter_map(|part| part.split_once('>').map(|(tag, _)| tag))
        .collect()
}


#[tokio::test]
async fn the_page_runs_files_of_ours_only_and_loads_them_in_order() -> TestResult {
    let rig = rig_on(created(good_reply())).await?;
    let page = open_page(&rig).await?.body;
    let tags = tags_of(&page);
    let scripts: Vec<&str> = tags.iter().copied().filter(|tag| tag.starts_with("script")).collect();
    assert_eq!(scripts, ["script src=\"/xterm.js\"", "script src=\"/terminal.js\""]);
    assert!(
        page.ends_with("<script src=\"/xterm.js\"></script><script src=\"/terminal.js\"></script></main></body></html>"),
        "{page}"
    );
    let sheets: Vec<&str> = tags.iter().copied().filter(|tag| tag.starts_with("link")).collect();
    assert_eq!(
        sheets,
        [
            "link rel=\"stylesheet\" href=\"/style.css\"",
            "link rel=\"stylesheet\" href=\"/xterm.css\""
        ]
    );
    for tag in &tags {
        let inline = tag.split(' ').skip(1).any(|part| part.starts_with("on") || part.starts_with("style"));
        assert!(!inline && *tag != "style" && !tag.contains("javascript:"), "{tag}");
    }
    let places: Vec<usize> = [
        "<h1>Machine asked for: srv-1.lan</h1>",
        "<div>The machine writes everything inside the frame below. Ostyr never asks for a password or a passkey there.</div>",
        "<div>Tab and Escape go to the machine. Ctrl+Shift+V pastes. Ctrl+Shift+Up moves to the Close button. Screen readers are not supported.</div>",
        "id=\"terminal-waiting\"",
        "id=\"terminal-end-general\"",
        "id=\"terminal-paste-large\"",
        "<button id=\"terminal-close\" type=\"button\">Close the terminal</button>",
        "href=\"/xterm.css\"",
        "<div id=\"terminal\" data-handle=\"",
        "<script src",
    ]
    .into_iter()
    .map(|part| page.find(part).ok_or(part))
    .collect::<Result<_, _>>()?;
    assert!(places.is_sorted(), "{places:?}");
    let french = page_with(Language::French, "srv-1");
    assert!(french.contains("Ostyr n'y demande jamais de mot de passe ni de clé d'accès."));
    Ok(())
}


/// What the script looks for on the page is there once, in both languages; the lines of a paste are hidden and no end is one of them.
#[test]
fn the_page_has_what_the_script_asks_for() -> TestResult {
    for language in [Language::English, Language::French] {
        let page = page_with(language, "srv-1");
        for (refusal, key) in TERMINAL_PASTES {
            let line = maud::html! { div class="notice" id=(format!("terminal-paste-{refusal}")) data-paste hidden { (text(language, key)) } }.0;
            assert_eq!(page.matches(&line).count(), 1, "{refusal}: {page}");
            assert!(TERMINAL_SCRIPT.contains(&format!("show(\"terminal-paste-{refusal}\");")), "{refusal}");
        }
        assert_eq!(page.matches("data-paste").count(), TERMINAL_PASTES.len());
        let question = maud::html! { div id="terminal-paste-lines" hidden { (text(language, "terminal_paste_lines")) } }.0;
        assert_eq!(page.matches(&question).count(), 1, "{page}");
        for id in ["terminal", "terminal-paste-lines", "terminal-close", "terminal-waiting"] {
            assert_eq!(page.matches(&format!("id=\"{id}\"")).count(), 1, "{id}");
            assert!(TERMINAL_SCRIPT.contains(&format!("document.getElementById(\"{id}\")")), "{id}");
        }
    }
    for own in ["general", "refused", "lost", "flood"] {
        assert!(TERMINAL_ENDS.iter().any(|(end, _)| *end == own) && TERMINAL_SCRIPT.contains(own), "{own}");
    }
    Ok(())
}


/// The doors of the library stay shut, and the page is written with fixed lines only.
#[test]
fn the_script_never_names_what_could_open_a_door() -> TestResult {
    for forbidden in [
        "windowOptions",
        "allowProposedApi",
        "onTitleChange",
        "registerOscHandler",
        "registerDcsHandler",
        "loadAddon",
        "clipboard.",
        "navigator",
        "document.title",
        "document.cookie",
        "window.open",
        "http://",
        "https://",
        "ws://",
        "eval",
        "Function(",
        "innerHTML",
        "outerHTML",
        "insertAdjacent",
        "document.write",
        "Storage",
        "indexedDB",
        "console",
        "postMessage",
        "fetch",
        "import",
        "_core",
        "/*",
    ] {
        assert!(!TERMINAL_SCRIPT.contains(forbidden), "{forbidden}");
    }
    assert!(TERMINAL_SCRIPT.lines().all(|line| !line.trim_start().starts_with("//")));
    assert_eq!(TERMINAL_SCRIPT.matches("new WebSocket(").count(), 1);
    assert_eq!(TERMINAL_SCRIPT.matches("location").count(), 1);
    Ok(())
}


/// Words only: what each of these does is shown in a real browser, never here.
#[test]
fn the_script_keeps_each_of_its_guards() -> TestResult {
    for kept in [
        "\"use strict\";",
        "linkHandler: { activate: function () {} },",
        "logLevel: \"off\",",
        "scrollback: 1000",
        "[\"I\", \"L\", \"M\", \"S\", \"T\", \"Z\", \"b\"].forEach",
        "return params[0] > REPEATS || (final === \"b\" && longCell(REPEATED_CHARACTERS));",
        "if (longCell(CELL_CHARACTERS)) {",
        "var REPEATS = 1000;",
        "var PIECE_BYTES = 256;",
        "var REPEATED_CHARACTERS = 32;",
        "var CELL_CHARACTERS = 4096;",
        "var CONTROL = /[\\u0000-\\u0008\\u000b\\u000c\\u000e-\\u001f\\u007f-\\u009f]/;",
        "var PASTE_BYTES = 1024 * 1024;",
        "var WAITING_BYTES = 32 * 1024 * 1024;",
        "var WAITING_MESSAGES = 8192;",
        "frame.addEventListener(\"paste\", paste, true);",
        "\"wss://\" + location.host + \"/terminal/ws?handle=\" + handle",
        "/^[0-9a-f]{32}$/.test(handle)",
        "addEventListener(\"pagehide\"",
        "addEventListener(\"beforeunload\"",
    ] {
        assert_eq!(TERMINAL_SCRIPT.matches(kept).count(), 1, "{kept}");
    }
    let bytes = format!("var MESSAGE_BYTES = {};", MAX_WIRE_BYTES - 1);
    assert!(TERMINAL_SCRIPT.contains(&bytes), "{bytes}");
    for (name, tag) in [("DATA", TAG_DATA), ("SIZE", TAG_RESIZE), ("CLOSE", TAG_CLOSE), ("END", TAG_END)] {
        assert!(TERMINAL_SCRIPT.contains(&format!("var {name} = {tag};")), "{name}");
    }
    let removed = TERMINAL_SCRIPT
        .find("frame.removeAttribute(\"data-handle\");")
        .ok_or("the handle stays")?;
    let guarded = TERMINAL_SCRIPT.find("\n    guardRepeats();").ok_or("no guard")?;
    let opened = TERMINAL_SCRIPT.find("terminal.open(frame);").ok_or("never opened")?;
    let joined = TERMINAL_SCRIPT.find("{ join(handle); }").ok_or("never joined")?;
    assert!(removed < guarded && guarded < opened && opened < joined);
    Ok(())
}


/// The box keeps its size whatever the library puts in it, and our rule for a text area does not reach the library's.
#[test]
fn the_frame_has_a_height_of_its_own() -> TestResult {
    assert!(STYLESHEET.contains("textarea{display:block;width:100%;min-height:6rem}"));
    for rule in [
        "#terminal{height:70vh;overflow:hidden;contain:strict}",
        ".xterm .xterm-helper-textarea{min-height:0}",
    ] {
        assert!(STYLESHEET.contains(rule), "{rule}");
    }
    Ok(())
}
