//! What can be read from the fixed texts of the page and its script; how the script behaves is proved in a real browser only.

use passkey_enrol::limits::{ENROL_CEREMONY_SECONDS, MAX_CLAIMS};
use passkey_enrol::serve::{FINISH_PATH, PAGE_HTML, PAGE_SCRIPT, START_PATH};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::error::Error;


const RETRY_SECONDS: u64 = 180;


const PROMPT_SECONDS: u64 = 285;


const TEXTS: [(&str, &str, &str); 21] = [
    (
        "heading",
        "Create your passkey",
        "Créer votre clé d'accès",
    ),
    (
        "button",
        "Create my passkey",
        "Créer ma clé d'accès",
    ),
    (
        "intro",
        "This page creates a passkey on this device. You will use it to sign in to Ostyr.",
        "Cette page crée une clé d'accès sur cet appareil. Elle vous servira à vous connecter à Ostyr.",
    ),
    (
        "waiting",
        "Follow what your device asks.",
        "Suivez ce que demande votre appareil.",
    ),
    (
        "badLink",
        "Open this page with the whole link, with the part after the # sign.",
        "Ouvrez cette page avec le lien entier, avec la partie après le signe #.",
    ),
    (
        "startRefused",
        "This link was already used, has expired, is incomplete or is still in use. If you opened it less than 5 minutes ago, wait and open it again. Else ask the administrator for a new one.",
        "Ce lien a déjà servi, a expiré, est incomplet ou est encore occupé. Si vous l'avez ouvert il y a moins de 5 minutes, attendez puis ouvrez-le de nouveau. Sinon, demandez-en un autre à l'administrateur.",
    ),
    (
        "startBusy",
        "Too many tries. Wait one minute, then open the same link again.",
        "Trop d'essais. Attendez une minute, puis ouvrez de nouveau le même lien.",
    ),
    (
        "startSilent",
        "Ostyr does not answer now. Wait 5 minutes, then open the same link again.",
        "Ostyr ne répond pas pour le moment. Attendez 5 minutes, puis ouvrez de nouveau le même lien.",
    ),
    (
        "noPasskeys",
        "This browser cannot create a passkey. Use a recent browser.",
        "Ce navigateur ne peut pas créer de clé d'accès. Utilisez un navigateur récent.",
    ),
    (
        "wrongAddress",
        "Open the link exactly as you received it, not with an IP address.",
        "Ouvrez le lien exactement comme vous l'avez reçu, pas avec une adresse IP.",
    ),
    (
        "held",
        "This device already holds a passkey for this account. Try to sign in, or open the link on another device.",
        "Cet appareil a déjà une clé d'accès pour ce compte. Essayez de vous connecter, ou ouvrez le lien sur un autre appareil.",
    ),
    (
        "cancelled",
        "Nothing was created. Press the button to try again.",
        "Rien n'a été créé. Appuyez sur le bouton pour réessayer.",
    ),
    (
        "late",
        "Wait 5 minutes, then open the same link again. A link can be opened 5 times.",
        "Attendez 5 minutes, puis ouvrez de nouveau le même lien. Un lien peut être ouvert 5 fois.",
    ),
    (
        "wrongDevice",
        "This device cannot create the kind of passkey that Ostyr asks for. Use another device, with a screen lock.",
        "Cet appareil ne peut pas créer la clé d'accès demandée. Utilisez un autre appareil, avec un verrouillage d'écran.",
    ),
    (
        "finishRefused",
        "The passkey was not accepted. Ask for a new link. If this device now shows a passkey for Ostyr that does not work, remove it.",
        "La clé d'accès n'a pas été acceptée. Demandez un nouveau lien. Si l'appareil montre maintenant une clé pour Ostyr qui ne marche pas, supprimez-la.",
    ),
    (
        "finishUnknown",
        "It is not known if the passkey was accepted. Try to sign in. If that fails, ask for a new link.",
        "On ne sait pas si la clé d'accès a été acceptée. Essayez de vous connecter. Si cela échoue, demandez un nouveau lien.",
    ),
    (
        "done",
        "Your passkey is ready.",
        "Votre clé d'accès est prête.",
    ),
    (
        "signIn",
        "Sign in to Ostyr",
        "Se connecter à Ostyr",
    ),
    (
        "signInNoAddress",
        "You can now sign in on the Ostyr page.",
        "Vous pouvez maintenant vous connecter sur la page d'Ostyr.",
    ),
    (
        "admin",
        "If you are the administrator: on the server, run the installation again with --new-admin-link; the README has the command.",
        "Si vous êtes l'administrateur : sur le serveur, relancez l'installation avec --new-admin-link ; la commande est dans le README.",
    ),
    (
        "other",
        "Something went wrong. Wait 5 minutes, then open the same link again.",
        "Un problème est survenu. Attendez 5 minutes, puis ouvrez de nouveau le même lien.",
    ),
];


/// The value of one `var` of the script, which is written as JSON.
fn table(name: &str) -> Result<Value, Box<dyn Error>> {
    let (_, rest) = PAGE_SCRIPT.split_once(&format!("var {name} = ")).ok_or("no such table")?;
    let (value, _) = rest.split_once(";\n").ok_or("no end of table")?;
    Ok(serde_json::from_str(value)?)
}


fn keys(value: &Value) -> Result<BTreeSet<&str>, Box<dyn Error>> {
    Ok(value.as_object().ok_or("not a map")?.keys().map(String::as_str).collect())
}


#[test]
fn both_languages_hold_the_same_keys_and_the_agreed_texts() -> Result<(), Box<dyn Error>> {
    let texts = table("TEXTS")?;
    assert_eq!(keys(&texts)?, BTreeSet::from(["en", "fr"]));
    let english = texts.get("en").ok_or("no English")?;
    let french = texts.get("fr").ok_or("no French")?;
    let expected: BTreeSet<&str> = TEXTS.iter().map(|(key, _, _)| *key).collect();
    assert_eq!(keys(english)?, expected);
    assert_eq!(keys(french)?, expected);
    for (key, en, fr) in TEXTS {
        assert_eq!(english.get(key).and_then(Value::as_str), Some(en), "{key}");
        assert_eq!(french.get(key).and_then(Value::as_str), Some(fr), "{key}");
    }
    Ok(())
}


#[test]
fn each_cause_has_one_text_and_the_rest_has_the_last_one() -> Result<(), Box<dyn Error>> {
    let causes = table("CAUSES")?;
    let expected = json!({
        "start": {"400": "startRefused", "429": "startBusy", "none": "startSilent"},
        "create": {
            "SecurityError": "wrongAddress",
            "InvalidStateError": "held",
            "NotAllowedError": "cancelled",
            "AbortError": "cancelled",
            "NotSupportedError": "wrongDevice",
            "ConstraintError": "wrongDevice"
        },
        "finish": {"200": "done", "400": "finishRefused", "429": "finishUnknown", "none": "finishUnknown"}
    });
    assert_eq!(causes, expected);
    assert!(PAGE_SCRIPT.contains("CAUSES[step][row] : \"other\";"));
    assert_eq!(table("WITH_ADMIN")?, json!(["startRefused", "finishRefused", "finishUnknown"]));
    assert_eq!(table("WITH_SIGN_IN")?, json!(["done", "held", "finishUnknown"]));
    let known: BTreeSet<&str> = TEXTS.iter().map(|(key, _, _)| *key).collect();
    let named = causes
        .as_object()
        .into_iter()
        .flat_map(|steps| steps.values())
        .filter_map(Value::as_object)
        .flat_map(|rows| rows.values())
        .filter_map(Value::as_str)
        .collect::<BTreeSet<&str>>();
    assert!(named.is_subset(&known), "{named:?}");
    Ok(())
}


#[test]
fn a_new_try_and_the_prompt_end_before_the_server_forgets_the_ceremony() -> Result<(), Box<dyn Error>> {
    let retry = table("RETRY_SECONDS")?.as_u64().ok_or("no number")?;
    let prompt = table("PROMPT_SECONDS")?.as_u64().ok_or("no number")?;
    assert_eq!((retry, prompt), (RETRY_SECONDS, PROMPT_SECONDS));
    assert!(retry < prompt && prompt < ENROL_CEREMONY_SECONDS);
    let late = TEXTS.iter().find(|(key, _, _)| *key == "late").ok_or("no late text")?;
    assert!(late.1.contains(&format!("opened {MAX_CLAIMS} times")) && late.2.contains(&format!("ouvert {MAX_CLAIMS} fois")));
    Ok(())
}


#[test]
fn the_script_writes_text_only_and_knows_two_addresses() -> Result<(), Box<dyn Error>> {
    for sink in [
        "innerHTML",
        "outerHTML",
        "insertAdjacentHTML",
        "document.write",
        "eval",
        "Function(",
        "console",
        "localStorage",
        "sessionStorage",
        "cookie",
        "responseText",
        ".text()",
        ".message",
        "import",
    ] {
        assert!(!PAGE_SCRIPT.contains(sink), "{sink}");
    }
    let addresses: Vec<&str> = PAGE_SCRIPT.split('"').filter(|part| part.starts_with('/') && *part != "/").collect();
    assert_eq!(addresses, vec![FINISH_PATH, START_PATH]);
    assert_eq!(PAGE_SCRIPT.matches("fetch(").count(), 1);
    assert_eq!(PAGE_SCRIPT.matches("return post(\"/enrol/").count(), addresses.len());
    assert_eq!(PAGE_SCRIPT.replace("/\\//g", "").matches("//").count(), 1);
    assert_eq!(PAGE_SCRIPT.matches("signInUrl.indexOf(\"https://\") === 0").count(), 1);
    Ok(())
}


#[test]
fn the_page_without_a_script_speaks_both_languages_and_holds_no_inline_code() -> Result<(), Box<dyn Error>> {
    let (_, rest) = PAGE_HTML.split_once("<noscript>").ok_or("no noscript")?;
    let (inside, _) = rest.split_once("</noscript>").ok_or("no end of noscript")?;
    let english = inside.find("<p lang=\"en\">This page needs JavaScript").ok_or("no English")?;
    let french = inside.find("<p lang=\"fr\">Cette page a besoin de JavaScript").ok_or("no French")?;
    assert!(english < french);
    assert_eq!(PAGE_HTML.matches("<script").count(), 1);
    assert!(PAGE_HTML.contains("<script src=\"/enrol/enrol.js\"></script>"));
    assert!(!PAGE_HTML.contains("style"));
    let tags: Vec<&str> = PAGE_HTML.split('<').filter_map(|part| part.split('>').next()).collect();
    assert!(tags.iter().all(|tag| !tag.contains(" on")), "{tags:?}");
    for id in ["heading", "status", "admin", "create", "sign-in"] {
        assert_eq!(PAGE_HTML.matches(&format!("id=\"{id}\"")).count(), 1, "{id}");
        assert!(PAGE_SCRIPT.contains(&format!("getElementById(\"{id}\")")), "{id}");
    }
    Ok(())
}
