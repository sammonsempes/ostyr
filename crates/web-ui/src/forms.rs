use crate::api::{
    events_window, observable_text, parse_dhcp_address, parse_dhcp_mac, parse_dhcp_time, parse_dhcp_window, shell_open_filter, status_text,
    table_row, valid_events_dataset, valid_events_host, valid_events_text, valid_id, valid_posture_account, valid_report_framework,
    valid_shell_filter_requester, valid_shell_reference, valid_state_id, verdict_filter, DEFAULT_EVENTS_WINDOW, DHCP_MAX_TIME_CHARS, EVENTS_WINDOWS,
    ID_LENGTH, MAX_COMMENT_CHARS, MAX_EVENTS_DATASET_BYTES, MAX_EVENTS_HOST_BYTES, MAX_EVENTS_TEXT_BYTES, MAX_NOTE_CHARS, MAX_OBSERVABLE_CHARS,
    MAX_POSTURE_ACCOUNT_BYTES, MAX_REPORT_FRAMEWORK_CHARS, MAX_SHELL_REFERENCE_BYTES, MAX_SHELL_SUBJECT_BYTES, MAX_SOURCE_CHARS, MAX_STATE_ID_CHARS,
    MAX_STATUS_NOTE_CHARS, MAX_STATUS_SERVICE_CHARS, MAX_STATUS_TITLE_CHARS, OBSERVABLE_IOCS, OBSERVABLE_KINDS, OBSERVABLE_PAPS, OBSERVABLE_TLPS,
    SHELL_OPEN_ONLY, VERDICT_DEFAULT,
};
use crate::model::Language;
use crate::routes::{comment_shaped, field, triage_note, triage_version};
use crate::strings::{checked_action, checked_triage_status, text, ACTIONS, CLOSE_ACTION, REOPEN_ACTION, START_ACTION};
use crate::types::{Form, TextTable};
use maud::{html, Markup};


/// How a field is drawn.
#[derive(Clone, Copy)]
pub enum Control {
    Line {
        pattern: Option<&'static str>,
    },
    /// A line whose text the browser must not remember.
    Private,
    Area,
    Check,
    Choice {
        options: &'static TextTable,
        preset: &'static str,
        translated: bool,
    },
    Hidden,
}


/// One field of a form: `valid` is the check of the handler, told apart per field so that a refusal can name it.
pub struct FormField {
    pub name: &'static str,
    pub label: &'static str,
    pub control: Control,
    pub max: usize,
    pub required: bool,
    pub rule: &'static str,
    pub valid: fn(&Form) -> bool,
    pub hint: Option<(&'static str, &'static str)>,
}


/// A form as it is drawn, blank on its page and again when it is refused.
pub struct FormSpec {
    pub title: &'static str,
    pub method: &'static str,
    pub submit: &'static str,
    pub fields: &'static [FormField],
}


/// A submitted form: what was typed and where it goes when it is sent again.
pub struct Draft<'form> {
    pub spec: &'static FormSpec,
    pub action: String,
    pub values: &'form Form,
}


pub const POST: &str = "post";


pub const GET: &str = "get";


pub const LINE: Control = Control::Line { pattern: None };


/// The value of a ticked box.
pub const CHECKED: &str = "on";


/// Room for any spelling of an address or of a hardware address.
pub const MAX_LOOKUP_CHARS: usize = 64;


pub const TRIAGE_CHOICES: [(&str, &str); 3] = [
    ("acknowledged", "triage_acknowledged"),
    ("closed", "triage_closed"),
    ("false_positive", "triage_false_positive"),
];


pub const RESOLUTION_CHOICES: [(&str, &str); 5] = [
    ("true_positive", "res_true_positive"),
    ("false_positive", "res_false_positive"),
    ("benign", "res_benign"),
    ("duplicate", "res_duplicate"),
    ("other", "res_other"),
];


pub const VERDICT_CHOICES: [(&str, &str); 5] = [
    ("fail", "verdict_fail"),
    ("error", "verdict_error"),
    ("excepted", "verdict_excepted"),
    ("pass", "verdict_pass"),
    ("all", "verdict_all"),
];


pub const SHELL_OPEN_CHOICES: [(&str, &str); 2] = [("", "shell_open_any"), (SHELL_OPEN_ONLY, "shell_open_only")];


pub const FIELD: FormField = FormField {
    name: "",
    label: "",
    control: LINE,
    max: 0,
    required: true,
    rule: "",
    valid: |_form| true,
    hint: None,
};


pub const fn choice(options: &'static TextTable, preset: &'static str, translated: bool) -> Control {
    Control::Choice { options, preset, translated }
}


/// An optional text of a search form: absent or empty is no filter.
pub fn optional_valid(form: &Form, name: &str, valid: fn(&str) -> bool) -> bool {
    let value = field(form, name);
    value.is_empty() || valid(value)
}


/// The end of a lookup: a time, and with a start that is one too a window of the API's grammar; a bad start is named alone.
pub fn window_end_valid(form: &Form) -> bool {
    let (from, to) = (Some(field(form, "from")), Some(field(form, "to")));
    parse_dhcp_time(to).is_some() && (parse_dhcp_time(from).is_none() || parse_dhcp_window(from, to).is_some())
}


/// The text the handlers of the status page check: a line break of a browser is one character.
pub fn note_valid(form: &Form) -> bool {
    status_text(&field(form, "internal_note").replace("\r\n", "\n"), MAX_STATUS_NOTE_CHARS, true)
}


/// The version read with the page rides along, absent while the alert is new.
pub static TRIAGE_FORM: FormSpec = FormSpec {
    title: "title_alert",
    method: POST,
    submit: "triage_submit",
    fields: &[
        FormField {
            name: "version",
            control: Control::Hidden,
            valid: |form| triage_version(form).is_some(),
            ..FIELD
        },
        FormField {
            name: "status",
            label: "triage_status",
            control: choice(&TRIAGE_CHOICES, "", true),
            rule: "rule_choice",
            valid: |form| checked_triage_status(field(form, "status")).is_some(),
            ..FIELD
        },
        FormField {
            name: "note",
            label: "triage_note_label",
            control: Control::Area,
            max: MAX_NOTE_CHARS,
            required: false,
            rule: "rule_length",
            valid: |form| triage_note(form).is_some(),
            ..FIELD
        },
    ],
};


pub static START_FORM: FormSpec = FormSpec {
    title: "title_case",
    method: POST,
    submit: "action_start",
    fields: &[FormField {
        name: "action",
        control: Control::Hidden,
        valid: |form| ACTIONS.contains(&field(form, "action")),
        ..FIELD
    }],
};


pub static REOPEN_FORM: FormSpec = FormSpec {
    title: "title_case",
    method: POST,
    submit: "action_reopen",
    fields: &[FormField {
        name: "action",
        control: Control::Hidden,
        valid: |form| ACTIONS.contains(&field(form, "action")),
        ..FIELD
    }],
};


pub static CLOSE_FORM: FormSpec = FormSpec {
    title: "title_case",
    method: POST,
    submit: "action_close",
    fields: &[
        FormField {
            name: "action",
            control: Control::Hidden,
            valid: |form| ACTIONS.contains(&field(form, "action")),
            ..FIELD
        },
        FormField {
            name: "resolution",
            label: "case_resolution",
            control: choice(&RESOLUTION_CHOICES, "", true),
            rule: "rule_choice",
            valid: |form| checked_action(CLOSE_ACTION, Some(field(form, "resolution"))).is_some(),
            ..FIELD
        },
    ],
};


pub static COMMENT_FORM: FormSpec = FormSpec {
    title: "title_case",
    method: POST,
    submit: "comment_submit",
    fields: &[FormField {
        name: "text",
        label: "comment_label",
        control: Control::Area,
        max: MAX_COMMENT_CHARS,
        rule: "rule_comment",
        valid: |form| comment_shaped(field(form, "text")),
        ..FIELD
    }],
};


pub static LINK_FORM: FormSpec = FormSpec {
    title: "title_case",
    method: POST,
    submit: "link_submit",
    fields: &[FormField {
        name: "alert_id",
        label: "link_label",
        control: Control::Line {
            pattern: Some("[0-9a-f]{64}"),
        },
        max: ID_LENGTH,
        rule: "rule_alert_id",
        valid: |form| valid_id(field(form, "alert_id")),
        ..FIELD
    }],
};


pub static OBSERVABLE_FORM: FormSpec = FormSpec {
    title: "title_case",
    method: POST,
    submit: "obs_submit",
    fields: &[
        FormField {
            name: "kind",
            label: "obs_f_kind",
            control: choice(&OBSERVABLE_KINDS, "ip", true),
            rule: "rule_choice",
            valid: |form| table_row(&OBSERVABLE_KINDS, field(form, "kind")).is_some(),
            ..FIELD
        },
        FormField {
            name: "value",
            label: "obs_f_value",
            max: MAX_OBSERVABLE_CHARS,
            rule: "rule_text",
            valid: |form| observable_text(field(form, "value"), MAX_OBSERVABLE_CHARS),
            ..FIELD
        },
        FormField {
            name: "tlp",
            label: "obs_f_tlp",
            control: choice(&OBSERVABLE_TLPS, "amber", false),
            rule: "rule_choice",
            valid: |form| table_row(&OBSERVABLE_TLPS, field(form, "tlp")).is_some(),
            ..FIELD
        },
        FormField {
            name: "pap",
            label: "obs_f_pap",
            control: choice(&OBSERVABLE_PAPS, "amber", false),
            rule: "rule_choice",
            valid: |form| table_row(&OBSERVABLE_PAPS, field(form, "pap")).is_some(),
            ..FIELD
        },
        FormField {
            name: "ioc",
            label: "obs_f_ioc",
            control: choice(&OBSERVABLE_IOCS, "suspected", true),
            rule: "rule_choice",
            valid: |form| table_row(&OBSERVABLE_IOCS, field(form, "ioc")).is_some(),
            ..FIELD
        },
        FormField {
            name: "source",
            label: "obs_f_source",
            max: MAX_SOURCE_CHARS,
            rule: "rule_text",
            valid: |form| observable_text(field(form, "source"), MAX_SOURCE_CHARS),
            ..FIELD
        },
    ],
};


/// The tenant and the start time are never fields.
pub static STATUS_FORM: FormSpec = FormSpec {
    title: "title_status_incident",
    method: POST,
    submit: "status_submit",
    fields: &[
        FormField {
            name: "service",
            label: "status_f_service",
            max: MAX_STATUS_SERVICE_CHARS,
            rule: "rule_text",
            valid: |form| !field(form, "service").is_empty() && status_text(field(form, "service"), MAX_STATUS_SERVICE_CHARS, false),
            ..FIELD
        },
        FormField {
            name: "title",
            label: "status_f_title",
            max: MAX_STATUS_TITLE_CHARS,
            rule: "rule_text",
            valid: |form| !field(form, "title").is_empty() && status_text(field(form, "title"), MAX_STATUS_TITLE_CHARS, false),
            ..FIELD
        },
        FormField {
            name: "published",
            label: "status_f_published",
            control: Control::Check,
            hint: Some(("notice", "status_public_warning")),
            ..FIELD
        },
        FormField {
            name: "internal_note",
            label: "status_f_note",
            control: Control::Area,
            max: MAX_STATUS_NOTE_CHARS,
            required: false,
            rule: "rule_optional",
            valid: note_valid,
            ..FIELD
        },
    ],
};


pub static DESKTOP_FORM: FormSpec = FormSpec {
    title: "title_desktop",
    method: POST,
    submit: "desktop_request_submit",
    fields: &[
        FormField {
            name: "asset",
            label: "desktop_f_asset",
            max: MAX_SHELL_REFERENCE_BYTES,
            rule: "rule_reference",
            valid: |form| valid_shell_reference(field(form, "asset")),
            ..FIELD
        },
        FormField {
            name: "ticket",
            label: "desktop_f_ticket",
            max: MAX_SHELL_REFERENCE_BYTES,
            rule: "rule_reference",
            valid: |form| valid_shell_reference(field(form, "ticket")),
            ..FIELD
        },
    ],
};


pub static EVENTS_FORM: FormSpec = FormSpec {
    title: "title_events",
    method: GET,
    submit: "events_filter",
    fields: &[
        FormField {
            name: "window",
            label: "events_window_label",
            control: choice(&EVENTS_WINDOWS, DEFAULT_EVENTS_WINDOW, true),
            required: false,
            rule: "rule_choice",
            valid: |form| events_window(form.get("window").map_or(DEFAULT_EVENTS_WINDOW, String::as_str)).is_some(),
            ..FIELD
        },
        FormField {
            name: "host",
            label: "events_col_host",
            max: MAX_EVENTS_HOST_BYTES,
            required: false,
            rule: "rule_name",
            valid: |form| optional_valid(form, "host", valid_events_host),
            hint: Some(("hint", "events_host_hint")),
            ..FIELD
        },
    ],
};


/// The search of a text or of a source, which is posted: what is searched never goes in an address.
pub static SEARCH_FORM: FormSpec = FormSpec {
    title: "title_events",
    method: POST,
    submit: "events_search_submit",
    fields: &[
        FormField {
            name: "window",
            label: "events_window_label",
            control: choice(&EVENTS_WINDOWS, DEFAULT_EVENTS_WINDOW, true),
            required: false,
            rule: "rule_choice",
            valid: |form| events_window(form.get("window").map_or(DEFAULT_EVENTS_WINDOW, String::as_str)).is_some(),
            ..FIELD
        },
        FormField {
            name: "host",
            label: "events_col_host",
            max: MAX_EVENTS_HOST_BYTES,
            required: false,
            rule: "rule_name",
            valid: |form| optional_valid(form, "host", valid_events_host),
            ..FIELD
        },
        FormField {
            name: "dataset",
            label: "events_dataset_label",
            max: MAX_EVENTS_DATASET_BYTES,
            required: false,
            rule: "rule_dataset",
            valid: |form| optional_valid(form, "dataset", valid_events_dataset),
            hint: Some(("hint", "events_dataset_hint")),
            ..FIELD
        },
        FormField {
            name: "text",
            label: "events_text_label",
            control: Control::Private,
            max: MAX_EVENTS_TEXT_BYTES,
            required: false,
            rule: "rule_search",
            valid: |form| optional_valid(form, "text", valid_events_text),
            hint: Some(("hint", "events_text_hint")),
        },
    ],
};


pub static STATE_FORM: FormSpec = FormSpec {
    title: "title_compliance",
    method: GET,
    submit: "compliance_filter",
    fields: &[
        FormField {
            name: "verdict",
            label: "compliance_verdict_label",
            control: choice(&VERDICT_CHOICES, VERDICT_DEFAULT, true),
            required: false,
            rule: "rule_choice",
            valid: |form| verdict_filter(form.get("verdict").map_or(VERDICT_DEFAULT, String::as_str)).is_some(),
            ..FIELD
        },
        FormField {
            name: "baseline",
            label: "compliance_baseline_label",
            max: MAX_STATE_ID_CHARS,
            required: false,
            rule: "rule_name",
            valid: |form| optional_valid(form, "baseline", valid_state_id),
            ..FIELD
        },
    ],
};


pub static SHELL_FORM: FormSpec = FormSpec {
    title: "title_shell",
    method: GET,
    submit: "shell_filter",
    fields: &[
        FormField {
            name: "asset",
            label: "col_asset",
            max: MAX_SHELL_REFERENCE_BYTES,
            required: false,
            rule: "rule_reference",
            valid: |form| optional_valid(form, "asset", valid_shell_reference),
            ..FIELD
        },
        FormField {
            name: "requester",
            label: "col_requester",
            max: MAX_SHELL_SUBJECT_BYTES,
            required: false,
            rule: "rule_requester",
            valid: |form| optional_valid(form, "requester", valid_shell_filter_requester),
            ..FIELD
        },
        FormField {
            name: "open",
            label: "shell_open_label",
            control: choice(&SHELL_OPEN_CHOICES, "", true),
            required: false,
            rule: "rule_choice",
            valid: |form| shell_open_filter(field(form, "open")).is_some(),
            ..FIELD
        },
    ],
};


pub static REPORT_FORM: FormSpec = FormSpec {
    title: "title_grc",
    method: GET,
    submit: "report_filter",
    fields: &[FormField {
        name: "framework",
        label: "report_framework",
        max: MAX_REPORT_FRAMEWORK_CHARS,
        required: false,
        rule: "rule_name",
        valid: |form| optional_valid(form, "framework", valid_report_framework),
        ..FIELD
    }],
};


pub static POSTURE_FORM: FormSpec = FormSpec {
    title: "title_posture",
    method: GET,
    submit: "posture_search",
    fields: &[FormField {
        name: "account",
        label: "label_account",
        max: MAX_POSTURE_ACCOUNT_BYTES,
        rule: "rule_account",
        valid: |form| valid_posture_account(field(form, "account")),
        ..FIELD
    }],
};


pub static LEASE_AT_FORM: FormSpec = FormSpec {
    title: "title_dhcp",
    method: GET,
    submit: "dhcp_search",
    fields: &[
        FormField {
            name: "address",
            label: "label_address",
            max: MAX_LOOKUP_CHARS,
            rule: "rule_address",
            valid: |form| parse_dhcp_address(Some(field(form, "address"))).is_some(),
            ..FIELD
        },
        FormField {
            name: "at",
            label: "label_at",
            max: DHCP_MAX_TIME_CHARS,
            rule: "rule_time",
            valid: |form| parse_dhcp_time(Some(field(form, "at"))).is_some(),
            ..FIELD
        },
    ],
};


pub static LEASE_MAC_FORM: FormSpec = FormSpec {
    title: "title_dhcp",
    method: GET,
    submit: "dhcp_search",
    fields: &[
        FormField {
            name: "mac",
            label: "label_mac",
            max: MAX_LOOKUP_CHARS,
            rule: "rule_mac",
            valid: |form| parse_dhcp_mac(Some(field(form, "mac"))).is_some(),
            ..FIELD
        },
        FormField {
            name: "from",
            label: "label_from",
            max: DHCP_MAX_TIME_CHARS,
            rule: "rule_time",
            valid: |form| parse_dhcp_time(Some(field(form, "from"))).is_some(),
            ..FIELD
        },
        FormField {
            name: "to",
            label: "label_to",
            max: DHCP_MAX_TIME_CHARS,
            rule: "rule_window",
            valid: window_end_valid,
            ..FIELD
        },
    ],
};


/// The form of one case action; a name outside the table is refused by the hidden field, whatever the form.
pub fn action_spec(action: &str) -> &'static FormSpec {
    match action {
        START_ACTION => &START_FORM,
        REOPEN_ACTION => &REOPEN_FORM,
        _ => &CLOSE_FORM,
    }
}


/// The values of a form drawn by its own page.
pub fn values_of(pairs: &[(&str, &str)]) -> Form {
    pairs.iter().map(|(name, value)| ((*name).to_owned(), (*value).to_owned())).collect()
}


/// A typed text exactly as it was, a browser's line break as one character; `None` when it is over the limit or holds a character a page would alter.
pub fn kept_text(form_field: &FormField, value: &str) -> Option<String> {
    let plain = value.replace("\r\n", "\n");
    status_text(&plain, form_field.max, matches!(form_field.control, Control::Area)).then_some(plain)
}


/// Whether a typed text cannot be drawn again: never the case of a box, a list or a hidden value.
pub fn text_lost(form_field: &FormField, values: &Form) -> bool {
    matches!(form_field.control, Control::Line { .. } | Control::Private | Control::Area)
        && kept_text(form_field, field(values, form_field.name)).is_none()
}


pub fn options_markup(language: Language, options: &'static TextTable, chosen: &str, translated: bool) -> Markup {
    html! {
        @for (name, label) in options {
            option value=(name) selected[*name == chosen] { (if translated { text(language, label) } else { label }) }
        }
    }
}


/// The control alone; a text that would be altered leaves its field empty, and the parser drops one line break after `textarea`.
pub fn control_markup(language: Language, form_field: &FormField, values: &Form) -> Markup {
    let given = field(values, form_field.name);
    let kept: String = kept_text(form_field, given).into_iter().collect();
    match form_field.control {
        Control::Hidden => html! {
            @if let Some(value) = values.get(form_field.name) { input type="hidden" name=(form_field.name) value=(value); }
        },
        Control::Check => html! { input type="checkbox" name=(form_field.name) checked[given == CHECKED]; },
        Control::Choice { options, preset, translated } => {
            let chosen = options.iter().find(|(name, _)| *name == given).map_or(preset, |(name, _)| name);
            html! {
                select name=(form_field.name) required[form_field.required] { (options_markup(language, options, chosen, translated)) }
            }
        }
        Control::Line { pattern } => html! {
            input type="text" name=(form_field.name) required[form_field.required] maxlength=(form_field.max) pattern=[pattern] value=(kept);
        },
        Control::Private => html! {
            input type="text" name=(form_field.name) required[form_field.required] maxlength=(form_field.max) autocomplete="off" value=(kept);
        },
        Control::Area => html! {
            textarea name=(form_field.name) required[form_field.required] maxlength=(form_field.max) { "\n" (kept) }
        },
    }
}


pub fn field_markup(language: Language, form_field: &FormField, values: &Form) -> Markup {
    let control = control_markup(language, form_field, values);
    html! {
        @match form_field.control {
            Control::Hidden => (control),
            _ => label { (text(language, form_field.label)) " " (control) },
        }
        @if let Some((class, key)) = form_field.hint { div class=(class) { (text(language, key)) } }
    }
}


/// Whether a form holds a text the browser must not remember.
pub fn private_form(spec: &FormSpec) -> bool {
    spec.fields.iter().any(|form_field| matches!(form_field.control, Control::Private))
}


/// The one drawing of a form: blank, filled by its page, or again after a refusal; only a form that writes carries the token.
pub fn form_markup(language: Language, csrf: &str, spec: &FormSpec, action: &str, values: &Form) -> Markup {
    html! {
        form method=(spec.method) action=(action) autocomplete=[private_form(spec).then_some("off")] {
            @if spec.method == POST { input type="hidden" name="csrf" value=(csrf); }
            @for form_field in spec.fields { (field_markup(language, form_field, values)) }
            button type="submit" { (text(language, spec.submit)) }
        }
    }
}


/// The fields the handler refuses, in the order of the form.
pub fn faults_of(draft: &Draft<'_>) -> Vec<&'static FormField> {
    draft.spec.fields.iter().filter(|form_field| !(form_field.valid)(draft.values)).collect()
}


/// What was wrong, then the form with the values typed: a field is named only for a check made here.
pub fn refused_markup(language: Language, csrf: &str, draft: &Draft<'_>, faults: &[&FormField]) -> Markup {
    html! {
        h1 { (text(language, draft.spec.title)) }
        @if faults.is_empty() {
            div class="notice" { (text(language, "form_platform_refused")) }
        }
        @for fault in faults {
            div class="notice" { (text(language, fault.label)) ": " (text(language, fault.rule).replace("{max}", &fault.max.to_string())) }
        }
        @for lost in draft.spec.fields.iter().filter(|form_field| text_lost(form_field, draft.values)) {
            div class="notice" { (text(language, lost.label)) ": " (text(language, "form_not_kept")) }
        }
        (form_markup(language, csrf, draft.spec, &draft.action, draft.values))
    }
}
