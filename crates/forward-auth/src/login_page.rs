//! The fixed pages of the auth host: no value of the request is ever written into them.

pub const LOGIN_SCRIPT: &str = include_str!("../static/login.js");


pub const LOGIN_SCRIPT_PATH: &str = "/login/login.js";


pub const LOGIN_PAGE: &str = "<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\"><title>Sign in</title></head><body>\n\
<h1>Sign in</h1>\n\
<form id=\"login-form\"><label>User name <input name=\"username\" autocomplete=\"username webauthn\" required maxlength=\"64\"></label>\n\
<button type=\"submit\">Sign in with a passkey</button></form>\n\
<p id=\"login-error\" hidden>The sign-in was refused. The page reloads.</p>\n\
<script src=\"/login/login.js\"></script>\n\
</body></html>\n";


pub const SIGNED_IN_PAGE: &str = "<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\"><title>Signed in</title></head><body>\n\
<h1>Signed in</h1>\n\
<p>You are signed in on this host. Other hosts keep their own session until it expires.</p>\n\
<button id=\"logout\" type=\"button\">Sign out</button>\n\
<script src=\"/login/login.js\"></script>\n\
</body></html>\n";


pub const SIGNED_OUT_PAGE: &str = "<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\"><title>Sign in</title></head><body>\n\
<h1>Not signed in</h1>\n\
<p><a href=\"/login\">Sign in</a></p>\n\
</body></html>\n";
