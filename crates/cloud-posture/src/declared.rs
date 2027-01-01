use crate::declarations::{parse_declarations, MAX_DECLARATION_BYTES};
use crate::error::DeclarationError;
use crate::model::Declarations;
use crate::settings::{context_for, PostureSettings};
use core_config::error::ConfigError;
use core_config::reload::{check_watched_files, open_engine, ReloadEngine};
use core_config::strict::{refuse_features, refuse_forbidden_bytes, Rules};
use core_config::trusted_file::read_trusted_utf8;
use core_config::types::{ConfigState, LoaderFn, SharedAuditFn};
use core_pg::scope::tenant_of;
use std::path::{Path, PathBuf};


pub const DECLARATIONS_REQUEST: &str = "declarations";


pub const DECLARATIONS_INVALID: &str = "the document is not a valid declarations file";


pub const DECLARATIONS_RULES: Rules<'static> = Rules {
    list_key: "clusters",
    invalid_text: DECLARATIONS_INVALID,
    allow_flow: false,
    show_line: true,
};


pub fn declarations_error(file: &Path, reason: &str) -> ConfigError {
    ConfigError::WatchedFile {
        file: file.display().to_string(),
        reason: reason.to_owned(),
    }
}


/// Fixed text per refusal: the YAML and tenant errors can quote the file, so they are never shown.
pub fn declarations_reason(error: &DeclarationError) -> String {
    match error {
        DeclarationError::Tenant(_) => "the tenant is not a valid tenant name".to_owned(),
        DeclarationError::TooManyClusters { count, max } => format!("the file holds {count} clusters, above the {max} limit"),
        _ => DECLARATIONS_INVALID.to_owned(),
    }
}


/// One read through the trusted-file check, then the byte allowlist, the feature refusal and the parse on those same bytes.
pub fn read_declarations(path: &Path, secrets_directory: &Path, tenant: &str) -> Result<Declarations, ConfigError> {
    let text = read_trusted_utf8(path, MAX_DECLARATION_BYTES).map_err(|refusal| declarations_error(path, &refusal.to_string()))?;
    let file = path.display().to_string();
    refuse_forbidden_bytes(&text, &file)?;
    refuse_features(&text, &file, DECLARATIONS_RULES)?;
    let declarations = parse_declarations(&text, secrets_directory).map_err(|refusal| declarations_error(path, &declarations_reason(&refusal)))?;
    if tenant_of(&declarations.tenant) == tenant {
        Ok(declarations)
    } else {
        Err(declarations_error(path, "the tenant differs from the service tenant"))
    }
}


pub fn declarations_state(declarations: &Declarations) -> ConfigState {
    let clusters = declarations.clusters.iter().map(|cluster| {
        (
            format!("cluster:{}", cluster.name),
            format!(
                "context={} tenant_directory={} kubeconfig_file={}",
                cluster.context,
                cluster.tenant_directory.display(),
                cluster.kubeconfig_file.display()
            ),
        )
    });
    let refused = declarations.refused.iter().map(ToString::to_string).collect::<Vec<_>>().join(",");
    clusters
        .chain([
            ("tenant".to_owned(), tenant_of(&declarations.tenant).to_owned()),
            ("refused".to_owned(), refused),
        ])
        .collect()
}


pub fn declarations_loader(path: PathBuf, secrets_directory: PathBuf, tenant: String) -> Box<LoaderFn<Declarations>> {
    Box::new(move || read_declarations(&path, &secrets_directory, &tenant))
}


/// Watched, validated and swapped by the reload engine; the tenant is the start-only one, so another tenant in the file is refused on load and on every reload.
pub fn open_declarations_engine(settings: &PostureSettings, audit: Box<SharedAuditFn>) -> Result<ReloadEngine<Declarations>, ConfigError> {
    check_watched_files(&[settings.declarations_file.display().to_string()])?;
    open_engine(
        declarations_loader(
            settings.declarations_file.clone(),
            settings.secrets_directory.clone(),
            settings.tenant.clone(),
        ),
        declarations_state,
        Vec::new(),
        audit,
        context_for(&settings.declarations_file, DECLARATIONS_REQUEST),
    )
}
