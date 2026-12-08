mod declarations;
#[path = "../common/fake.rs"]
#[cfg(unix)]
mod fake;
mod fixtures;
#[cfg(unix)]
mod kubeconfig;
mod page;
mod parse;
mod report;
#[cfg(unix)]
mod run;
mod store;
mod text;
#[path = "../common/types.rs"]
mod types;
