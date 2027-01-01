use std::error::Error;
use std::io::Write;


#[path = "src/release_words.rs"]
mod release_words;


const TARGET_OS_VARIABLE: &str = "CARGO_CFG_TARGET_OS";


const WINDOWS_OS: &str = "windows";


const VERSION_VARIABLE: &str = "CARGO_PKG_VERSION";


fn main() -> Result<(), Box<dyn Error>> {
    writeln!(std::io::stdout(), "cargo:rerun-if-changed=build.rs")?;
    writeln!(std::io::stdout(), "cargo:rerun-if-env-changed={VERSION_VARIABLE}")?;
    let target_os = std::env::var(TARGET_OS_VARIABLE)?;
    let version = std::env::var(VERSION_VARIABLE)?;
    let words = release_words::version_words(&version)?;
    let packed = release_words::packed_version(words);
    if target_os == WINDOWS_OS {
        let mut resource = winresource::WindowsResource::new();
        resource.set_version_info(winresource::VersionInfo::FILEVERSION, packed);
        resource.set_version_info(winresource::VersionInfo::PRODUCTVERSION, packed);
        resource.set("FileVersion", &version);
        resource.set("ProductVersion", &version);
        resource.compile()?;
    }
    Ok(())
}
