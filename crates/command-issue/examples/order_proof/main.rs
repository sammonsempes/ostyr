#[cfg(unix)]
mod confirm;
#[cfg(unix)]
mod deploy;
#[cfg(unix)]
mod proof;
#[cfg(unix)]
mod scan;
#[cfg(unix)]
mod sensitive;
#[cfg(unix)]
mod types;


#[cfg(unix)]
#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    proof::run().await
}


#[cfg(not(unix))]
fn main() {}
