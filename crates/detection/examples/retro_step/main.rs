#[cfg(unix)]
mod real;


#[cfg(unix)]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    real::run_example()
}


#[cfg(not(unix))]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    Err("this example needs a Unix host".into())
}
