use siem_schema::compose::render_compose_schema;
use std::io::Write;


fn main() -> Result<(), Box<dyn std::error::Error>> {
    let schema = render_compose_schema()?;
    write!(std::io::stdout(), "{schema}")?;
    Ok(())
}
