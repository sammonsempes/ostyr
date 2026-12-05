pub type FillFn = fn(&mut [u8]) -> Result<(), getrandom::Error>;


/// The clock of one enrolment; a test injects a fixed one.
pub type NowFn = fn() -> time::OffsetDateTime;
