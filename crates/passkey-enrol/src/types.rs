pub type FillFn = fn(&mut [u8]) -> Result<(), getrandom::Error>;
