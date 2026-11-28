use std::error::Error;


pub type TestResult = Result<(), Box<dyn Error>>;


pub type Entries = Vec<(char, Vec<char>)>;
