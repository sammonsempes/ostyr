pub type Boxed<'a> = std::pin::Pin<Box<dyn std::future::Future<Output = u64> + 'a>>;
