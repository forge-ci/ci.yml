pub fn bad() -> Option<String> {
    std::env::var("SOLDR_UNREG_RS").ok()
}
