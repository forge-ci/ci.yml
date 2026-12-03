pub enum EnvKey {
    CacheDir,
    Verbose,
}

impl EnvKey {
    pub fn as_str(self) -> &'static str {
        match self {
            EnvKey::CacheDir => "SOLDR_CACHE_DIR",
            EnvKey::Verbose => "SOLDR_VERBOSE",
        }
    }
}
