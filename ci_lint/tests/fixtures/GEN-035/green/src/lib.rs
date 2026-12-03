use crate::env::EnvKey;

pub fn cache_dir() -> Option<String> {
    std::env::var(EnvKey::CacheDir.as_str()).ok()
}
