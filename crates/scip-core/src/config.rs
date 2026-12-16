//! scip's own configuration file: the behaviour settings that
//! today are reachable only through environment variables —
//! the index store root, the indexer registry file, the five
//! indexer binary paths, and the default result limit.
//!
//! The file is `$XDG_CONFIG_HOME/scip/scip.toml` (env-first;
//! fallback `~/.config/scip/scip.toml`). Precedence per setting:
//! the existing environment variable > this file > the
//! compiled-in default, so seeding the file with today's
//! effective values changes nothing. The index store itself
//! stays on the data axis (`$SCIP_INDEX_STORE` /
//! `~/.local/share/scip-index-store`); this file only names
//! where it lives. The remaining limits (walk caps, byte caps,
//! deadline caps in `crate` root) are compiled-in constants
//! with no override surface today and stay compiled-in.
//!
//! A missing file is not an error. A file that exists but does
//! not parse is reported on stderr once (naming the file) and
//! the defaults apply — the consumers of these settings
//! (`store_root`, `IndexerPaths::from_env`) are infallible
//! lookups used across every face, so the loader cannot fail
//! closed without changing their signatures.

use std::path::PathBuf;
use std::sync::OnceLock;

use serde::Deserialize;

/// Per-indexer binary paths (`[indexers]` table).
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IndexerConfig {
    /// `scip-lua` binary (env: `SCIP_LUA_BIN`).
    pub lua: Option<PathBuf>,
    /// `scip-go` binary (env: `SCIP_GO_BIN`).
    pub go: Option<PathBuf>,
    /// `scip-ruby` binary (env: `SCIP_RUBY_BIN`).
    pub ruby: Option<PathBuf>,
    /// `scip-clang` binary (env: `SCIP_CLANG_BIN`).
    pub clang: Option<PathBuf>,
    /// `scip-java` binary (env: `SCIP_JAVA_BIN`).
    pub java: Option<PathBuf>,
}

/// The settings the config file may carry.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileConfig {
    /// Index store root (env: `SCIP_INDEX_STORE`).
    pub store_root: Option<PathBuf>,
    /// Indexer registry file (env: `SCIP_FRESH_INDEXERS`).
    pub indexers_file: Option<PathBuf>,
    /// Default per-query result limit when a call names none,
    /// clamped to `1..=crate::RESULT_LIMIT_MAX`
    /// (compiled-in default: `crate::RESULT_LIMIT_DEFAULT`).
    pub result_limit_default: Option<usize>,
    /// Indexer binary paths.
    #[serde(default)]
    pub indexers: IndexerConfig,
}

/// The config home: `$XDG_CONFIG_HOME` when set non-empty, else
/// `$HOME/.config`. Pure for testability.
fn config_home(
    xdg: Option<std::ffi::OsString>,
    home: Option<std::ffi::OsString>,
) -> Option<PathBuf> {
    if let Some(xdg) = xdg {
        if !xdg.is_empty() {
            return Some(PathBuf::from(xdg));
        }
    }
    home.map(|h| PathBuf::from(h).join(".config"))
}

/// The config file: `<config home>/scip/scip.toml`.
pub fn config_path() -> Option<PathBuf> {
    config_home(
        std::env::var_os("XDG_CONFIG_HOME"),
        std::env::var_os("HOME"),
    )
    .map(|home| home.join("scip").join("scip.toml"))
}

/// Load the config at `path`: missing file → defaults;
/// malformed file → an error naming the file.
///
/// # Errors
/// The file exists but cannot be read or parsed.
pub fn load_from(path: &std::path::Path) -> Result<FileConfig, String> {
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(FileConfig::default()),
        Err(e) => return Err(format!("read config {}: {e}", path.display())),
    };
    toml::from_str(&text).map_err(|e| format!("parse config {}: {e}", path.display()))
}

static LOADED: OnceLock<FileConfig> = OnceLock::new();

/// The process-wide config, loaded once from the XDG location.
/// A malformed file is reported on stderr once and the
/// defaults apply (see the module docs for why).
pub fn loaded() -> &'static FileConfig {
    LOADED.get_or_init(|| match config_path() {
        Some(path) => match load_from(&path) {
            Ok(config) => config,
            Err(message) => {
                eprintln!("scip: {message}; using compiled-in defaults");
                FileConfig::default()
            }
        },
        None => FileConfig::default(),
    })
}

/// The file's store root, if it names one.
pub fn store_root() -> Option<PathBuf> {
    loaded().store_root.clone()
}

/// The file's indexer registry path, if it names one.
pub fn indexers_file() -> Option<PathBuf> {
    loaded().indexers_file.clone()
}

/// The file's indexer binary path for one language key
/// (`lua` / `go` / `ruby` / `clang` / `java`), if it names one.
pub fn indexer_path(key: &str) -> Option<PathBuf> {
    let indexers = &loaded().indexers;
    match key {
        "lua" => indexers.lua.clone(),
        "go" => indexers.go.clone(),
        "ruby" => indexers.ruby.clone(),
        "clang" => indexers.clang.clone(),
        "java" => indexers.java.clone(),
        _ => None,
    }
}

/// The effective default result limit: the file's value
/// clamped to `1..=RESULT_LIMIT_MAX`, else the compiled-in
/// `RESULT_LIMIT_DEFAULT`.
pub fn result_limit_default() -> usize {
    match loaded().result_limit_default {
        Some(value) => value.clamp(1, crate::RESULT_LIMIT_MAX),
        None => crate::RESULT_LIMIT_DEFAULT,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsString;

    #[test]
    fn config_home_prefers_xdg_then_dot_config() {
        assert_eq!(
            config_home(
                Some(OsString::from("/cfg")),
                Some(OsString::from("/home/u"))
            ),
            Some(PathBuf::from("/cfg"))
        );
        assert_eq!(
            config_home(None, Some(OsString::from("/home/u"))),
            Some(PathBuf::from("/home/u/.config"))
        );
        assert_eq!(
            config_home(Some(OsString::new()), Some(OsString::from("/home/u"))),
            Some(PathBuf::from("/home/u/.config"))
        );
    }

    #[test]
    fn missing_file_is_defaults_not_error() {
        let dir = std::env::temp_dir().join(format!("scip-cfg-{}", std::process::id()));
        let cfg = load_from(&dir.join("absent.toml")).unwrap();
        assert!(cfg.store_root.is_none());
        assert!(cfg.indexers.lua.is_none());
    }

    #[test]
    fn file_parses_and_broken_file_names_itself() {
        let dir = std::env::temp_dir().join(format!("scip-cfg2-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("scip.toml");
        std::fs::write(
            &path,
            "store_root = \"/store\"\nresult_limit_default = 42\n[indexers]\nlua = \"/bin/scip-lua\"\n",
        )
        .unwrap();
        let cfg = load_from(&path).unwrap();
        assert_eq!(cfg.store_root, Some(PathBuf::from("/store")));
        assert_eq!(cfg.result_limit_default, Some(42));
        assert_eq!(cfg.indexers.lua, Some(PathBuf::from("/bin/scip-lua")));
        std::fs::write(&path, "store_root = [nope\n").unwrap();
        let err = load_from(&path).unwrap_err();
        assert!(err.contains("scip.toml"), "error names the file: {err}");
        std::fs::remove_dir_all(&dir).ok();
    }
}
