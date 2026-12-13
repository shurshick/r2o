//! Единый формат токена для панели и локального клиента KeeneticOS.
use std::fs::OpenOptions;
use std::io::{self, Read};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

const LIMIT: u64 = 1024;
pub const PANEL_FILE: &str = "state/rci.token";

pub fn configured_file() -> Option<PathBuf> {
    std::env::var_os("R2O_RCI_TOKEN_FILE")
        .filter(|p| !p.is_empty())
        .map(PathBuf::from)
}

pub fn valid_token(token: &str) -> bool {
    !token.is_empty()
        && token.len() <= LIMIT as usize
        && token.bytes().all(|b| b.is_ascii_graphic())
}

pub fn read_token(path: &Path) -> io::Result<String> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.mode() & 0o077 != 0 || meta.len() > LIMIT {
        return Err(io::Error::other("нужен закрытый файл токена RCI"));
    }
    let mut text = String::new();
    file.take(LIMIT + 1).read_to_string(&mut text)?;
    if text.len() as u64 <= LIMIT && text.ends_with('\n') {
        text.pop();
        if text.ends_with('\r') {
            text.pop();
        }
    }
    if !valid_token(&text) {
        return Err(io::Error::other("неверный формат токена RCI"));
    }
    Ok(text)
}
