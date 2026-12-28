//! Finds bash for tests that run the generated scripts.

use std::path::PathBuf;
use std::process::Command;

/// Git's bash on Windows, where plain `bash` may be the WSL launcher.
pub fn bash() -> Option<PathBuf> {
    if cfg!(unix) {
        return Some("bash".into());
    }
    let git = Command::new("where.exe").arg("git").output().ok()?;
    let paths = String::from_utf8_lossy(&git.stdout).into_owned();
    let near = paths.lines().filter_map(|git| Some(PathBuf::from(git.trim()).parent()?.parent()?.join("bin/bash.exe")));
    near.chain([r"C:\Program Files\Git\bin\bash.exe".into(), r"C:\msys64\usr\bin\bash.exe".into()]).find(|path| path.is_file())
}
