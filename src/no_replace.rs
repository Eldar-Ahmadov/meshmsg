//! Installing a fully written staging file under its final name without ever
//! replacing something that already exists there.

use std::{fs, io, path::Path};

/// Atomically creates `destination` from `staging`, failing with
/// [`io::ErrorKind::AlreadyExists`] if the name is taken.
///
/// Both paths must be on one filesystem. The staging name may or may not
/// survive a successful call; remove it with [`remove_staging`].
pub(crate) fn install_file(staging: &Path, destination: &Path) -> io::Result<()> {
    // Android's SELinux policy denies link(2) to applications, including
    // Termux, so the staging name is moved instead of linked.
    #[cfg(target_os = "android")]
    return rename_no_replace(staging, destination);
    #[cfg(not(target_os = "android"))]
    fs::hard_link(staging, destination)
}

/// Removes a staging name that [`install_file`] may already have consumed.
pub(crate) fn remove_staging(staging: &Path) -> io::Result<()> {
    match fs::remove_file(staging) {
        Err(error) if error.kind() == io::ErrorKind::NotFound && cfg!(target_os = "android") => {
            Ok(())
        }
        result => result,
    }
}

/// `renameat2(RENAME_NOREPLACE)`: an atomic move that never replaces.
#[cfg(any(target_os = "linux", target_os = "android"))]
#[cfg_attr(not(any(target_os = "android", test)), allow(dead_code))]
fn rename_no_replace(staging: &Path, destination: &Path) -> io::Result<()> {
    use rustix::fs::{renameat_with, RenameFlags, CWD};
    renameat_with(CWD, staging, CWD, destination, RenameFlags::NOREPLACE).map_err(io::Error::from)
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    #[test]
    fn rename_installs_once_and_never_replaces() {
        let root =
            std::env::temp_dir().join(format!("meshmsg-no-replace-{:016x}", rand::random::<u64>()));
        fs::create_dir_all(&root).unwrap();
        let (staging, destination) = (root.join("staging"), root.join("destination"));

        fs::write(&staging, b"first").unwrap();
        rename_no_replace(&staging, &destination).unwrap();
        assert!(!staging.exists());
        assert_eq!(fs::read(&destination).unwrap(), b"first");

        fs::write(&staging, b"second").unwrap();
        let error = rename_no_replace(&staging, &destination).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(fs::read(&destination).unwrap(), b"first");
        assert_eq!(fs::read(&staging).unwrap(), b"second");
        let _ = fs::remove_dir_all(root);
    }
}
