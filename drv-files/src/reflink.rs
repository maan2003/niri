//! Zero-FUSE btrfs reflink / hardlink document grants for drv 2.0.
//!
//! Host staging root is `<files>/.docs/<app>/<grant_id>/<filename>`, which `drv-vmd` mounts
//! into the app's VM as `<docs>` (default `/run/drv/doc`) via the app's own `virtiofsd`.

use std::fs::{self, DirBuilder, File, OpenOptions, Permissions};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use drv_files::wire::Kind as Ask;

/// Linux `FICLONE` ioctl (`_IOW(0x94, 9, int)`): copy-on-write clone on btrfs/XFS.
pub const FICLONE: libc::c_ulong = 0x4004_9409;

/// Validates an app name for staging under `<files>/.docs/<app>`.
pub fn validate_app(app: &str) -> io::Result<()> {
    if app.is_empty()
        || app == "."
        || app == ".."
        || app.starts_with('.')
        || app.contains('/')
        || app.contains('\0')
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid app name {app:?}"),
        ));
    }
    Ok(())
}

/// Validates a single file name (no path separators, no `.` / `..`, no NUL).
pub fn validate_filename(name: &str) -> io::Result<()> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.contains('/')
        || name.contains('\0')
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid file name {name:?}"),
        ));
    }
    Ok(())
}

/// Validates that `dir` is a clean relative path under `<files>` (no `..`, no leading `/`,
/// no NUL, and no symlink components).
fn validate_rel_dir(files_root: &Path, dir: &Path) -> io::Result<()> {
    let mut cur = files_root.to_path_buf();
    for comp in dir.components() {
        match comp {
            Component::Normal(part) => {
                if part.as_encoded_bytes().contains(&0) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "directory component contains NUL",
                    ));
                }
                cur.push(part);
                let meta = fs::symlink_metadata(&cur)?;
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("{} is not a real directory", cur.display()),
                    ));
                }
            }
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("invalid relative directory {}", dir.display()),
                ));
            }
        }
    }
    Ok(())
}

fn check_regular(file: File) -> io::Result<File> {
    if file.metadata()?.is_file() {
        Ok(file)
    } else {
        Err(io::Error::other("not a regular file"))
    }
}

/// Attempts `FICLONE` CoW reflink from `src` to `dst`, falling back to `io::copy` on
/// filesystems that do not support reflinks (e.g. tmpfs, ext4).
fn clone_or_copy(src: &mut File, dst: &mut File) -> io::Result<()> {
    // SAFETY: `FICLONE` takes a valid destination fd and source fd (`c_int`).
    let rc = unsafe { libc::ioctl(dst.as_raw_fd(), FICLONE as libc::Ioctl, src.as_raw_fd()) };
    if rc == 0 {
        return Ok(());
    }
    let err = io::Error::last_os_error();
    match err.raw_os_error() {
        Some(code)
            if code == libc::EOPNOTSUPP
                || code == libc::EXDEV
                || code == libc::EINVAL
                || code == libc::ENOSYS
                || code == libc::EISDIR =>
        {
            io::copy(src, dst)?;
            Ok(())
        }
        _ => Err(err),
    }
}

/// Manages zero-FUSE staged document grants under `<files>/.docs/<app>/<id>/<name>`.
pub struct ReflinkGrants {
    files: PathBuf,
    docs: PathBuf,
    next_id: AtomicU64,
}

impl ReflinkGrants {
    pub fn new(files: PathBuf, docs: PathBuf) -> Self {
        Self {
            files,
            docs,
            next_id: AtomicU64::new(1),
        }
    }

    fn docs_root(&self) -> PathBuf {
        self.files.join(".docs")
    }

    /// Creates `<files>/.docs/<app>/<id>` with mode `0o700`, advancing `next_id` if a
    /// stale directory from an earlier run already occupies an id.
    fn alloc_grant_dir(&self, app: &str) -> io::Result<(u64, PathBuf)> {
        let app_dir = self.docs_root().join(app);
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&app_dir)?;
        loop {
            let id = self.next_id.fetch_add(1, Ordering::Relaxed);
            let grant_dir = app_dir.join(id.to_string());
            match DirBuilder::new().mode(0o700).create(&grant_dir) {
                Ok(()) => {
                    fs::set_permissions(&grant_dir, Permissions::from_mode(0o700))?;
                    return Ok((id, grant_dir));
                }
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(err) => return Err(err),
            }
        }
    }

    /// Stages a document grant for `app` for `<files>/<dir>/<name>` according to `kind`,
    /// returning the guest-visible path `<docs>/<id>/<name>`.
    pub fn grant(&self, app: &str, dir: &Path, name: &str, kind: &Ask) -> io::Result<PathBuf> {
        validate_app(app)?;
        validate_rel_dir(&self.files, dir)?;
        validate_filename(name)?;

        let src_path = self.files.join(dir).join(name);

        match kind {
            Ask::Open => {
                let mut src = OpenOptions::new()
                    .read(true)
                    .custom_flags(libc::O_NOFOLLOW)
                    .open(&src_path)
                    .and_then(check_regular)?;

                let (id, grant_dir) = self.alloc_grant_dir(app)?;
                let dst_path = grant_dir.join(name);
                let result = (|| -> io::Result<()> {
                    let mut dst = OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .mode(0o600)
                        .custom_flags(libc::O_NOFOLLOW)
                        .open(&dst_path)?;
                    clone_or_copy(&mut src, &mut dst)?;
                    dst.set_permissions(Permissions::from_mode(0o400))?;
                    Ok(())
                })();
                if let Err(err) = result {
                    let _ = fs::remove_file(&dst_path);
                    let _ = fs::remove_dir(&grant_dir);
                    return Err(err);
                }
                Ok(self.docs.join(id.to_string()).join(name))
            }
            Ask::Edit => {
                let _src = OpenOptions::new()
                    .read(true)
                    .write(true)
                    .custom_flags(libc::O_NOFOLLOW)
                    .open(&src_path)
                    .and_then(check_regular)?;

                let (id, grant_dir) = self.alloc_grant_dir(app)?;
                let dst_path = grant_dir.join(name);
                if let Err(err) = fs::hard_link(&src_path, &dst_path) {
                    let _ = fs::remove_dir(&grant_dir);
                    return Err(err);
                }
                Ok(self.docs.join(id.to_string()).join(name))
            }
            Ask::Save { .. } => {
                let _src = OpenOptions::new()
                    .read(true)
                    .write(true)
                    .create(true)
                    .mode(0o600)
                    .custom_flags(libc::O_NOFOLLOW)
                    .open(&src_path)
                    .and_then(check_regular)?;

                let (id, grant_dir) = self.alloc_grant_dir(app)?;
                let dst_path = grant_dir.join(name);
                if let Err(err) = fs::hard_link(&src_path, &dst_path) {
                    let _ = fs::remove_dir(&grant_dir);
                    return Err(err);
                }
                Ok(self.docs.join(id.to_string()).join(name))
            }
        }
    }

    /// Revokes all staged document grants for `app` by removing all entries inside
    /// `<files>/.docs/<app>` while preserving the `<files>/.docs/<app>` directory itself (so
    /// `virtiofsd` mounts and per-app `files_doc_<app>_t` SELinux labels survive app restarts).
    ///
    /// For `Open` grants this deletes the isolated CoW copies; for `Edit`/`Save` grants this
    /// unlinks the staged hardlinks while preserving the original files under `<files>`.
    pub fn revoke_app(&self, app: &str) -> io::Result<()> {
        validate_app(app)?;
        let app_dir = self.docs_root().join(app);
        let entries = match fs::read_dir(&app_dir) {
            Ok(entries) => entries,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(err) => return Err(err),
        };
        for entry in entries {
            let entry = entry?;
            let path = entry.path();
            let meta = fs::symlink_metadata(&path)?;
            if meta.file_type().is_dir() {
                fs::remove_dir_all(&path)?;
            } else {
                fs::remove_file(&path)?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::{MetadataExt, symlink};
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;

    static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_files_root(tag: &str) -> PathBuf {
        let n = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "drv-files-reflink-{tag}-{}-{n}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn open_grant_creates_readonly_isolated_copy() {
        let root = temp_files_root("open");
        let src = root.join("hello.txt");
        fs::write(&src, b"original content").unwrap();

        let grants = ReflinkGrants::new(root.clone(), PathBuf::from("/run/drv/doc"));
        let guest = grants
            .grant("browser", Path::new(""), "hello.txt", &Ask::Open)
            .unwrap();
        assert_eq!(guest, PathBuf::from("/run/drv/doc/1/hello.txt"));

        let staged = root.join(".docs/browser/1/hello.txt");
        assert_eq!(fs::read(&staged).unwrap(), b"original content");

        let src_meta = fs::metadata(&src).unwrap();
        let staged_meta = fs::metadata(&staged).unwrap();
        assert_eq!(staged_meta.mode() & 0o777, 0o400);
        assert_ne!(
            (src_meta.dev(), src_meta.ino()),
            (staged_meta.dev(), staged_meta.ino()),
            "Open grant must not share an inode with the source file"
        );

        // Chmod + mutate the staged copy and verify the original file is untouched.
        fs::set_permissions(&staged, Permissions::from_mode(0o600)).unwrap();
        fs::write(&staged, b"mutated").unwrap();
        assert_eq!(fs::read(&src).unwrap(), b"original content");

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn edit_grant_shares_inode_and_writes_in_place() {
        let root = temp_files_root("edit");
        let sub = root.join("notes");
        fs::create_dir_all(&sub).unwrap();
        let src = sub.join("todo.md");
        fs::write(&src, b"before").unwrap();

        let grants = ReflinkGrants::new(root.clone(), PathBuf::from("/run/drv/doc"));
        let guest = grants
            .grant("editor", Path::new("notes"), "todo.md", &Ask::Edit)
            .unwrap();
        assert_eq!(guest, PathBuf::from("/run/drv/doc/1/todo.md"));

        let staged = root.join(".docs/editor/1/todo.md");
        let src_meta = fs::metadata(&src).unwrap();
        let staged_meta = fs::metadata(&staged).unwrap();
        assert_eq!(
            (src_meta.dev(), src_meta.ino()),
            (staged_meta.dev(), staged_meta.ino()),
            "Edit grant must hardlink to the exact same inode"
        );

        fs::write(&staged, b"after edit").unwrap();
        assert_eq!(fs::read(&src).unwrap(), b"after edit");

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn save_grant_creates_new_file_and_hardlinks_same_inode() {
        let root = temp_files_root("save");
        let sub = root.join("exports");
        fs::create_dir_all(&sub).unwrap();

        let grants = ReflinkGrants::new(root.clone(), PathBuf::from("/run/drv/doc"));
        let guest = grants
            .grant(
                "browser",
                Path::new("exports"),
                "download.bin",
                &Ask::Save {
                    name: "download.bin".to_owned(),
                },
            )
            .unwrap();
        assert_eq!(guest, PathBuf::from("/run/drv/doc/1/download.bin"));

        let src = sub.join("download.bin");
        let staged = root.join(".docs/browser/1/download.bin");
        let src_meta = fs::metadata(&src).unwrap();
        let staged_meta = fs::metadata(&staged).unwrap();
        assert_eq!(
            (src_meta.dev(), src_meta.ino()),
            (staged_meta.dev(), staged_meta.ino()),
            "Save grant must hardlink to the exact same inode"
        );

        fs::write(&staged, b"saved bytes").unwrap();
        assert_eq!(fs::read(&src).unwrap(), b"saved bytes");

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn rejects_symlinks_and_path_traversal() {
        let root = temp_files_root("reject");
        let real = root.join("real.txt");
        fs::write(&real, b"secret").unwrap();
        let link = root.join("link.txt");
        symlink(&real, &link).unwrap();

        let real_dir = root.join("realdir");
        fs::create_dir_all(&real_dir).unwrap();
        fs::write(real_dir.join("inside.txt"), b"ok").unwrap();
        let link_dir = root.join("linkdir");
        symlink(&real_dir, &link_dir).unwrap();

        let grants = ReflinkGrants::new(root.clone(), PathBuf::from("/run/drv/doc"));

        // Symlinks rejected for Open, Edit, and Save.
        assert!(grants.grant("app", Path::new(""), "link.txt", &Ask::Open).is_err());
        assert!(grants.grant("app", Path::new(""), "link.txt", &Ask::Edit).is_err());
        assert!(
            grants
                .grant(
                    "app",
                    Path::new(""),
                    "link.txt",
                    &Ask::Save {
                        name: "link.txt".to_owned()
                    }
                )
                .is_err()
        );

        // Symlinked directory component rejected.
        assert!(
            grants
                .grant("app", Path::new("linkdir"), "inside.txt", &Ask::Open)
                .is_err()
        );

        // Path traversal in filename or dir rejected.
        for bad_name in ["", ".", "..", "../foo", "a/b", "bad\0name"] {
            assert!(
                grants
                    .grant("app", Path::new(""), bad_name, &Ask::Open)
                    .is_err(),
                "expected filename {bad_name:?} to be rejected"
            );
        }
        assert!(
            grants
                .grant("app", Path::new("../etc"), "passwd", &Ask::Open)
                .is_err()
        );
        assert!(
            grants
                .grant("app", Path::new("/etc"), "passwd", &Ask::Open)
                .is_err()
        );

        // Invalid or hidden app names rejected.
        for bad_app in ["", ".", "..", ".hidden", ".docs", "a/b", "app\0x"] {
            assert!(
                grants
                    .grant(bad_app, Path::new(""), "real.txt", &Ask::Open)
                    .is_err(),
                "expected app name {bad_app:?} to be rejected"
            );
        }

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn revoke_app_clears_staged_grants_and_preserves_original_files() {
        let root = temp_files_root("revoke");
        let open_src = root.join("read.txt");
        let edit_src = root.join("edit.txt");
        fs::write(&open_src, b"readonly").unwrap();
        fs::write(&edit_src, b"editable").unwrap();

        let grants = ReflinkGrants::new(root.clone(), PathBuf::from("/run/drv/doc"));
        grants
            .grant("browser", Path::new(""), "read.txt", &Ask::Open)
            .unwrap();
        grants
            .grant("browser", Path::new(""), "edit.txt", &Ask::Edit)
            .unwrap();
        assert!(root.join(".docs/browser").exists());

        grants.revoke_app("browser").unwrap();
        assert!(root.join(".docs/browser").is_dir());
        assert!(fs::read_dir(root.join(".docs/browser")).unwrap().next().is_none());
        // Revoking again when already clean is a no-op.
        grants.revoke_app("browser").unwrap();
        // Original files remain untouched.
        assert_eq!(fs::read(&open_src).unwrap(), b"readonly");
        assert_eq!(fs::read(&edit_src).unwrap(), b"editable");

        let _ = fs::remove_dir_all(&root);
    }
}
