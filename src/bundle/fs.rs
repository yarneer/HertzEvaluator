//! Symlink-safe, traversal-safe filesystem inspection for `hertz-eval-bundle-v1`.

use super::schema::{BundleError, BundleErrorCode, ErrorLocator};
use std::{
    collections::BTreeSet,
    fs::{self, File},
    io::{ErrorKind, Read},
    path::{Component, Path, PathBuf},
};

/// Validates that `raw` is a clean relative path with no `.` / `..`, root, or
/// backslash components.
pub(crate) fn validate_relative_path(raw: &str) -> Result<PathBuf, BundleError> {
    if raw.is_empty() || raw.contains('\\') || raw.ends_with('/') {
        return Err(BundleError::new(
            BundleErrorCode::PathTraversal,
            ErrorLocator::file(raw),
            "path must be a non-empty relative path without backslashes or trailing slash",
        ));
    }
    let path = Path::new(raw);
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::Normal(part) => out.push(part),
            _ => {
                return Err(BundleError::new(
                    BundleErrorCode::PathTraversal,
                    ErrorLocator::file(raw),
                    "path traversal or non-relative path component is not permitted",
                ));
            }
        }
    }
    if out.as_os_str().is_empty() {
        return Err(BundleError::new(
            BundleErrorCode::PathTraversal,
            ErrorLocator::file(raw),
            "path must not be empty",
        ));
    }
    Ok(out)
}

/// Reads a regular file under `root` at `rel`, inspecting `symlink_metadata` on
/// `root` and every component of `rel` so symlinks and non-regular files are
/// rejected without ever opening or reading their targets.
pub(crate) fn read_regular_file(
    root: &Path,
    rel: &Path,
    label: &str,
) -> Result<Vec<u8>, BundleError> {
    check_root_dir(root, label)?;

    let mut current = root.to_path_buf();
    let components: Vec<_> = rel.components().collect();
    for (idx, component) in components.iter().enumerate() {
        let Component::Normal(part) = component else {
            return Err(BundleError::new(
                BundleErrorCode::PathTraversal,
                ErrorLocator::file(label),
                "non-relative path component is not permitted",
            ));
        };
        current.push(part);
        let meta = fs::symlink_metadata(&current).map_err(|err| map_io_err(&err, label))?;
        let file_type = meta.file_type();
        if file_type.is_symlink() {
            return Err(BundleError::new(
                BundleErrorCode::SymlinkRejected,
                ErrorLocator::file(label),
                "symlink is not permitted",
            ));
        }
        let is_last = idx + 1 == components.len();
        if is_last {
            if !file_type.is_file() {
                return Err(BundleError::new(
                    BundleErrorCode::NonRegularFile,
                    ErrorLocator::file(label),
                    "expected a regular file",
                ));
            }
        } else if !file_type.is_dir() {
            return Err(BundleError::new(
                BundleErrorCode::NonRegularFile,
                ErrorLocator::file(label),
                "expected a directory component",
            ));
        }
    }

    let mut file = File::open(&current).map_err(|err| map_io_err(&err, label))?;
    let meta = file.metadata().map_err(|err| map_io_err(&err, label))?;
    if !meta.file_type().is_file() {
        return Err(BundleError::new(
            BundleErrorCode::NonRegularFile,
            ErrorLocator::file(label),
            "expected a regular file",
        ));
    }
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)
        .map_err(|err| map_io_err(&err, label))?;
    Ok(bytes)
}

/// Walks `bundle_dir` without following symlinks and returns all regular files
/// (excluding root `manifest.json`) in deterministic sorted order, plus any
/// symlink or non-regular file errors encountered.
pub(crate) fn collect_bundle_files(bundle_dir: &Path) -> (BTreeSet<String>, Vec<BundleError>) {
    let mut files = BTreeSet::new();
    let mut errors = Vec::new();
    if let Err(err) = check_root_dir(bundle_dir, "manifest.json") {
        errors.push(err);
        return (files, errors);
    }
    walk_dir(bundle_dir, "", &mut files, &mut errors);
    (files, errors)
}

fn check_root_dir(root: &Path, label: &str) -> Result<(), BundleError> {
    let meta = fs::symlink_metadata(root).map_err(|err| map_io_err(&err, label))?;
    if meta.file_type().is_symlink() {
        return Err(BundleError::new(
            BundleErrorCode::SymlinkRejected,
            ErrorLocator::file(label),
            "root directory must not be a symlink",
        ));
    }
    if !meta.file_type().is_dir() {
        return Err(BundleError::new(
            BundleErrorCode::NonRegularFile,
            ErrorLocator::file(label),
            "root path must be a directory",
        ));
    }
    Ok(())
}

fn walk_dir(
    dir: &Path,
    prefix: &str,
    files: &mut BTreeSet<String>,
    errors: &mut Vec<BundleError>,
) {
    let entries = match fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(err) => {
            let loc = if prefix.is_empty() { "." } else { prefix };
            errors.push(map_io_err(&err, loc));
            return;
        }
    };

    let mut names = Vec::new();
    for entry in entries {
        match entry {
            Ok(e) => names.push(e.file_name()),
            Err(err) => {
                let loc = if prefix.is_empty() { "." } else { prefix };
                errors.push(map_io_err(&err, loc));
            }
        }
    }
    names.sort();

    for name in names {
        let Some(name_str) = name.to_str() else {
            let loc = if prefix.is_empty() {
                "<non-utf8>".to_owned()
            } else {
                format!("{prefix}/<non-utf8>")
            };
            errors.push(BundleError::new(
                BundleErrorCode::InvalidUtf8,
                ErrorLocator::file(loc),
                "non-UTF-8 filename is not permitted in bundle",
            ));
            continue;
        };
        let rel = if prefix.is_empty() {
            name_str.to_owned()
        } else {
            format!("{prefix}/{name_str}")
        };
        let full = dir.join(&name);
        let meta = match fs::symlink_metadata(&full) {
            Ok(m) => m,
            Err(err) => {
                errors.push(map_io_err(&err, &rel));
                continue;
            }
        };
        let ft = meta.file_type();
        if ft.is_symlink() {
            errors.push(BundleError::new(
                BundleErrorCode::SymlinkRejected,
                ErrorLocator::file(&rel),
                "symlink is not permitted in bundle",
            ));
        } else if ft.is_dir() {
            walk_dir(&full, &rel, files, errors);
        } else if !ft.is_file() {
            errors.push(BundleError::new(
                BundleErrorCode::NonRegularFile,
                ErrorLocator::file(&rel),
                "non-regular file is not permitted in bundle",
            ));
        } else if rel != "manifest.json" {
            files.insert(rel);
        }
    }
}

fn map_io_err(err: &std::io::Error, label: &str) -> BundleError {
    let code = match err.kind() {
        ErrorKind::NotFound => BundleErrorCode::MissingFile,
        _ => BundleErrorCode::NonRegularFile,
    };
    BundleError::new(
        code,
        ErrorLocator::file(label),
        format!("cannot access `{label}`: {}", err.kind()),
    )
}

#[cfg(test)]
mod tests {
    use super::{collect_bundle_files, read_regular_file, validate_relative_path};
    use crate::bundle::schema::BundleErrorCode;
    use std::{fs, path::Path};

    fn scratch(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "hertz-bundle-fs-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn rejects_traversal_and_absolute_paths() {
        for bad in ["", "/etc/passwd", "../secret.txt", "a/../b", "./a", "a\\b", "a/"] {
            let err = validate_relative_path(bad).unwrap_err();
            assert_eq!(err.code, BundleErrorCode::PathTraversal, "{bad}");
        }
        assert_eq!(
            validate_relative_path("sub/file.json").unwrap(),
            Path::new("sub/file.json")
        );
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlinks_without_reading_outside_target() {
        let root = scratch("symlink");
        let outside = root.join("outside.txt");
        fs::write(&outside, b"TOP_SECRET_OUTSIDE_PAYLOAD").unwrap();

        let bundle = root.join("bundle");
        fs::create_dir_all(&bundle).unwrap();
        std::os::unix::fs::symlink(&outside, bundle.join("leak.txt")).unwrap();

        let err = read_regular_file(&bundle, Path::new("leak.txt"), "leak.txt").unwrap_err();
        assert_eq!(err.code, BundleErrorCode::SymlinkRejected);
        assert!(!err.message.contains("TOP_SECRET_OUTSIDE_PAYLOAD"));

        let (files, errs) = collect_bundle_files(&bundle);
        assert!(files.is_empty());
        assert_eq!(errs.len(), 1);
        assert_eq!(errs[0].code, BundleErrorCode::SymlinkRejected);
        assert_eq!(errs[0].locator.path, "leak.txt");

        fs::remove_dir_all(&root).unwrap();
    }
}
