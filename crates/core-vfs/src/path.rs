use crate::VfsError;
use std::path::{Component, Path};

/// Normalizes a VFS relative path using forward slashes and rejects traversal (`..`),
/// Windows drive prefixes (`C:`), NUL bytes, and malformed segments.
/// Root is represented as `""`.
pub fn normalize_vfs_path(raw: &str) -> Result<String, VfsError> {
    if raw.contains('\0') {
        return Err(VfsError::InvalidPath("path contains NUL byte".into()));
    }
    let replaced = raw.replace('\\', "/");
    let trimmed = replaced.trim_matches('/');
    if trimmed.is_empty() {
        return Ok(String::new());
    }

    let mut segments = Vec::new();
    for seg in trimmed.split('/') {
        if seg.is_empty() || seg == "." {
            return Err(VfsError::InvalidPath(format!(
                "invalid path segment in '{raw}'"
            )));
        }
        if seg == ".." || seg.contains(':') {
            return Err(VfsError::InvalidPath(format!(
                "path traversal or drive prefix rejected: '{raw}'"
            )));
        }
        let p = Path::new(seg);
        match p.components().next() {
            Some(Component::Normal(_)) if p.components().count() == 1 => segments.push(seg),
            _ => {
                return Err(VfsError::InvalidPath(format!(
                    "non-normal path component rejected: '{raw}'"
                )));
            }
        }
    }

    Ok(segments.join("/"))
}

pub fn parent_vfs_path(norm: &str) -> String {
    match norm.rsplit_once('/') {
        Some((parent, _)) => parent.to_string(),
        None => String::new(),
    }
}

pub fn file_name_from_vfs_path(norm: &str) -> String {
    if norm.is_empty() {
        return "/".to_string();
    }
    match norm.rsplit_once('/') {
        Some((_, name)) => name.to_string(),
        None => norm.to_string(),
    }
}

pub fn conflict_rename_path(norm: &str, attempt: u32) -> String {
    let parent = parent_vfs_path(norm);
    let name = file_name_from_vfs_path(norm);
    let renamed = match name.rsplit_once('.') {
        Some((stem, ext)) if !stem.is_empty() => format!("{stem} (conflict {attempt}).{ext}"),
        _ => format!("{name} (conflict {attempt})"),
    };
    if parent.is_empty() {
        renamed
    } else {
        format!("{parent}/{renamed}")
    }
}

pub fn guess_mime_type(path: &str, is_dir: bool) -> String {
    if is_dir {
        return "inode/directory".to_string();
    }
    let ext = path
        .rsplit_once('.')
        .map(|(_, e)| e.to_ascii_lowercase())
        .unwrap_or_default();
    match ext.as_str() {
        "txt" | "log" | "rs" | "kt" | "ts" | "tsx" | "toml" | "yaml" | "yml" => "text/plain",
        "md" => "text/markdown",
        "json" => "application/json",
        "html" | "htm" => "text/html",
        "css" => "text/css",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "webp" => "image/webp",
        "gif" => "image/gif",
        "svg" => "image/svg+xml",
        "pdf" => "application/pdf",
        "mp4" => "video/mp4",
        "mp3" => "audio/mpeg",
        "zip" => "application/zip",
        _ => "application/octet-stream",
    }
    .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_and_rejects_traversal() {
        assert_eq!(normalize_vfs_path("").unwrap(), "");
        assert_eq!(normalize_vfs_path("/").unwrap(), "");
        assert_eq!(normalize_vfs_path("/DCIM/Screenshots/").unwrap(), "DCIM/Screenshots");
        assert_eq!(normalize_vfs_path("Documents\\notes.txt").unwrap(), "Documents/notes.txt");

        assert!(normalize_vfs_path("../secret.txt").is_err());
        assert!(normalize_vfs_path("DCIM/../../etc/passwd").is_err());
        assert!(normalize_vfs_path("C:\\Windows\\win.ini").is_err());
        assert!(normalize_vfs_path("foo\0bar").is_err());
        assert!(normalize_vfs_path("a/./b").is_err());
    }

    #[test]
    fn generates_conflict_safe_names() {
        assert_eq!(
            conflict_rename_path("Documents/report.pdf", 1),
            "Documents/report (conflict 1).pdf"
        );
        assert_eq!(conflict_rename_path("README", 2), "README (conflict 2)");
    }
}
