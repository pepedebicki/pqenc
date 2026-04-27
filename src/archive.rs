//! TAR pack / unpack for directory inputs (in-memory).

use crate::Result;
use std::io::Cursor;
use std::path::Path;

/// Pack `dir` into an in-memory TAR archive (ustar, relative paths).
pub fn pack_dir(dir: &Path) -> Result<Vec<u8>> {
    let mut buf = Vec::new();
    {
        let mut builder = tar::Builder::new(&mut buf);
        builder.follow_symlinks(false);
        // Use the directory's basename as the archive root.
        let root_name = dir
            .file_name()
            .map(|s| s.to_owned())
            .unwrap_or_else(|| std::ffi::OsString::from("."));
        builder.append_dir_all(root_name, dir)?;
        builder.finish()?;
    }
    Ok(buf)
}

/// Unpack the TAR archive `bytes` into `dest`.
pub fn unpack(bytes: &[u8], dest: &Path) -> Result<()> {
    std::fs::create_dir_all(dest)?;
    let mut archive = tar::Archive::new(Cursor::new(bytes));
    archive.set_overwrite(true);
    archive.unpack(dest)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::TempDir;

    #[test]
    fn pack_unpack_roundtrip() {
        let src = TempDir::new().unwrap();
        let inner = src.path().join("inner");
        fs::create_dir_all(&inner).unwrap();
        fs::write(src.path().join("a.txt"), b"hello").unwrap();
        fs::write(inner.join("b.txt"), b"world").unwrap();

        let tar_bytes = pack_dir(src.path()).unwrap();
        assert!(!tar_bytes.is_empty());

        let dst = TempDir::new().unwrap();
        unpack(&tar_bytes, dst.path()).unwrap();

        // Re-find the (single) extracted root.
        let mut roots: Vec<_> = fs::read_dir(dst.path()).unwrap().collect();
        assert_eq!(roots.len(), 1);
        let root = roots.pop().unwrap().unwrap().path();
        assert_eq!(fs::read(root.join("a.txt")).unwrap(), b"hello");
        assert_eq!(fs::read(root.join("inner/b.txt")).unwrap(), b"world");
    }
}
