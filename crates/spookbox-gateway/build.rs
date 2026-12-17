//! Stages `apps/web/dist` into `$OUT_DIR/web-dist` for `rust-embed` without mutating
//! the repository source tree when building before `bun run build`.

use std::env;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

fn main() -> io::Result<()> {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap_or_default());
    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap_or_default());
    let src_dist = manifest_dir.join("../../apps/web/dist");
    let dst_dist = out_dir.join("web-dist");

    println!("cargo:rerun-if-changed={}", src_dist.display());

    if dst_dist.exists() {
        fs::remove_dir_all(&dst_dist)?;
    }
    fs::create_dir_all(&dst_dist)?;

    if src_dist.is_dir() {
        copy_dir_recursive(&src_dist, &dst_dist)?;
    } else {
        println!(
            "cargo:warning=apps/web/dist not found during spookbox-gateway build; run `bun run build` before building release binaries or pass --web-dir"
        );
    }

    Ok(())
}

fn copy_dir_recursive(src: &Path, dst: &Path) -> io::Result<()> {
    for entry_res in fs::read_dir(src)? {
        let entry = entry_res?;
        let file_type = entry.file_type()?;
        if file_type.is_symlink() {
            continue;
        }
        let src_path = entry.path();
        let dst_path = dst.join(entry.file_name());
        println!("cargo:rerun-if-changed={}", src_path.display());
        if file_type.is_dir() {
            fs::create_dir_all(&dst_path)?;
            copy_dir_recursive(&src_path, &dst_path)?;
        } else if file_type.is_file() {
            fs::copy(&src_path, &dst_path)?;
        }
    }
    Ok(())
}
