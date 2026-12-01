//! Include every Markdown guide in the doctest suite.

use std::{
    env, fs, io,
    path::{Path, PathBuf},
};

fn collect_pages(directory: &Path, pages: &mut Vec<PathBuf>) -> io::Result<()> {
    for entry in fs::read_dir(directory)? {
        let path = entry?.path();
        if path.is_dir() {
            collect_pages(&path, pages)?;
        } else if path.extension().is_some_and(|extension| extension == "md") {
            pages.push(path);
        }
    }
    Ok(())
}

fn main() -> io::Result<()> {
    println!("cargo:rerun-if-changed=docs");
    let mut pages = Vec::new();
    collect_pages(Path::new("docs"), &mut pages)?;
    pages.sort();

    let mut documentation = String::new();
    for (index, path) in pages.iter().enumerate() {
        let path = fs::canonicalize(path)?;
        let path = path.to_str().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "Documentation paths must be UTF-8",
            )
        })?;
        documentation.push_str(&format!(
            "#[doc = include_str!({path:?})]\nmod page_{index} {{}}\n"
        ));
    }
    let output = env::var_os("OUT_DIR")
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "Cargo must set OUT_DIR"))?;
    fs::write(Path::new(&output).join("documentation.rs"), documentation)
}
