#[cfg(not(unix))]
fn main() {
    panic!("vole-mole-cashu requires a native Linux or macOS build");
}

#[cfg(unix)]
fn main() -> std::io::Result<()> {
    use std::hash::{DefaultHasher, Hash, Hasher};
    use std::os::unix::fs::symlink;
    use std::{env, fs, path::PathBuf, process::Command};

    let target = env::var("TARGET").unwrap();
    let os = env::var("CARGO_CFG_TARGET_OS").unwrap();
    let arch = env::var("CARGO_CFG_TARGET_ARCH").unwrap();
    assert!(
        target == env::var("HOST").unwrap()
            && matches!(os.as_str(), "linux" | "macos")
            && matches!(arch.as_str(), "aarch64" | "x86_64"),
        "vole-mole-cashu requires a native x86_64 or aarch64 Linux or macOS build (requested {target})"
    );
    let root = PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").unwrap());
    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    let wraps = ["subprojects/faest-arch-opt.wrap", "subprojects/pqov.wrap"];

    // Meson patches dependencies on first checkout and caches compiler settings at setup.
    // Give each configuration its own build tree. Its symlinks refer to this checkout.
    let mut config = DefaultHasher::new();
    root.hash(&mut config);
    for wrap in wraps {
        fs::read(root.join(wrap))?.hash(&mut config);
    }
    for var in ["CC", "CXX", "CFLAGS", "CXXFLAGS"] {
        println!("cargo:rerun-if-env-changed={var}");
        env::var_os(var).hash(&mut config);
    }
    println!("cargo:rerun-if-env-changed=LIBCLANG_PATH");
    println!("cargo:rerun-if-env-changed=MESON_PACKAGE_CACHE_DIR");
    println!("cargo:rerun-if-changed=rust/build.rs");

    let work = out.join(format!("{:016x}", config.finish()));
    let source = work.join("source");
    let build = work.join("build");
    fs::create_dir_all(source.join("subprojects"))?;
    for path in [
        "meson.build",
        "meson.options",
        "LICENSE",
        "src",
        "include",
        "subprojects/packagefiles",
    ]
    .into_iter()
    .chain(wraps)
    {
        println!("cargo:rerun-if-changed={path}");
        let link = source.join(path);
        if !link.is_symlink() {
            symlink(root.join(path), link)?;
        }
    }

    bindgen::Builder::default()
        .header("include/vole_mole/cashu_c.h")
        .allowlist_var("CASHU_PQ_.*")
        .allowlist_function(
            "cashu_pq_(blind|signing_target|sk_.*|pk_.*|proof_bytes|prove_cached|verify_cached)",
        )
        .derive_debug(false)
        .derive_copy(false)
        .generate_comments(false)
        .generate()
        .expect("generate cashu_c.h bindings with libclang")
        .write_to_file(out.join("ffi.rs"))?;

    let status = Command::new("meson")
        .arg("setup")
        .arg(&build)
        .arg(&source)
        .args([
            "--buildtype=release",
            "-Dtests=false",
            "-Dbenchmarks=false",
            "-Dexamples=false",
            "-Dbundle_static=true",
        ])
        .status()
        .expect("run meson setup");
    assert!(status.success(), "meson setup failed: {status}");
    let status = Command::new("meson")
        .args(["compile", "-C"])
        .arg(&build)
        .arg("-j")
        .arg(env::var_os("NUM_JOBS").unwrap())
        .arg("vole-mole")
        .status()
        .expect("run meson compile");
    assert!(status.success(), "meson compile failed: {status}");

    println!("cargo:rustc-link-search=native={}", build.display());
    println!("cargo:rustc-link-lib=static=vole-mole");
    println!(
        "cargo:rustc-link-lib={}",
        if os == "macos" { "c++" } else { "stdc++" }
    );
    Ok(())
}
