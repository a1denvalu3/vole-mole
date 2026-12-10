use std::{env, path::PathBuf, process::Command};

fn main() {
    let target = env::var("TARGET").unwrap();
    let os = env::var("CARGO_CFG_TARGET_OS").unwrap();
    let arch = env::var("CARGO_CFG_TARGET_ARCH").unwrap();
    assert!(
        target == env::var("HOST").unwrap()
            && matches!(os.as_str(), "linux" | "macos")
            && matches!(arch.as_str(), "aarch64" | "x86_64"),
        "vole-mole-cashu requires a native x86_64 or aarch64 Linux or macOS build (requested {target})"
    );
    for input in [
        "rust/build.rs",
        "rust/build-native.py",
        "src",
        "include",
        "LICENSE",
        "meson.build",
        "meson.options",
        "subprojects/faest-arch-opt.wrap",
        "subprojects/pqov.wrap",
        "subprojects/packagefiles",
    ] {
        println!("cargo:rerun-if-changed={input}");
    }
    for var in [
        "CC",
        "CXX",
        "CFLAGS",
        "CXXFLAGS",
        "LIBCLANG_PATH",
        "MESON_PACKAGE_CACHE_DIR",
    ] {
        println!("cargo:rerun-if-env-changed={var}");
    }

    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap());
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
        .write_to_file(out.join("ffi.rs"))
        .unwrap();

    let status = Command::new("python3")
        .arg("rust/build-native.py")
        .status()
        .expect("run python3 for the Meson build");
    assert!(status.success(), "native vole-mole build failed: {status}");
    println!(
        "cargo:rustc-link-search=native={}",
        out.join("lib").display()
    );
    println!("cargo:rustc-link-lib=static=vole-mole");
    println!(
        "cargo:rustc-link-lib={}",
        if os == "macos" { "c++" } else { "stdc++" }
    );
}
