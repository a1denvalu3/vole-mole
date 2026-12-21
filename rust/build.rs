#[cfg(not(unix))]
fn main() {
    panic!("vole-mole-cashu requires a Unix build host (Linux or macOS)");
}

#[cfg(unix)]
fn main() -> std::io::Result<()> {
    use std::hash::{DefaultHasher, Hash, Hasher};
    use std::os::unix::fs::symlink;
    use std::path::PathBuf;
    use std::process::Command;
    use std::{env, fs};

    let target = env::var("TARGET").unwrap();
    let host = env::var("HOST").unwrap();
    let os = env::var("CARGO_CFG_TARGET_OS").unwrap();
    let arch = env::var("CARGO_CFG_TARGET_ARCH").unwrap();
    let is_cross = target != host;
    assert!(
        matches!(os.as_str(), "linux" | "macos" | "android" | "ios")
            && matches!(arch.as_str(), "aarch64" | "x86_64"),
        "vole-mole-cashu supports aarch64 and x86_64 on linux, macos, android, and ios (requested {target})"
    );

    let root = PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").unwrap());
    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    let wraps = ["subprojects/faest-arch-opt.wrap", "subprojects/pqov.wrap"];
    let target_u = target.replace('-', "_");

    println!("cargo:rerun-if-env-changed=LIBCLANG_PATH");
    println!("cargo:rerun-if-env-changed=MESON_PACKAGE_CACHE_DIR");
    println!("cargo:rerun-if-env-changed=BINDGEN_EXTRA_CLANG_ARGS");
    println!("cargo:rerun-if-env-changed=BINDGEN_EXTRA_CLANG_ARGS_{target_u}");
    println!("cargo:rerun-if-env-changed=ANDROID_CXX_STDLIB");
    println!("cargo:rerun-if-changed=rust/build.rs");

    // Meson patches dependencies on first checkout and caches compiler settings at setup.
    // Give each configuration its own build tree. Its symlinks refer to this checkout.
    let mut config = DefaultHasher::new();
    root.hash(&mut config);
    target.hash(&mut config);
    for wrap in wraps {
        fs::read(root.join(wrap))?.hash(&mut config);
    }

    let mut bindgen_clang_args: Vec<String> = Vec::new();
    let mut cross_file_existing: Option<PathBuf> = None;
    let mut cross_file_generated: Option<String> = None;

    if is_cross {
        if let Some(path) = env_target("MESON_CROSS_FILE", &target, &target_u, true) {
            let p = PathBuf::from(&path);
            println!("cargo:rerun-if-changed={}", p.display());
            fs::read(&p)?.hash(&mut config);
            cross_file_existing = Some(p);
        } else {
            let cross = resolve_cross_toolchain(&target, &target_u, &os, &arch);
            bindgen_clang_args = cross.bindgen_args;
            cross.meson_cross_file.hash(&mut config);
            cross_file_generated = Some(cross.meson_cross_file);
        }
    } else {
        for var in ["CC", "CXX", "CFLAGS", "CXXFLAGS"] {
            println!("cargo:rerun-if-env-changed={var}");
            env::var_os(var).hash(&mut config);
        }
    }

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

    let cross_file_path = if let Some(existing) = cross_file_existing {
        Some(existing)
    } else if let Some(contents) = cross_file_generated {
        let path = work.join("cross.txt");
        fs::write(&path, contents)?;
        Some(path)
    } else {
        None
    };

    let mut bindgen_builder = bindgen::Builder::default()
        .header("include/vole_mole/cashu_c.h")
        .allowlist_var("CASHU_PQ_.*")
        .allowlist_function(
            "cashu_pq_(blind|signing_target|sk_.*|pk_.*|proof_bytes|prove_cached|verify_cached)",
        )
        .derive_debug(false)
        .derive_copy(false)
        .generate_comments(false);
    for arg in &bindgen_clang_args {
        bindgen_builder = bindgen_builder.clang_arg(arg);
    }
    bindgen_builder
        .generate()
        .expect("generate cashu_c.h bindings with libclang")
        .write_to_file(out.join("ffi.rs"))?;

    if !build.join("build.ninja").exists() {
        let mut setup = Command::new("meson");
        setup.arg("setup").arg(&build).arg(&source).args([
            "--buildtype=release",
            "-Dtests=false",
            "-Dbenchmarks=false",
            "-Dexamples=false",
            "-Dbundle_static=true",
        ]);
        if let Some(cross_file) = &cross_file_path {
            setup.arg("--cross-file").arg(cross_file);
        }
        let status = setup.status().expect("run meson setup");
        assert!(status.success(), "meson setup failed: {status}");
    }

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
    match os.as_str() {
        "macos" | "ios" => println!("cargo:rustc-link-lib=c++"),
        "android" => {
            let stdlib = env::var("ANDROID_CXX_STDLIB").unwrap_or_else(|_| "c++_static".into());
            match stdlib.as_str() {
                "c++_static" => {
                    println!("cargo:rustc-link-lib=c++_static");
                    println!("cargo:rustc-link-lib=c++abi");
                }
                "c++_shared" => println!("cargo:rustc-link-lib=c++_shared"),
                "none" => {}
                other => panic!(
                    "unsupported ANDROID_CXX_STDLIB={other:?} (expected c++_static, c++_shared, or none)"
                ),
            }
        }
        _ => println!("cargo:rustc-link-lib=stdc++"),
    }
    Ok(())
}

#[cfg(unix)]
struct CrossToolchain {
    meson_cross_file: String,
    bindgen_args: Vec<String>,
}

#[cfg(unix)]
fn env_var_tracked(name: &str) -> Option<String> {
    println!("cargo:rerun-if-env-changed={name}");
    std::env::var(name).ok().filter(|v| !v.is_empty())
}

#[cfg(unix)]
fn env_target(base: &str, target: &str, target_u: &str, allow_bare: bool) -> Option<String> {
    let target_upper = target_u.to_ascii_uppercase();
    let candidates = [
        format!("{base}_{target_u}"),
        format!("{base}_{target}"),
        format!("{base}_{target_upper}"),
        format!("TARGET_{base}"),
    ];
    let mut found = None;
    for name in &candidates {
        if let Some(val) = env_var_tracked(name) {
            if found.is_none() {
                found = Some(val);
            }
        }
    }
    if allow_bare {
        if let Some(val) = env_var_tracked(base) {
            if found.is_none() {
                found = Some(val);
            }
        }
    }
    found
}

#[cfg(unix)]
fn meson_quote(s: &str) -> String {
    format!("'{}'", s.replace('\\', "\\\\").replace('\'', "\\'"))
}

#[cfg(unix)]
fn meson_list(items: &[String]) -> String {
    let quoted: Vec<String> = items.iter().map(|s| meson_quote(s)).collect();
    format!("[{}]", quoted.join(", "))
}

#[cfg(unix)]
fn split_flags(s: Option<String>) -> Vec<String> {
    s.map(|v| v.split_whitespace().map(str::to_owned).collect())
        .unwrap_or_default()
}

#[cfg(unix)]
fn xcrun(sdk: &str, args: &[&str]) -> String {
    let output = std::process::Command::new("xcrun")
        .arg("--sdk")
        .arg(sdk)
        .args(args)
        .output()
        .expect("run xcrun for Apple SDK discovery");
    assert!(
        output.status.success(),
        "xcrun --sdk {sdk} {} failed: {}",
        args.join(" "),
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout)
        .expect("utf-8 xcrun output")
        .trim()
        .to_owned()
}

#[cfg(unix)]
fn find_android_ndk() -> Option<std::path::PathBuf> {
    use std::path::PathBuf;

    for var in [
        "ANDROID_NDK_HOME",
        "ANDROID_NDK_ROOT",
        "NDK_HOME",
        "ANDROID_NDK",
    ] {
        if let Some(path) = env_var_tracked(var) {
            let p = PathBuf::from(path);
            if p.join("toolchains/llvm/prebuilt").is_dir() {
                return Some(p);
            }
        }
    }
    for var in ["ANDROID_HOME", "ANDROID_SDK_ROOT"] {
        if let Some(sdk) = env_var_tracked(var) {
            let ndk_dir = PathBuf::from(sdk).join("ndk");
            if let Ok(entries) = std::fs::read_dir(&ndk_dir) {
                let mut versions: Vec<PathBuf> = entries
                    .filter_map(|e| e.ok().map(|e| e.path()))
                    .filter(|p| p.join("toolchains/llvm/prebuilt").is_dir())
                    .collect();
                versions.sort();
                if let Some(latest) = versions.pop() {
                    return Some(latest);
                }
            }
        }
    }
    None
}

#[cfg(unix)]
fn android_api_level() -> String {
    for var in [
        "ANDROID_API_LEVEL",
        "CARGO_NDK_ANDROID_PLATFORM",
        "ANDROID_PLATFORM",
    ] {
        if let Some(val) = env_var_tracked(var) {
            let trimmed = val.trim().strip_prefix("android-").unwrap_or(val.trim());
            if !trimmed.is_empty() && trimmed.chars().all(|c| c.is_ascii_digit()) {
                return trimmed.to_owned();
            }
        }
    }
    "21".to_owned()
}

#[cfg(unix)]
fn resolve_cross_toolchain(target: &str, target_u: &str, os: &str, arch: &str) -> CrossToolchain {
    use std::path::PathBuf;

    let mut c_args = split_flags(env_target("CFLAGS", target, target_u, false));
    let mut cpp_args = split_flags(env_target("CXXFLAGS", target, target_u, false));
    let mut bindgen_args = Vec::new();

    let (meson_system, cc, cxx, ar, strip) = match os {
        "android" => {
            let host_tag = if cfg!(target_os = "macos") {
                "darwin-x86_64"
            } else {
                "linux-x86_64"
            };
            let ndk_bin = find_android_ndk().map(|ndk| {
                ndk.join("toolchains/llvm/prebuilt")
                    .join(host_tag)
                    .join("bin")
            });
            let api = android_api_level();
            let triple = format!("{arch}-linux-android");

            let cc = env_target("CC", target, target_u, false).unwrap_or_else(|| {
                ndk_bin
                    .as_ref()
                    .map(|bin| {
                        bin.join(format!("{triple}{api}-clang"))
                            .display()
                            .to_string()
                    })
                    .unwrap_or_else(|| {
                        panic!(
                            "Android cross-compilation requires ANDROID_NDK_HOME (or CC_{target_u})"
                        )
                    })
            });
            let cxx = env_target("CXX", target, target_u, false).unwrap_or_else(|| {
                if let Some(base) = cc.strip_suffix("-clang") {
                    format!("{base}-clang++")
                } else if let Some(bin) = &ndk_bin {
                    bin.join(format!("{triple}{api}-clang++"))
                        .display()
                        .to_string()
                } else {
                    panic!(
                        "Android cross-compilation requires ANDROID_NDK_HOME (or CXX_{target_u})"
                    )
                }
            });
            let bin_dir = ndk_bin
                .or_else(|| PathBuf::from(&cc).parent().map(PathBuf::from))
                .filter(|d| !d.as_os_str().is_empty());
            let ar = env_target("AR", target, target_u, false).unwrap_or_else(|| {
                bin_dir
                    .as_ref()
                    .map(|d| d.join("llvm-ar"))
                    .filter(|p| p.is_file())
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|| "llvm-ar".to_owned())
            });
            let strip = env_target("STRIP", target, target_u, false).or_else(|| {
                bin_dir
                    .as_ref()
                    .map(|d| d.join("llvm-strip"))
                    .filter(|p| p.is_file())
                    .map(|p| p.display().to_string())
            });

            if let Some(sysroot) = bin_dir
                .as_ref()
                .and_then(|d| d.parent())
                .map(|p| p.join("sysroot"))
                .filter(|s| s.join("usr/include").is_dir())
            {
                bindgen_args.push(format!("--sysroot={}", sysroot.display()));
            }
            ("android", cc, cxx, ar, strip)
        }
        "ios" | "macos" => {
            let is_sim = os == "ios"
                && (std::env::var("CARGO_CFG_TARGET_ABI").as_deref() == Ok("sim")
                    || target.ends_with("-sim")
                    || arch == "x86_64");
            let sdk = match (os, is_sim) {
                ("ios", true) => "iphonesimulator",
                ("ios", false) => "iphoneos",
                _ => "macosx",
            };
            let sdk_path =
                env_var_tracked("SDKROOT").unwrap_or_else(|| xcrun(sdk, &["--show-sdk-path"]));
            let apple_arch = if arch == "aarch64" { "arm64" } else { arch };
            let target_triple = if os == "ios" {
                let ver = env_var_tracked("IPHONEOS_DEPLOYMENT_TARGET")
                    .unwrap_or_else(|| "13.0".to_owned());
                if is_sim {
                    format!("{apple_arch}-apple-ios{ver}-simulator")
                } else {
                    format!("{apple_arch}-apple-ios{ver}")
                }
            } else {
                let ver = env_var_tracked("MACOSX_DEPLOYMENT_TARGET")
                    .unwrap_or_else(|| "11.0".to_owned());
                format!("{apple_arch}-apple-macos{ver}")
            };

            let cc = env_target("CC", target, target_u, false)
                .unwrap_or_else(|| xcrun(sdk, &["--find", "clang"]));
            let cxx = env_target("CXX", target, target_u, false)
                .unwrap_or_else(|| xcrun(sdk, &["--find", "clang++"]));
            let ar = env_target("AR", target, target_u, false)
                .unwrap_or_else(|| xcrun(sdk, &["--find", "ar"]));
            let strip = env_target("STRIP", target, target_u, false)
                .or_else(|| Some(xcrun(sdk, &["--find", "strip"])));

            let sdk_flags = [
                "-target".to_owned(),
                target_triple.clone(),
                "-isysroot".to_owned(),
                sdk_path.clone(),
            ];
            c_args.splice(0..0, sdk_flags.iter().cloned());
            cpp_args.splice(0..0, sdk_flags.iter().cloned());
            bindgen_args.push(format!("--target={target_triple}"));
            bindgen_args.push("-isysroot".to_owned());
            bindgen_args.push(sdk_path);

            ("darwin", cc, cxx, ar, strip)
        }
        "linux" => {
            let prefix = format!("{arch}-linux-gnu");
            let cc = env_target("CC", target, target_u, false)
                .unwrap_or_else(|| format!("{prefix}-gcc"));
            let cxx = env_target("CXX", target, target_u, false)
                .unwrap_or_else(|| format!("{prefix}-g++"));
            let ar =
                env_target("AR", target, target_u, false).unwrap_or_else(|| format!("{prefix}-ar"));
            let strip = env_target("STRIP", target, target_u, false)
                .or_else(|| Some(format!("{prefix}-strip")));
            ("linux", cc, cxx, ar, strip)
        }
        _ => unreachable!(),
    };

    let mut cross = String::new();
    cross.push_str("[binaries]\n");
    cross.push_str(&format!("c = {}\n", meson_quote(&cc)));
    cross.push_str(&format!("cpp = {}\n", meson_quote(&cxx)));
    cross.push_str(&format!("ar = {}\n", meson_quote(&ar)));
    if let Some(strip) = strip {
        cross.push_str(&format!("strip = {}\n", meson_quote(&strip)));
    }
    cross.push_str("\n[host_machine]\n");
    cross.push_str(&format!("system = {}\n", meson_quote(meson_system)));
    cross.push_str(&format!("cpu_family = {}\n", meson_quote(arch)));
    cross.push_str(&format!("cpu = {}\n", meson_quote(arch)));
    cross.push_str("endian = 'little'\n");
    if !c_args.is_empty() || !cpp_args.is_empty() {
        cross.push_str("\n[built-in options]\n");
        if !c_args.is_empty() {
            cross.push_str(&format!("c_args = {}\n", meson_list(&c_args)));
        }
        if !cpp_args.is_empty() {
            cross.push_str(&format!("cpp_args = {}\n", meson_list(&cpp_args)));
        }
    }

    CrossToolchain {
        meson_cross_file: cross,
        bindgen_args,
    }
}
