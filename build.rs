//! Optionally embeds the Linux `corsax-netd` helper binary at build time.
//!
//! When `CORSAX_NETD_BINARY` points to a built executable, the binary is copied
//! into `OUT_DIR` and `cfg(corsax_bundled_netd)` is enabled for the app crate.
//! Default builds do not require the environment variable.
//!
//! When the target OS is Android, the main-APK Java glue under `android/java/src`
//! is compiled against the Android SDK platform jar into
//! `android/libs/corsax-android.jar` for NSH to package.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    println!("cargo::rerun-if-env-changed=CORSAX_NETD_BINARY");
    println!("cargo::rustc-check-cfg=cfg(corsax_bundled_netd)");

    bundle_netd_if_requested();

    if target_os_is_android() {
        build_android_java_jar();
    }
}

fn target_os_is_android() -> bool {
    env::var("CARGO_CFG_TARGET_OS").is_ok_and(|target_os| target_os == "android")
}

fn bundle_netd_if_requested() {
    let Some(raw) = env::var_os("CORSAX_NETD_BINARY") else {
        return;
    };
    let source = PathBuf::from(&raw);
    println!("cargo::rerun-if-changed={}", source.display());
    if !source.is_file() {
        panic!(
            "CORSAX_NETD_BINARY is set to {:?}, which is not a regular file",
            source
        );
    }
    let out_dir = PathBuf::from(env::var_os("OUT_DIR").expect("OUT_DIR is set by Cargo"));
    let destination = out_dir.join("corsax-netd");
    fs::copy(&source, &destination).unwrap_or_else(|error| {
        panic!(
            "failed to copy CORSAX_NETD_BINARY {:?} to {:?}: {error}",
            source, destination
        )
    });
    println!("cargo::rustc-cfg=corsax_bundled_netd");
}

fn build_android_java_jar() {
    let manifest_dir = PathBuf::from(
        env::var_os("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR is set by Cargo"),
    );
    let java_root = manifest_dir.join("android").join("java");
    let java_src = java_root.join("src");
    let jar_path = manifest_dir
        .join("android")
        .join("libs")
        .join("corsax-android.jar");

    println!("cargo::rerun-if-changed={}", java_root.display());
    println!("cargo::rerun-if-changed={}", jar_path.display());
    println!("cargo::rerun-if-env-changed=ANDROID_HOME");
    println!("cargo::rerun-if-env-changed=ANDROID_SDK_ROOT");
    println!("cargo::rerun-if-env-changed=JAVA_HOME");

    let android_jar = find_android_jar();
    let java_files = collect_java_sources(&java_src);
    if java_files.is_empty() {
        panic!("Android build found no Java sources under {:?}", java_src);
    }

    let out_dir = PathBuf::from(env::var_os("OUT_DIR").expect("OUT_DIR is set by Cargo"));
    let classes_dir = out_dir.join("classes");
    if classes_dir.exists() {
        fs::remove_dir_all(&classes_dir).unwrap_or_else(|error| {
            panic!(
                "failed to clean Java classes directory {:?}: {error}",
                classes_dir
            )
        });
    }
    fs::create_dir_all(&classes_dir).unwrap_or_else(|error| {
        panic!(
            "failed to create Java classes directory {:?}: {error}",
            classes_dir
        )
    });

    let javac = jdk_tool("javac");
    let javac_output = Command::new(&javac)
        .arg("--release")
        .arg("11")
        .arg("-classpath")
        .arg(&android_jar)
        .arg("-d")
        .arg(&classes_dir)
        .args(&java_files)
        .output()
        .unwrap_or_else(|error| {
            panic!(
                "Android build requires `javac` from a JDK (11+) but failed to run {:?}: {error}",
                javac
            )
        });
    if !javac_output.status.success() {
        panic!(
            "javac failed compiling Corsax Android Java glue against {:?} (status {:?}).\nstdout:\n{}\nstderr:\n{}",
            android_jar,
            javac_output.status,
            String::from_utf8_lossy(&javac_output.stdout),
            String::from_utf8_lossy(&javac_output.stderr)
        );
    }

    if let Some(parent) = jar_path.parent() {
        fs::create_dir_all(parent).unwrap_or_else(|error| {
            panic!(
                "failed to create Android libraries directory {:?}: {error}",
                parent
            )
        });
    }

    let jar = jdk_tool("jar");
    let jar_output = Command::new(&jar)
        .arg("cf")
        .arg(&jar_path)
        .arg("-C")
        .arg(&classes_dir)
        .arg(".")
        .output()
        .unwrap_or_else(|error| {
            panic!(
                "Android build requires the JDK `jar` tool but failed to run {:?}: {error}",
                jar
            )
        });
    if !jar_output.status.success() {
        panic!(
            "jar failed creating {:?} (status {:?}).\nstdout:\n{}\nstderr:\n{}",
            jar_path,
            jar_output.status,
            String::from_utf8_lossy(&jar_output.stdout),
            String::from_utf8_lossy(&jar_output.stderr)
        );
    }
}

fn find_android_jar() -> PathBuf {
    let sdk = env::var_os("ANDROID_HOME")
        .filter(|value| !value.is_empty())
        .or_else(|| env::var_os("ANDROID_SDK_ROOT").filter(|value| !value.is_empty()))
        .unwrap_or_else(|| {
            panic!(
                "Android build requires ANDROID_HOME or ANDROID_SDK_ROOT to point to the Android SDK (with platforms/android-35)"
            )
        });
    let platforms_dir = PathBuf::from(sdk).join("platforms");
    let preferred = platforms_dir.join("android-35").join("android.jar");
    if preferred.is_file() {
        return preferred;
    }

    let entries = fs::read_dir(&platforms_dir).unwrap_or_else(|error| {
        panic!(
            "Android SDK platforms directory {:?} is unavailable: {error}",
            platforms_dir
        )
    });
    let mut best: Option<(u32, PathBuf)> = None;
    for entry in entries {
        let Ok(entry) = entry else {
            continue;
        };
        let file_name = match entry.file_name().into_string() {
            Ok(name) => name,
            Err(_) => continue,
        };
        let Some(version) = file_name.strip_prefix("android-") else {
            continue;
        };
        if version.is_empty() || !version.chars().all(|ch| ch.is_ascii_digit()) {
            continue;
        }
        let Ok(version_number) = version.parse::<u32>() else {
            continue;
        };
        let candidate = entry.path().join("android.jar");
        if !candidate.is_file() {
            continue;
        }
        if best
            .as_ref()
            .is_none_or(|(best_version, _)| version_number > *best_version)
        {
            best = Some((version_number, candidate));
        }
    }
    match best {
        Some((_, path)) => path,
        None => panic!(
            "Android build requires platforms/android-35/android.jar (or another numeric platform) under {:?}",
            platforms_dir
        ),
    }
}

fn collect_java_sources(root: &Path) -> Vec<PathBuf> {
    let mut sources = Vec::new();
    collect_java_sources_into(root, &mut sources);
    sources.sort();
    sources
}

fn collect_java_sources_into(dir: &Path, sources: &mut Vec<PathBuf>) {
    let entries = fs::read_dir(dir)
        .unwrap_or_else(|error| panic!("failed to read Java source directory {:?}: {error}", dir));
    for entry in entries {
        let entry = entry.unwrap_or_else(|error| {
            panic!(
                "failed to read an entry in Java source directory {:?}: {error}",
                dir
            )
        });
        let path = entry.path();
        let file_type = entry.file_type().unwrap_or_else(|error| {
            panic!("failed to inspect Java source entry {:?}: {error}", path)
        });
        if file_type.is_dir() {
            collect_java_sources_into(&path, sources);
        } else if file_type.is_file()
            && path.extension().and_then(|extension| extension.to_str()) == Some("java")
        {
            sources.push(path);
        }
    }
}

fn jdk_tool(name: &str) -> PathBuf {
    if let Some(java_home) = env::var_os("JAVA_HOME").filter(|value| !value.is_empty()) {
        let candidate = PathBuf::from(java_home)
            .join("bin")
            .join(format!("{name}{}", env::consts::EXE_SUFFIX));
        if candidate.is_file() {
            return candidate;
        }
    }
    PathBuf::from(name)
}
