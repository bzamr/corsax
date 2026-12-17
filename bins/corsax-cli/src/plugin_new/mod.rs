//! `corsax plugin new`: scaffold a ready-to-compile `.cxp` plugin project.
//!
//! The generated project is self-contained: embedded templates render a
//! `Cargo.toml` that points at `corsax-plugin-sdk` (git or local path), a
//! `src/main.rs` speaking the Host's NDJSON JSON-RPC 2.0 loop, a
//! `manifest.json` with a starter `config_schema`, a `.gitignore`, and a
//! `README.md` with the exact keygen/pack/verify commands.

use std::env;
use std::fs;
use std::io::{self, BufRead as _, IsTerminal as _, Write as _};
use std::path::{Path, PathBuf};

use thiserror::Error;

use crate::cli::{PluginNewArgs, SdkSourceArg};

/// Maximum accepted plugin name length.
const MAX_NAME_LENGTH: usize = 64;
/// Default git URL of the Corsax repository.
const DEFAULT_SDK_GIT_URL: &str = "https://github.com/bzamr/corsax";
/// Location of the SDK crate inside the Corsax repository.
const SDK_RELATIVE_PATH: &str = "crates/corsax-plugin-sdk";
/// Default one-line plugin description.
const DEFAULT_DESCRIPTION: &str = "A Corsax .cxp plugin";
/// Default SPDX license for generated plugins.
const DEFAULT_LICENSE: &str = "Apache-2.0";
/// Version written into the generated `Cargo.toml` and `manifest.json`.
const PLUGIN_VERSION: &str = "0.1.0";

/// `Cargo.toml` template for the generated plugin.
const CARGO_TOML_TEMPLATE: &str = include_str!("templates/cargo_toml.tmpl");
/// `src/main.rs` template for the generated plugin.
const MAIN_RS_TEMPLATE: &str = include_str!("templates/main_rs.tmpl");
/// `manifest.json` template for the generated plugin.
const MANIFEST_JSON_TEMPLATE: &str = include_str!("templates/manifest_json.tmpl");
/// `.gitignore` template for the generated plugin.
const GITIGNORE_TEMPLATE: &str = include_str!("templates/gitignore.tmpl");
/// `README.md` template for the generated plugin.
const README_MD_TEMPLATE: &str = include_str!("templates/readme_md.tmpl");

/// Why scaffolding a plugin project failed.
#[derive(Debug, Error)]
pub(crate) enum ScaffoldError {
    /// The plugin name is not a lowercase slug.
    #[error("invalid plugin name {name:?}: {reason}")]
    InvalidName {
        /// Offending name.
        name: String,
        /// Rule the name breaks.
        reason: &'static str,
    },
    /// No name was given and prompting is unavailable.
    #[error("plugin name is required: pass --name <NAME> or run on a terminal without --no-prompt")]
    MissingName,
    /// Path SDK source selected without a path.
    #[error(
        "--sdk-source path needs --sdk-path <PATH> (or run from the Corsax repository, \
         where crates/corsax-plugin-sdk is found automatically)"
    )]
    MissingSdkPath,
    /// `--sdk-path` was combined with git-only flags.
    #[error("--sdk-path cannot be combined with --sdk-git-url or --sdk-git-ref")]
    SdkPathWithGitOptions,
    /// `--sdk-source git` was combined with `--sdk-path`.
    #[error("--sdk-path implies --sdk-source path; drop either --sdk-source git or --sdk-path")]
    GitSourceWithSdkPath,
    /// The SDK path does not look like the SDK crate.
    #[error("invalid --sdk-path {path}: {reason}")]
    InvalidSdkPath {
        /// Offending path.
        path: PathBuf,
        /// What was expected there.
        reason: &'static str,
    },
    /// The output path exists but is not a directory.
    #[error("output path {path} already exists and is not a directory")]
    OutputNotDirectory {
        /// Offending path.
        path: PathBuf,
    },
    /// The output directory is not empty.
    #[error("output directory {path} already exists and is not empty; choose a fresh --dir")]
    OutputNotEmpty {
        /// Offending directory.
        path: PathBuf,
    },
    /// The current directory could not be read.
    #[error("failed to read the current directory: {source}")]
    CurrentDir {
        /// Underlying I/O error.
        #[source]
        source: io::Error,
    },
    /// Inspecting or creating the output directory failed.
    #[error("failed to access {path}: {source}")]
    Directory {
        /// Directory that could not be accessed.
        path: PathBuf,
        /// Underlying I/O error.
        #[source]
        source: io::Error,
    },
    /// Writing a generated file failed.
    #[error("failed to write {path}: {source}")]
    WriteFile {
        /// File that could not be written.
        path: PathBuf,
        /// Underlying I/O error.
        #[source]
        source: io::Error,
    },
    /// Reading an interactive answer failed.
    #[error("failed to read prompt input: {source}")]
    PromptIo {
        /// Underlying I/O error.
        #[source]
        source: io::Error,
    },
    /// Stdin ended while a required answer was being prompted.
    #[error("input ended before {field} was provided")]
    PromptEof {
        /// Value that was still missing.
        field: &'static str,
    },
}

/// Scaffolds one plugin project from `args`.
///
/// Missing values are prompted for when stdin is a terminal and
/// `--no-prompt` was not given; otherwise they fall back to defaults or
/// fail with a message naming the flag to pass.
///
/// # Errors
///
/// Returns the [`ScaffoldError`] describing an invalid name or option
/// combination, an unusable output directory, or an I/O failure.
pub(crate) fn scaffold(args: &PluginNewArgs) -> Result<(), ScaffoldError> {
    let interactive = !args.no_prompt && io::stdin().is_terminal();
    let name = resolve_name(args, interactive)?;
    let description = resolve_description(args, interactive)?;
    let license = resolve_license(args, interactive)?;
    let sdk = resolve_sdk(args, interactive)?;
    let output_dir = if let Some(dir) = &args.dir {
        dir.clone()
    } else {
        let default = default_output_dir(&name)?;
        if interactive {
            match ask("Output directory", Some(&default.to_string_lossy()))? {
                Some(answer) if !answer.is_empty() => PathBuf::from(answer),
                _ => default,
            }
        } else {
            default
        }
    };

    prepare_output_dir(&output_dir)?;

    let context = TemplateContext {
        plugin_name: name.clone(),
        plugin_display_name: display_name(&name),
        plugin_version: PLUGIN_VERSION,
        description,
        license,
        sdk_dependency: sdk.dependency(),
        sdk_summary: sdk.summary(),
        target_triple: host_target_triple(),
    };
    write_project(&output_dir, &context)?;
    print_summary(&output_dir, &name, &sdk);
    Ok(())
}

/// Resolves the plugin name from `--name`, a prompt, or an error.
fn resolve_name(args: &PluginNewArgs, interactive: bool) -> Result<String, ScaffoldError> {
    if let Some(name) = &args.name {
        validate_name(name)?;
        return Ok(name.clone());
    }
    if !interactive {
        return Err(ScaffoldError::MissingName);
    }
    loop {
        let Some(answer) = ask("Plugin name", None)? else {
            return Err(ScaffoldError::PromptEof {
                field: "plugin name",
            });
        };
        match validate_name(&answer) {
            Ok(()) => return Ok(answer),
            Err(error) => eprintln!("{error}"),
        }
    }
}

/// Resolves the description from `--description`, a prompt, or the default.
fn resolve_description(args: &PluginNewArgs, interactive: bool) -> Result<String, ScaffoldError> {
    if let Some(description) = &args.description {
        let trimmed = description.trim();
        if !trimmed.is_empty() {
            return Ok(trimmed.to_owned());
        }
    }
    if interactive
        && let Some(answer) = ask("Description", Some(DEFAULT_DESCRIPTION))?
        && !answer.is_empty()
    {
        return Ok(answer);
    }
    Ok(DEFAULT_DESCRIPTION.to_owned())
}

/// Resolves the license from `--license`, a prompt, or the default.
fn resolve_license(args: &PluginNewArgs, interactive: bool) -> Result<String, ScaffoldError> {
    if let Some(license) = &args.license {
        let trimmed = license.trim();
        if !trimmed.is_empty() {
            return Ok(trimmed.to_owned());
        }
    }
    if interactive
        && let Some(answer) = ask("License (SPDX)", Some(DEFAULT_LICENSE))?
        && !answer.is_empty()
    {
        return Ok(answer);
    }
    Ok(DEFAULT_LICENSE.to_owned())
}

/// Resolves where the generated `Cargo.toml` takes the SDK from.
fn resolve_sdk(args: &PluginNewArgs, interactive: bool) -> Result<SdkSource, ScaffoldError> {
    let has_git_options = args.sdk_git_url.is_some() || args.sdk_git_ref.is_some();
    let source = match args.sdk_source {
        Some(source) => source,
        None if args.sdk_path.is_some() => SdkSourceArg::Path,
        None if has_git_options => SdkSourceArg::Git,
        None if interactive => {
            let answer = ask("SDK source (git or path)", Some("git"))?;
            match answer.as_deref() {
                Some("path") => SdkSourceArg::Path,
                _ => SdkSourceArg::Git,
            }
        }
        None => SdkSourceArg::Git,
    };

    match source {
        SdkSourceArg::Path => {
            if has_git_options {
                return Err(ScaffoldError::SdkPathWithGitOptions);
            }
            let path = match &args.sdk_path {
                Some(path) => path.clone(),
                None => match find_host_repo_root().map(|root| root.join(SDK_RELATIVE_PATH)) {
                    Some(path) => path,
                    None if interactive => prompt_sdk_path()?,
                    None => return Err(ScaffoldError::MissingSdkPath),
                },
            };
            let path = absolute_path(&path)?;
            validate_sdk_path(&path)?;
            Ok(SdkSource::Path(path))
        }
        SdkSourceArg::Git => {
            if args.sdk_path.is_some() {
                return Err(ScaffoldError::GitSourceWithSdkPath);
            }
            let url = match &args.sdk_git_url {
                Some(url) => url.clone(),
                None if interactive => ask("SDK git URL", Some(DEFAULT_SDK_GIT_URL))?
                    .filter(|url| !url.is_empty())
                    .unwrap_or_else(|| DEFAULT_SDK_GIT_URL.to_owned()),
                None => DEFAULT_SDK_GIT_URL.to_owned(),
            };
            let git_ref = match &args.sdk_git_ref {
                Some(git_ref) => Some(git_ref.clone()),
                None if interactive => ask("SDK git tag/branch/commit (optional)", None)?
                    .filter(|git_ref| !git_ref.is_empty()),
                None => None,
            };
            Ok(SdkSource::Git { url, git_ref })
        }
    }
}

/// Prompts until a non-empty SDK path is given.
fn prompt_sdk_path() -> Result<PathBuf, ScaffoldError> {
    loop {
        match ask("SDK path", None)? {
            Some(answer) if !answer.is_empty() => return Ok(PathBuf::from(answer)),
            Some(_) => {}
            None => {
                return Err(ScaffoldError::PromptEof { field: "SDK path" });
            }
        }
    }
}

/// Checks that `name` is a lowercase slug usable as plugin ID and crate name.
fn validate_name(name: &str) -> Result<(), ScaffoldError> {
    let invalid = |reason| {
        Err(ScaffoldError::InvalidName {
            name: name.to_owned(),
            reason,
        })
    };
    if name.is_empty() {
        return invalid("name must not be empty");
    }
    if name.len() > MAX_NAME_LENGTH {
        return invalid("name must be at most 64 characters");
    }
    if name.contains('/') || name.contains('\\') || name == "." || name == ".." {
        return invalid("name must not be a path or contain path separators");
    }
    let Some(first) = name.chars().next() else {
        return invalid("name must not be empty");
    };
    if !first.is_ascii_lowercase() {
        return invalid("name must start with a lowercase ASCII letter");
    }
    if !name.chars().all(|character| {
        character.is_ascii_lowercase()
            || character.is_ascii_digit()
            || character == '-'
            || character == '_'
    }) {
        return invalid("name may contain only lowercase ASCII letters, digits, '-' and '_'");
    }
    let last = name.chars().next_back().unwrap_or(first);
    if !(last.is_ascii_lowercase() || last.is_ascii_digit()) {
        return invalid("name must end with a lowercase ASCII letter or digit");
    }
    Ok(())
}

/// Turns `my-plugin` into `My Plugin` for human-readable manifest fields.
fn display_name(name: &str) -> String {
    name.split(['-', '_'])
        .filter(|part| !part.is_empty())
        .map(|part| {
            let mut chars = part.chars();
            match chars.next() {
                Some(first) => format!("{}{}", first.to_ascii_uppercase(), chars.as_str()),
                None => String::new(),
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// Returns the Corsax repository root containing the current directory, if any.
fn find_host_repo_root() -> Option<PathBuf> {
    let mut dir = env::current_dir().ok()?;
    loop {
        if dir.join(SDK_RELATIVE_PATH).join("Cargo.toml").is_file() {
            return Some(dir);
        }
        if !dir.pop() {
            return None;
        }
    }
}

/// Picks the default output directory: a sibling of the Corsax repository
/// when run from inside it, so plugins are never scaffolded into the Host
/// repo, or `./<name>` elsewhere.
fn default_output_dir(name: &str) -> Result<PathBuf, ScaffoldError> {
    let current_dir = env::current_dir().map_err(|source| ScaffoldError::CurrentDir { source })?;
    Ok(match find_host_repo_root() {
        Some(root) => root
            .parent()
            .map_or_else(|| root.join(name), |parent| parent.join(name)),
        None => current_dir.join(name),
    })
}

/// Resolves `path` against the current directory and normalises it.
fn absolute_path(path: &Path) -> Result<PathBuf, ScaffoldError> {
    if path.is_absolute() {
        return Ok(fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf()));
    }
    let current_dir = env::current_dir().map_err(|source| ScaffoldError::CurrentDir { source })?;
    let absolute = current_dir.join(path);
    Ok(fs::canonicalize(&absolute).unwrap_or(absolute))
}

/// Checks that `path` is a `corsax-plugin-sdk` crate checkout.
fn validate_sdk_path(path: &Path) -> Result<(), ScaffoldError> {
    if !path.is_dir() {
        return Err(ScaffoldError::InvalidSdkPath {
            path: path.to_path_buf(),
            reason: "not a directory",
        });
    }
    if !path.join("Cargo.toml").is_file() {
        return Err(ScaffoldError::InvalidSdkPath {
            path: path.to_path_buf(),
            reason: "no Cargo.toml (expected the corsax-plugin-sdk crate root)",
        });
    }
    Ok(())
}

/// Creates the output directory, refusing to overwrite existing content.
fn prepare_output_dir(dir: &Path) -> Result<(), ScaffoldError> {
    if dir.exists() {
        if !dir.is_dir() {
            return Err(ScaffoldError::OutputNotDirectory {
                path: dir.to_path_buf(),
            });
        }
        let mut entries = fs::read_dir(dir).map_err(|source| ScaffoldError::Directory {
            path: dir.to_path_buf(),
            source,
        })?;
        if entries.next().is_some() {
            return Err(ScaffoldError::OutputNotEmpty {
                path: dir.to_path_buf(),
            });
        }
        return Ok(());
    }
    fs::create_dir_all(dir).map_err(|source| ScaffoldError::Directory {
        path: dir.to_path_buf(),
        source,
    })
}

/// Renders and writes every file of the generated project.
fn write_project(dir: &Path, context: &TemplateContext) -> Result<(), ScaffoldError> {
    write_rendered(&dir.join("Cargo.toml"), CARGO_TOML_TEMPLATE, context)?;
    write_rendered(&dir.join("src").join("main.rs"), MAIN_RS_TEMPLATE, context)?;
    write_rendered(&dir.join("manifest.json"), MANIFEST_JSON_TEMPLATE, context)?;
    write_rendered(&dir.join(".gitignore"), GITIGNORE_TEMPLATE, context)?;
    write_rendered(&dir.join("README.md"), README_MD_TEMPLATE, context)?;
    Ok(())
}

/// Renders `template` and writes it to `path`, creating parent directories.
fn write_rendered(
    path: &Path,
    template: &str,
    context: &TemplateContext,
) -> Result<(), ScaffoldError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|source| ScaffoldError::Directory {
            path: parent.to_path_buf(),
            source,
        })?;
    }
    fs::write(path, context.render(template)).map_err(|source| ScaffoldError::WriteFile {
        path: path.to_path_buf(),
        source,
    })
}

/// Prints where the project was written and the commands to try next.
fn print_summary(dir: &Path, name: &str, sdk: &SdkSource) {
    println!("created .cxp plugin {name} in {}", dir.display());
    println!("  sdk: {}", sdk.summary());
    println!("  manifest: manifest.json (id {name}, entrypoint {name})");
    println!();
    println!("next steps:");
    println!("  cd {}", dir.display());
    println!("  cargo check");
    println!("  corsax-cli keygen --out-dir keys");
    println!("  cargo build --release");
    println!(
        "  corsax-cli pack --manifest manifest.json --bin target/release/{name} \
         --key keys/signing.key --out {name}.cxp"
    );
    println!("  corsax-cli verify {name}.cxp --pubkey keys/verifying.pub");
}

/// Values substituted into the embedded templates.
struct TemplateContext {
    /// Plugin ID and crate name.
    plugin_name: String,
    /// Human-readable plugin name.
    plugin_display_name: String,
    /// Initial semantic version of the generated plugin.
    plugin_version: &'static str,
    /// One-line description.
    description: String,
    /// SPDX license expression.
    license: String,
    /// Rendered `corsax-plugin-sdk` dependency table entry.
    sdk_dependency: String,
    /// Human-readable SDK source, for the generated README.
    sdk_summary: String,
    /// Rust target triple of the machine running the wizard.
    target_triple: String,
}

impl TemplateContext {
    /// Replaces every `{{placeholder}}` with its rendered value.
    fn render(&self, template: &str) -> String {
        let description_toml = toml_string(&self.description);
        let license_toml = toml_string(&self.license);
        let license_json = json_string(&self.license);
        let pairs = [
            ("plugin_name", self.plugin_name.as_str()),
            ("plugin_display_name", self.plugin_display_name.as_str()),
            ("plugin_version", self.plugin_version),
            ("description", self.description.as_str()),
            ("description_toml", description_toml.as_str()),
            ("license", self.license.as_str()),
            ("license_toml", license_toml.as_str()),
            ("license_json", license_json.as_str()),
            ("sdk_dependency", self.sdk_dependency.as_str()),
            ("sdk_summary", self.sdk_summary.as_str()),
            ("target_triple", self.target_triple.as_str()),
        ];
        let mut rendered = template.to_owned();
        for (key, value) in pairs {
            rendered = rendered.replace(&format!("{{{{{key}}}}}"), value);
        }
        rendered
    }
}

/// Where the generated plugin takes `corsax-plugin-sdk` from.
enum SdkSource {
    /// Git dependency on the Corsax repository.
    Git {
        /// Repository URL.
        url: String,
        /// Optional tag, branch, or revision.
        git_ref: Option<String>,
    },
    /// Local path dependency.
    Path(PathBuf),
}

impl SdkSource {
    /// Renders the dependency as a TOML inline table.
    fn dependency(&self) -> String {
        match self {
            Self::Git { url, git_ref } => match git_ref {
                Some(git_ref) => format!(
                    "{{ git = {}, {} = {} }}",
                    toml_string(url),
                    git_ref_kind(git_ref),
                    toml_string(git_ref)
                ),
                None => format!("{{ git = {} }}", toml_string(url)),
            },
            Self::Path(path) => format!("{{ path = {} }}", toml_string(&path.to_string_lossy())),
        }
    }

    /// Renders a one-line summary for the CLI output and README.
    fn summary(&self) -> String {
        match self {
            Self::Git { url, git_ref } => match git_ref {
                Some(git_ref) => format!("git {url} ({git_ref})"),
                None => format!("git {url}"),
            },
            Self::Path(path) => format!("path {}", path.display()),
        }
    }
}

/// Chooses the Cargo key for a git ref: `tag` for version-like names,
/// `rev` for hexadecimal commits, and `branch` otherwise.
fn git_ref_kind(git_ref: &str) -> &'static str {
    let version_like = git_ref.contains('.')
        && (git_ref.starts_with('v')
            || git_ref
                .chars()
                .next()
                .is_some_and(|first| first.is_ascii_digit()))
        && git_ref.chars().all(|character| {
            character.is_ascii_alphanumeric() || matches!(character, '.' | '-' | '_')
        });
    if version_like {
        "tag"
    } else if git_ref.len() >= 7
        && git_ref
            .chars()
            .all(|character| character.is_ascii_hexdigit())
    {
        "rev"
    } else {
        "branch"
    }
}

/// Escapes a value for a TOML basic string, including its quotes.
fn toml_string(value: &str) -> String {
    let escaped = value
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
        .replace('\r', "\\r")
        .replace('\t', "\\t");
    format!("\"{escaped}\"")
}

/// Escapes a value as a JSON string literal, including its quotes.
fn json_string(value: &str) -> String {
    serde_json::Value::String(value.to_owned()).to_string()
}

/// Best-effort Rust target triple of the running machine.
///
/// `rustc -vV` knows the exact host triple; the fallback derives an
/// approximate one from `std::env::consts` when rustc is unavailable.
fn host_target_triple() -> String {
    if let Ok(output) = std::process::Command::new("rustc").args(["-vV"]).output()
        && output.status.success()
    {
        let stdout = String::from_utf8_lossy(&output.stdout);
        if let Some(triple) = stdout.lines().find_map(|line| line.strip_prefix("host: ")) {
            return triple.trim().to_owned();
        }
    }
    format!("{}-unknown-{}", env::consts::ARCH, env::consts::OS)
}

/// Prints `label` and reads one line, returning the default on an empty
/// answer and `None` at end of input.
fn ask(label: &str, default: Option<&str>) -> Result<Option<String>, ScaffoldError> {
    let mut stdout = io::stdout();
    let prompt = match default {
        Some(default) => format!("{label} [{default}]: "),
        None => format!("{label}: "),
    };
    stdout
        .write_all(prompt.as_bytes())
        .and_then(|()| stdout.flush())
        .map_err(|source| ScaffoldError::PromptIo { source })?;
    let mut line = String::new();
    let read = io::stdin()
        .lock()
        .read_line(&mut line)
        .map_err(|source| ScaffoldError::PromptIo { source })?;
    if read == 0 {
        return Ok(None);
    }
    let answer = line.trim();
    Ok(Some(if answer.is_empty() {
        default.unwrap_or_default().to_owned()
    } else {
        answer.to_owned()
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A temporary directory removed when the test finishes.
    struct TempDir {
        /// Directory created for this test.
        path: PathBuf,
    }

    impl TempDir {
        fn new(test_name: &str) -> Self {
            let path = env::temp_dir().join(format!(
                "corsax-plugin-new-unit-{test_name}-{}",
                std::process::id()
            ));
            if path.exists() {
                fs::remove_dir_all(&path).expect("stale test directory should be removable");
            }
            fs::create_dir_all(&path).expect("test directory should be creatable");
            Self { path }
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            match fs::remove_dir_all(&self.path) {
                Ok(()) | Err(_) => {}
            }
        }
    }

    /// Arguments pointing at a temp output dir and the workspace SDK.
    fn path_args(dir: &Path) -> PluginNewArgs {
        let sdk = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../crates/corsax-plugin-sdk");
        PluginNewArgs {
            name: Some("demo-plugin".to_owned()),
            dir: Some(dir.to_path_buf()),
            description: Some("Demo plugin for tests".to_owned()),
            license: Some("MIT".to_owned()),
            sdk_source: Some(SdkSourceArg::Path),
            sdk_git_url: None,
            sdk_git_ref: None,
            sdk_path: Some(sdk),
            no_prompt: true,
        }
    }

    #[test]
    fn valid_names_are_accepted() {
        for name in ["a", "wireguard", "my-plugin", "plugin_2", "dns-over-quic"] {
            assert!(validate_name(name).is_ok(), "{name} should be valid");
        }
    }

    #[test]
    fn invalid_names_are_rejected_with_a_reason() {
        let too_long = "a".repeat(MAX_NAME_LENGTH + 1);
        for name in [
            "",
            "My-Plugin",
            "../escape",
            "dir/child",
            "back\\slash",
            "..",
            "-leading",
            "trailing-",
            "has space",
            "éclair",
            too_long.as_str(),
        ] {
            match validate_name(name) {
                Err(ScaffoldError::InvalidName { reason, .. }) => {
                    assert!(!reason.is_empty(), "{name:?} should carry a reason");
                }
                other => panic!("{name:?} should be rejected, got {other:?}"),
            }
        }
    }

    #[test]
    fn display_name_capitalizes_slug_parts() {
        assert_eq!(display_name("my-plugin"), "My Plugin");
        assert_eq!(display_name("wireguard"), "Wireguard");
        assert_eq!(display_name("dns_over_quic"), "Dns Over Quic");
    }

    #[test]
    fn git_refs_map_to_cargo_keys() {
        assert_eq!(git_ref_kind("v0.16.0"), "tag");
        assert_eq!(git_ref_kind("1.2.3"), "tag");
        assert_eq!(git_ref_kind("main"), "branch");
        assert_eq!(git_ref_kind("release/1.0"), "branch");
        assert_eq!(git_ref_kind("deadbeef"), "rev");
    }

    #[test]
    fn git_dependency_renders_url_and_ref() {
        let sdk = SdkSource::Git {
            url: "https://github.com/bzamr/corsax".to_owned(),
            git_ref: Some("v0.16.0".to_owned()),
        };
        assert_eq!(
            sdk.dependency(),
            r#"{ git = "https://github.com/bzamr/corsax", tag = "v0.16.0" }"#
        );

        let plain = SdkSource::Git {
            url: "https://github.com/bzamr/corsax".to_owned(),
            git_ref: None,
        };
        assert_eq!(
            plain.dependency(),
            r#"{ git = "https://github.com/bzamr/corsax" }"#
        );
    }

    #[test]
    fn path_dependency_renders_the_local_crate() {
        let sdk = SdkSource::Path(PathBuf::from("/work/corsax/crates/corsax-plugin-sdk"));
        assert_eq!(
            sdk.dependency(),
            r#"{ path = "/work/corsax/crates/corsax-plugin-sdk" }"#
        );
    }

    #[test]
    fn templates_render_without_unresolved_placeholders() {
        let context = TemplateContext {
            plugin_name: "demo-plugin".to_owned(),
            plugin_display_name: "Demo Plugin".to_owned(),
            plugin_version: PLUGIN_VERSION,
            description: "Demo plugin".to_owned(),
            license: "MIT".to_owned(),
            sdk_dependency: r#"{ git = "https://github.com/bzamr/corsax" }"#.to_owned(),
            sdk_summary: "git https://github.com/bzamr/corsax".to_owned(),
            target_triple: "x86_64-unknown-linux-gnu".to_owned(),
        };
        for template in [
            CARGO_TOML_TEMPLATE,
            MAIN_RS_TEMPLATE,
            MANIFEST_JSON_TEMPLATE,
            GITIGNORE_TEMPLATE,
            README_MD_TEMPLATE,
        ] {
            let rendered = context.render(template);
            assert!(
                !rendered.contains("{{"),
                "template should be fully rendered:\n{rendered}"
            );
        }
        let cargo_toml = context.render(CARGO_TOML_TEMPLATE);
        assert!(cargo_toml.contains(r#"name = "demo-plugin""#));
        assert!(cargo_toml.contains(r#"license = "MIT""#));
    }

    #[test]
    fn scaffold_writes_a_compilable_layout_with_a_path_sdk() {
        let temp = TempDir::new("path-sdk");
        let project = temp.path.join("demo-plugin");
        let args = path_args(&project);
        scaffold(&args).expect("scaffolding should succeed");

        for file in [
            "Cargo.toml",
            "src/main.rs",
            "manifest.json",
            ".gitignore",
            "README.md",
        ] {
            assert!(project.join(file).is_file(), "{file} should be written");
        }

        let manifest: corsax_plugin_sdk::PluginManifest = serde_json::from_str(
            &fs::read_to_string(project.join("manifest.json"))
                .expect("manifest should be readable"),
        )
        .expect("manifest should parse as the SDK manifest");
        assert_eq!(manifest.id, "demo-plugin");
        assert_eq!(manifest.name, "Demo Plugin");
        assert_eq!(manifest.version, PLUGIN_VERSION);
        assert_eq!(manifest.license, "MIT");
        assert_eq!(manifest.entrypoint, "demo-plugin");
        assert_eq!(
            manifest.manifest_version,
            corsax_plugin_sdk::CURRENT_MANIFEST_VERSION
        );
        assert!(manifest.config_schema.is_object());

        let cargo_toml =
            fs::read_to_string(project.join("Cargo.toml")).expect("Cargo.toml should be readable");
        assert!(
            cargo_toml.contains("corsax-plugin-sdk = { path = "),
            "path SDK should be rendered:\n{cargo_toml}"
        );

        let readme =
            fs::read_to_string(project.join("README.md")).expect("README should be readable");
        for command in [
            "cargo build --release",
            "corsax-cli keygen",
            "corsax-cli pack",
            "corsax-cli verify",
        ] {
            assert!(readme.contains(command), "README should mention {command}");
        }
    }

    #[test]
    fn scaffold_refuses_a_non_empty_directory() {
        let temp = TempDir::new("non-empty");
        fs::write(temp.path.join("keep.txt"), "keep").expect("fixture file should be writable");
        let args = path_args(&temp.path);
        match scaffold(&args) {
            Err(ScaffoldError::OutputNotEmpty { path }) => {
                assert_eq!(path, temp.path);
            }
            other => panic!("a non-empty directory should be refused, got {other:?}"),
        }
    }

    #[test]
    fn scaffold_rejects_an_invalid_name_before_writing() {
        let temp = TempDir::new("invalid-name");
        let project = temp.path.join("escape");
        let mut args = path_args(&project);
        args.name = Some("../escape".to_owned());
        match scaffold(&args) {
            Err(ScaffoldError::InvalidName { name, .. }) => assert_eq!(name, "../escape"),
            other => panic!("an invalid name should be rejected, got {other:?}"),
        }
        assert!(!project.exists(), "nothing should be written");
    }

    #[test]
    fn scaffold_rejects_git_source_with_a_path() {
        let temp = TempDir::new("conflicting-sdk");
        let mut args = path_args(&temp.path.join("demo-plugin"));
        args.sdk_source = Some(SdkSourceArg::Git);
        match scaffold(&args) {
            Err(ScaffoldError::GitSourceWithSdkPath) => {}
            other => panic!("conflicting SDK options should be rejected, got {other:?}"),
        }
    }
}
