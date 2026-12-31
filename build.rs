// Native resources for the desktop builds.
fn main() {
    println!("cargo:rerun-if-env-changed=SOURCE_DATE_EPOCH");
    #[cfg(target_os = "macos")]
    {
        println!("cargo:rerun-if-changed=compat/electrum/nido_connect");
        let archive =
            std::path::PathBuf::from(std::env::var_os("OUT_DIR").unwrap()).join("connect.zip");
        if archive.exists() {
            std::fs::remove_file(&archive).expect("replace Connect archive");
        }
        assert!(
            std::process::Command::new("/usr/bin/zip")
                .current_dir("compat/electrum")
                .env_remove("ZIPOPT")
                .args(["-q", "-X"])
                .arg(archive)
                .args([
                    "nido_connect/manifest.json",
                    "nido_connect/__init__.py",
                    "nido_connect/qt.py"
                ])
                .status()
                .expect("package Connect")
                .success()
        );
    }
    for path in ["src", "Cargo.toml", "Cargo.lock", "build.rs", "app/src"] {
        println!("cargo:rerun-if-changed={path}");
    }
    let epoch = std::env::var("SOURCE_DATE_EPOCH")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|v| *v < 253402300800)
        .unwrap_or_else(|| {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs()
        });
    println!("cargo:rustc-env=NIDO_BUILD_EPOCH={epoch}");
    let git = |args: &[&str]| {
        std::process::Command::new("git")
            .args(args)
            .output()
            .ok()
            .filter(|o| o.status.success())
            .and_then(|o| String::from_utf8(o.stdout).ok())
            .map(|s| s.trim().to_owned())
    };
    for name in [
        Some("HEAD".to_string()),
        git(&["symbolic-ref", "-q", "HEAD"]),
    ]
    .into_iter()
    .flatten()
    {
        if let Some(path) = git(&["rev-parse", "--git-path", &name])
            && std::path::Path::new(&path).is_file()
        {
            println!("cargo:rerun-if-changed={path}");
        }
    }
    let mut revision = git(&["rev-parse", "--short=8", "HEAD"])
        .filter(|s| s.len() >= 8 && s.bytes().all(|c| c.is_ascii_hexdigit()))
        .unwrap_or_default();
    if !revision.is_empty()
        && git(&[
            "status",
            "--porcelain",
            "--",
            "src",
            "app/src",
            "Cargo.toml",
            "app/Cargo.toml",
            "build.rs",
            "app/build.rs",
        ])
        .is_some_and(|s| !s.is_empty())
    {
        revision.push('+');
    }
    println!("cargo:rustc-env=NIDO_REVISION={revision}");
    #[cfg(target_os = "macos")]
    {
        println!("cargo:rerun-if-changed=src/vpn_sockets.m");
        println!("cargo:rerun-if-changed=src/touch_id.m");
        println!("cargo:rerun-if-changed=src/address_qr.m");
        cc::Build::new()
            .file("src/address_qr.m")
            .file("src/travel.m")
            .file("src/vpn_sockets.m")
            .file("src/touch_id.m")
            .flag("-fobjc-arc")
            .flag("-fblocks")
            .compile("nido_touch");
        println!("cargo:rustc-link-lib=framework=Foundation");
        println!("cargo:rustc-link-lib=framework=Network");
        println!("cargo:rerun-if-changed=src/travel.m");
        println!("cargo:rustc-link-lib=framework=LocalAuthentication");
        println!("cargo:rustc-link-lib=framework=IOKit");
        println!("cargo:rustc-link-lib=framework=CoreImage");
        println!("cargo:rustc-link-lib=framework=CoreGraphics");
    }
    #[cfg(windows)]
    {
        const ICON: &str = "packaging/windows/nido.ico";
        println!("cargo:rerun-if-changed={ICON}");
        let mut res = winresource::WindowsResource::new();
        res.set_icon(ICON);
        res.compile().expect("cannot embed the Windows icon");
    }
}
