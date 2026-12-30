fn main() {
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("macos") {
        println!("cargo:rerun-if-changed=src/notifications.m");
        println!("cargo:rerun-if-changed=src/mini.m");
        println!("cargo:rerun-if-changed=src/quit.m");
        cc::Build::new()
            .file("src/quit.m")
            .file("src/mini.m")
            .file("src/notifications.m")
            .flag("-fobjc-arc")
            .flag("-fblocks")
            .compile("nido_alerts");
        println!("cargo:rustc-link-lib=framework=QuartzCore");
        println!("cargo:rustc-link-lib=framework=AppKit");
        println!("cargo:rustc-link-lib=framework=UserNotifications");
    }
    tauri_build::build()
}
