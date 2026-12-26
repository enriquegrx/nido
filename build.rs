// Native resources for the desktop builds.
fn main() {
    #[cfg(target_os = "macos")]
    {
        println!("cargo:rerun-if-changed=src/touch_id.m");
        println!("cargo:rerun-if-changed=src/address_qr.m");
        cc::Build::new()
            .file("src/address_qr.m")
            .file("src/touch_id.m")
            .flag("-fobjc-arc")
            .flag("-fblocks")
            .compile("nido_touch");
        println!("cargo:rustc-link-lib=framework=Foundation");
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
