// Gives the Windows executables Nido's icon. Elsewhere there is nothing to do: the macOS
// icon goes in Nido.app (packaging/macos).
fn main() {
    #[cfg(windows)]
    {
        const ICON: &str = "packaging/windows/nido.ico";
        println!("cargo:rerun-if-changed={ICON}");
        let mut res = winresource::WindowsResource::new();
        res.set_icon(ICON);
        res.compile().expect("cannot embed the Windows icon");
    }
}
