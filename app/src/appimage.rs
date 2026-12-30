//! An AppImage installs nothing, so on Linux it shows up in no applications menu. Run as one,
//! the app adds itself there with its icon, as AppImageLauncher would, and writes the entry
//! again when the AppImage has moved, so the menu always opens the file that is there now.

use std::io;
use std::path::{Path, PathBuf};

/// The name of the menu entry and its icon: apart from the .deb's `nido-app`.
const NAME: &str = "nidoplusplus-appimage";
const ICON: &[u8] = include_bytes!("../icons/128x128@2x.png");

/// Where the user's menu entries live: `$XDG_DATA_HOME`, else `~/.local/share`.
pub fn data_home(env: impl Fn(&str) -> Option<String>) -> Option<PathBuf> {
    match env("XDG_DATA_HOME").filter(|d| !d.is_empty()) {
        Some(d) => Some(PathBuf::from(d)),
        None => Some(PathBuf::from(env("HOME")?).join(".local/share")),
    }
}

/// Add the menu entry that opens `appimage`, and its icon, unless they are there already.
/// Returns whether anything was written.
pub fn integrate(appimage: &Path, data_home: &Path) -> io::Result<bool> {
    let entry = desktop_entry(appimage)?;
    let icon = data_home.join(format!("icons/hicolor/256x256/apps/{NAME}.png"));
    let desktop = data_home.join(format!("applications/{NAME}.desktop"));
    let mut wrote = write_if_changed(&icon, ICON)?;
    wrote |= write_if_changed(&desktop, entry.as_bytes())?;
    Ok(wrote)
}

fn write_if_changed(path: &Path, bytes: &[u8]) -> io::Result<bool> {
    if std::fs::read(path).is_ok_and(|old| old == bytes) {
        return Ok(false);
    }
    std::fs::create_dir_all(path.parent().expect("a file in a folder"))?;
    std::fs::write(path, bytes)?;
    Ok(true)
}

fn desktop_entry(appimage: &Path) -> io::Result<String> {
    let path = appimage.to_str().filter(|p| !p.contains(['\n', '\r']));
    let path = path.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "AppImage path not usable in a menu entry",
        )
    })?;
    Ok(format!(
        "[Desktop Entry]\nType=Application\nName=NIDO ++\nComment=El RPC de Bitcoin Core para Sparrow sobre filtros compactos\nExec={}\nIcon={NAME}\nCategories=Finance;\nTerminal=false\n",
        exec_arg(path)
    ))
}

/// A path as one quoted argument of `Exec`: the Desktop Entry spec escapes `"`, `` ` ``, `$`
/// and `\` inside quotes, then `\` again as a string value, and `%` as `%%`.
fn exec_arg(path: &str) -> String {
    let mut quoted = String::from("\"");
    for c in path.chars() {
        match c {
            '"' | '`' | '$' => {
                quoted.push_str("\\\\");
                quoted.push(c);
            }
            '\\' => quoted.push_str("\\\\\\\\"),
            '%' => quoted.push_str("%%"),
            _ => quoted.push(c),
        }
    }
    quoted.push('"');
    quoted
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "nidoplusplus-appimage-{name}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn the_appimage_adds_itself_to_the_menu_with_its_icon_once() {
        let home = scratch("menu");
        let appimage = Path::new("/home/ana/Descargas/Nido Desktop_0.0.1_amd64.AppImage");
        assert!(
            integrate(appimage, &home).unwrap(),
            "first run writes the entry"
        );
        let entry =
            std::fs::read_to_string(home.join("applications/nidoplusplus-appimage.desktop"))
                .unwrap();
        assert!(
            entry.contains("\nName=NIDO ++\n") && entry.contains("\nIcon=nidoplusplus-appimage\n"),
            "{entry}"
        );
        assert!(
            entry.contains("\nExec=\"/home/ana/Descargas/Nido Desktop_0.0.1_amd64.AppImage\"\n"),
            "{entry}"
        );
        assert_eq!(
            std::fs::read(home.join("icons/hicolor/256x256/apps/nidoplusplus-appimage.png"))
                .unwrap(),
            ICON
        );
        assert!(
            !integrate(appimage, &home).unwrap(),
            "nothing to write the second time"
        );

        let moved = Path::new("/opt/Nido.AppImage");
        assert!(
            integrate(moved, &home).unwrap(),
            "moved: the entry follows it"
        );
        let entry =
            std::fs::read_to_string(home.join("applications/nidoplusplus-appimage.desktop"))
                .unwrap();
        assert!(entry.contains("\nExec=\"/opt/Nido.AppImage\"\n"), "{entry}");
        std::fs::remove_dir_all(&home).unwrap();
    }

    #[test]
    fn odd_characters_in_the_path_stay_one_argument() {
        assert_eq!(
            exec_arg(r#"/a/b "c" $d `e` 100%\f"#),
            r#""/a/b \\"c\\" \\$d \\`e\\` 100%%\\\\f""#
        );
        assert!(desktop_entry(Path::new("/a\nb")).is_err());
    }

    #[test]
    fn the_menu_lives_in_the_users_data_folder() {
        let env = |vars: &'static [(&str, &str)]| {
            move |k: &str| {
                vars.iter()
                    .find(|(n, _)| *n == k)
                    .map(|(_, v)| v.to_string())
            }
        };
        assert_eq!(
            data_home(env(&[("XDG_DATA_HOME", "/x"), ("HOME", "/h")])),
            Some(PathBuf::from("/x"))
        );
        assert_eq!(
            data_home(env(&[("XDG_DATA_HOME", ""), ("HOME", "/h")])),
            Some(PathBuf::from("/h/.local/share"))
        );
        assert_eq!(data_home(env(&[])), None);
    }
}
