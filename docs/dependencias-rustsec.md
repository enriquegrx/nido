# Dependencias de Nido y la aplicación

Revisión del 28 de noviembre de 2026 con `cargo-audit 0.23.0` y la revisión [3eebb90 de RustSec](https://github.com/RustSec/advisory-db/commit/3eebb903ba6c43f60c57dc0e15fa61eef06231d1). Las 565 entradas de crates.io del lock del nodo y las 401 del lock de escritorio figuraban activas en el índice consultado.

| Lock revisado | Paquetes | Coincidencias de vulnerabilidad | Otros avisos |
| --- | ---: | ---: | --- |
| `Cargo.lock` del nodo | 569 | 2 | 4 de mantenimiento |
| `app/Cargo.lock` de Tauri | 402 | 0 | 1 de mantenimiento |
| Resolución independiente de Kyoto auditada | 115 | 0 | 0 |

SHA-256 de los locks de la rama integrada en esta revisión

- `Cargo.lock` · `284a81f4cce5c85bbbeb6e816209ea48060ccfee12c63c12cb914ca78edb4a43`
- `app/Cargo.lock` · `d6391d42673baf12b167cfad58e47bef21ab8286853ff8a4864215702f52c75f`

La tercera fila corresponde al lock generado para revisar la biblioteca Kyoto, con SHA-256 `33da999ed9103c55e8ce27d54247d9dc5686b47d17ac64f0c249c53ec46fed4e`. La compilación de Nido usa su propio lock, incluido el commit de Kyoto que fija el proyecto.

## Parches aplicados

- Ambos ejecutables pasan a usar `getrandom 0.4.3` como dependencia directa. Otras dependencias del nodo todavía resuelven las series 0.2 y 0.3, y la app de escritorio conserva una dependencia transitiva en la serie 0.3.
- Los dos locks incorporan `url 2.5.9` y el `form_urlencoded 1.2.3` que requiere. [Aviso RUSTSEC-2026-0592](https://rustsec.org/advisories/RUSTSEC-2026-0592.html)
- La app incorpora `cookie 0.18.3`. Se verificó que el árbol de Tauri activa únicamente su característica `default` en los destinos examinados. [Aviso RUSTSEC-2026-0594](https://rustsec.org/advisories/RUSTSEC-2026-0594.html)

- El paso coordinado a `tauri 2.13.0` y `tauri-build 2.8.0` actualiza GTK a `0.19.0`, WebKitGTK a `3.0.0` (crate) y GLib a `0.22.11` en Linux. La versión corregida de GLib supera el mínimo `0.20.0` del aviso sobre `VariantStrIter`. El árbol actualizado también elimina `proc-macro-error 1.0.4`. Tauri requiere Rust 1.92 o posterior. [Aviso de GLib](https://rustsec.org/advisories/RUSTSEC-2024-0429.html) · [Tauri 2.13.0](https://docs.rs/crate/tauri/2.13.0)
- El nodo usa `argon2 0.6.0` y `chacha20poly1305 0.11.0` con borrado de material criptográfico. Nido conserva el formato v1, la derivación Argon2id v1.3, sus parámetros y los nonces XChaCha de 24 bytes. La suite abre una cartera sintética cifrada por el código 0.1.3-beta con sus costes de producción. [Argon2](https://docs.rs/crate/argon2/0.6.0) · [XChaCha20-Poly1305](https://docs.rs/crate/chacha20poly1305/0.11.0)

- **SQLite del cliente Tor**. Se incorporó el cambio del mantenedor que amplía el rango de `rusqlite` en el manifiesto de `tor-dirmgr 0.48.0`. Sus fuentes Rust coinciden con el paquete publicado de Arti. El lock resuelve `rusqlite 0.41.1` y `libsqlite3-sys 0.39.1` con SQLite 3.54.1, enlazado estáticamente. Se volvió a auditar el lock y desapareció RUSTSEC-2026-0459. El cambio local se puede retirar cuando Arti publique el manifiesto actualizado. [Procedencia del parche](../vendor/tor-dirmgr/UPSTREAM.md) · [Aviso de SQLite](https://rustsec.org/advisories/RUSTSEC-2026-0459.html)

## Pendientes por dependencia

| Paquete y alcance | Decisión técnica y condición de cierre |
| --- | --- |
| **rsa 0.9.10**. Entra en el servicio a través de `tor-llcrypto`, `tor-key-forge` y `ssh-key-fork-arti`. | RustSec considera corregida RSA 0.10.0. Cargo rechazó seleccionarla porque Arti 0.48.0 exige la serie 0.9. El mismo requisito seguía en el repositorio oficial el 28 de noviembre. Nido utiliza el cliente de Tor para comprobar certificados de los relays. El aviso afecta a operaciones con claves RSA privadas. En la configuración examinada no se identificó una ruta de firma o descifrado con dichas claves. Tor mantiene abierto su seguimiento para los componentes que sí firman. [RustSec](https://rustsec.org/advisories/RUSTSEC-2023-0071.html) · [Manifiesto de Arti revisado](https://gitlab.torproject.org/tpo/core/arti/-/blob/7c696aae8c92c3774c852b5d4d17be0c24d6a069/crates/tor-llcrypto/Cargo.toml) · [Seguimiento de Tor](https://gitlab.torproject.org/tpo/core/arti/-/work_items/2447) |
| **crypto-bigint 0.5.5**. Cargo la incluye en el lock por las curvas opcionales de `ssh-key-fork-arti 0.6.7`. | El árbol normal y de compilación resulta vacío también con `--target all`. Cargo rechazó seleccionar 0.7.11, superior al mínimo corregido 0.7.6, porque `elliptic-curve 0.13.8` exige la serie 0.5. Tor documentó una migración de su fork SSH que falló por cambios de API. Al revisar el registro, SSH 0.7 seguía publicándose como candidata. Reevaluar con la primera versión compatible de las dependencias de Tor y si cambian las características de Nido. [RustSec](https://rustsec.org/advisories/RUSTSEC-2026-0387.html) · [Seguimiento de Tor](https://gitlab.torproject.org/tpo/core/arti/-/work_items/2833) · [SSH 0.7.0-rc.12](https://docs.rs/crate/ssh-key/0.7.0-rc.12) |


Se hizo una compilación adicional en una copia temporal de los tres padres de RSA. Al actualizar los manifiestos a RSA 0.10.0 y a las curvas 0.14, el lock seleccionó crypto-bigint 0.7.11. Falló la compilación de `tor-llcrypto` y del fork SSH en las representaciones de enteros, la interfaz de firma y las conversiones de claves. Un segundo ensayo con un cliente Arti mínimo, únicamente con Tokio y Rustls, siguió resolviendo RSA 0.9.10 en el árbol activo y crypto-bigint 0.5.5 en el lock. La configuración de producción conserva el soporte para onion.

Los avisos de mantenimiento del nodo corresponden a [bincode](https://rustsec.org/advisories/RUSTSEC-2025-0141.html), [chrono](https://rustsec.org/advisories/RUSTSEC-2026-0543.html), [humantime](https://rustsec.org/advisories/RUSTSEC-2026-0542.html) y [paste](https://rustsec.org/advisories/RUSTSEC-2024-0436.html). La app mantiene el aviso de chrono.

## Ensayo de Arti con RSA 0.10

La rama `ensayo/arti-rsa-0.10` parte de Nido `6ede460`. Los resultados de las secciones anteriores describen la compilación anterior al ensayo. En esta rama, el servicio resuelve una única versión de `rsa`, la 0.10.0, y su aritmética usa `crypto-bigint 0.7.11`. La versión 0.5.5 de `crypto-bigint` sigue en el lock por las curvas opcionales de SSH. El árbol de dependencias de compilación está vacío para 0.5.5 en el perfil de Nido. [Aviso de RSA](https://rustsec.org/advisories/RUSTSEC-2023-0071.html) · [Aviso de crypto-bigint](https://rustsec.org/advisories/RUSTSEC-2026-0387.html)

Las tres copias en `vendor` proceden de los paquetes publicados `tor-llcrypto 0.48.0`, `tor-key-forge 0.48.0` y `ssh-key-fork-arti 0.6.7`. Los dos primeros corresponden al commit `7c038125baef924a4bf287429c192c5af606f79c` de Arti. El paquete SSH declara `247ba8a90315089926cd4b67c786c8f901493dea` como revisión de origen. La CI verifica las sumas de los archivos publicados y consulta sus identidades en RustSec. [tor-llcrypto](https://crates.io/crates/tor-llcrypto/0.48.0) · [tor-key-forge](https://crates.io/crates/tor-key-forge/0.48.0) · [ssh-key-fork-arti](https://crates.io/crates/ssh-key-fork-arti/0.6.7)

El cambio conserva la codificación PKCS#1 de las identidades de Tor y el formato OpenSSH del almacén de claves. La verificación está dirigida al cliente integrado de Nido con soporte de servicios onion. Para repetir la prueba contra la red Tor pública en macOS o Linux, se necesitan `curl`, `lsof` y Python 3.

```sh
cargo build --locked --features app --bin neutrino
bash scripts/test-tor-live.sh
```

La prueba arranca Nido en regtest con un directorio temporal. Comprueba la salida HTTPS con el verificador de Tor Project, accede a su dirección onion v3, cierra el proceso y repite ambas conexiones después de reabrir la caché. Si Cargo utiliza un directorio de compilación personalizado, se puede indicar la ruta del ejecutable con `NEUTRINO_BIN`.

En Windows, PowerShell 7.4 o superior permite repetir la misma prueba con `./scripts/test-tor-live-windows.ps1 -Binary ./target/debug/neutrino.exe`. El flujo `app` de esta rama ejecuta la prueba sobre el servicio extraído del MSI en Windows y sobre el servicio instalado desde el paquete Debian en Ubuntu.

El 28 de noviembre de 2026 se ejecutó en macOS con el binario de referencia y con el del ensayo. En ambos arranques de cada binario, el verificador devolvió `IsTor=true` y el servicio onion respondió HTTP 200. El port también verificó cinco firmas históricas de relés de Tor. Para el almacén de claves se comprobó la reapertura de una identidad de 1024 bits y la interoperabilidad con una clave OpenSSH de 2048 bits.

## Verificación

El workflow `RustSec` actualiza la base y revisa ambos locks en cada push, PR y ejecución semanal. Conserva todos los avisos y falla ante vulnerabilidades o paquetes retirados. Con la resolución de esta revisión el servicio sigue dando error por los dos avisos indicados. El trabajo recoge también el resultado de la app cuando falla el servicio.

```sh
cargo install cargo-audit --version 0.23.0 --locked
cargo audit update-db
cargo audit --no-fetch --deny yanked --file Cargo.lock
cargo audit --no-fetch --deny yanked --file app/Cargo.lock
```

Se consultaron los árboles efectivos de compilación para `aarch64-apple-darwin`, `x86_64-apple-darwin`, `x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu` y `x86_64-pc-windows-msvc`. Para repetir la inspección con un destino concreto, sustituir la variable del ejemplo. La compilación y las pruebas de esta revisión se ejecutaron en macOS arm64.

```sh
target=x86_64-unknown-linux-gnu
cargo tree --locked --target "$target" -e normal,build,features -i crypto-bigint
cargo tree --locked --target "$target" -e normal,build,features -i rsa
cargo tree --locked --target "$target" -e normal,build,features -i libsqlite3-sys
cargo tree --locked --manifest-path app/Cargo.toml --target "$target" -e normal,build,features -i glib
cargo tree --locked --manifest-path app/Cargo.toml --target "$target" -e normal,build,features -i cookie
```
