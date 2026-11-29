# Dependencias de Nido y la aplicación

Revisión del 29 de noviembre de 2026 sobre los locks de `aporte/mejoras-nido` en `2530d39`. El nodo combina Arti 0.48.0 adaptado a RSA 0.10.0 con `bdk_kyoto 0.19.0`, `bdk_wallet 3.2.1` y `bip157 0.9.0` de Kyoto, fijado en `2ba6e76`. Se usaron Cargo 1.100.1 y cargo-audit 0.23.0. RustSec contenía 1571 avisos al actualizar su base. [Revisión de RustSec](https://github.com/RustSec/advisory-db/commit/3eebb903ba6c43f60c57dc0e15fa61eef06231d1)

| Lock auditado | Paquetes | Vulnerabilidades en el lock | Avisos de mantenimiento | Paquetes retirados detectados | Código de salida |
| --- | ---: | ---: | ---: | ---: | ---: |
| `Cargo.lock` del nodo | 576 | 1 | 4 | 0 | 1 |
| `app/Cargo.lock` de Tauri | 402 | 0 | 1 | 0 | 0 |

SHA-256 de los archivos auditados

- `Cargo.lock` · `70233be1839ca00cfdb30f419e06b0d8edc1bedf587c14599c26d8cd96a2b229`
- `app/Cargo.lock` · `4cadedf5c86ca7b149244d5592452bfa777042eafb0e0adbb60facb199caae1c`

## Alcance del aviso abierto

RustSec señala `crypto-bigint 0.5.5`. El lock lo resuelve a través de `elliptic-curve 0.13.8`, en las curvas opcionales que declara el fork SSH de Arti. Los árboles de dependencias normales y de compilación del nodo dieron cero rutas activas a esa versión. En los mismos árboles se verificó la presencia de `rsa 0.10.0` y `crypto-bigint 0.7.11`. El mínimo corregido para el aviso es 0.7.6. La CI sigue señalando la entrada 0.5.5. Si se habilitan otras características de SSH, hay que volver a comprobar el árbol. [Aviso de crypto-bigint](https://rustsec.org/advisories/RUSTSEC-2026-0387.html)

El port de `tor-llcrypto`, `tor-key-forge` y `ssh-key-fork-arti` permite que todo el nodo resuelva una única versión de RSA. El aviso Marvin que afectaba al nodo con `rsa 0.9.10` quedó resuelto al pasar a `rsa 0.10.0`. [Aviso de RSA](https://rustsec.org/advisories/RUSTSEC-2023-0071.html)

Los cuatro avisos de mantenimiento del nodo corresponden a `bincode 2.0.1`, `chrono 0.4.45`, `humantime 2.4.0` y `paste 1.0.15`. En el lock de Tauri aparece el de `chrono 0.4.45`. [bincode](https://rustsec.org/advisories/RUSTSEC-2025-0141.html) · [chrono](https://rustsec.org/advisories/RUSTSEC-2026-0543.html) · [humantime](https://rustsec.org/advisories/RUSTSEC-2026-0542.html) · [paste](https://rustsec.org/advisories/RUSTSEC-2024-0436.html)

## Origen de los cuatro paquetes locales

El auditor adicional descargó los archivos publicados de `tor-dirmgr 0.48.0`, `tor-llcrypto 0.48.0`, `tor-key-forge 0.48.0` y `ssh-key-fork-arti 0.6.7`. Verificó sus cuatro SHA-256 y consultó RustSec para cada identidad de crates.io, con código de salida 0. Esta comprobación cubre los paquetes publicados de los que proceden las copias locales. La auditoría del lock raíz cubre la resolución de sus dependencias. [Script de comprobación](../scripts/audit-tor-dirmgr.py)

Los paquetes `tor-llcrypto` y `tor-key-forge` proceden del commit `7c038125baef924a4bf287429c192c5af606f79c` de Arti. El fork de SSH declara `247ba8a90315089926cd4b67c786c8f901493dea` como revisión de origen. [tor-llcrypto](https://crates.io/crates/tor-llcrypto/0.48.0) · [tor-key-forge](https://crates.io/crates/tor-key-forge/0.48.0) · [ssh-key-fork-arti](https://crates.io/crates/ssh-key-fork-arti/0.6.7)

## Parches aplicados

- Ambos ejecutables pasan a usar `getrandom 0.4.3` como dependencia directa. Otras dependencias del nodo todavía resuelven las series 0.2 y 0.3, y la app de escritorio conserva una dependencia transitiva en la serie 0.3.
- Los dos locks incorporan `url 2.5.9` y el `form_urlencoded 1.2.3` que requiere. [Aviso RUSTSEC-2026-0592](https://rustsec.org/advisories/RUSTSEC-2026-0592.html)
- La app incorpora `cookie 0.18.3`. Se verificó que el árbol de Tauri activa únicamente su característica `default` en los destinos examinados. [Aviso RUSTSEC-2026-0594](https://rustsec.org/advisories/RUSTSEC-2026-0594.html)
- El paso coordinado a `tauri 2.13.0` y `tauri-build 2.8.0` actualiza GTK a `0.19.0`, WebKitGTK a `3.0.0` (crate) y GLib a `0.22.11` en Linux. La versión corregida de GLib supera el mínimo `0.20.0` del aviso sobre `VariantStrIter`. El árbol actualizado también elimina `proc-macro-error 1.0.4`. Tauri requiere Rust 1.92 o posterior. [Aviso de GLib](https://rustsec.org/advisories/RUSTSEC-2024-0429.html) · [Tauri 2.13.0](https://docs.rs/crate/tauri/2.13.0)
- El nodo usa `argon2 0.6.0` y `chacha20poly1305 0.11.0` con borrado de material criptográfico. Nido conserva el formato v1, la derivación Argon2id v1.3, sus parámetros y los nonces XChaCha de 24 bytes. La suite abre una cartera sintética cifrada por el código 0.1.3-beta con sus costes de producción. [Argon2](https://docs.rs/crate/argon2/0.6.0) · [XChaCha20-Poly1305](https://docs.rs/crate/chacha20poly1305/0.11.0)
- **SQLite del cliente Tor**. Se incorporó el cambio del mantenedor que amplía el rango de `rusqlite` en el manifiesto de `tor-dirmgr 0.48.0`. Sus fuentes Rust coinciden con el paquete publicado de Arti. El lock resuelve `rusqlite 0.41.1` y `libsqlite3-sys 0.39.1` con SQLite 3.54.1, enlazado estáticamente. Se volvió a auditar el lock y desapareció RUSTSEC-2026-0459. El cambio local se puede retirar cuando Arti publique el manifiesto actualizado. [Procedencia del parche](../vendor/tor-dirmgr/UPSTREAM.md) · [Aviso de SQLite](https://rustsec.org/advisories/RUSTSEC-2026-0459.html)

## Pruebas de Tor del ensayo previo

El 28 de noviembre de 2026, los servicios empaquetados del ensayo `ensayo/arti-rsa-0.10` en `99d5de8` pasaron las comprobaciones de Tor en macOS, Windows y Linux. El verificador HTTPS devolvió `IsTor=true` y el servicio onion respondió HTTP 200 tanto con caché nueva como al reabrirla. En Linux fue necesario repetir el trabajo por un cierre de la conexión TLS. Esos resultados corresponden al ensayo anterior a la integración de Kyoto 0.9. [Trabajos de Windows y Linux](https://github.com/enriquegrx/nido/actions/runs/46185181028)

Para repetir la prueba con el ejecutable compilado de esta rama en macOS o Linux, se necesitan `curl`, `lsof` y Python 3. El script arranca Nido en regtest con un directorio temporal. Si Cargo utiliza un directorio de compilación personalizado, se puede indicar la ruta del ejecutable con `NEUTRINO_BIN`. En Windows se puede ejecutar `./scripts/test-tor-live-windows.ps1 -Binary ./target/debug/neutrino.exe` con PowerShell 7.4 o posterior.

```sh
cargo build --locked --features app --bin neutrino
bash scripts/test-tor-live.sh
```

## Repetir la auditoría

El workflow `RustSec` revisa ambos locks en cada push, PR y ejecución semanal. Falla ante vulnerabilidades o paquetes retirados. El auditor adicional necesita Python 3.11 o posterior. [Workflow de RustSec](../.github/workflows/rustsec.yml)

```sh
cargo install cargo-audit --version 0.23.0 --locked
cargo audit update-db
cargo audit --no-fetch --deny yanked --file Cargo.lock
cargo audit --no-fetch --deny yanked --file app/Cargo.lock
python3 scripts/audit-tor-dirmgr.py
```

Se comprobaron los árboles con `--target all` y por separado para `aarch64-apple-darwin`, `x86_64-apple-darwin`, `x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu` y `x86_64-pc-windows-msvc`. En las tres consultas conviene especificar la versión del paquete para distinguir las dos entradas de `crypto-bigint`.

```sh
cargo tree --locked --target all -e normal,build -i crypto-bigint@0.5.5
cargo tree --locked --target all -e normal,build -i crypto-bigint@0.7.11
cargo tree --locked --target all -e normal,build -i rsa@0.10.0
```
