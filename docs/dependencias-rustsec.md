# Dependencias de Nido y la aplicación

El 29 de noviembre de 2026 se revisó el ensayo de las curvas ECDSA del fork SSH a partir de `55e6df2`. El nodo usa Arti 0.48.0 con RSA 0.10.0, `bdk_kyoto 0.19.0`, `bdk_wallet 3.2.1` y `bip157 0.9.0` de Kyoto, fijado en `2ba6e76`. La auditoría usó Cargo 1.100.1, cargo-audit 0.23.0 y 1571 avisos de RustSec. [Base de avisos](https://github.com/RustSec/advisory-db/commit/3eebb903ba6c43f60c57dc0e15fa61eef06231d1)

| Lock auditado | Paquetes | Vulnerabilidades | Avisos de mantenimiento | Paquetes retirados | Código de salida |
| --- | ---: | ---: | ---: | ---: | ---: |
| Nodo antes del ensayo, en `55e6df2` | 576 | 1 | 4 | 0 | 1 |
| Nodo con las curvas actualizadas | 571 | 0 | 4 | 0 | 0 |
| Escritorio con Tauri | 402 | 0 | 1 | 0 | 0 |
| Kyoto `bip157 0.9.0` en `2ba6e76`, resolución independiente | 115 | 0 | 0 | 0 | 0 |

SHA-256 de los archivos auditados

- `Cargo.lock` anterior · `70233be1839ca00cfdb30f419e06b0d8edc1bedf587c14599c26d8cd96a2b229`
- `Cargo.lock` del ensayo · `58aea78dfdc4f4ede5397ee1aa743285788770b1292ef68f6dbc1d8ce5241198`
- `app/Cargo.lock` · `4cadedf5c86ca7b149244d5592452bfa777042eafb0e0adbb60facb199caae1c`

Kyoto es una biblioteca y su revisión `2ba6e76` no versiona un lock propio. Se extrajo esa revisión en un directorio temporal y Cargo 1.100.1 generó la resolución independiente para su versión mínima de Rust, 1.84.0. Se auditó contra la misma base RustSec. El SHA-256 del lock es `b5ec89d1832abd4aa790993b57e547ea017a15462dbdf827b7acf04ee9fbbc84`. [Revisión exacta de Kyoto](https://github.com/enriquegrx/kyoto/commit/2ba6e76272582d12730d0915bd854ca94cebf8d9) · [Lock auditado](auditoria/kyoto-0.9.0/Cargo.lock) · [Resultado de cargo-audit](auditoria/kyoto-0.9.0/audit.json)

## Curvas opcionales del fork SSH

El lock anterior incluía `crypto-bigint 0.5.5` a través de `elliptic-curve 0.13.8`, aunque los binarios de Nido ya usaban 0.7.11. Se actualizaron las tres curvas opcionales de SSH, `p256 0.13.2`, `p384 0.13.1` y `p521 0.13.3`, a 0.14.0. Las tres resuelven `elliptic-curve 0.14.3` y `crypto-bigint 0.7.11`. El mínimo corregido para RUSTSEC-2026-0387 es 0.7.6. El ensayo conserva el soporte de generación, firma y verificación de las tres curvas. [Aviso de crypto-bigint](https://rustsec.org/advisories/RUSTSEC-2026-0387.html)

El fork local usa `sec1 0.8.1` para los puntos de curva y adapta las interfaces de firma y de generación aleatoria de RustCrypto a las que expone SSH. Los tipos Rust de puntos SEC1 pasan a la nueva versión. El formato OpenSSH conserva la compatibilidad. Durante las pruebas se corrigió también la lectura de escalares privados positivos que OpenSSH codifica con menos bytes que el ancho de la curva. El lector admite las claves antiguas con relleno y el escritor usa el entero positivo de longitud mínima de RFC 4251. [Formato de enteros SSH](https://www.rfc-editor.org/rfc/rfc4251#section-5)

En macOS arm64 se comprobaron las claves y firmas del archivo publicado del fork, la generación y reapertura de claves de las tres curvas, el rechazo de mensajes alterados y la propagación de un fallo de entropía. También se intercambiaron firmas en ambos sentidos con `ssh-keygen` usando cada curva. En la revisión integrada `d2b82ae` pasaron 296 pruebas de Nido en macOS y las comprobaciones de GitHub en Linux y Windows. En cada sistema Tor arrancó con caché nueva y al reabrirla. En los seis arranques el verificador HTTPS devolvió `IsTor=true` y el servicio onion de Tor Project respondió HTTP 200. [Pruebas de Linux y Windows](https://github.com/enriquegrx/nido/actions/runs/46252484291) · [Auditoría de ambos locks](https://github.com/enriquegrx/nido/actions/runs/46252484375) [Vectores de SSH](../scripts/test-vendored-ssh.sh) · [Pruebas de compatibilidad](../vendor/ssh-key-fork-arti/tests/ecdsa_compat.rs)

El port de `tor-llcrypto`, `tor-key-forge` y `ssh-key-fork-arti` permite que todo el nodo resuelva una única versión de RSA. El aviso Marvin que afectaba al nodo con `rsa 0.9.10` quedó resuelto al pasar a `rsa 0.10.0`. [Aviso de RSA](https://rustsec.org/advisories/RUSTSEC-2023-0071.html)

Los cuatro avisos de mantenimiento del nodo corresponden a `bincode 2.0.1`, `chrono 0.4.45`, `humantime 2.4.0` y `paste 1.0.15`. En el lock de Tauri aparece el de `chrono 0.4.45`. [bincode](https://rustsec.org/advisories/RUSTSEC-2025-0141.html) · [chrono](https://rustsec.org/advisories/RUSTSEC-2026-0543.html) · [humantime](https://rustsec.org/advisories/RUSTSEC-2026-0542.html) · [paste](https://rustsec.org/advisories/RUSTSEC-2024-0436.html)

## Origen de los cuatro paquetes locales

El auditor adicional descargó los archivos publicados de `tor-dirmgr 0.48.0`, `tor-llcrypto 0.48.0`, `tor-key-forge 0.48.0` y `ssh-key-fork-arti 0.6.7`. Verificó sus cuatro SHA-256 y consultó RustSec para cada identidad de crates.io, con código de salida 0. Esta comprobación cubre los paquetes publicados de los que proceden las copias locales. La auditoría del lock raíz cubre la resolución de sus dependencias. [Script de comprobación](../scripts/audit-tor-dirmgr.py)

Los paquetes `tor-llcrypto` y `tor-key-forge` proceden del commit `7c038125baef924a4bf287429c192c5af606f79c` de Arti. El fork de SSH declara `247ba8a90315089926cd4b67c786c8f901493dea` como revisión de origen. Su archivo publicado tiene SHA-256 `433782176b73ea7907763dc314c4a17438a231864d4aa683ba47c07c1cf0a388`. Se conservan los avisos y los textos originales de sus licencias Apache-2.0 y MIT. Los avisos de las dependencias distribuidas se regeneraron con `scripts/licencias-terceros.sh`. [Apache-2.0](../vendor/ssh-key-fork-arti/LICENSE-APACHE) · [MIT](../vendor/ssh-key-fork-arti/LICENSE-MIT) · [tor-llcrypto](https://crates.io/crates/tor-llcrypto/0.48.0) · [tor-key-forge](https://crates.io/crates/tor-key-forge/0.48.0) · [ssh-key-fork-arti](https://crates.io/crates/ssh-key-fork-arti/0.6.7)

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

El workflow `RustSec` revisa ambos locks del producto en los PR, cada semana y cuando un push cambia el código o las dependencias. Las comprobaciones que solo vuelven a abrir paquetes existentes reutilizan su auditoría. Falla ante vulnerabilidades o paquetes retirados. El auditor adicional necesita Python 3.11 o posterior. [Workflow de RustSec](../.github/workflows/rustsec.yml)

```sh
cargo install cargo-audit --version 0.23.0 --locked
cargo audit update-db
cargo audit --no-fetch --deny yanked --file Cargo.lock
cargo audit --no-fetch --deny yanked --file app/Cargo.lock
python3 scripts/audit-tor-dirmgr.py
```

Se comprobaron los árboles de compilación de `aarch64-apple-darwin`, `x86_64-apple-darwin`, `x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu` y `x86_64-pc-windows-msvc`. En cada uno aparecen RSA 0.10.0 y crypto-bigint 0.7.11. Los inventarios CycloneDX de ambos locks se generaron con el mismo código que usa la publicación. Para consultar las dependencias y repetir los vectores oficiales de claves, firmas y certificados de SSH, ejecutar desde la raíz del repositorio

```sh
cargo tree --locked --target all -e normal,build -i crypto-bigint@0.7.11
cargo tree --locked --target all -e normal,build -i rsa@0.10.0
bash scripts/test-vendored-ssh.sh
```
