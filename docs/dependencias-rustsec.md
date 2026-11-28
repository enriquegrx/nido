# Dependencias de Nido y la aplicación

Revisión del 28 de noviembre de 2026 con `cargo-audit 0.23.0` y la revisión [3eebb90 de RustSec](https://github.com/RustSec/advisory-db/commit/3eebb903ba6c43f60c57dc0e15fa61eef06231d1). Se comprobaron también las retiradas en el índice de crates.io.

| Lock revisado | Paquetes | Coincidencias de vulnerabilidad | Otros avisos |
| --- | ---: | ---: | --- |
| `Cargo.lock` del nodo | 571 | 3 | 4 de mantenimiento |
| `app/Cargo.lock` de Tauri | 407 | 0 | 2 de mantenimiento y 1 de solidez de memoria |
| Resolución independiente de Kyoto auditada | 115 | 0 | 0 |

La tercera fila corresponde al lock generado para revisar la biblioteca Kyoto, con SHA-256 `33da999ed9103c55e8ce27d54247d9dc5686b47d17ac64f0c249c53ec46fed4e`. La compilación de Nido usa su propio lock, incluido el commit de Kyoto que fija el proyecto.

## Parches aplicados

- Los dos locks incorporan `url 2.5.9` y el `form_urlencoded 1.2.3` que requiere. [Aviso RUSTSEC-2026-0592](https://rustsec.org/advisories/RUSTSEC-2026-0592.html)
- La app incorpora `cookie 0.18.3`. Se verificó que el árbol de Tauri activa únicamente su característica `default` en los destinos examinados. [Aviso RUSTSEC-2026-0594](https://rustsec.org/advisories/RUSTSEC-2026-0594.html)

## Pendientes por dependencia

| Paquete y alcance | Decisión técnica y condición de cierre |
| --- | --- |
| **libsqlite3-sys 0.38.2**. El nodo incluye SQLite en macOS, Linux y Windows mediante `bundled`. | Arti usa SQLite para la caché local del directorio Tor. El aviso afecta al procesamiento de una base y un WAL con tamaños de página inconsistentes. En Arti 0.48.0, `tor-dirmgr` requiere `rusqlite >=0.36.0, <0.41.0`. Cuando admita `rusqlite 0.41` o posterior, comprobar que resuelve `libsqlite3-sys >=0.39.0` y verificar la actualización con una caché existente. Desactivar `static-sqlite` conserva la dependencia y traslada el control de la versión de SQLite al sistema. [Aviso](https://rustsec.org/advisories/RUSTSEC-2026-0459.html) · [Dependencias de tor-dirmgr](https://docs.rs/crate/tor-dirmgr/0.48.0) |
| **rsa 0.9.10**. Se compila para el cliente Tor en los cinco destinos examinados. | `tor-llcrypto` y `tor-key-forge` requieren la serie `0.9`. La exposición requiere observar tiempos de operaciones privadas RSA. No se ha demostrado esa ruta en Nido. Actualizar cuando los padres admitan `rsa >=0.10.0` y validar la conexión Tor. Arti 0.48.0, versión estable publicada en la fecha de revisión, incorpora `tor-llcrypto` y `tor-dirmgr` como dependencias obligatorias con las características de Nido. [Aviso](https://rustsec.org/advisories/RUSTSEC-2023-0071.html) · [Arti](https://docs.rs/crate/arti-client/0.48.0) · [tor-llcrypto](https://docs.rs/crate/tor-llcrypto/0.48.0) |
| **crypto-bigint 0.5.5**. Aparece en el lock mediante `elliptic-curve 0.13.8`. | Cargo resuelve las curvas opcionales de `ssh-key-fork-arti` para el lock. En los cinco árboles de producción comprobados, `cargo tree -i crypto-bigint` devuelve una selección vacía. Revisar si se cambian las características o los destinos. La versión corregida es `>=0.7.6`. [Aviso](https://rustsec.org/advisories/RUSTSEC-2026-0387.html) · [Características del paquete SSH](https://docs.rs/crate/ssh-key-fork-arti/0.6.7/features) |
| **glib 0.18.5**. Aviso informativo de solidez de memoria en la app de Linux. | Se activa por GTK 3 y WebKitGTK. La app para macOS y Windows no incluye esta biblioteca en su árbol. La corrección de `VariantStrIter` está en `glib >=0.20.0`. Revisar la transición de GTK/Tauri y sus dependencias coordinadas. La revisión no verificó el uso del iterador afectado en ejecución. [Aviso](https://rustsec.org/advisories/RUSTSEC-2024-0429.html) · [Dependencias de Tauri](https://docs.rs/crate/tauri/2.12.5) |

Los avisos de mantenimiento del nodo corresponden a [bincode](https://rustsec.org/advisories/RUSTSEC-2025-0141.html), [chrono](https://rustsec.org/advisories/RUSTSEC-2026-0543.html), [humantime](https://rustsec.org/advisories/RUSTSEC-2026-0542.html) y [paste](https://rustsec.org/advisories/RUSTSEC-2024-0436.html). La app incluye el de chrono y el de [proc-macro-error](https://rustsec.org/advisories/RUSTSEC-2024-0370.html).

## Verificación

El workflow `RustSec` actualiza la base y revisa ambos locks en cada push, PR y ejecución semanal. Conserva todos los avisos y falla ante vulnerabilidades o paquetes retirados. Con la resolución de esta revisión el servicio sigue dando error por los tres avisos indicados. El trabajo recoge también el resultado de la app cuando falla el servicio.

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
