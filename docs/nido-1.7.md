# NIDO ++ 1.7.0 para macOS

NIDO ++ es un proyecto independiente de [enriquegrx](https://github.com/enriquegrx/nido) basado en [NIDO de Semilla Bitcoin](https://git.semillabitcoin.com/semillabitcoin/nido). Conserva la [licencia MIT](../LICENSE) y añade el bocadillo ++ al nido original. Semilla mantiene sus propias versiones.

## Primer inicio con Sparrow

1. Abre NIDO ++ y elige la red. Para una prueba usa Signet y datos simulados.
2. En Conexiones copia los datos RPC que aparecen en la aplicación. En Sparrow selecciona Bitcoin Core y usa la misma red. Si el puerto preferido está ocupado, utiliza el que muestra la pantalla.
3. Abre la cartera en Sparrow. En Resumen comprueba las cabeceras y en Carteras espera a que termine el escaneo de la cuenta.

| Red | RPC local | Electrum opcional |
| --- | ---: | ---: |
| mainnet | 8337 | 50007 |
| testnet4 | 48337 | 62007 |
| signet | 38337 | 60607 |

## Vista básica y avanzada

La barra básica muestra Resumen, Carteras, Nodo, Conexiones y Actividad. Pulsa **Avanzado** para añadir Explorador, Patrimonio y Sistema en la aplicación de escritorio. Los atajos 6, 7 y 8 también abren la vista avanzada cuando están disponibles. Al volver a la básica desde una de esas vistas se abre Resumen. La preferencia se guarda en el navegador. Cambiar de vista conserva las políticas de red y de acceso.

## Electrum

En Conexiones activa el servidor local si lo necesitas. En Electrum abre Cartera → Información y copia únicamente la clave pública maestra de una cuenta compatible. La interfaz distingue los prefijos de la red principal y las redes de prueba. Comprueba en ambos programas la primera dirección de recepción antes de confirmar. Repite el proceso por cuenta.

Cuando una cuenta está pendiente, las suscripciones válidas de otras cuentas pueden seguir recibiendo avisos. Las solicitudes repetidas se resuelven con el estado del mismo ciclo de la sesión. Un historial pendiente no se comunica como vacío. Con Electrum oficial una petición pendiente prolongada puede agotar el plazo del cliente. Completa el emparejamiento y escaneo antes de abrir varias carteras juntas. La [extensión experimental](../compat/electrum/README.md) solo se activa en regtest.

## Convivencia con NIDO

En macOS la aplicación usa `io.github.enriquegrx.nidoplusplus`, `/Applications/NIDO ++.app` y `~/Library/Application Support/NIDO ++`. Arranca con perfil nuevo. Conserva el perfil de NIDO, vuelve a conectar los clientes y revisa cifrado, permisos y VPN antes del uso. No hay migración automática. Evita compartir directorios mediante opciones de línea de comandos. Las bóvedas externas siguen siendo las del usuario.

El [canal firmado](actualizaciones-macos.md) usa un formato propio y permanece desactivado sin clave pública de compilación. El instalador puede aplazar el cambio si hay otro proceso de NIDO activo. Los paquetes heredados del servicio Debian conservan rutas y nombres de NIDO. No los instales junto al servicio original.

## Validación antes de distribuir

Ejecuta desde la raíz en macOS con Rust, Node y Chromium instalados.

```sh
cargo test --locked
cargo build --locked --features app --bin neutrino
mkdir -p app/binaries
cp target/debug/neutrino "app/binaries/nido-$(rustc -vV | sed -n 's/^host: //p')"
(cd app && cargo test --locked)
node scripts/test-ui-peers.mjs
node scripts/test-ui-tor-routes.mjs
node scripts/test-ui-desktop.mjs
```

Comprueba también la coexistencia con perfiles temporales, la reanudación tras reposo y las conexiones a VPN y bóvedas en el Mac de destino. La integración con futuras revisiones de Semilla requiere comparar catálogo, RBF con descendientes, estado tras un error de escaneo y dependencias con la revisión publicada.
