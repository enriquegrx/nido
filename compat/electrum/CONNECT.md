# NIDO ++ Connect 0.1.0 · Beta para macOS · NIDO ++ 1.8.2

Complemento experimental de NIDO ++ (derivado de NIDO) para Electrum Qt 4.9.0. Es independiente del parche de regtest de esta carpeta. Se entrega por separado para NIDO ++ 1.8.2. Probado con Electrum Qt desde las fuentes oficiales en un perfil temporal de regtest. Usar solo cuentas ficticias.

## Instalación en Electrum Qt 4.9.0

Descarga el ZIP de Connect de la entrega de NIDO ++ y verifica su SHA-256 antes de instalarlo. Un complemento se ejecuta con acceso a la cartera. Revisa el código y utiliza únicamente el archivo de confianza.

En Electrum abre Herramientas → Complementos → Añadir. La primera vez, Electrum puede solicitar crear una contraseña para autorizar complementos e instalar una clave pública con permisos de administrador. Hazlo desde Electrum, conserva esa contraseña por separado y vuelve a pulsar Añadir. Elige el ZIP de Connect sin descomprimir, revisa el nombre y la versión 0.1.0, autoriza la instalación y comprueba que esté activo. Si ya hay una clave configurada, utiliza su contraseña sin restablecerla.

## Emparejamiento

1. Activa el servidor Electrum y abre «Añadir cartera de Electrum» en NIDO ++. Selecciona «NIDO ++ Connect».
2. En la ventana de la cuenta de Electrum, abre Herramientas → NIDO ++ Connect. Usa exclusivamente el código que acaba de mostrar tu propia aplicación. No lo compartas. Si usas el portapapeles, ten en cuenta su historial y sincronización.
3. Comprueba en Electrum la primera dirección de recepción (índice cero, incluso si ya se usó). Confirma la coincidencia en NIDO ++ para guardar la cuenta. La sincronización es un paso posterior.

El complemento detecta las ventanas abiertas de cuentas estándar. Solo envía datos al aceptar el diálogo. La clave pública maestra permite seguir los movimientos de la cuenta. La propuesta incluye además el tipo, la primera dirección y la red. No solicita semillas, contraseñas ni rutas de bóvedas. No se admite multifirma. Se conserva el formulario manual.

La sesión de escritorio abre un puerto UDP en 127.0.0.1 durante un máximo de 90 segundos. El código contiene el puerto y una clave aleatoria de 32 bytes. Quien conozca el código puede generar propuestas y, si captura el paquete, leerlo. El complemento cifra con ChaCha20-Poly1305 y antepone un nonce aleatorio de 12 bytes. El receptor consume una sola propuesta autenticada y comprueba la red y la derivación antes de rellenar el formulario. UDP no confirma la entrega. Si caduca, genera otro código.

## Validación desde la raíz

Con Python y cryptography en el entorno de pruebas, ELECTRUM_SRC apuntando al código verificado de Electrum 4.9.0 y OUT a un directorio externo vacío, ejecuta

```sh
cargo test --locked desktop_controls::connect -- --include-ignored
node scripts/test-ui-tor-routes.mjs
(cd compat/electrum && zip -X "$OUT/connect.zip" nido_connect/manifest.json nido_connect/__init__.py nido_connect/qt.py)
python3 -B compat/electrum/test_connect_zip.py "$ELECTRUM_SRC/electrum/zip_importer.py" "$OUT/connect.zip"
```

La última comprobación carga el ZIP con el importador de Electrum y simula Qt.

## Integración con Electrum Qt real

Usa un intérprete aislado con las dependencias de Electrum 4.9.0, PyQt6 y su biblioteca nativa. Exporta ELECTRUM_SRC y ELECTRUM_PYTHON con las rutas absolutas al árbol verificado y al intérprete. La prueba necesita el puerto local de regtest libre. Ejecútala por separado.

```sh
CONNECT_ZIP="$OUT/connect.zip" cargo test --locked --bin neutrino real_electrum_qt -- --ignored --nocapture
```

El ensayo crea dos carteras cifradas temporales, SegWit y Legacy, sin red Bitcoin. Activa el complemento con la primera abierta y después abre la segunda. Automatiza la cancelación y la aceptación del diálogo real de Qt sin pantalla. El servicio de NIDO ++ comprueba la dirección, importa ambas cuentas en memoria y reconoce duplicados. También se comprueban el modo discreto, la cancelación de sesión y el consumo único.

El ensayo sustituye únicamente la fuente de la clave pública de autorización por una clave efímera para firmar y verificar el ZIP sin escribir en /etc. Las notificaciones finales se capturan en memoria. La confirmación de NIDO ++ se automatiza mediante llamadas internas del servicio. Quedan fuera del ensayo la instalación del paquete firmado de macOS, la autorización de sistema y la sincronización con una cadena real.
