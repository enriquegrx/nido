# NIDO ++ Connect 0.1.0 · Ensayo para macOS

Complemento experimental de NIDO ++ (derivado de NIDO) para Electrum Qt 4.9.0. Es independiente del parche de regtest de esta carpeta. No se distribuye con la 1.8.1. Pendiente de prueba en una instalación aislada de Electrum. Usar solo cuentas ficticias.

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

La última comprobación carga el ZIP con el importador de Electrum y simula Qt. Falta verificar la autorización del ZIP, el menú y la comparación de direcciones con una cuenta de prueba en Electrum real.
