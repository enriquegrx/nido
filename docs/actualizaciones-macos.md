# Actualizaciones firmadas de NIDO ++ para macOS

Proyecto independiente basado en NIDO de Semilla Bitcoin. Genera una clave propia para NIDO ++ y conserva los canales anteriores separados.

La app de escritorio busca una versión posterior, verifica la firma Ed25519 del
manifiesto y copia el ZIP a una carpeta privada. Al pedir que lo muestre en Finder,
comprueba de nuevo la firma, el tamaño y el SHA-256 del archivo. La instalación al
salir requiere activación expresa. Nido nunca ejecuta el paquete, reinicia la
aplicación por su cuenta ni solicita privilegios de administrador.

## Canales

- **Local.** Con una clave pública incorporada y sin `NIDOPLUSPLUS_UPDATE_FEED`, la app
  consulta `/Users/Shared/nidoplusplus-updates/manifest.json` al arrancar y cada hora.
  La comprobación automática se puede desactivar. El canal funciona sin Internet.
  Una carpeta vacía indica que aún no hay un anuncio, salvo que haya una versión
  verificada pendiente en la caché.
- **HTTPS opcional.** Para otra compilación se puede fijar `NIDOPLUSPLUS_UPDATE_FEED`
  a una URL base HTTPS sin credenciales, consulta, fragmento ni barra final. La
  comprobación automática está desactivada inicialmente. Si se activa, se ejecuta
  al arrancar y cada doce horas. La conexión es directa, fuera de Tor, y el
  servidor puede conocer la IP del cliente. El modo que exige la VPN elegida (Proton o Mullvad) bloquea
  este canal. La app no sigue redirecciones ni recibe URLs del manifiesto.

Las variables de configuración se leen al compilar el servicio Rust. Una
compilación sin clave pública queda desactivada y no hace solicitudes. La
preferencia de comprobación se guarda por canal en
`~/Library/Application Support/NIDO ++/Updates/`. Desactivarla evita las consultas
automáticas futuras. También se puede comprobar manualmente.

## Instalar al salir

Es una opción independiente y desactivada de inicio. Solo aparece como disponible si
la app se ejecuta desde `/Applications/NIDO ++.app` o `~/Applications/NIDO ++.app`,
pertenece al usuario y este puede escribir en la carpeta contenedora. Una cuenta
estándar que usa la app de mantenimiento puede descargar el ZIP y mostrarlo en
Finder. La sustitución de esa instalación corresponde a mantenimiento.

En un apagado normal, la app solo intenta instalar una actualización si está
verificada y lista. Ocultar la ventana, cambiar de red, forzar la salida o tener
una descarga en curso no inicia una instalación. La app vuelve a validar el
manifiesto y el ZIP, copia el paquete a una carpeta privada en el mismo volumen,
verifica esa copia y la extrae con `ditto`. Comprueba la firma de código, el
identificador, el ejecutable y la versión de ambas aplicaciones. Antes de preparar
la actualización y justo antes de intercambiar las carpetas, comprueba los
procesos de todas las sesiones visibles. Si detecta otro Nido o no puede identificar
el servicio y su ventana, cancela el intento. Es una comprobación puntual que no
impide que otra sesión intente arrancar justo en ese instante.

El intercambio es atómico. La versión anterior queda en una carpeta oculta
`.nidoplusplus-anterior-<versión>-<id>/NIDO ++.app` junto a la instalación. Abre Nido
manualmente para usar la nueva versión. Si una comprobación falla o el volumen
no permite el intercambio, se conserva la app instalada y el ZIP queda disponible
para la comprobación manual. Una salida forzada durante la preparación puede
dejar una carpeta temporal adicional.

## Preparar una versión

El responsable de la distribución necesita Python 3, OpenSSL 3 y las herramientas
de línea de comandos de Xcode. En el equipo de firma, define `KEY` con la ruta
absoluta de una clave privada Ed25519 en formato PEM, fuera del repositorio,
del ZIP y de la carpeta de distribución. Debe ser legible solo por su propietario.
Usa la **misma clave** para todas las versiones del canal. Conserva una copia
segura y separada. Una rotación de clave requiere distribuir una nueva compilación
de confianza con la nueva clave pública.

Antes de compilar el servicio, fija los 32 bytes de la clave pública en hexadecimal
minúsculo. Este ejemplo selecciona el canal local. Ajusta la ruta de OpenSSL al
equipo de firma.

```sh
set -eo pipefail
export OPENSSL=/opt/homebrew/opt/openssl@3/bin/openssl
unset NIDOPLUSPLUS_UPDATE_FEED
NIDOPLUSPLUS_UPDATE_PUBLIC_KEY=$("$OPENSSL" pkey -in "$KEY" -pubout -outform DER | tail -c 32 | xxd -p -c 64)
test "${#NIDOPLUSPLUS_UPDATE_PUBLIC_KEY}" -eq 64
export NIDOPLUSPLUS_UPDATE_PUBLIC_KEY
```

Para compilar en otro equipo, transfiere únicamente el valor público por un canal
autenticado. Comprueba que coincidan las versiones del servicio y de la app.
Después de compilar, indica en `APP` la ruta de `NIDO ++.app`, en `ZIP` una ruta
nueva y en `OUT` una carpeta de preparación bajo control del responsable.

```sh
VERSION=$(/usr/libexec/PlistBuddy -c 'Print CFBundleShortVersionString' "$APP/Contents/Info.plist")
/usr/bin/codesign --verify --deep --strict "$APP"
/usr/bin/ditto -c -k --sequesterRsrc --keepParent "$APP" "$ZIP"
python3 scripts/nido-update.py publish --key "$KEY" --version "$VERSION" --archive "$ZIP" --out "$OUT"
python3 scripts/nido-update.py verify --public-key "$NIDOPLUSPLUS_UPDATE_PUBLIC_KEY" --dir "$OUT"
```

`publish` solo prepara archivos en disco. Comprueba el identificador de Nido, la
versión de la app y las arquitecturas de ambos ejecutables. Genera un ZIP
`nidoplusplus-<versión>-<arquitectura>.zip` y `manifest.json`. Para confirmar que sea una
actualización frente a una instalación concreta, añade `--current 1.1.0` a
`verify`, sustituyendo el ejemplo por la versión instalada.

## Distribución e instalación

1. La cuenta de mantenimiento conserva el control de
   `/Users/Shared/nidoplusplus-updates`. La cuenta estándar necesita lectura y acceso
   a la carpeta. Los permisos habituales son `0755` para el directorio y `0644`
   para los archivos. No uses enlaces simbólicos.
2. Transfiere el ZIP y después el manifiesto por el canal de administración
   habitual. Usa nombres temporales durante la transferencia y renombra cada
   archivo al terminar. Para HTTPS sirve ambos en la URL base fijada.
3. En Nido, comprueba la versión y muestra el ZIP verificado. Cierra Nido por
   completo antes de sustituir la aplicación. Si `/Applications` pertenece a
   mantenimiento, esa cuenta debe verificar por su cuenta una copia privada con
   `verify --current` y una clave pública obtenida de confianza, descomprimirla
   y comprobar `codesign --verify --deep --strict` sobre la app antes de instalar.
   La firma del canal es independiente de la firma y notarización de Apple.

## Qué se verifica

El sobre de hasta 4096 bytes contiene `message` y `signature`. La firma cubre los
bytes UTF-8 exactos de `message`, un JSON con `format` igual a `nidoplusplus-macos-zip-v1`,
`version` estable de tres componentes, `arch`, `size` y `sha256`. El tamaño máximo
del ZIP es 256 MiB. Se admite la arquitectura del servicio o `universal`.

La versión instalada se considera actual si coincide con el anuncio. La app
rechaza versiones inferiores, retrocesos respecto al último paquete preparado y
cambios de contenido de una misma versión ya preparada. El último manifiesto
aceptado se conserva en la caché privada. Una firma válida no garantiza que el
distribuidor haya publicado ya la versión más reciente. Si una verificación falla,
revisa la clave, la versión, la arquitectura, los permisos y la integridad de
ambos archivos antes de reintentar.

Para ejecutar las pruebas del módulo en macOS, usa
`cargo test --locked --offline --bin neutrino signed_updates::`.

Para probar también las herramientas de firma y verificación sobre una compilación
real, exporta `OPENSSL` como se indica arriba y ejecuta
`python3 scripts/test-nido-update.py "$APP"`. El ensayo usa una clave efímera y
una carpeta temporal. No cambia la app ni la configuración de firma del canal.

## Canal de GitHub para Apple Silicon desde la 1.8

El script `scripts/prepare-github-macos.sh` compila en un Mac arm64 y prepara localmente una entrega. Requiere las variables KEY y OUT con rutas absolutas separadas y externas al repositorio, permisos 0600 para la clave y OpenSSL 3. Obtiene la parte pública, compila el servicio y la aplicación en modo release, comprueba la firma de macOS y genera un ZIP y un manifiesto firmado. No realiza publicaciones.

La base incorporada a esa compilación es `https://raw.githubusercontent.com/enriquegrx/nido/updates-macos-arm64`. Para distribuir una entrega autorizada, publica únicamente el ZIP verificado y manifest.json en la raíz de la rama pública updates-macos-arm64. El nombre del ZIP contiene la versión. Mantén el ZIP anterior durante el cambio de caché del manifiesto. El canal necesita archivos de menos de 100 MiB.

En la interfaz, las consultas automáticas HTTPS están desactivadas inicialmente. Al activar la comprobación, GitHub puede ver la IP. Se mantiene la política de bloqueo con VPN obligatoria y la verificación Ed25519 local. La firma de actualización no sustituye la notarización de Apple. Para probar sin publicar usa `python3 scripts/test-nido-update.py "ruta/NIDO ++.app"`, que utiliza una clave temporal.
