# Verificar una distribución de Nido

En GitHub Actions, un tag `v*` ejecuta **Release provenance**. Los jobs de macOS, Windows y Linux compilan, prueban y suben sus instaladores y ejecutables. Cuando terminan todos, un job descarga esos archivos de la misma ejecución y publica los siguientes archivos en `nido-provenance`.

- `SHA256SUMS`, con el SHA-256 y la ruta de cada instalador, ejecutable y SBOM. Las rutas conservan el nombre del artefacto de Actions para identificar los distintos paquetes del mismo sistema.
- `service.cdx.json` y `desktop.cdx.json`, inventarios CycloneDX 1.6 de `Cargo.lock` y `app/Cargo.lock`. Incluyen las versiones resueltas, las dependencias entre paquetes, la revisión de las dependencias Git y los checksums que registró Cargo. Cubren todas las plataformas y opciones resueltas en esos locks. Los paquetes del sistema y las herramientas del empaquetador quedan fuera de su alcance.

Un job separado solicita a GitHub una atestación SLSA de `SHA256SUMS` y sube el paquete de verificación a `nido-provenance-attestation`. Para este servicio GitHub admite repositorios públicos y repositorios privados o internos de GitHub Enterprise Cloud. Si el plan carece de este servicio, `attest` falla y los dos inventarios y el manifiesto siguen disponibles como artefactos de la ejecución. La firma de aplicaciones con Developer ID, la notarización de Apple y Authenticode requieren sus propias credenciales de distribución. [Disponibilidad y verificación de atestaciones en GitHub](https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/use-artifact-attestations).

## Descarga y verificación

Se necesitan GitHub CLI reciente, acceso al repositorio y una carpeta vacía. Define `repo` con el propietario y el nombre del repositorio que esperas, `tag` con la versión que quieres verificar y `run` con el identificador de su ejecución de **Release provenance**.

```sh
gh run download "$run" --repo "$repo" --pattern 'nido-*' --dir dist
cd dist
gh attestation verify nido-provenance/SHA256SUMS \
  --repo "$repo" --source-ref "refs/tags/$tag" \
  --signer-workflow "$repo/.github/workflows/release-provenance.yml" \
  --bundle nido-provenance-attestation/SHA256SUMS.sigstore.jsonl
```

Continúa solo si la atestación es válida para el repositorio, workflow y tag esperados. Si conoces además el commit de la versión, puedes exigirlo con `--source-digest "$commit"`. Comprueba los archivos desde esa misma carpeta y exige que todos pasen la comparación. [Opciones de gh attestation verify](https://cli.github.com/manual/gh_attestation_verify).

```sh
sha256sum -c nido-provenance/SHA256SUMS
# Alternativa en macOS
shasum -a 256 -c nido-provenance/SHA256SUMS
```

Los artefactos de Actions caducan según la retención del repositorio. Quien publique una versión puede conservar los instaladores, el manifiesto, los dos inventarios y el paquete de verificación respetando las rutas del manifiesto.

## Reproducir el inventario

Desde el checkout del mismo commit, con Python 3.11 o superior, ejecuta `python3 scripts/release-inventory.py /ruta/a/dist` sobre una copia de los artefactos descargados. El generador usa la biblioteca estándar y los dos locks del checkout. Con las mismas entradas produce los mismos bytes que la ejecución de release.
