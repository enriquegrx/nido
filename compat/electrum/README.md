# Espera renovable en Electrum 4.9.0

Experimento exclusivo de regtest con carteras simuladas. El parche modifica el código fuente del cliente y requiere también el puente actualizado de Nido. No sustituir la aplicación firmada ni emplear carteras reales.

En modo de servidor único sin selección automática, Electrum 4.9.0 puede cerrar la conexión compartida al agotar los 600 segundos de una sola consulta pendiente. Un ping independiente no renueva ese plazo. Con Electrum oficial conviene emparejar y terminar de escanear todas las carteras antes de abrirlas juntas.

## Protocolo opcional

Nido anuncia `nido_wait_v1` en `server.features`. El cliente de prueba lo acepta únicamente en 127.0.0.1 o ::1 con servidor único, selección automática desactivada y plazo de al menos 30 segundos. Añade la cadena `nido_wait_v1` como segundo argumento de `blockchain.scripthash.subscribe`. Si sigue pendiente, Nido puede devolver el objeto `{"nido_wait_v1":true}` en el ciclo de notificaciones de tres segundos. Electrum espera 100 ms y vuelve a solicitar la suscripción. Nunca almacena ese objeto como estado de la dirección. El límite de espera de cada petición sigue activo si el servidor deja de responder.

Esto genera tráfico local adicional mientras haya direcciones pendientes. No resuelve por sí solo la falta de emparejamiento. Los clientes sin el argumento opcional conservan el comportamiento anterior.

## Reproducción

Usar una copia aislada de las fuentes de Electrum 4.9.0 verificadas con su firma. SHA-256 del archivo electrum-4.9.0.tar.gz probado:

    7a95be4b0f68b5e20dd160c00d17294bc5367841c8ec1bf2440efd5184f1ecdf

Desde la raíz de Nido, con ELECTRUM_SRC apuntando a esa copia y sus dependencias preparadas:

    patchfile="$PWD/compat/electrum/electrum-4.9.0-nido-wait.patch"
    git -C "$ELECTRUM_SRC" apply --check "$patchfile"
    git -C "$ELECTRUM_SRC" apply "$patchfile"

Definir ELECTRUM_BIN como el ejecutable de prueba que lanza esa copia, BITCOIN_BIN como el directorio de Bitcoin Core y NEUTRINO_BIN como la ruta al binario de depuración de Nido. Ejecutar ambos escenarios:

    for caso in ready scanning; do
      NIDO_CASE="$caso" NIDO_ELECTRUM_TEST_SECONDS=660 NIDO_EXPECT_RENEWALS=1 python3 scripts/test-electrum-regtest.py || exit 1
    done

Para el control con el cliente oficial, cambiar ELECTRUM_BIN y omitir NIDO_EXPECT_RENEWALS. El ensayo largo debe detectar el cierre de la conexión si el cliente agota el plazo. La duración habitual de 40 segundos solo comprueba el corte temprano.
