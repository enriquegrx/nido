# Especificación RPC de Cormorant (capturada en regtest)

**Fase B del proyecto.** Especificación empírica de las llamadas JSON-RPC que
Sparrow (Cormorant) hace a Bitcoin Core, derivada de tráfico real capturado el
2026-10-27 contra Bitcoin Core v31.1.0 en regtest, vía el proxy
`tools/rpc_capture_proxy.py` (log en `captures/cormorant.jsonl`).

Flujos ejercidos: conexión inicial, creación de wallet, importación de
descriptores, recepción de un pago, envío de un pago, y reinicio/reconexión.
**No** ejercidos todavía: recuperación con fecha de nacimiento (rescan
histórico), RBF/CPFP, multisig, Taproot. Ver "Huecos" al final.

## Hallazgos principales

1. **Todas las llamadas van a una única ruta: `/wallet/cormorant`.** Incluso las
   de nodo (p. ej. `getnetworkinfo`, `getblockhash`, `estimatesmartfee`,
   `sendrawtransaction`). El nombre de wallet `cormorant` está fijado. La app
   puente debe aceptar **todos** los métodos en ese endpoint (Core ignora la
   parte de wallet en los métodos de nodo).
2. **El envío normal usa `sendrawtransaction` directo; NO usa
   `testmempoolaccept`** (pese a que el gist de terceros lo listaba). Tras emitir,
   sondea con `getmempoolentry` para seguir la tx no confirmada.
3. **Comisiones:** Cormorant sondea `estimatesmartfee(1)` constantemente (48x). En
   regtest devuelve `{"errors":["Insufficient data or no feerate found"],
   "blocks":0}`. Ahí es donde Sparrow cae a mempool.space. => Decisión de la fase
   C: o implementamos `estimatesmartfee` con datos reales (de Kyoto/bloques
   recientes) o devolvemos ese error a propósito y dejamos que Sparrow use
   mempool.space.
4. **La wallet de Cormorant es watch-only, blank, descriptor** (ver `createwallet`).
5. **El historial se sigue con `listsinceblock`, no con `listtransactions`.**
   `listtransactions` no apareció en ningún flujo.
6. **Importación con `timestamp:"now"`** para wallet nueva (sin rescan histórico).
   La recuperación con fecha de nacimiento no se probó; es donde esperaríamos ver
   `rescanblockchain`.

## Secuencia de arranque (orden observado)

```
loadwallet("cormorant", true)            -> error -18 "Path does not exist"  (si no existe)
createwallet("cormorant", true, true, "", true, true, true, false)
listdescriptors(false)                   -> {descriptors: []}  (vacío en wallet nueva)
importdescriptors([{receive}, {change}]) -> [{success:true}, ...]
getnetworkinfo / getblockchaininfo       -> comprobación de versión y cadena
```

Al **reconectar** sobre una wallet existente: `loadwallet` tiene éxito y arranca
directamente el bucle de sondeo.
Nido guarda las wallets Core y sus descriptores importados en
`<data-dir>/core-wallets.json` y los recupera al arrancar, con sus motores desde el estado
guardado: tras un reinicio de Nido, `listwallets` ya incluye `cormorant` y el sondeo sigue sin
reimportar.

## Métodos (18) — referencia para emular

Todos en `POST /wallet/cormorant`, JSON-RPC 1.0/2.0, auth HTTP Basic.

### Nodo / handshake
| Método | Params (ejemplo) | Para qué | Campos de respuesta relevantes |
|---|---|---|---|
| `getnetworkinfo` | `[]` | versión y red | `version` (310100 → exige ≥ v24), `subversion`, `networkactive` |
| `getblockchaininfo` | `[]` | estado de cadena | `chain`, `blocks`, `headers`, `bestblockhash`, `initialblockdownload` |
| `uptime` | `[]` | liveness | entero (segundos) |
| `getblockhash` | `[height]` | altura→hash; detección de reorg | hash (string); fuera de la cadena conocida, error -8 `Block height out of range` como Core |
| `getblockheader` | `[hash]` | contexto de bloque | `height`, `time`, `previousblockhash`, `confirmations`, `nTx`; hash desconocido, error -5 `Block not found` como Core |
| `getblockstats` | `[height]` | comisiones por bloque | Core: `feerate_percentiles`, `avgfeerate`, `height`, `blockhash`. Nido no tiene las transacciones del bloque: responde `height`, `blockhash`, `time` y `mediantime` si se piden explícitamente, y para el resto el error de un Core podado (-1 `Block not available (pruned data)`); Sparrow se salta ese bloque. |

### Wallet / ciclo de vida
| Método | Params (ejemplo) | Notas |
|---|---|---|
| `listwallets` | `[]` | devuelve wallets cargadas (p. ej. `["miner"]`) |
| `loadwallet` | `["cormorant", true]` | `[name, load_on_startup]`; error -18 si no existe |
| `createwallet` | `["cormorant", true, true, "", true, true, true, false]` | `[name, disable_private_keys, blank, passphrase, avoid_reuse, descriptors, load_on_startup, external_signer]` → **watch-only, blank, descriptor** |
| `listdescriptors` | `[false]` | `[private]`; en wallet nueva devuelve `{descriptors: []}` |
| `importdescriptors` | `[[{desc, active, timestamp:"now", internal, range:1000}, ...]]` | wpkh con `range:1000`; receive (`internal:false`) y change (`internal:true`); `timestamp:"now"` = sin rescan. `range` es un número `N` (= `[0,N]`) o `[inicio,fin]`, **fin incluido** como Core; Nido vigila ese rango de cada rama, también ya sincronizado. Un rango mayor que el comprobado vuelve a comprobar la wallet desde su altura de inicio; uno menor no estrecha lo vigilado |

### Sincronización / historial
| Método | Params (ejemplo) | Notas |
|---|---|---|
| `listsinceblock` | `[null, 1, true, true, true]` | `[blockhash, target_confirmations, include_watchonly, include_removed, include_change]`; **el caballo de batalla del sync** (50x). Respuesta: `{transactions:[], removed:[], lastblock}` |
| `gettransaction` | `[txid, true, false]` | `[txid, include_watchonly, verbose]`; lee `amount`, `confirmations`, `blockhash`, `blockheight`, `details[].address`, `details[].parent_descs` |

### Mempool / comisiones
| Método | Params (ejemplo) | Notas |
|---|---|---|
| `estimatesmartfee` | `[1]` | `[conf_target]`; sondeado 48x; en regtest → `{errors:[...], blocks:0}` |
| `getmempoolinfo` | `[]` | `mempoolminfee`, `minrelaytxfee`, `incrementalrelayfee`, `fullrbf` |
| `getrawmempool` | `[]` / `[true]` | lista de txids en mempool; con `verbose=true`, un objeto `{txid: entrada}` con los campos de `getmempoolentry` (Cormorant lo pide así al arrancar) |
| `getmempoolentry` | `[txid]` | tras emitir; `vsize`, `fees.base`, `bip125-replaceable`, `unbroadcast` |

### Emisión
| Método | Params (ejemplo) | Notas |
|---|---|---|
| `sendrawtransaction` | `[hex]` | devuelve txid; **sin `testmempoolaccept` previo** en el camino normal |

## Frecuencia observada (193 llamadas)

`listsinceblock` 50 · `getblockhash` 49 · `estimatesmartfee` 48 · `getblockheader` 6 ·
`getblockstats` 6 · `getrawmempool` 7 · `getnetworkinfo` 3 · `getblockchaininfo` 3 ·
`listwallets` 3 · `listdescriptors` 4 · `getmempoolinfo` 3 · `uptime` 3 ·
`gettransaction` 3 · `createwallet` 1 · `loadwallet` 1 · `importdescriptors` 1 ·
`sendrawtransaction` 1 · `getmempoolentry` 1

El grueso del tráfico es el bucle de sondeo (`listsinceblock` + `getblockhash` +
`estimatesmartfee`), que marca el presupuesto de rendimiento de la app puente.

## Recuperación con fecha de nacimiento (capturado)

Flujo: importar en Sparrow un descriptor con historial previo y fijarle una
**fecha de nacimiento** (Settings → Birth Date). Observado con nacimiento
2026-10-01 sobre 5 pagos previos en alturas 104-144.

- **El nacimiento viaja como `timestamp` (unix) dentro de `importdescriptors`**,
  NO como `rescanblockchain`. Observado: `2026-10-01` → `timestamp: 1790805600`.
  Core dispara el rescan implícito desde ese timestamp. **`rescanblockchain` no
  aparece** (el handoff lo daba por esperado). Verificado: con ese import, Core
  recuperó los 0,75 BTC repartidos en las 5 direcciones.
- **Transformación del descriptor al importar**. A partir del descriptor Sparrow
  `wpkh([6e94416d/84h/1h/0h]tpub…/<0;1>/*)#...`, Cormorant envía tres entradas:
  - **elimina el origen de clave** `[6e94416d/84h/1h/0h]`;
  - **parte el multipath `<0;1>`** en dos descriptores de rama única, cada uno con
    su propio checksum: `wpkh(tpub…/0/*)` (externo, `active:true`,
    `internal:false`) y `wpkh(tpub…/1/*)` (cambio, `internal:true`, `active:false`);
  - añade un `addr(<dirección>)` legacy, inactivo, `internal:true`;
  - `range: 1000` en los de rama.
- Implicación para la app puente: la fecha de nacimiento es **el límite inferior
  del escaneo de filtros**. El puente debe mapear ese `timestamp` a una altura de
  inicio y escanear filtros desde ahí (Core lo hace internamente).

> **Gotcha de ciclo de vida (observado al desincronizar a propósito):** en una
> **reconexión** Cormorant solo hace `loadwallet`; **no vuelve a `createwallet`**.
> `createwallet` solo ocurre en el alta inicial de la wallet en Sparrow. Si el
> backend pierde la wallet a media sesión, Cormorant falla con -18
> ("Requested wallet does not exist or is not loaded") y no se autorrepara hasta
> que la wallet se recrea. La app puente **debe persistir** el estado de
> wallet/descriptores entre reinicios.

## Gestión de varias wallets y multisig (capturado)

- **Una única wallet de Core (`cormorant`) agrupa TODAS las wallets de Sparrow.**
  Confirmado: la wallet `cormorant` contiene a la vez los descriptores de dos
  wallets single-sig distintas, los de la multisig y varios `addr(...)`. Cormorant
  NO crea una wallet de Core por cada wallet de Sparrow: hace `importdescriptors`
  de todas en la misma watch-only.
- **Enrutado por descriptor**: como todo está agrupado, Sparrow distingue a qué
  wallet pertenece cada tx por `details[].parent_descs` de `gettransaction`.
- **Wallet activa**: al cambiar de wallet en Sparrow, el import marca el descriptor
  externo de la nueva como `active:true`; los demás quedan `active:false` pero
  permanecen importados. El estado del backend crece de forma **acumulativa** con
  cada wallet que se abre.
- **Multisig (2-de-2 P2WSH sortedmulti)**: a partir de
  `wsh(sortedmulti(2,[orig1]tpubA/<0;1>/*,[orig2]tpubB/<0;1>/*))#...`, Cormorant
  importa dos entradas (externa `active:true internal:false`, cambio
  `internal:true active:false`), **quita los orígenes de clave**, **parte el
  multipath** y mantiene `sortedmulti` (orden de claves irrelevante, BIP67).
  `range:1000`, `timestamp:"now"` en wallet nueva.
- **Regla general de normalización (verificada con wpkh, wsh-sortedmulti y tr):**
  sea cual sea el tipo de script, Cormorant importa siempre dos entradas
  `<policy>(tpub/0/*)` (externa `active:true`) y `<policy>(tpub/1/*)` (cambio
  `active:false`), **elimina el origen de clave**, **parte el multipath `<0;1>`**,
  `range:1000` y `timestamp` = `"now"` o el nacimiento. Taproot (`tr`) no es
  excepción.

Implicación para la app puente: el "wallet" emulado es un **pool único de
descriptores**; debe casar cada tx con su descriptor y devolver `parent_descs`
para que Sparrow enrute cada tx a su wallet.

## RBF y CPFP (capturado)

Ambos se emiten al backend como **`sendrawtransaction` normal** — Sparrow construye
la tx (hija o reemplazo) localmente; no hay RPC especial (`bumpfee`, PSBT, etc.).
El backend solo ve otra `sendrawtransaction`.

- **CPFP** (sobre un entrante sin confirmar): `sendrawtransaction` de una hija que
  gasta el UTXO no confirmado (`ancestorcount=2` en `getmempoolentry`).
- **RBF** (sobre una saliente propia): `sendrawtransaction` del reemplazo con más
  comisión; Core expulsa la original por política de mempool (desaparece del
  mempool; `getrawtransaction` sobre ella da -5).
- La tx reemplazada **no apareció en `listsinceblock.removed`** en esta captura;
  Sparrow reconcilia el reemplazo por otra vía (probablemente `walletconflicts` /
  `replaced_by_txid` en `gettransaction`). A verificar si se quiere emular con
  fidelidad.
- Límite observado (lado Sparrow, no backend): **no deja hacer RBF a una tx de
  CPFP** ni a una sin cambio de donde subir la comisión; falla en la construcción
  con "Error creating RBF transaction" sin tocar el backend.

Implicación para la app puente: RBF/CPFP **no requieren lógica especial** en el
backend emulado; basta `sendrawtransaction` y que `listsinceblock`/`gettransaction`
reflejen correctamente mempool, conflictos y reemplazos.

## Verificación contra el código fuente (paso 2 del handoff)

Verificado contra `sparrowwallet/sparrow`, paquete
`com.sparrowwallet.sparrow.net.cormorant.bitcoind` (`BitcoindClient.java`,
`BitcoindClientService.java` + DTOs). Todos los DTO usan
`@JsonIgnoreProperties(ignoreUnknown=true)`: se puede devolver de más, pero **los
campos que faltan rompen**.

- **Versión mínima: v24 (`240000`).** `BitcoindClient.initialize()` línea 123:
  `if(networkInfo.version() < 240000) throw ... "Bitcoin Core versions older than v24 are not supported"`.
- **Detección de reemplazo/conflicto (cierra el hueco del RBF):** `isConflicted()`
  mira `listTransaction.walletconflicts()` y `mempoolconflicts()` cuando
  `confirmations==0`. Sparrow NO usa `listsinceblock.removed` para esto; el backend
  debe poblar `walletconflicts`/`mempoolconflicts` en las txs de `listsinceblock`.
- **`getwalletinfo` existe y se usa**, aunque no salió en la captura: `PollTask`
  (línea 770) lo llama **solo durante un rescan activo** para el progreso. Devuelve
  `WalletInfo.scanning` = `{scanning: bool, duration, progress}`. El puente lo
  necesita cuando emule un rescan con fecha de nacimiento.
- **`getrawtransaction(txid, verbose)`**: fallback de `getTransaction()` si
  `gettransaction` falla. Nido lo responde como un Core sin `-txindex`: solo para
  transacciones de la wallet (hex, o con `verbose` `txid, hash, version, size, vsize,
  weight, locktime, hex, confirmations, time, blockhash, blocktime`); el resto, -5.
- **`gettransaction(txid, true, true)`** (verbose): Cormorant lee `decoded` y le añade
  `hex, confirmations, blockhash, time, blocktime`. Nido da `decoded` con los campos de
  `VerboseTransaction` y `time`/`blocktime` de la cabecera del bloque.
- **`getblockheader`** se usa en dos formas (verbose y no verbose); de la verbose
  (`VerboseBlockHeader`) se consumen: `height, version, merkleroot, time, nonce,
  bits, previousblockhash` para reconstruir la cabecera. El stub actual del
  esqueleto devuelve de menos (a completar en C2).

### Campos consumidos por respuesta (los que el puente DEBE devolver)
- `getnetworkinfo` → `version` (check), `networkactive`.
- `getblockchaininfo` → `blocks`, `bestblockhash`, `initialblockdownload`, `time`,
  `verificationprogress`, `pruned`, `pruneheight`.
- `listsinceblock` → `transactions[]`, `removed[]`, `lastblock`; cada tx:
  `address`, `parent_descs`, `category`, `confirmations`, `txid`,
  `walletconflicts`, `mempoolconflicts` (y `amount`/`blockheight`/… deserializados).
- `listdescriptors` → por descriptor: `desc`, `timestamp` (scan date), `range` (`[inicio, fin]`, fin incluido: lo que Nido vigila de verdad).
- `importdescriptors` → `success`, y `error` si falla. Nido comprueba cada entrada antes de guardarla y responde por entrada, como Core: `success:false` con `error {code, message}` en las que no puede abrir (descriptor inválido o de otra red `-5`, clave privada `-4`, rango mal formado `-8`, timestamp que no es número ni `"now"` `-3`); las válidas del mismo lote se guardan y escanean. Acepta los `addr()` que Sparrow manda junto a cada par (se guardan, no se escanean) y las multifirmas `sortedmulti`.
- `getmempoolentry` → `vsize`, `ancestorsize`, `fees.base`, `bip125-replaceable`.
- `getmempoolinfo` → `loaded`, `minrelaytxfee`.
- `getwalletinfo` → `scanning{scanning,duration,progress}`.

## Métodos propios de Nido (no son de Core)

| Método | Parámetros | Devuelve |
|---|---|---|
| `getscanstatus` | `[]` | una entrada por wallet: `wallet` (16 primeros dígitos hex del sha256 de su descriptor externo, el nombre de su estado guardado), `name` (el que le puso el usuario con `setwalletname`, o `null`), `type` (tipo de script con el nombre que usa Sparrow, p. ej. `Native Segwit (P2WPKH)`), `first_address` (su primera dirección de recepción, la misma que muestra Sparrow), `state`, `progress` (0-1), según el estado `from`, `to`, `height`, `tip`, e `idle_secs` (segundos desde el último avance, mientras escanea o rellena), `fingerprint` (la huella del origen de su clave, o `null`), `start` (altura desde la que se escanea), `full_from` (primera altura en que su tipo de dirección pudo recibir pagos: 481824 para segwit y 709632 para taproot en mainnet, 0 para legacy y las demás redes), `since_now` (`true` si Sparrow la importó con `now`, sin fecha de creación: Nido solo busca pagos desde entonces), `blocks_fetched` y `blocks_with_txs` (bloques bajados para ella desde que arrancó Nido, y cuántos tenían transacciones suyas) `blocks_pending` (bloques que sus filtros marcaron y aún faltan por bajar: el saldo cambia cuando llegan todos) y `blocks_done` (los de esas mismas pasadas que ya han llegado; vuelve a 0 cuando la pasada los tiene todos o su nodo se reinicia). `state` es `queued` mientras sus bloques anteriores esperan turno, la haya sincronizado ya el escaneo compartido o no |
| `rescanwallet` | `["<wallet>", force?]` | vuelve a escanear la wallet desde `full_from`, como la reimportación de Sparrow con una fecha anterior. Sus descriptores guardan esa fecha de inicio para los reinicios; una importación posterior de Sparrow con `now` la sustituye en los descriptores, pero el estado guardado de la wallet sigue cubriendo desde `full_from`. Con `force` = `true`, borra antes lo que Nido guardó de la wallet y la escanea de nuevo aunque ya empezara en `full_from`. Responde `{wallet, from}`. Error -18 si el id no es de una wallet cargada, -4 si su par de descriptores no es el de Sparrow (`/0/*` y `/1/*`) |
| `getlogs` | `[]` | el registro anónimo (`<data-dir>/registro.log` y el anterior `registro.1.log`, unos 4 MB como mucho): solo las líneas que no dicen nada de las wallets, con o sin contraseña, sin las llamadas RPC (la hora de un `sendrawtransaction` diría cuándo se envió una transacción) y con las carpetas del usuario (`HOME`, `USERPROFILE`) escritas `~`. Responde `{text}`; sin `--data-dir`, vacío |
| `savelogs` | `["<nombre>"]` | solo para la ventana de la app, que no descarga nada por sí misma: guarda el registro anónimo en la carpeta Descargas del usuario con ese nombre de archivo, sin sustituir ninguno (añade -2, -3…). Responde `{path}`. Error -8 fuera de la app |
| `setwalletname` | `["<wallet>", "<nombre>"]` | pone a la wallet un nombre para reconocerla (Sparrow no manda los suyos: solo llegan descriptores). Se guarda en `<data-dir>/wallet-names.json`; sin `--data-dir`, solo en memoria. Hasta 64 caracteres, sin espacios al principio ni al final; un nombre vacío lo quita. Responde `{wallet, name}`. Error -18 si el id no es de una wallet cargada, -8 si el nombre es demasiado largo |
| `getfilterstoreinfo` | `[]` | `enabled` (si Nido corre con `--filter-store`), `start` y `tip` (primera y última altura guardadas, `null` mientras está vacío) y `filter_bytes` |
| `getdownloadinfo` | `[]` | lo que Nido ha bajado de la red desde que arrancó: `bytes` (cabeceras, filtros y bloques, sin el protocolo P2P alrededor, las cabeceras de filtro ni el tráfico propio de Tor, así que algo menos de lo que pasó por la red) y `rate` (bytes por segundo, la media de los últimos 10 s; 0 si no baja nada) |

Estados de `getscanstatus`:

- `scanning`: el escaneo compartido la revisa desde `from`; va por `height` de `tip`.
- `queued`: llegó tarde con un inicio por debajo del escaneo; el tramo `from`-`to` espera a que
  el escaneo compartido llegue al tip y a que terminen los rellenos anteriores.
- `filling`: un nodo aparte rellena ese tramo; va por `height`.
- `synced`: al día hasta `tip`.

`idle_secs` crece mientras el escaneo no avanza: un filtro nuevo, un bloque aplicado o el
arranque de un nodo lo ponen a 0. Un valor de varios minutos indica un atasco; la interfaz
puede avisar y ofrecer reiniciar Nido.

Almacén de filtros (`--filter-store`, necesita `--data-dir`; `--filter-store-from <altura>`,
por defecto génesis): un nodo propio guarda en `<data-dir>/filtros` los filtros y sus cabeceras
BIP157 desde esa altura hasta el tip, y sigue el tip. Cuando cubre el tramo de una wallet que
llega tarde, el relleno lee los filtros del disco y solo baja sus bloques. Tamaño medido el
2026-11-03 (filtros + cabeceras de filtros + cabeceras de bloque): mainnet 13,3 GB desde
génesis, 13,3 GB desde BIP16 (173.805), 10,9 GB desde segwit (481.824) y 6,0 GB desde
taproot (709.632); signet 385 MB; testnet4 63 MB.

## Huecos restantes

- Ninguno crítico de comportamiento. Pendiente de validación en vivo (S6): que
  `sparrowserver` conecte contra el esqueleto y, más adelante, contra el motor real.
