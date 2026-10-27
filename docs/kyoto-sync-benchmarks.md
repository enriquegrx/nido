# Benchmarks de sincronización Kyoto (P2P puro, signet)

Registro de tiempos de sincronización por descriptor, con Kyoto sincronizando
**solo desde la red P2P** (peers públicos de signet que sirven filtros BIP157/158),
sin depender de ningún nodo propio.

- Motor: `bdk_kyoto 0.18.1` (sobre `bip157 0.8.0`) + `bdk_wallet 3.2.0`.
- Equipo: Ubuntu 24.04 aarch64.
- Red: signet.
- Objetivo: ver cómo se comporta Kyoto pidiendo filtros y bloques, y medir tiempos
  según las características de cada descriptor (tipo de script, nacimiento, tamaño
  de historial, nº de direcciones usadas).

## Descriptores probados

### D1 — wpkh single-sig
- Descriptor: `wpkh([a59e0e76/84h/1h/0h]tpubDDMzuftV5wjCfAa9hgkVbqMDeFNiaqF2XGEdMkSak6Cis2PtB6Dsuz9LmzcixXgm7bDaeazF1t6SVaLQb2aeNVr9ZzHe1yRt9e4SLojDu4G/<0;1>/*)#25jcmsm4`
- Tipo: BIP84 native segwit (P2WPKH), single-sig, multipath `<0;1>`.
- Nacimiento: no indicado → recovery desde **génesis** (peor caso de escaneo).
- Historial real (hallado por Kyoto): **3 txs**, **0.01188003 BTC**, direcciones de
  recepción usadas 0-9, cambio: ninguna.
- Peers (trusted, públicos con COMPACT_FILTERS): 116.202.84.94, 135.180.99.74,
  170.75.162.231 (signet descubrimiento no conectó solo; ver observaciones).

#### Ejecuciones

| # | fecha | scan range | inicio | rango altura | bloques desc. | txs reales | balance | **tiempo** |
|---|---|---|---|---|---|---|---|---|
| 1 | 2026-10-27 | 1000 | génesis | 0 → 328236 | **794** (≈791 falsos+) | 3 | 0.01188003 | **870.1s (14.5 min)** |
| 2 | 2026-10-27 | 100 | génesis | 0 → 328242 | **78** (≈75 falsos+) | 3 | 0.01188003 | **822.3s (13.7 min)** |
| 3 | 2026-10-27 | 1000 | altura 299000 (nacimiento) | 299000 → 328242 | 85 | 3 | 0.01188003 | **110.2s (1.84 min)** |
| 4 | 2026-10-27 | — | re-sync (estado persistido) | 328242 → 328242 | 0 | 3 | 0.01188003 | **1.2s** |

**Hallazgo (corrida 4, re-sync):** recargando el estado persistido (ChangeSet de 2,2 MB)
y al estar al día, la re-sincronización fue **1,2 s**. Solo descarga los filtros de los
bloques nuevos desde el último checkpoint. Es el patrón "primera sync cara, re-syncs
casi gratis" (como Bitcoin Safe: 1ª sync minutos, luego <30s).

**Hallazgo (corrida 3, el grande):** acotar al nacimiento (299000 en vez de génesis,
~29k bloques en vez de 328k) bajó el tiempo de **870s a 110s (~8x)**, con el mismo
resultado. El checkpoint a media cadena (altura+hash de un bloque signet real, vía
explorador) funcionó sin problemas. **El nacimiento es la palanca de tiempo dominante.**

**Hallazgo (corridas 1 vs 2):** bajar el scan range 1000→100 recortó bloques
descargados **10x** (794→78), pero el tiempo total solo ~48s (870→822s). Porque la
descarga+chequeo de TODOS los filtros de la cadena (~10 min) **domina** y es
independiente del range. Conclusión: **el scan range reduce ancho de banda/falsos
positivos, NO el tiempo de recovery; la palanca de tiempo es el nacimiento** (acotar
el rango de bloques escaneados). Historial real de D1: 3 txs en alturas 299041,
299047, 299048 (nacimiento ≈ 299041; tip ~328242).

## Resumen de tiempos (se completa al final)

**Terminología:** "scan range" (= Core `keypool` / descriptor `range` / bdk_kyoto
`used_script_index`) es el conteo FIJO de scripts por keychain que se pre-derivan y
se consultan en los filtros. NO es el "gap limit" de Electrum/Sparrow (adaptativo, 20):
aquel se extiende solo al encontrar uso; el scan range se fija de antemano porque con
filtros no se puede adaptar barato. Core/Cormorant usan range=1000.

D1 = wpkh single-sig, 3 txs reales (alturas 299041/299047/299048), 0.01188003 BTC.

| Escenario | Scan range | Rango escaneado | Bloques desc. | **Tiempo** |
|---|---|---|---|---|
| Recovery desde génesis | 1000 | 0 → 328236 | 794 | **870 s (14.5 min)** |
| Recovery desde génesis | 100 | 0 → 328242 | 78 | **822 s (13.7 min)** |
| Recovery desde nacimiento | 1000 | 299000 → 328242 | 85 | **110 s (1.84 min)** |
| Re-sync (estado persistido, al día) | — | 328242 → 328242 | 0 | **1.2 s** |

**Conclusiones de tiempos (D1):**
- **El nacimiento es la palanca dominante**: acotar el rango 11x (328k→29k bloques)
  bajó el tiempo ~8x (870→110 s). Es la variable que más importa.
- **El scan range recorta ancho de banda, no tiempo**: 1000→100 bajó bloques 10x
  (794→78) pero el tiempo solo ~6% (870→822 s), porque descargar todos los filtros
  domina y no depende del range.
- **Las re-syncs son casi gratis** (1-2 s cuando está al día): el coste grande se paga
  una vez, en la recuperación inicial.

Reparto del tiempo D1 gap 1000: filtros al 100% ~608s (**10.1 min**), descarga de
bloques ~262s (**4.4 min**).

### Observaciones de comportamiento de Kyoto
- **Descubrimiento de peers en signet: insuficiente.** Por descubrimiento Kyoto no
  conectó a ningún peer en ~3.5 min (seeds dieron nodos caídos). Hubo que sembrar
  3 trusted peers públicos con COMPACT_FILTERS (descubiertos vía getpeerinfo de un
  nodo de referencia, usado solo como "seed", no para datos de wallet). NO es
  bloqueo de egress (mainnet 8333 / ssh 22 / IPv6 443 funcionan). En mainnet el
  descubrimiento debería ir mejor (~11% de nodos sirven filtros), pero el primer
  arranque sin peers conocidos es un riesgo UX real.
- **Por qué los falsos positivos (BIP158).** Los filtros son Golomb-Coded Sets
  probabilísticos: no guardan los scripts exactos, solo responden "este bloque
  podría contener alguno de tus scripts" con prob. de falso positivo **1/M por
  elemento por bloque, M=784931** (P=19). No hay falsos negativos (si tu script
  está, siempre acierta). Falsos positivos esperados ≈ **scripts × bloques / 784931**.
  D1 gap 1000: 2000 × 328236 / 784931 ≈ **836** (observado ~791). Cada "quizá" obliga
  a bajar el bloque entero para comprobar → bloques de más.
- **Dos palancas para el coste:** (1) **gap menor** → menos scripts → menos falsos
  positivos (gap 20 → 40 scripts → ≈17 falsos, no ~791); solo acelera la fase de
  bloques. (2) **nacimiento acotado** → menos bloques totales → reduce filtros Y
  bloques; es la palanca mayor porque descargar todos los filtros (~70% del tiempo)
  es independiente del gap.
- **Reparto del tiempo:** ~70% en descarga/chequeo de filtros de toda la cadena,
  ~30% en bajar bloques coincidentes. El escaneo desde génesis es el peor caso;
  con nacimiento conocido se acotaría el rango de filtros.
