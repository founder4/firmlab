# FirmLab

[![CI](https://github.com/founder4/firmlab/actions/workflows/ci.yml/badge.svg)](https://github.com/founder4/firmlab/actions/workflows/ci.yml)

**Dale una imagen de firmware y mira qué lleva dentro y hasta dónde está probado cada hallazgo.** La desempaqueta, busca
contraseñas, claves y vulnerabilidades conocidas, y puede ejecutar partes en emulación. Es un banco de trabajo web que
funciona en tu propio equipo, con Docker.

[Guide in English](README.md)

> Úsalo solo con firmware y aparatos que sean tuyos o que tengas permiso para probar.

## Cómo es
Esto es [OWASP IoTGoat](https://github.com/OWASP/IoTGoat), un firmware de router hecho vulnerable a propósito para
practicar, tras las primeras etapas:

<p>
<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/assets/findings-dark.png">
  <img src=".github/assets/findings-light.png" alt="Tabla de hallazgos de IoTGoat: cada fila tiene una gravedad, un hallazgo y un estado de prueba">
</picture>
</p>

La columna que importa es la de la derecha:
- **Static-confirmed:** está en los bytes. La contraseña de `root` está guardada con un hash antiguo y débil.
- **Needs reproduction:** una pista. Esa versión de BusyBox tiene 19 CVE publicados, pero nadie ha comprobado todavía si se
  puede llegar a ellos en este aparato.
- **Confirmed (emulated):** se ejecutó en el entorno de pruebas. No demuestra nada sobre el aparato físico.
- **Blocked (platform):** no se pudo hacer la pregunta. Aquí no había reglas YARA con las que buscar.

Lo que salió mal también está: las contraseñas no se recuperaron y el arranque completo no llegó a empezar.

Y esta es la propia imagen, del primer byte al último. La línea es la entropía, y la banda de abajo, qué es cada parte:

<p>
<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/assets/map-dark.png">
  <img src=".github/assets/map-light.png" alt="Entropía de la imagen de IoTGoat sobre una banda que marca ejecutables, kernel y sistemas de archivos">
</picture>
</p>

## Por qué no usar binwalk y lo demás a mano
- **Separa los hechos de las pistas.** Que un componente tenga un CVE no significa que el aparato tenga un agujero, y cada
  fila dice hasta dónde se ha probado. El estado lo decide el código, nunca un modelo de IA.
- **Dice lo que no ha mirado.** Una lista vacía no quiere decir que el firmware esté limpio: un aviso te cuenta qué etapas no
  se han ejecutado.
- **Las herramientas vienen instaladas.** binwalk, Ghidra, radare2, QEMU, Renode, syft, grype, angr y otras, en una sola
  imagen de Docker y con sus resultados en un mismo sitio.
- **El firmware se queda en tu equipo.** Lo que sí sale, y cómo apagarlo, está en
  [Qué sale de tu equipo](#qué-sale-de-tu-equipo).

## Instalar
Necesitas **Docker** con Compose, en un equipo amd64 o arm64. Hay dos versiones:

| | Ligera | Completa |
|---|---|---|
| **Qué hace** | Lee la imagen sin desempaquetarla: tipo de aparato, arquitectura, estructura, entropía y cadenas de texto | Todo lo de esta página |
| **Tamaño** | 430 MB | 12 GB |
| **Construirla** | Menos de un minuto, una vez descargada la imagen base | Unos 10 minutos aquí; depende de tu conexión |

**1. Descarga el código:**
```bash
git clone https://github.com/founder4/firmlab.git && cd firmlab
```

**2. Arranca la versión ligera**, si solo quieres un primer vistazo:
```bash
docker compose up -d --build
```

**O construye la completa.** La primera orden solo se repite cuando cambian las herramientas:
```bash
docker build -f Dockerfile.tools -t firmlab-tools .
docker build -f Dockerfile.firmware -t firmlab-firmware .
```
En `docker-compose.yml`, cambia `image: firmlab:latest` por `image: firmlab-firmware` y arráncala **sin `--build`**, que la
sustituiría por la ligera:
```bash
docker compose up -d
```

**3. Abre <http://127.0.0.1:8799>** y suelta una imagen de firmware. Si no tienes ninguna a mano, usa
[IoTGoat](https://github.com/OWASP/IoTGoat/releases/download/v1.0/IoTGoat-raspberry-pi2.img) (33 MB).

**4. Con la versión completa, abre _Escaneo autónomo_ y pulsa _Ejecutar escaneo autónomo_.** Elige las etapas que tocan para ese tipo de
aparato y las ejecuta en orden. Con IoTGoat tardó 6 minutos aquí y dejó 183 hallazgos: 48 que están en los bytes, 103 pistas
y 32 que no pudo comprobar.

## Qué hace
| Tarea | Cómo |
|---|---|
| **Identificar** | Tipo de aparato, arquitectura, microcontrolador, estructura y entropía, nada más subir la imagen |
| **Desempaquetar** | SquashFS, JFFS2, UBIFS, CramFS y cpio, con un segundo intento sobre lo que binwalk deja sin abrir |
| **Buscar secretos** | Contraseñas, claves privadas, certificados y tokens. También prueba las cadenas de la imagen contra sus propios hashes de contraseña |
| **Buscar vulnerabilidades conocidas** | Lista de componentes, con sus CVE de OSV, NVD y CISA KEV |
| **Estudiar los programas** | Protecciones, funciones peligrosas, descompilado con Ghidra, ejecución simbólica con angr y fuzzing con AFL++ |
| **Emular** | Un programa, un servicio, el sistema entero o un microcontrolador con Renode. Enseña la orden exacta antes de ejecutarla |
| **UEFI** | chipsec y FwHunt, sin ejecutar la imagen |
| **Comparar** | Dos versiones de un firmware, y qué contraseñas o componentes se repiten en otras imágenes que tengas |
| **Informar** | Un informe en HTML y un borrador en Markdown para avisar al fabricante. Nunca lo envía |
| **Capturar** | El firmware de una actualización por red, Bluetooth o Zigbee. Apagado de serie |

La interfaz está en español y en inglés.

## Qué significa cada estado
| Estado | Qué puedes afirmar |
|---|---|
| `static_confirmed` | Está en los bytes: una clave, un hash débil, una versión vulnerable. Eso no lo hace explotable |
| `confirmed_in_emulation` | Ocurrió al ejecutar una parte en el entorno de pruebas |
| `confirmed_full_system` | Ocurrió con el sistema entero arrancado en emulación |
| `needs_runtime_reproduction` | Es una pista: no la comuniques como un fallo |
| `blocked_by_platform` | Aquí no se pudo comprobar. No es un «no» |
| `blocked_by_security` | Una protección lo impidió |
| `false_positive` | Comprobado y descartado |

## Usarlo desde tu agente de IA
FirmLab trae un servidor [MCP](https://modelcontextprotocol.io) con 19 herramientas. Con FirmLab en marcha, en Claude Code:
```bash
claude mcp add firmlab -- docker exec -i firmlab-firmlab-1 node /app/apps/api/dist/mcp/server.js
```
`firmlab-firmlab-1` es el nombre que Compose le pone al contenedor; `docker ps` te dice el tuyo. Después pregunta, por
ejemplo: «¿Qué ha encontrado FirmLab en IoTGoat y qué parte es solo una pista?».

Cada respuesta incluye el estado de prueba y lo que no se ha examinado.

## Qué sale de tu equipo
| Qué | Adónde | De serie |
|---|---|---|
| Nombres y versiones de componentes | OSV y NVD, al lanzar un escaneo | **Encendido.** `FIRMLAB_RESEARCH=0` lo apaga |
| Nada: solo descarga | La lista KEV de CISA y la base de vulnerabilidades de grype | **Encendido**, con el mismo ajuste |
| Hashes de contraseña sin sal | nitrxgen.net y weakpass.com | Apagado |
| Hallazgos, nombres de archivos y datos de los programas | El proveedor de IA que elijas, para el agente integrado | Apagado |
| Lo que tu propio agente lee por MCP | El proveedor de tu agente | Solo si lo añades |

El archivo del firmware no se envía en ningún caso. Y el firmware que arrancas en emulación completa no tiene salida a
internet, salvo que lo permitas con `FIRMLAB_EMU_ISOLATE=0`.

## Ajustes
Variables de entorno, todas opcionales. Van en `docker-compose.yml`, dentro de `environment`:

| Variable | Para qué | De serie |
|---|---|---|
| `FIRMLAB_RESEARCH` | Consultar vulnerabilidades en internet | Encendido |
| `FIRMLAB_HASH_LOOKUP` | Buscar hashes de contraseña en internet. Necesita además `FIRMLAB_RESEARCH=1` escrito | Apagado |
| `FIRMLAB_AGENT` | Agente de IA integrado. Te pregunta antes de emular nada | Apagado |
| `FIRMLAB_LLM_PROVIDER` · `FIRMLAB_LLM_API_KEY` | Proveedor de ese agente (`deepseek`, `openai` o `anthropic`) y su clave | `deepseek`, sin clave |
| `FIRMLAB_CAPTURE` | Capturar actualizaciones de aparatos reales | Apagado |
| `FIRMLAB_EMU_ISOLATE` | Dejar sin internet al firmware emulado | Encendido |
| `FIRMLAB_YARA_RULES` | Archivos de reglas YARA, separados por `:` | Los de [A tener en cuenta](#a-tener-en-cuenta) |
| `FIRMLAB_MAX_UPLOAD` | Tamaño máximo de una imagen, en bytes | 500 MB |
| `FIRMLAB_MAX_IMAGE_AGE_DAYS` · `FIRMLAB_MAX_DATA_BYTES` | Borrar imágenes viejas por antigüedad o por tamaño total | 0: nunca |

Algunos se pueden cambiar también en la web, en Ajustes. **Lo que guardes allí manda** sobre la variable.

## A tener en cuenta
- **No hay contraseña de acceso.** Por eso solo responde en `127.0.0.1`. Para usarlo desde otros equipos, pon delante un proxy
  con autenticación; no abras el puerto.
- **Emular es ejecutar código ajeno.** Tiene límites de tiempo, memoria y red, pero ve los archivos del contenedor. Si no te
  fías de una imagen, usa una máquina que puedas tirar.
- **El arranque completo falla a menudo.** En la última tanda de pruebas arrancó en 3 de 7 aparatos. Cuando no arranca, eso no
  dice nada del firmware.
- **Tus imágenes y hallazgos están en un volumen de Docker.** `docker compose down` los conserva; con `-v`, los borra.
- **YARA viene sin reglas.** Esto añade unas 5.100 de [YARA Forge](https://yarahq.github.io), cada una con su licencia, con
  FirmLab en marcha:
  ```bash
  scripts/sync-yara-corpus.sh /tmp/yara-rules
  docker compose cp /tmp/yara-rules/. firmlab:/data/yara-rules
  ```

## Estado
Es un proyecto personal en desarrollo.

| | |
|---|---|
| **Probado el 27 de diciembre de 2026** | En un Mac con procesador ARM, desde una copia limpia del código. Con IoTGoat: el escaneo autónomo entero, las reglas YARA, un programa en emulación y el servidor MCP |
| **Probado antes, con firmware real** | Imágenes de routers, cámaras y otros aparatos, con arranque completo en tres routers de TP-Link: WR940N, WDR3600 y MR3220 |
| **Pruebas automáticas** | Más de 5.200. Pasan en macOS y en Linux |
| **Sin probar últimamente** | La versión completa en amd64, la captura con aparatos reales y el agente integrado |

Lo que falta está en la [lista de pendientes](docs/BACKLOG.md), y lo que cubre de las guías de OWASP para probar firmware, en
[METHODOLOGY-GAPS.md](docs/METHODOLOGY-GAPS.md) (en inglés).

## Colaborar
[CONTRIBUTING.md](CONTRIBUTING.md) (en inglés) explica cómo funciona por dentro, cómo arrancarlo sin Docker y cómo pasar las
pruebas. Los problemas y resultados con otros firmwares son bienvenidos en las
[issues](https://github.com/founder4/firmlab/issues). Quita antes claves, contraseñas y números de serie.

## Licencia
[GPL-3.0-or-later](LICENSE). Las herramientas que lleva la imagen completa conservan cada una la suya.
