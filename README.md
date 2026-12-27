<div align="center">

```text
     ██╗ ██████╗ ████████╗ █████╗ ██╗   ██╗███╗   ██╗███████╗██╗  ██╗
     ██║██╔═══██╗╚══██╔══╝██╔══██╗██║   ██║████╗  ██║██╔════╝██║ ██╔╝
     ██║██║   ██║   ██║   ███████║██║   ██║██╔██╗ ██║█████╗  █████╔╝
██   ██║██║   ██║   ██║   ██╔══██║██║   ██║██║╚██╗██║██╔══╝  ██╔═██╗
╚█████╔╝╚██████╔╝   ██║   ██║  ██║╚██████╔╝██║ ╚████║██║     ██║  ██╗
 ╚════╝  ╚═════╝    ╚═╝   ╚═╝  ╚═╝ ╚═════╝ ╚═╝  ╚═══╝╚═╝     ╚═╝  ╚═╝
```

### Motor CLI de criptografía, encodings y deofuscación para CTFs

*Tu CyberChef personal en la terminal — rápido, limpio y sin dependencias pesadas.*

[![Python](https://img.shields.io/badge/Python-3.11+-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)
[![Version](https://img.shields.io/badge/Version-0.1.0-8A2BE2?style=for-the-badge)](./pyproject.toml)
[![CLI](https://img.shields.io/badge/CLI-Typer%20%2B%20Rich-C026D3?style=for-the-badge)](https://typer.tiangolo.com/)
[![Tests](https://img.shields.io/badge/Tests-56%20passing-10B981?style=for-the-badge&logo=pytest&logoColor=white)](./tests)
[![Deps](https://img.shields.io/badge/Crypto%20Deps-Stdlib%20Only-6366F1?style=for-the-badge)](#arquitectura)

</div>

---

## ¿Qué es `juf`?

**JotaUnFuck (`juf`)** es una herramienta de línea de comandos diseñada para resolver ejercicios de **CTFs, criptografía y deofuscación** sin tener que abrir el navegador.

En lugar de encadenar scripts sueltos, combina:
* **Auto-detección tipo *Magic*** con *beam search* (pela capas de Base64, Hex, Gzip, ROT13, Reverse y XOR automáticamente).
* **Pipelines estilo CyberChef** en una sola línea (`juf pipe "b64:dec | xor:k=secret | gzip:dec"`).
* **Encodear, decodear y hashear** desde el mismo CLI (`md5`, `sha256`, `hmac`, ASCII decimal ↔ frase, Morse, Base58, JWT, etc.).
* **Ataques reales de CTF** integrados: XOR multi-byte, crack de César/Vigenère/Rail Fence, RSA (`small_e`, Wiener, Fermat, Pollard p-1, common-mod, Hastad), ECDSA (`nonce-reuse` y `known-nonce`) y RC4.
* **Consola interactiva** con banner animado y *slash commands*.

---

## Instalación

```bash
git clone https://github.com/JoseMarca17/jotaunfuck.git
cd jotaunfuck

python -m venv .venv
source .venv/bin/activate      # Linux / macOS
# .venv\Scripts\activate       # Windows

pip install -e ".[dev]"
```

Verifica que quedó disponible globalmente en tu entorno:

```bash
juf list
```

> [!TIP]
> Si quieres usarlo sin activar el `.venv` cada vez, puedes instalarlo con `pipx install -e .`.

---

## Modo interactivo (REPL)

Ejecuta `juf` sin argumentos para abrir la consola interactiva con banner animado:

```bash
juf
```

* Si **pegas una cadena directamente** (sin `/`), `juf` ejecuta automáticamente `id` + `magic` para decirte qué es y probar cómo decodificarla.
* También puedes usar **slash commands**:

| Slash command | Qué hace |
| :--- | :--- |
| `/magic <texto> [--crib TH{]` | Auto-detecta y pela capas de encoding, compresión, ROT13, reverse y XOR |
| `/dec <fmt> <texto>` | Decodifica con el formato indicado |
| `/enc <fmt> <texto>` | Codifica, cifra o hashea |
| `/hash <algo> <texto>` | Atajo rápido para hashear flags (`md5`, `sha1`, `sha256`, `sha512`, `blake2b`, `crc32`) |
| `/pipe "<receta>" <texto>` | Ejecuta una cadena estilo CyberChef con traza paso a paso |
| `/id <texto>` | Identifica hashes, encodings, entropía y *magic bytes* |
| `/list [categoria]` | Lista todas las operaciones disponibles |
| `/clear` · `/help` · `/exit` | Limpia pantalla, muestra ayuda o sale |

---

## Referencia de comandos

### Comandos principales

| Comando | Descripción | Ejemplo |
| :--- | :--- | :--- |
| `juf magic` | Auto-detecta y pela múltiples capas con *beam search* | `juf magic "VEh7..." --crib "TH{"` |
| `juf dec <fmt>` | Decodifica o desencripta una entrada | `juf dec dec "72 111 108 97"` |
| `juf enc <fmt>` | Codifica, cifra o hashea una entrada | `juf enc b64 "TH{flag}"` |
| `juf hash <algo>` | Calcula hashes o HMAC rápidamente | `juf hash md5 "TH{mi_flag}"` |
| `juf pipe "<receta>"` | Encadena operaciones estilo CyberChef (`--trace` muestra cada paso) | `juf pipe "hex:dec \| rc4:dec:k=juf" -f reto.txt` |
| `juf id` | Detecta tipo de archivo, hash, encodings y entropía | `juf id "5d41402abc4b2a76b9719d911017c592"` |
| `juf list [cat]` | Lista operaciones por categoría | `juf list encoding` |

> [!NOTE]
> Casi todos los comandos aceptan entrada por **argumento posicional**, por **archivo** (`-f ruta`) o por **pipe de stdin** (`cat file | juf ...`), y salida a archivo con `-o salida`.

### Recetas guardadas (`juf recipe`)

| Comando | Descripción | Ejemplo |
| :--- | :--- | :--- |
| `juf recipe save <nom> "<receta>"` | Guarda un pipeline frecuente en `~/.config/juf/recipes.json` | `juf recipe save ctf1 "b64:dec \| xor:k=42 \| gzip:dec"` |
| `juf recipe list` | Muestra tus recetas guardadas | `juf recipe list` |
| `juf recipe run <nom>` | Ejecuta una receta guardada | `juf recipe run ctf1 -f payload.txt` |
| `juf recipe rm <nom>` | Elimina una receta | `juf recipe rm ctf1` |

### XOR (`juf xor`)

| Comando | Descripción | Ejemplo |
| :--- | :--- | :--- |
| `juf xor repeat -k <key>` | Aplica XOR con clave repetida (acepta `--hex-key`) | `juf xor repeat -k "secret" "mensaje"` |
| `juf xor brute` | Fuerza bruta XOR de 1 byte (0x00–0xFF) | `juf xor brute --fmt hex "<hex>" --crib "TH{"` |
| `juf xor break` | Rompe XOR multi-byte (Hamming distance + frecuencia) | `juf xor break --fmt b64 -f cipher.txt` |
| `juf xor known` | Recupera clave por *magic bytes* (`png`, `pdf`, `zip`, `gzip`, `elf`, `jpg`) o crib | `juf xor known -f enc.png --type png` |

### Cifrados clásicos (`juf classic`)

| Comando | Descripción | Ejemplo |
| :--- | :--- | :--- |
| `juf classic caesar` | Cifra/descifra César con `-s` (sin `-s` hace *brute* 1..25) | `juf classic caesar "uryyb jbeyq"` |
| `juf classic vigenere` | Cifra/descifra Vigenère con `-k` (sin `-k` crackea por IC) | `juf classic vigenere -f cipher.txt` |
| `juf classic railfence` | Rail Fence con `-r` (sin `-r` hace *brute*) | `juf classic railfence "HWeollelord"` |

### Criptografía asimétrica (`juf rsa` / `juf ecdsa`)

> [!IMPORTANT]
> Todos los parámetros numéricos aceptan tanto **decimal** como **hexadecimal (`0x...`)**.

| Comando | Ataque / Función | Ejemplo |
| :--- | :--- | :--- |
| `juf rsa solve` | Auto-prueba `small_e`, Wiener, *trial division*, Fermat y Pollard p-1 | `juf rsa solve --n <N> --e <E> --c <C>` |
| `juf rsa factor` | Factoriza `n` con métodos rápidos | `juf rsa factor --n <N>` |
| `juf rsa decrypt` | Descifra dados `p`, `q`, `e`, `c` | `juf rsa decrypt --c <C> --e <E> --p <P> --q <Q>` |
| `juf rsa common-mod` | Ataque de módulo común (`e1`, `e2` coprimos) | `juf rsa common-mod --n <N> --e1 17 --c1 <C1> --e2 65537 --c2 <C2>` |
| `juf ecdsa nonce-reuse` | Recupera nonce `k` y clave privada `d` cuando se reutiliza `k` | `juf ecdsa nonce-reuse --n <N> --r <R> --z1 <Z1> --s1 <S1> --z2 <Z2> --s2 <S2>` |
| `juf ecdsa known-nonce` | Recupera clave privada `d` cuando `k` es conocido | `juf ecdsa known-nonce --n <N> --r <R> --s <S> --z <Z> --k <K>` |

### Análisis (`juf analyze`)

| Comando | Descripción | Ejemplo |
| :--- | :--- | :--- |
| `juf analyze entropy` | Entropía de Shannon (0.0 – 8.0 bits/byte) | `juf analyze entropy -f mystery.bin` |
| `juf analyze freq` | Top bytes más frecuentes con porcentaje | `juf analyze freq -f cipher.bin -n 15` |
| `juf analyze strings` | Extrae cadenas ASCII imprimibles | `juf analyze strings -f mystery.bin -m 6` |
| `juf analyze hexdump` | Hexdump clásico con offset y vista ASCII | `juf analyze hexdump -f mystery.bin -n 256` |

---

## Operaciones soportadas (`juf enc` / `juf dec` / `juf pipe`)

| Categoría | Operaciones |
| :--- | :--- |
| **Encoding** | `b64`, `b64url`, `b32`, `b58`, `b85`, `a85`, `hex`, `url`, `html`, `bin`, `oct`, `dec` *(ASCII decimal ↔ texto)*, `morse`, `reverse`, `jwt` *(decode)* |
| **Compression** | `gzip`, `zlib`, `bz2`, `lzma` / `xz` |
| **Classic** | `rot13`, `rot47`, `atbash`, `caesar`, `vigenere`, `railfence`, `affine`, `bacon` |
| **Crypto** | `xor`, `rc4`, `long` *(bytes ↔ entero RSA decimal/hex)* |
| **Hash** *(solo `enc`/`hash`)* | `md5`, `sha1`, `sha224`, `sha256`, `sha384`, `sha512`, `blake2b`, `crc32`, `hmac` |

---

## Flujos Unix / ejemplos reales

```bash
# Encadenar con pipes Unix (stdout lleva bytes crudos, errores/tablas van a stderr)
cat payload.txt | juf dec b64 | juf dec gzip > out.bin

# Ida y vuelta con pipeline estilo CyberChef
juf pipe "b64:enc | rc4:enc:k=juf | hex:enc" "TH{flag}" \
  | juf pipe "hex:dec | rc4:dec:k=juf | b64:dec"

# Pasar de ASCII decimal a frase original y hashear en MD5
juf dec dec "84 72 123 104 111 108 97 125" | juf hash md5

# Guardar el mejor resultado de magic directo en archivo (ej. si descubre un PNG)
juf magic -f reto.txt -o flag.png
```

---

## Arquitectura

```text
jotaunfuck/
├── src/juf/
│   ├── cli.py                # Comandos Typer y REPL interactivo
│   ├── core/
│   │   ├── registry.py       # Registro único de operaciones (enc/dec/detect/auto_magic)
│   │   ├── recipes.py        # Parser/ejecutor de pipelines y recetas guardadas
│   │   ├── magic.py          # Motor Magic con beam search
│   │   ├── scoring.py        # Heurística (chi², entropía, flags, magic bytes)
│   │   ├── encodings.py      # Base64/32/58/85, hex, url, html, bin, oct, dec, morse, jwt
│   │   ├── compression.py    # gzip, zlib, bz2, lzma
│   │   ├── classic.py        # ROT13/47, Atbash, César, Vigenère, Rail Fence, Affine, Bacon
│   │   ├── xor.py            # XOR repeat, 1-byte brute, multi-byte break, known-plaintext
│   │   ├── crypto_utils.py   # RC4 y conversión bytes ↔ entero
│   │   ├── rsa_ctf.py        # Ataques RSA (small_e, Wiener, Fermat, Pollard p-1, common-mod, Hastad)
│   │   ├── ecdsa_ctf.py      # Curvas secp256k1/P-256 y ataques de nonce
│   │   ├── hashes.py         # MD5, SHA-*, BLAKE2b, CRC32, HMAC e identificador
│   │   └── analyze.py        # Entropía, frecuencia, strings, hexdump, file magic e id
│   └── utils/
│       ├── banner.py         # Banner animado ANSI con gradiente morado
│       └── io.py             # Lectura/escritura binaria segura (file, arg, stdin)
└── tests/                    # 56 tests con pytest
```

---

## Tests

```bash
pytest -v
```

```text
56 passed in 0.41s
```

<div align="center">

Hecho para resolver CTFs más rápido y sin salir de la terminal — **by j0t4x17**.

</div>
