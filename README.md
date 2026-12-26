# JotaUnFuck (`juf`)

Motor CLI de criptografia, encodings, analisis y deofuscacion para CTFs — estilo CyberChef pero en terminal, rapido, limpio y sin dependencias pesadas (solo `typer` y `rich`).

## Instalacion

```bash
python -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

## Uso rapido

### Consola interactiva (banner + REPL estilo Claude/Antigravity)

```bash
juf
```

Dentro del REPL puedes pegar cualquier cadena directamente para correr `id` + `magic`, o usar slash commands:
- `/magic <texto> [--crib TH{]`
- `/dec <fmt> <texto>`
- `/enc <fmt> <texto>`
- `/hash <algo> <texto>`
- `/pipe "b64:dec | xor:k=42 | md5:enc" <texto>`
- `/id <texto>`
- `/list [categoria]`
- `/clear`, `/help`, `/exit`

### Comandos directos desde terminal

```bash
# Auto-detectar y pelar capas (encodings, compresion, rot13, reverse, xor)
juf magic "VEh7...==" --crib "TH{"

# Decode / Encode bidireccional
juf dec b64 "SG9sYQ=="
juf enc b64 "Hola"
juf dec dec "72 111 108 97"          # ASCII decimal -> "Hola"
juf enc dec "Hola"                    # "Hola" -> "72 111 108 97"
juf dec morse ".... --- .-.. .-"
juf dec jwt "<header.payload.sig>"

# Hashear flags rapidamente
juf hash md5 "TH{mi_flag}"
juf hash sha256 "TH{mi_flag}"
juf hash hmac "mensaje" -k "clave" --algo sha256

# Pipelines estilo CyberChef
juf pipe "b64:dec | xor:k=secret | gzip:dec" -f reto.txt -o out.bin
juf pipe "b64:enc | reverse:enc | hex:enc" "TH{flag}" --trace

# Recetas guardadas
juf recipe save ctf1 "hex:dec | xor:k=42 | b64:dec"
juf recipe list
juf recipe run ctf1 -f reto.txt

# XOR (clave repetida, 1-byte brute, multi-byte break, known-plaintext)
juf xor repeat -k "secret" "mensaje"
juf xor brute --fmt hex "<hex>" --crib "TH{"
juf xor break --fmt b64 -f cipher.txt
juf xor known --fmt raw -f enc.png --type png

# Clasicos
juf classic caesar "uryyb jbeyq"                 # sin -s hace brute 1..25
juf classic vigenere -f cipher.txt               # sin -k intenta crack automatico
juf classic railfence "HWeollelord"              # sin -r hace brute

# RSA (small e, Wiener, trial division, Fermat, Pollard p-1, common-mod)
juf rsa solve --n <N> --e <E> --c <C>
juf rsa factor --n <N>
juf rsa decrypt --c <C> --e <E> --p <P> --q <Q>
juf rsa common-mod --n <N> --e1 <E1> --c1 <C1> --e2 <E2> --c2 <C2>

# ECDSA (nonce reutilizado y nonce conocido, acepta decimal o 0x...)
juf ecdsa nonce-reuse --n <N> --r <R> --z1 <Z1> --s1 <S1> --z2 <Z2> --s2 <S2>
juf ecdsa known-nonce --n <N> --r <R> --s <S> --z <Z> --k <K>

# RC4 y bytes <-> entero (en pipe o enc/dec)
juf pipe "rc4:enc:k=secret | hex:enc" "TH{flag}"
juf enc long "Hola"
juf dec long "0x486f6c61"

# Identificacion y analisis
juf id "5d41402abc4b2a76b9719d911017c592"
juf analyze entropy -f mystery.bin
juf analyze freq -f mystery.bin
juf analyze strings -f mystery.bin
juf analyze hexdump -f mystery.bin

# Ver todas las operaciones
juf list
juf list encoding
```

## Pipes Unix

Los comandos de transformacion (`dec`, `enc`, `hash`, `pipe`, `xor repeat`) escriben bytes crudos a `stdout` y los mensajes/trazas a `stderr`:

```bash
cat payload.txt | juf dec b64 | juf dec gzip > flag.bin
```

## Tests

```bash
pytest -v
```
