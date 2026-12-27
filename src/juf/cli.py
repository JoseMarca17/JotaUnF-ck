"""Interfaz CLI y REPL interactivo de JotaUnf*ck (juf)."""

from pathlib import Path
import shlex
from typing import Optional

import typer
from rich import box
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from juf import __version__
from juf.core import analyze, classic, ecdsa_ctf, hashes, magic, recipes, registry, rsa_ctf, xor
from juf.utils.banner import banner
from juf.utils.io import read_input, write_output

app = typer.Typer(
    help="JotaUnf*ck (juf) - CLI crypto, encoding & CTF engine tipo CyberChef",
    no_args_is_help=False,
)
xor_app = typer.Typer(help="Operaciones y ataques de XOR (1-byte, multi-byte, known-plaintext)")
classic_app = typer.Typer(help="Cifrados clasicos y crackeo automatico")
analyze_app = typer.Typer(help="Analisis binario y de texto (entropy, freq, strings, hexdump)")
recipe_app = typer.Typer(help="Recetas guardadas estilo CyberChef")
rsa_app = typer.Typer(help="Ataques y utilidades RSA de CTF (small e, Wiener, Fermat, Pollard, common-mod)")
ecdsa_app = typer.Typer(help="Ataques y utilidades ECDSA de CTF (nonce reuse, known nonce)")

app.add_typer(xor_app, name="xor")
app.add_typer(classic_app, name="classic")
app.add_typer(analyze_app, name="analyze")
app.add_typer(recipe_app, name="recipe")
app.add_typer(rsa_app, name="rsa")
app.add_typer(ecdsa_app, name="ecdsa")

console = Console()
err_console = Console(stderr=True)


# ---------------------------------------------------------------------------
# Helpers de formato y presentacion
# ---------------------------------------------------------------------------

def show_banner() -> None:
    banner(version=__version__, animate=True)


def _preview(data: bytes, limit: int = 120) -> str:
    text = data.decode("utf-8", errors="replace").replace("\n", "\\n").replace("\r", "\\r")
    return text if len(text) <= limit else text[:limit] + "..."


def _decode_input_fmt(raw: bytes, fmt: str) -> bytes:
    fmt = fmt.lower()
    if fmt == "raw":
        return raw
    return registry.run_decode(fmt, raw)


def _parse_kv_params(items: list[str] | None) -> dict[str, str]:
    params: dict[str, str] = {}
    if not items:
        return params
    for item in items:
        if "=" not in item:
            raise ValueError(f"Parametro invalido '{item}'. Usa formato clave=valor.")
        key, value = item.split("=", 1)
        params[key.strip()] = value.strip()
    return params


def _print_magic_table(results: list[magic.MagicResult], target: Console = console) -> None:
    table = Table(
        title="juf magic • top candidatos",
        box=box.ROUNDED,
        border_style="purple",
        header_style="bold bright_magenta",
        show_lines=True,
    )
    table.add_column("Score", justify="right", style="cyan", no_wrap=True)
    table.add_column("Ruta", style="yellow", no_wrap=True)
    table.add_column("Salida", style="white")

    for r in results:
        path_str = " → ".join(r.path) if r.path else "(raw)"
        file_magic = analyze.detect_file_magic(r.data)
        output_text = _preview(r.data)
        if file_magic:
            desc, ext = file_magic
            output_text = f"[green][{desc} ({ext})][/green] {output_text}"
        table.add_row(f"{r.score:.1f}", path_str, output_text)

    target.print(table)


def _print_xor_table(candidates: list[xor.XorCandidate], target: Console = console) -> None:
    table = Table(
        title="juf xor brute • top candidatos",
        box=box.ROUNDED,
        border_style="purple",
        header_style="bold bright_magenta",
        show_lines=True,
    )
    table.add_column("Key", style="yellow", no_wrap=True)
    table.add_column("Score", justify="right", style="cyan", no_wrap=True)
    table.add_column("Salida", style="white")

    for c in candidates:
        char = chr(c.key) if 32 <= c.key < 127 else "."
        table.add_row(f"0x{c.key:02x} ('{char}')", f"{c.score:.1f}", _preview(c.data))

    target.print(table)


def _print_classic_table(title: str, candidates: list[classic.ClassicCandidate], target: Console = console) -> None:
    table = Table(
        title=title,
        box=box.ROUNDED,
        border_style="purple",
        header_style="bold bright_magenta",
        show_lines=True,
    )
    table.add_column("Modo", style="yellow", no_wrap=True)
    table.add_column("Score", justify="right", style="cyan", no_wrap=True)
    table.add_column("Salida", style="white")

    for c in candidates:
        table.add_row(c.label, f"{c.score:.1f}", _preview(c.data))

    target.print(table)


def _print_identify_panel(data: bytes, target: Console = console) -> None:
    info = analyze.identify(data)
    lines = Text()
    lines.append("Tamaño:    ", style="bold bright_magenta")
    lines.append(f"{info['length']} bytes\n", style="white")
    lines.append("Entropía:  ", style="bold bright_magenta")
    lines.append(f"{info['entropy']} bits/byte\n", style="cyan")

    file_magic = info["file_magic"]
    if file_magic:
        desc, ext = file_magic
        lines.append("Archivo:   ", style="bold bright_magenta")
        lines.append(f"{desc} ({ext})\n", style="green")

    hash_matches = info["hashes"]
    if hash_matches:
        lines.append("Hash?:     ", style="bold bright_magenta")
        lines.append(", ".join(hash_matches) + "\n", style="yellow")

    enc_hints = info["encodings"]
    if enc_hints:
        lines.append("Formatos:  ", style="bold bright_magenta")
        lines.append(", ".join(enc_hints) + "\n", style="bright_cyan")

    if not file_magic and not hash_matches and not enc_hints:
        lines.append("Formatos:  ", style="bold bright_magenta")
        lines.append("texto plano o binario desconocido\n", style="dim")

    target.print(Panel(lines, title="[bold purple]juf id[/bold purple]", box=box.ROUNDED, border_style="purple"))


def _print_trace_table(trace: list[tuple[str, bytes]], target: Console = console) -> None:
    table = Table(
        title="juf pipe • traza paso a paso",
        box=box.ROUNDED,
        border_style="purple",
        header_style="bold bright_magenta",
        show_lines=True,
    )
    table.add_column("#", justify="right", style="cyan", no_wrap=True)
    table.add_column("Operación", style="yellow", no_wrap=True)
    table.add_column("Bytes", justify="right", style="green", no_wrap=True)
    table.add_column("Salida", style="white")

    for idx, (step_label, out_bytes) in enumerate(trace, start=1):
        table.add_row(str(idx), step_label, str(len(out_bytes)), _preview(out_bytes))

    target.print(table)


# ---------------------------------------------------------------------------
# REPL interactivo estilo Antigravity / Claude Code
# ---------------------------------------------------------------------------

def _print_repl_welcome() -> None:
    tips = Text()
    tips.append("  Pega cualquier cadena para ejecutar ", style="dim")
    tips.append("magic", style="bold cyan")
    tips.append(" directo, o usa slash commands:\n", style="dim")
    tips.append("  /magic <txt>   ", style="bold bright_magenta")
    tips.append("auto-detectar y pelar capas (--crib, -f, -o)\n", style="white")
    tips.append("  /dec <fmt> <t> ", style="bold bright_magenta")
    tips.append("decodificar (b64, hex, dec, url, morse, gzip...)\n", style="white")
    tips.append("  /enc <fmt> <t> ", style="bold bright_magenta")
    tips.append("codificar o hashear (md5, sha256, b64, dec, hex...)\n", style="white")
    tips.append("  /hash <alg> <t>", style="bold bright_magenta")
    tips.append(" hashear flag o archivo (-f ruta)\n", style="white")
    tips.append("  /pipe \"a | b\"  ", style="bold bright_magenta")
    tips.append("cadena estilo CyberChef (ej. \"b64:dec | xor:k=42\")\n", style="white")
    tips.append("  /id <txt>      ", style="bold bright_magenta")
    tips.append("identificar hash, encoding o magic bytes (-f ruta)\n", style="white")
    tips.append("  /list          ", style="bold bright_magenta")
    tips.append("ver todas las operaciones disponibles\n", style="white")
    tips.append("  /clear  /exit  ", style="bold bright_magenta")
    tips.append("limpiar pantalla o salir\n", style="white")
    tips.append("  Tip: ", style="dim")
    tips.append("usa -f <archivo> para leer y -o <salida> para guardar.", style="dim cyan")

    console.print(
        Panel(
            tips,
            title=f"[bold bright_magenta]juf v{__version__}[/bold bright_magenta] [dim]• interactive console[/dim]",
            border_style="purple",
            box=box.ROUNDED,
            padding=(0, 1),
        )
    )


def _extract_repl_io(args: list[str]) -> tuple[list[str], Path | None, Path | None]:
    """Extrae opciones -f/--file y -o/--out de los argumentos de un slash command."""
    rest: list[str] = []
    in_file: Path | None = None
    out_file: Path | None = None
    i = 0

    while i < len(args):
        token = args[i]
        if token in ("-f", "--file"):
            if i + 1 >= len(args):
                raise ValueError(f"Falta la ruta despues de {token}")
            in_file = Path(args[i + 1])
            i += 2
        elif token in ("-o", "--out"):
            if i + 1 >= len(args):
                raise ValueError(f"Falta la ruta despues de {token}")
            out_file = Path(args[i + 1])
            i += 2
        else:
            rest.append(token)
            i += 1

    return rest, in_file, out_file


def _repl_read_bytes(tokens: list[str], in_file: Path | None) -> bytes:
    """Lee bytes desde archivo (-f) o desde los tokens restantes del REPL."""
    if in_file is not None:
        return read_input(filepath=in_file)
    text = " ".join(tokens)
    return read_input(data=text or None)


def _repl_execute_slash(line: str) -> bool:
    """Ejecuta un slash command dentro del REPL. Devuelve False para salir."""
    parts = shlex.split(line)
    if not parts:
        return True

    cmd = parts[0].lower()
    raw_args = parts[1:]

    if cmd in ("/exit", "/quit", "/q"):
        console.print("[dim]Que la fuerza te acompañe.[/dim]")
        return False

    if cmd == "/clear":
        console.clear()
        show_banner()
        _print_repl_welcome()
        return True

    if cmd in ("/help", "/?"):
        _print_repl_welcome()
        return True

    if cmd == "/list":
        category = raw_args[0] if raw_args else None
        _print_operations_table(category)
        return True

    args, in_file, out_file = _extract_repl_io(raw_args)

    if cmd == "/magic":
        crib: bytes | None = None
        if "--crib" in args:
            idx = args.index("--crib")
            if idx + 1 >= len(args):
                raise ValueError("Falta el valor despues de --crib")
            crib = args[idx + 1].encode("utf-8")
            args = args[:idx] + args[idx + 2:]
        if not args and in_file is None:
            console.print("[yellow]Uso:[/yellow] /magic <texto> | -f <archivo> [--crib PREFIJO] [-o salida]")
            return True
        raw = _repl_read_bytes(args, in_file)
        results = magic.solve(raw, crib=crib)
        if out_file is not None and results:
            write_output(results[0].data, out_file)
            console.print(f"[green][+][/green] Mejor resultado guardado en {out_file} ({len(results[0].data)} bytes)")
        _print_magic_table(results)
        return True

    if cmd == "/id":
        if not args and in_file is None:
            console.print("[yellow]Uso:[/yellow] /id <texto> | -f <archivo>")
            return True
        _print_identify_panel(_repl_read_bytes(args, in_file))
        return True

    if cmd == "/dec":
        if len(args) < 1 or (len(args) < 2 and in_file is None):
            console.print("[yellow]Uso:[/yellow] /dec <fmt> <texto> | /dec <fmt> -f <archivo> [-o salida]")
            return True
        fmt = args[0]
        raw = _repl_read_bytes(args[1:], in_file)
        out = registry.run_decode(fmt, raw)
        if out_file is not None:
            write_output(out, out_file)
            console.print(f"[green][+][/green] Guardado en {out_file} ({len(out)} bytes)")
        else:
            console.print(Panel(_preview(out, limit=800), title=f"[green]dec:{fmt}[/green]", border_style="purple", box=box.ROUNDED))
        return True

    if cmd == "/enc":
        if len(args) < 1 or (len(args) < 2 and in_file is None):
            console.print("[yellow]Uso:[/yellow] /enc <fmt> <texto> | /enc <fmt> -f <archivo> [-o salida]")
            return True
        fmt = args[0]
        raw = _repl_read_bytes(args[1:], in_file)
        out = registry.run_encode(fmt, raw)
        if out_file is not None:
            write_output(out, out_file)
            console.print(f"[green][+][/green] Guardado en {out_file} ({len(out)} bytes)")
        else:
            console.print(Panel(_preview(out, limit=800), title=f"[green]enc:{fmt}[/green]", border_style="purple", box=box.ROUNDED))
        return True

    if cmd == "/hash":
        if len(args) < 1 or (len(args) < 2 and in_file is None):
            console.print("[yellow]Uso:[/yellow] /hash <md5|sha1|sha256|sha512|blake2b|crc32> <texto> | -f <archivo>")
            return True
        algo = args[0]
        raw = _repl_read_bytes(args[1:], in_file)
        out = hashes.digest(raw, algo)
        if out_file is not None:
            write_output(out, out_file)
            console.print(f"[green][+][/green] Guardado en {out_file} ({len(out)} bytes)")
        else:
            console.print(Panel(out.decode("ascii"), title=f"[green]hash:{algo}[/green]", border_style="purple", box=box.ROUNDED))
        return True

    if cmd == "/pipe":
        if len(args) < 1 or (len(args) < 2 and in_file is None):
            console.print('[yellow]Uso:[/yellow] /pipe "b64:dec | xor:k=42" <texto> | -f <archivo> [-o salida]')
            return True
        spec = args[0]
        raw = _repl_read_bytes(args[1:], in_file)
        final_out, trace = recipes.execute_recipe(raw, spec)
        _print_trace_table(trace)
        if out_file is not None:
            write_output(final_out, out_file)
            console.print(f"[green][+][/green] Resultado guardado en {out_file} ({len(final_out)} bytes)")
        else:
            console.print(Panel(_preview(final_out, limit=800), title="[green]resultado final[/green]", border_style="purple", box=box.ROUNDED))
        return True

    console.print(f"[red][-][/red] Comando desconocido: {cmd}. Escribe [cyan]/help[/cyan].")
    return True


def _interactive_repl() -> None:
    show_banner()
    _print_repl_welcome()

    while True:
        try:
            console.print("[purple]╭─[/purple] [bold bright_magenta]juf[/bold bright_magenta] [dim]• magic / slash cmd[/dim]")
            line = input("╰─❯ ").strip()
        except (EOFError, KeyboardInterrupt):
            console.print("\n[dim]Que la fuerza te acompañe.[/dim]")
            break

        if not line:
            continue

        try:
            if line.startswith("/"):
                if not _repl_execute_slash(line):
                    break
            else:
                # Si se pega texto sin comando, correr identify + magic automaticamente
                raw = line.encode("utf-8")
                _print_identify_panel(raw)
                results = magic.solve(raw, max_depth=5, top=5)
                _print_magic_table(results)
        except Exception as exc:
            console.print(f"[red][-] Error:[/red] {exc}")


# ---------------------------------------------------------------------------
# Helpers de listado
# ---------------------------------------------------------------------------

def _print_operations_table(category: str | None = None) -> None:
    ops = registry.list_operations(category)
    table = Table(
        title="juf list • operaciones disponibles",
        box=box.ROUNDED,
        border_style="purple",
        header_style="bold bright_magenta",
    )
    table.add_column("Nombre", style="cyan", no_wrap=True)
    table.add_column("Categoría", style="yellow", no_wrap=True)
    table.add_column("Modos", style="green", no_wrap=True)
    table.add_column("Aliases", style="dim")
    table.add_column("Params", style="bright_magenta")
    table.add_column("Descripción", style="white")

    for op in ops:
        modes = []
        if op.encode is not None:
            modes.append("enc")
        if op.decode is not None:
            modes.append("dec")
        table.add_row(
            op.name,
            op.category,
            "/".join(modes),
            ", ".join(op.aliases) if op.aliases else "-",
            op.params_hint or "-",
            op.description,
        )

    console.print(table)


# ---------------------------------------------------------------------------
# Comandos principales
# ---------------------------------------------------------------------------

@app.callback(invoke_without_command=True)
def main(ctx: typer.Context) -> None:
    if ctx.invoked_subcommand is None:
        _interactive_repl()


@app.command("list")
def list_cmd(
    category: Optional[str] = typer.Argument(
        None, help="Filtrar por categoría: encoding, compression, classic, crypto, hash"
    ),
) -> None:
    """Lista todas las operaciones soportadas para enc, dec, pipe y magic."""
    _print_operations_table(category)


@app.command("id")
def id_cmd(
    data: Optional[str] = typer.Argument(None, help="Texto o datos a identificar"),
    file: Optional[Path] = typer.Option(None, "-f", "--file", help="Leer desde archivo"),
) -> None:
    """Identifica tipo de archivo (magic bytes), hashes, encodings y entropía."""
    raw = read_input(data=data, filepath=file)
    _print_identify_panel(raw)


@app.command("magic")
def magic_cmd(
    data: Optional[str] = typer.Argument(None, help="Texto o datos codificados"),
    file: Optional[Path] = typer.Option(None, "-f", "--file", help="Leer desde archivo"),
    max_depth: int = typer.Option(5, "-d", "--depth", help="Profundidad máxima de búsqueda"),
    top: int = typer.Option(5, "-n", "--top", help="Cantidad de resultados a mostrar"),
    crib: Optional[str] = typer.Option(None, "--crib", help="Texto/prefijo esperado (ej. TH{)"),
    no_xor: bool = typer.Option(False, "--no-xor", help="Desactivar fuerza bruta XOR 1-byte"),
    out: Optional[Path] = typer.Option(None, "-o", "--out", help="Guardar el mejor resultado en archivo"),
) -> None:
    """Auto-detecta y pela capas de encoding, compresión, clásicos y XOR."""
    raw = read_input(data=data, filepath=file)
    crib_bytes = crib.encode("utf-8") if crib else None
    results = magic.solve(raw, max_depth=max_depth, top=top, try_xor=not no_xor, crib=crib_bytes)

    if not results:
        err_console.print("[red][-][/red] No se obtuvieron resultados.")
        raise typer.Exit(1)

    if out is not None:
        write_output(results[0].data, out)
        err_console.print(f"[green][+][/green] Mejor resultado guardado en {out} ({len(results[0].data)} bytes)")
        return

    _print_magic_table(results)


@app.command("dec")
def dec_cmd(
    fmt: str = typer.Argument(..., help="Formato (ver 'juf list')"),
    data: Optional[str] = typer.Argument(None, help="Datos de entrada"),
    file: Optional[Path] = typer.Option(None, "-f", "--file", help="Leer desde archivo"),
    param: Optional[list[str]] = typer.Option(None, "-p", "--param", help="Parámetros clave=valor (ej. -p k=secret)"),
    out: Optional[Path] = typer.Option(None, "-o", "--out", help="Guardar bytes de salida"),
) -> None:
    """Decodifica/desencripta una entrada con el formato indicado."""
    try:
        raw = read_input(data=data, filepath=file)
        decoded = registry.run_decode(fmt, raw, _parse_kv_params(param))
    except Exception as exc:
        err_console.print(f"[red][-][/red] {exc}")
        raise typer.Exit(1)
    write_output(decoded, out)


@app.command("enc")
def enc_cmd(
    fmt: str = typer.Argument(..., help="Formato o hash (ver 'juf list')"),
    data: Optional[str] = typer.Argument(None, help="Datos de entrada"),
    file: Optional[Path] = typer.Option(None, "-f", "--file", help="Leer desde archivo"),
    param: Optional[list[str]] = typer.Option(None, "-p", "--param", help="Parámetros clave=valor (ej. -p k=secret)"),
    out: Optional[Path] = typer.Option(None, "-o", "--out", help="Guardar bytes de salida"),
) -> None:
    """Codifica, cifra o hashea una entrada con el formato indicado."""
    try:
        raw = read_input(data=data, filepath=file)
        encoded = registry.run_encode(fmt, raw, _parse_kv_params(param))
    except Exception as exc:
        err_console.print(f"[red][-][/red] {exc}")
        raise typer.Exit(1)
    write_output(encoded, out)


@app.command("hash")
def hash_cmd(
    algo: str = typer.Argument(..., help="Algoritmo: md5, sha1, sha224, sha256, sha384, sha512, blake2b, crc32, hmac"),
    data: Optional[str] = typer.Argument(None, help="Texto o flag a hashear"),
    file: Optional[Path] = typer.Option(None, "-f", "--file", help="Leer desde archivo"),
    key: Optional[str] = typer.Option(None, "-k", "--key", help="Clave secreta (requerida para hmac)"),
    hmac_algo: str = typer.Option("sha256", "--algo", help="Algoritmo base para hmac"),
    out: Optional[Path] = typer.Option(None, "-o", "--out", help="Guardar hash en archivo"),
) -> None:
    """Atajo rápido para hashear flags o archivos (ej. juf hash md5 'TH{flag}')."""
    try:
        raw = read_input(data=data, filepath=file)
        if algo.lower() == "hmac":
            if not key:
                raise ValueError("hmac requiere --key <clave>.")
            result = hashes.hmac_digest(raw, key.encode("utf-8"), algorithm=hmac_algo)
        else:
            result = hashes.digest(raw, algo)
    except Exception as exc:
        err_console.print(f"[red][-][/red] {exc}")
        raise typer.Exit(1)
    write_output(result, out)


@app.command("pipe")
def pipe_cmd(
    recipe: str = typer.Argument(..., help="Receta separada por '|' (ej. 'b64:dec | xor:k=42 | md5:enc')"),
    data: Optional[str] = typer.Argument(None, help="Datos de entrada"),
    file: Optional[Path] = typer.Option(None, "-f", "--file", help="Leer desde archivo"),
    trace: bool = typer.Option(False, "--trace", help="Mostrar la salida intermedia de cada paso"),
    out: Optional[Path] = typer.Option(None, "-o", "--out", help="Guardar resultado final"),
) -> None:
    """Ejecuta una cadena de operaciones estilo CyberChef."""
    try:
        raw = read_input(data=data, filepath=file)
        result, steps = recipes.execute_recipe(raw, recipe)
    except Exception as exc:
        err_console.print(f"[red][-][/red] {exc}")
        raise typer.Exit(1)

    if trace:
        _print_trace_table(steps, target=err_console)
    write_output(result, out)


# ---------------------------------------------------------------------------
# Subcomandos: recipe
# ---------------------------------------------------------------------------

@recipe_app.command("list")
def recipe_list_cmd() -> None:
    """Lista las recetas guardadas."""
    saved = recipes.load_saved_recipes()
    if not saved:
        console.print("[dim]No hay recetas guardadas aún. Usa 'juf recipe save <nombre> \"<receta>\"'.[/dim]")
        return

    table = Table(title="Recetas guardadas", box=box.ROUNDED, border_style="purple", header_style="bold bright_magenta")
    table.add_column("Nombre", style="cyan", no_wrap=True)
    table.add_column("Pipeline", style="yellow")
    for name, spec in saved.items():
        table.add_row(name, spec)
    console.print(table)


@recipe_app.command("save")
def recipe_save_cmd(
    name: str = typer.Argument(..., help="Nombre corto de la receta"),
    spec: str = typer.Argument(..., help="Definición (ej. 'b64:dec | gzip:dec')"),
) -> None:
    """Guarda una receta favorita para reutilizarla."""
    try:
        recipes.save_recipe(name, spec)
    except Exception as exc:
        err_console.print(f"[red][-][/red] {exc}")
        raise typer.Exit(1)
    console.print(f"[green][+][/green] Receta '{name}' guardada.")


@recipe_app.command("run")
def recipe_run_cmd(
    name: str = typer.Argument(..., help="Nombre de la receta guardada"),
    data: Optional[str] = typer.Argument(None, help="Datos de entrada"),
    file: Optional[Path] = typer.Option(None, "-f", "--file", help="Leer desde archivo"),
    trace: bool = typer.Option(False, "--trace", help="Mostrar pasos intermedios"),
    out: Optional[Path] = typer.Option(None, "-o", "--out", help="Guardar resultado"),
) -> None:
    """Ejecuta una receta guardada por nombre."""
    saved = recipes.load_saved_recipes()
    if name not in saved:
        err_console.print(f"[red][-][/red] Receta no encontrada: {name}")
        raise typer.Exit(1)
    pipe_cmd(recipe=saved[name], data=data, file=file, trace=trace, out=out)


@recipe_app.command("rm")
def recipe_rm_cmd(
    name: str = typer.Argument(..., help="Nombre de la receta a eliminar"),
) -> None:
    """Elimina una receta guardada."""
    if recipes.delete_recipe(name):
        console.print(f"[green][+][/green] Receta '{name}' eliminada.")
    else:
        err_console.print(f"[red][-][/red] Receta no encontrada: {name}")
        raise typer.Exit(1)


# ---------------------------------------------------------------------------
# Subcomandos: xor
# ---------------------------------------------------------------------------

@xor_app.command("repeat")
def xor_repeat_cmd(
    key: str = typer.Option(..., "-k", "--key", help="Clave XOR (ASCII o Hex con --hex-key)"),
    data: Optional[str] = typer.Argument(None, help="Datos de entrada"),
    file: Optional[Path] = typer.Option(None, "-f", "--file", help="Leer desde archivo"),
    fmt: str = typer.Option("raw", "--fmt", help="Formato de entrada: raw, b64, hex"),
    hex_key: bool = typer.Option(False, "--hex-key", help="Interpretar la clave como Hex"),
    out: Optional[Path] = typer.Option(None, "-o", "--out", help="Guardar bytes de salida"),
) -> None:
    raw = _decode_input_fmt(read_input(data=data, filepath=file), fmt)
    key_bytes = bytes.fromhex(key.strip()) if hex_key else key.encode("utf-8")
    result = xor.xor_repeat(raw, key_bytes)
    write_output(result, out)


@xor_app.command("brute")
def xor_brute_cmd(
    data: Optional[str] = typer.Argument(None, help="Datos de entrada"),
    file: Optional[Path] = typer.Option(None, "-f", "--file", help="Leer desde archivo"),
    fmt: str = typer.Option("raw", "--fmt", help="Formato de entrada: raw, b64, hex"),
    top: int = typer.Option(5, "-n", "--top", help="Top candidatos"),
    crib: Optional[str] = typer.Option(None, "--crib", help="Texto/prefijo esperado"),
) -> None:
    raw = _decode_input_fmt(read_input(data=data, filepath=file), fmt)
    crib_bytes = crib.encode("utf-8") if crib else None
    candidates = xor.xor_brute_1byte(raw, top=top, crib=crib_bytes)
    _print_xor_table(candidates)


@xor_app.command("break")
def xor_break_cmd(
    data: Optional[str] = typer.Argument(None, help="Datos de entrada"),
    file: Optional[Path] = typer.Option(None, "-f", "--file", help="Leer desde archivo"),
    fmt: str = typer.Option("raw", "--fmt", help="Formato de entrada: raw, b64, hex"),
    min_key: int = typer.Option(2, "--min-key", help="Longitud mínima de clave"),
    max_key: int = typer.Option(24, "--max-key", help="Longitud máxima de clave"),
    top: int = typer.Option(3, "-n", "--top", help="Top candidatos"),
    crib: Optional[str] = typer.Option(None, "--crib", help="Texto/prefijo esperado"),
) -> None:
    """Rompe XOR con clave repetida multi-byte (Hamming distance + frecuencia por columna)."""
    raw = _decode_input_fmt(read_input(data=data, filepath=file), fmt)
    crib_bytes = crib.encode("utf-8") if crib else None
    results = xor.break_repeating_xor(raw, min_key_len=min_key, max_key_len=max_key, top=top, crib=crib_bytes)

    table = Table(
        title="juf xor break • multi-byte",
        box=box.ROUNDED,
        border_style="purple",
        header_style="bold bright_magenta",
        show_lines=True,
    )
    table.add_column("Key (ascii)", style="yellow", no_wrap=True)
    table.add_column("Key (hex)", style="dim", no_wrap=True)
    table.add_column("Score", justify="right", style="cyan", no_wrap=True)
    table.add_column("Salida", style="white")

    for r in results:
        table.add_row(r.key.decode("utf-8", errors="replace"), r.key.hex(), f"{r.score:.1f}", _preview(r.data))

    console.print(table)


@xor_app.command("known")
def xor_known_cmd(
    data: Optional[str] = typer.Argument(None, help="Datos de entrada"),
    file: Optional[Path] = typer.Option(None, "-f", "--file", help="Leer desde archivo"),
    fmt: str = typer.Option("raw", "--fmt", help="Formato de entrada: raw, b64, hex"),
    magic_type: Optional[str] = typer.Option(None, "--type", help="png, pdf, zip, gzip, elf, jpg"),
    crib: Optional[str] = typer.Option(None, "--crib", help="Plaintext conocido literal"),
) -> None:
    raw = _decode_input_fmt(read_input(data=data, filepath=file), fmt)
    if magic_type:
        recovered = xor.xor_magic_key(raw, magic_type)
    elif crib:
        recovered = xor.xor_known_plaintext(raw, crib.encode("utf-8"))
    else:
        err_console.print("[red][-][/red] Debes pasar --type <formato> o --crib <texto>.")
        raise typer.Exit(1)

    console.print(f"[green][+][/green] Key bytes (hex): [yellow]{recovered.hex()}[/yellow]")
    console.print(f"[green][+][/green] Key (ascii):     [cyan]{recovered.decode('utf-8', errors='replace')}[/cyan]")


# ---------------------------------------------------------------------------
# Subcomandos: classic
# ---------------------------------------------------------------------------

@classic_app.command("caesar")
def classic_caesar_cmd(
    data: Optional[str] = typer.Argument(None, help="Texto de entrada"),
    file: Optional[Path] = typer.Option(None, "-f", "--file", help="Leer desde archivo"),
    shift: Optional[int] = typer.Option(None, "-s", "--shift", help="Desplazamiento (si se omite, hace brute)"),
    encode: bool = typer.Option(False, "--enc", help="Codificar en vez de decodificar"),
    crib: Optional[str] = typer.Option(None, "--crib", help="Prefijo esperado para brute"),
    top: int = typer.Option(5, "-n", "--top", help="Top candidatos en brute"),
) -> None:
    raw = read_input(data=data, filepath=file)
    if shift is None:
        candidates = classic.caesar_brute(raw, top=top, crib=crib.encode("utf-8") if crib else None)
        _print_classic_table("juf classic caesar • brute", candidates)
        return
    out = classic.caesar_encode(raw, shift) if encode else classic.caesar_decode(raw, shift)
    write_output(out)


@classic_app.command("vigenere")
def classic_vigenere_cmd(
    data: Optional[str] = typer.Argument(None, help="Texto de entrada"),
    file: Optional[Path] = typer.Option(None, "-f", "--file", help="Leer desde archivo"),
    key: Optional[str] = typer.Option(None, "-k", "--key", help="Clave (si se omite, intenta crack automático)"),
    encode: bool = typer.Option(False, "--enc", help="Codificar en vez de decodificar"),
) -> None:
    raw = read_input(data=data, filepath=file)
    if key is None:
        found_key, plaintext = classic.vigenere_crack(raw)
        err_console.print(f"[green][+][/green] Clave estimada: [yellow]{found_key}[/yellow]")
        write_output(plaintext)
        return
    out = classic.vigenere_encode(raw, key) if encode else classic.vigenere_decode(raw, key)
    write_output(out)


@classic_app.command("railfence")
def classic_railfence_cmd(
    data: Optional[str] = typer.Argument(None, help="Texto de entrada"),
    file: Optional[Path] = typer.Option(None, "-f", "--file", help="Leer desde archivo"),
    rails: Optional[int] = typer.Option(None, "-r", "--rails", help="Número de rieles (si se omite, hace brute)"),
    encode: bool = typer.Option(False, "--enc", help="Codificar en vez de decodificar"),
    crib: Optional[str] = typer.Option(None, "--crib", help="Prefijo esperado para brute"),
    top: int = typer.Option(5, "-n", "--top", help="Top candidatos en brute"),
) -> None:
    raw = read_input(data=data, filepath=file)
    if rails is None:
        candidates = classic.railfence_brute(raw, top=top, crib=crib.encode("utf-8") if crib else None)
        _print_classic_table("juf classic railfence • brute", candidates)
        return
    out = classic.railfence_encode(raw, rails) if encode else classic.railfence_decode(raw, rails)
    write_output(out)


# ---------------------------------------------------------------------------
# Subcomandos: analyze
# ---------------------------------------------------------------------------

@analyze_app.command("entropy")
def analyze_entropy_cmd(
    data: Optional[str] = typer.Argument(None, help="Datos de entrada"),
    file: Optional[Path] = typer.Option(None, "-f", "--file", help="Leer desde archivo"),
) -> None:
    raw = read_input(data=data, filepath=file)
    ent = analyze.shannon_entropy(raw)
    hint = "muy aleatoria / cifrada / comprimida" if ent > 7.2 else "texto plano o estructurado" if ent < 5.2 else "mixta / posiblemente codificada"
    console.print(f"[bold bright_magenta]Entropía:[/bold bright_magenta] [cyan]{ent}[/cyan] bits/byte [dim]({hint})[/dim]")


@analyze_app.command("freq")
def analyze_freq_cmd(
    data: Optional[str] = typer.Argument(None, help="Datos de entrada"),
    file: Optional[Path] = typer.Option(None, "-f", "--file", help="Leer desde archivo"),
    top: int = typer.Option(12, "-n", "--top", help="Cantidad de bytes a mostrar"),
) -> None:
    raw = read_input(data=data, filepath=file)
    rows = analyze.byte_frequency(raw, top=top)
    table = Table(title="juf analyze freq", box=box.ROUNDED, border_style="purple", header_style="bold bright_magenta")
    table.add_column("Byte", style="cyan", no_wrap=True)
    table.add_column("Char", style="yellow", no_wrap=True)
    table.add_column("Count", justify="right", style="white")
    table.add_column("%", justify="right", style="green")
    for byte_val, count, pct in rows:
        ch = chr(byte_val) if 32 <= byte_val < 127 else "."
        table.add_row(f"0x{byte_val:02x}", ch, str(count), f"{pct:.2f}%")
    console.print(table)


@analyze_app.command("strings")
def analyze_strings_cmd(
    data: Optional[str] = typer.Argument(None, help="Datos de entrada"),
    file: Optional[Path] = typer.Option(None, "-f", "--file", help="Leer desde archivo"),
    min_len: int = typer.Option(4, "-m", "--min-len", help="Longitud mínima de cadena"),
) -> None:
    raw = read_input(data=data, filepath=file)
    for item in analyze.extract_strings(raw, min_len=min_len):
        console.print(item)


@analyze_app.command("hexdump")
def analyze_hexdump_cmd(
    data: Optional[str] = typer.Argument(None, help="Datos de entrada"),
    file: Optional[Path] = typer.Option(None, "-f", "--file", help="Leer desde archivo"),
    max_bytes: int = typer.Option(512, "-n", "--max-bytes", help="Máximo de bytes a mostrar"),
) -> None:
    raw = read_input(data=data, filepath=file)
    console.print(analyze.hexdump(raw, max_bytes=max_bytes))


# ---------------------------------------------------------------------------
# Subcomandos: rsa
# ---------------------------------------------------------------------------

def _print_rsa_result(res: rsa_ctf.RsaResult) -> None:
    lines = Text()
    lines.append("Método:    ", style="bold bright_magenta")
    lines.append(f"{res.method}\n", style="green")
    if res.p is not None and res.q is not None:
        lines.append("p:         ", style="bold bright_magenta")
        lines.append(f"{res.p}\n", style="yellow")
        lines.append("q:         ", style="bold bright_magenta")
        lines.append(f"{res.q}\n", style="yellow")
    if res.d is not None:
        lines.append("d:         ", style="bold bright_magenta")
        lines.append(f"{res.d}\n", style="cyan")
    lines.append("m (int):   ", style="bold bright_magenta")
    lines.append(f"{res.m}\n", style="white")
    lines.append("Plaintext: ", style="bold bright_magenta")
    lines.append(f"{_preview(res.plaintext, limit=400)}\n", style="bold green")
    console.print(Panel(lines, title="[bold purple]juf rsa solve[/bold purple]", box=box.ROUNDED, border_style="purple"))


@rsa_app.command("solve")
def rsa_solve_cmd(
    n: str = typer.Option(..., "--n", help="Módulo n (decimal o 0x...)"),
    e: str = typer.Option(..., "--e", help="Exponente público e (decimal o 0x...)"),
    c: str = typer.Option(..., "--c", help="Ciphertext c (decimal o 0x...)"),
) -> None:
    """Prueba automáticamente ataques RSA comunes de CTF."""
    try:
        res = rsa_ctf.solve_rsa(rsa_ctf.parse_int(n), rsa_ctf.parse_int(e), rsa_ctf.parse_int(c))
    except Exception as exc:
        err_console.print(f"[red][-][/red] {exc}")
        raise typer.Exit(1)

    if res is None:
        err_console.print("[red][-][/red] No se pudo romper con los ataques rápidos (small_e, Wiener, trial, Fermat, Pollard p-1).")
        raise typer.Exit(1)
    _print_rsa_result(res)


@rsa_app.command("decrypt")
def rsa_decrypt_cmd(
    c: str = typer.Option(..., "--c", help="Ciphertext c"),
    e: str = typer.Option(..., "--e", help="Exponente público e"),
    p: str = typer.Option(..., "--p", help="Factor primo p"),
    q: str = typer.Option(..., "--q", help="Factor primo q"),
) -> None:
    """Descifra RSA dados p, q, e y c."""
    try:
        d, m = rsa_ctf.decrypt_with_pq(
            rsa_ctf.parse_int(c),
            rsa_ctf.parse_int(e),
            rsa_ctf.parse_int(p),
            rsa_ctf.parse_int(q),
        )
        res = rsa_ctf.RsaResult(
            method="direct_pq",
            m=m,
            plaintext=rsa_ctf.long_to_bytes(m),
            p=rsa_ctf.parse_int(p),
            q=rsa_ctf.parse_int(q),
            d=d,
        )
    except Exception as exc:
        err_console.print(f"[red][-][/red] {exc}")
        raise typer.Exit(1)
    _print_rsa_result(res)


@rsa_app.command("factor")
def rsa_factor_cmd(
    n: str = typer.Option(..., "--n", help="Módulo n a factorizar (decimal o 0x...)"),
) -> None:
    """Intenta factorizar n con trial division, Fermat y Pollard p-1."""
    found = rsa_ctf.factor_n(rsa_ctf.parse_int(n))
    if found is None:
        err_console.print("[red][-][/red] No se encontraron factores con los métodos rápidos.")
        raise typer.Exit(1)
    method, p, q = found
    console.print(f"[green][+][/green] Método: [cyan]{method}[/cyan]")
    console.print(f"[green][+][/green] p = [yellow]{p}[/yellow]")
    console.print(f"[green][+][/green] q = [yellow]{q}[/yellow]")


@rsa_app.command("common-mod")
def rsa_common_mod_cmd(
    n: str = typer.Option(..., "--n", help="Módulo compartido n"),
    e1: str = typer.Option(..., "--e1", help="Primer exponente e1"),
    c1: str = typer.Option(..., "--c1", help="Primer ciphertext c1"),
    e2: str = typer.Option(..., "--e2", help="Segundo exponente e2"),
    c2: str = typer.Option(..., "--c2", help="Segundo ciphertext c2"),
) -> None:
    """Ataque de módulo común RSA (mismo n y m, exponentes coprimos)."""
    try:
        m = rsa_ctf.attack_common_modulus(
            rsa_ctf.parse_int(n),
            rsa_ctf.parse_int(e1),
            rsa_ctf.parse_int(c1),
            rsa_ctf.parse_int(e2),
            rsa_ctf.parse_int(c2),
        )
        res = rsa_ctf.RsaResult(method="common_modulus", m=m, plaintext=rsa_ctf.long_to_bytes(m))
    except Exception as exc:
        err_console.print(f"[red][-][/red] {exc}")
        raise typer.Exit(1)
    _print_rsa_result(res)


# ---------------------------------------------------------------------------
# Subcomandos: ecdsa
# ---------------------------------------------------------------------------

@ecdsa_app.command("nonce-reuse")
def ecdsa_nonce_reuse_cmd(
    n: str = typer.Option(..., "--n", help="Orden de la curva n (decimal o 0x...)"),
    r: str = typer.Option(..., "--r", help="Valor r compartido entre ambas firmas"),
    z1: str = typer.Option(..., "--z1", help="Hash entero del mensaje 1"),
    s1: str = typer.Option(..., "--s1", help="Valor s de la firma 1"),
    z2: str = typer.Option(..., "--z2", help="Hash entero del mensaje 2"),
    s2: str = typer.Option(..., "--s2", help="Valor s de la firma 2"),
) -> None:
    """Recupera nonce k y clave privada d cuando se reutiliza k en dos firmas ECDSA."""
    try:
        k, d = ecdsa_ctf.recover_nonce_and_privkey(
            rsa_ctf.parse_int(n),
            rsa_ctf.parse_int(z1),
            rsa_ctf.parse_int(r),
            rsa_ctf.parse_int(s1),
            rsa_ctf.parse_int(z2),
            rsa_ctf.parse_int(s2),
        )
    except Exception as exc:
        err_console.print(f"[red][-][/red] {exc}")
        raise typer.Exit(1)

    lines = Text()
    lines.append("k (int):   ", style="bold bright_magenta")
    lines.append(f"{k}\n", style="yellow")
    lines.append("k (hex):   ", style="bold bright_magenta")
    lines.append(f"0x{k:x}\n", style="dim")
    lines.append("d (int):   ", style="bold bright_magenta")
    lines.append(f"{d}\n", style="bold green")
    lines.append("d (hex):   ", style="bold bright_magenta")
    lines.append(f"0x{d:x}\n", style="cyan")
    console.print(Panel(lines, title="[bold purple]juf ecdsa nonce-reuse[/bold purple]", box=box.ROUNDED, border_style="purple"))


@ecdsa_app.command("known-nonce")
def ecdsa_known_nonce_cmd(
    n: str = typer.Option(..., "--n", help="Orden de la curva n (decimal o 0x...)"),
    r: str = typer.Option(..., "--r", help="Valor r de la firma"),
    s: str = typer.Option(..., "--s", help="Valor s de la firma"),
    z: str = typer.Option(..., "--z", help="Hash entero del mensaje"),
    k: str = typer.Option(..., "--k", help="Nonce k conocido"),
) -> None:
    """Recupera la clave privada d cuando el nonce k es conocido o filtrado."""
    try:
        d = ecdsa_ctf.recover_privkey_from_nonce(
            rsa_ctf.parse_int(n),
            rsa_ctf.parse_int(z),
            rsa_ctf.parse_int(r),
            rsa_ctf.parse_int(s),
            rsa_ctf.parse_int(k),
        )
    except Exception as exc:
        err_console.print(f"[red][-][/red] {exc}")
        raise typer.Exit(1)

    console.print(f"[green][+][/green] d (int): [yellow]{d}[/yellow]")
    console.print(f"[green][+][/green] d (hex): [cyan]0x{d:x}[/cyan]")


if __name__ == "__main__":
    app()
