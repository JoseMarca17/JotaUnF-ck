from pathlib import Path
from typing import Optional

import typer
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from juf import __version__
from juf.core import compression, encodings, magic, xor
from juf.utils.io import read_input, write_output

app = typer.Typer(help="JotaUnf*ck (juf) - CTF crypto & deobfuscation engine")
xor_app = typer.Typer(help="Operaciones y ataques de XOR")
app.add_typer(xor_app, name="xor")

console = Console()

BANNER = r"""
     _  ___ _____ _   _ _   _ _   _ _____ _  ___
    | |/ _ \_   _/ \ | | | | | \ | |  ___| |/ /
 _  | | | | || |/ _ \| | | | |  \| | |_  | ' /
| |_| | |_| || / ___ \ |_| | | |\  |  _| | . \
 \___/ \___/ |_/_/   \_\___/ |_| \_|_|   |_|\_\
"""


def show_banner() -> None:
    console.print(
        Panel.fit(
            f"[bold magenta]{BANNER}[/bold magenta]\n"
            f"[dim]v{__version__} • by j0t4x17 • CTF decision engine[/dim]",
            border_style="magenta",
        )
    )


def _preview(data: bytes, limit: int = 120) -> str:
    text = data.decode("utf-8", errors="replace").replace("\n", "\\n")
    return text if len(text) <= limit else text[:limit] + "..."


def _decode_input_fmt(raw: bytes, fmt: str) -> bytes:
    fmt = fmt.lower()
    if fmt == "b64":
        return encodings.decode_b64(raw)
    if fmt == "hex":
        return encodings.decode_hex(raw)
    return raw


@app.callback(invoke_without_command=True)
def main(ctx: typer.Context) -> None:
    if ctx.invoked_subcommand is None:
        show_banner()
        console.print("Usa [bold]juf --help[/bold] para ver los comandos disponibles.")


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
    raw = read_input(data=data, filepath=file)
    crib_bytes = crib.encode("utf-8") if crib else None
    results = magic.solve(raw, max_depth=max_depth, top=top, try_xor=not no_xor, crib=crib_bytes)

    if not results:
        console.print("[red][-][/red] No se obtuvieron resultados.")
        raise typer.Exit(1)

    if out is not None:
        write_output(results[0].data, out)
        console.print(f"[green][+][/green] Mejor resultado guardado en {out} ({len(results[0].data)} bytes)")
        return

    table = Table(title="juf magic • Top candidatos", border_style="magenta")
    table.add_column("Score", justify="right", style="cyan")
    table.add_column("Ruta", style="yellow")
    table.add_column("Salida", style="white")

    for r in results:
        path_str = " -> ".join(r.path) if r.path else "(raw)"
        table.add_row(f"{r.score:.1f}", path_str, _preview(r.data))

    console.print(table)


@app.command("dec")
def dec_cmd(
    fmt: str = typer.Argument(..., help="Formato: b64, b32, b85, a85, hex, url, bin, gzip, zlib"),
    data: Optional[str] = typer.Argument(None, help="Datos de entrada"),
    file: Optional[Path] = typer.Option(None, "-f", "--file", help="Leer desde archivo"),
    out: Optional[Path] = typer.Option(None, "-o", "--out", help="Guardar bytes de salida"),
) -> None:
    decoders = {
        "b64": encodings.decode_b64,
        "b32": encodings.decode_b32,
        "b85": encodings.decode_b85,
        "a85": encodings.decode_ascii85,
        "hex": encodings.decode_hex,
        "url": encodings.decode_url,
        "bin": encodings.decode_binary,
        "gzip": compression.decode_gzip,
        "zlib": compression.decode_zlib,
    }
    key = fmt.lower()
    if key not in decoders:
        console.print(f"[red][-][/red] Formato no soportado: {fmt}. Usa: {', '.join(decoders)}")
        raise typer.Exit(1)

    raw = read_input(data=data, file_path=file)
    decoded = decoders[key](raw)
    write_output(decoded, out)


@xor_app.command("repeat")
def xor_repeat_cmd(
    key: str = typer.Option(..., "-k", "--key", help="Clave XOR (ASCII o Hex con --hex-key)"),
    data: Optional[str] = typer.Argument(None, help="Datos de entrada"),
    file: Optional[Path] = typer.Option(None, "-f", "--file", help="Leer desde archivo"),
    fmt: str = typer.Option("raw", "--fmt", help="Formato de entrada: raw, b64, hex"),
    hex_key: bool = typer.Option(False, "--hex-key", help="Interpretar la clave como Hex"),
    out: Optional[Path] = typer.Option(None, "-o", "--out", help="Guardar bytes de salida"),
) -> None:
    raw = _decode_input_fmt(read_input(data=data, file_path=file), fmt)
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
    raw = _decode_input_fmt(read_input(data=data, file_path=file), fmt)
    crib_bytes = crib.encode("utf-8") if crib else None
    candidates = xor.xor_brute_1byte(raw, top=top, crib=crib_bytes)

    table = Table(title="juf xor brute", border_style="cyan")
    table.add_column("Key", style="yellow")
    table.add_column("Score", justify="right", style="cyan")
    table.add_column("Salida", style="white")

    for c in candidates:
        char = chr(c.key) if 32 <= c.key < 127 else "."
        table.add_row(f"0x{c.key:02x} ('{char}')", f"{c.score:.1f}", _preview(c.data))

    console.print(table)


@xor_app.command("known")
def xor_known_cmd(
    data: Optional[str] = typer.Argument(None, help="Datos de entrada"),
    file: Optional[Path] = typer.Option(None, "-f", "--file", help="Leer desde archivo"),
    fmt: str = typer.Option("raw", "--fmt", help="Formato de entrada: raw, b64, hex"),
    magic_type: Optional[str] = typer.Option(None, "--type", help="png, pdf, zip, gzip, elf, jpg"),
    crib: Optional[str] = typer.Option(None, "--crib", help="Plaintext conocido literal"),
) -> None:
    raw = _decode_input_fmt(read_input(data=data, file_path=file), fmt)
    if magic_type:
        recovered = xor.xor_magic_key(raw, magic_type)
    elif crib:
        recovered = xor.xor_known_plaintext(raw, crib.encode("utf-8"))
    else:
        console.print("[red][-][/red] Debes pasar --type <formato> o --crib <texto>.")
        raise typer.Exit(1)

    console.print(f"[green][+][/green] Key bytes (hex): [yellow]{recovered.hex()}[/yellow]")
    console.print(f"[green][+][/green] Key (ascii):     [cyan]{recovered.decode('utf-8', errors='replace')}[/cyan]")


if __name__ == "__main__":
    app()
