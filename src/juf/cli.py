import typer 
from rich.console import Console

app = typer.Typer(help="J0t4Unf*ck - CTF crypto & deobfuscation engine")
console = Console()

@app.callback(invoke_without_command=True)
def main(ctx: typer.Context):
    if ctx.invoked_subcommand is None:
        console.print("[bold magenta]j0t4Unf*ck (juf)[/bold magenta] v0.1.0")
        console.print("Usa [bold]juf --help[/bold] para ver los comandos")

if __name__=="__main__":
    app()