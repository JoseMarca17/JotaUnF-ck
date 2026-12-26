from pathlib import Path
import sys

def read_input(data : str | None = None, filepath:str | Path | None = None,)->bytes:
    """
        Reads input bytes in this priority order:
        1. File -f
        2. Positional AArgument data
        3. Pipe from stdin (ex. `cat flag.txt | juf magic`)
    """
    
    if filepath is not None:
        path = Path(filepath)
        if not path.is_file():
            raise FileNotFoundError(f"No se encontro el archivo: {path}")
        return path.read_bytes()
    
    if data is not None:
        return data.encode("utf-8")
    
    if not sys.stdin.isatty():
        return sys.stdin.buffer.read()
    
    raise ValueError("Debes proporcionar un texto, archivo o datos")

def write_output(content: bytes, output_path : str | Path | None = None,) -> None:
    if output_path is not None:
        Path(output_path).write_bytes(content)
        return
    
    sys.stdout.buffer.write(content)
    if sys.stdout.isatty() and not content.endswith(b"\n"):
        sys.stdout.buffer.write(b"\n")
    sys.stdout.buffer.flush()
