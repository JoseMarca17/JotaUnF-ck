"""Ejecutor de recetas/pipelines estilo CyberChef y almacenamiento local de recetas."""

from dataclasses import dataclass
import json
from pathlib import Path

from juf.core import registry

DEFAULT_RECIPES_FILE = Path.home() / ".config" / "juf" / "recipes.json"


@dataclass(frozen=True)
class RecipeStep:
    name: str
    mode: str  # "enc" o "dec"
    params: dict[str, str]

    def format(self) -> str:
        base = f"{self.name}:{self.mode}"
        if not self.params:
            return base
        opts = ",".join(f"{k}={v}" for k, v in self.params.items())
        return f"{base}:{opts}"


def parse_step(raw_step: str) -> RecipeStep:
    """
    Convierte un paso textual a RecipeStep.
    Ejemplos:
      'b64'                       -> b64:dec
      'b64:enc'                   -> b64:enc
      'xor:k=secret'              -> xor:dec:k=secret
      'caesar:enc:shift=7'        -> caesar:enc:shift=7
      'hmac:enc:k=flag,algo=sha1' -> hmac:enc:k=flag,algo=sha1
    """
    parts = [p.strip() for p in raw_step.split(":") if p.strip()]
    if not parts:
        raise ValueError("Paso vacio en la receta")

    name = parts[0].lower()
    op = registry.get_operation(name)
    mode = "dec" if op.decode is not None else "enc"
    params: dict[str, str] = {}

    for token in parts[1:]:
        if token.lower() in ("enc", "encode"):
            mode = "enc"
        elif token.lower() in ("dec", "decode"):
            mode = "dec"
        elif "=" in token:
            for pair in token.split(","):
                if "=" not in pair:
                    raise ValueError(f"Parametro invalido en '{raw_step}': {pair!r}")
                key, value = pair.split("=", 1)
                params[key.strip()] = value.strip()
        else:
            raise ValueError(f"Token no reconocido en '{raw_step}': {token!r}")

    return RecipeStep(name=op.name, mode=mode, params=params)


def parse_recipe(spec: str) -> list[RecipeStep]:
    """Separa una receta completa por '|' (ej. 'b64:dec | xor:k=42 | md5:enc')."""
    raw_steps = [chunk.strip() for chunk in spec.split("|") if chunk.strip()]
    if not raw_steps:
        raise ValueError("La receta no contiene ninguna operacion.")
    return [parse_step(step) for step in raw_steps]


def execute_recipe(data: bytes, spec: str) -> tuple[bytes, list[tuple[str, bytes]]]:
    """Ejecuta todos los pasos en orden y devuelve (resultado_final, historial_de_pasos)."""
    steps = parse_recipe(spec)
    current = data
    trace: list[tuple[str, bytes]] = []

    for step in steps:
        if step.mode == "enc":
            current = registry.run_encode(step.name, current, step.params)
        else:
            current = registry.run_decode(step.name, current, step.params)
        trace.append((step.format(), current))

    return current, trace


# ---------------------------------------------------------------------------
# Persistencia simple de recetas favoritas (~/.config/juf/recipes.json)
# ---------------------------------------------------------------------------

def load_saved_recipes(path: Path = DEFAULT_RECIPES_FILE) -> dict[str, str]:
    if not path.is_file():
        return {}
    return json.loads(path.read_text(encoding="utf-8"))


def save_recipe(name: str, spec: str, path: Path = DEFAULT_RECIPES_FILE) -> None:
    # Validamos que la receta parsee correctamente antes de guardarla
    parse_recipe(spec)
    recipes = load_saved_recipes(path)
    recipes[name.strip()] = spec.strip()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(recipes, indent=2, ensure_ascii=False), encoding="utf-8")


def delete_recipe(name: str, path: Path = DEFAULT_RECIPES_FILE) -> bool:
    recipes = load_saved_recipes(path)
    if name not in recipes:
        return False
    del recipes[name]
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(recipes, indent=2, ensure_ascii=False), encoding="utf-8")
    return True

