"""Banner animado JOTAUNFK. Sin dependencias; Linux y Windows."""
import os
import random
import shutil
import sys
import time

ART = r"""
     ██╗ ██████╗ ████████╗ █████╗ ██╗   ██╗███╗   ██╗███████╗██╗  ██╗
     ██║██╔═══██╗╚══██╔══╝██╔══██╗██║   ██║████╗  ██║██╔════╝██║ ██╔╝
     ██║██║   ██║   ██║   ███████║██║   ██║██╔██╗ ██║█████╗  █████╔╝
██   ██║██║   ██║   ██║   ██╔══██║██║   ██║██║╚██╗██║██╔══╝  ██╔═██╗
╚█████╔╝╚██████╔╝   ██║   ██║  ██║╚██████╔╝██║ ╚████║██║     ██║  ██╗
 ╚════╝  ╚═════╝    ╚═╝   ╚═╝  ╚═╝ ╚═════╝ ╚═╝  ╚═══╝╚═╝     ╚═╝  ╚═╝
""".strip("\n").splitlines()

WIDTH = max(map(len, ART))
GLITCH = "▓▒░#$%&01<>/\\"


def _color(text: str, rgb: tuple[int, int, int], on: bool) -> str:
    return f"\033[38;2;{rgb[0]};{rgb[1]};{rgb[2]}m{text}\033[0m" if on else text


def banner(version: str = "0.1.0", animate: bool = True) -> None:
    if os.name == "nt":
        os.system("")  # activa ANSI en la consola de Windows
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")

    tty = sys.stdout.isatty()
    on = tty and "NO_COLOR" not in os.environ

    if shutil.get_terminal_size().columns < WIDTH:
        print(_color(f"[ JOTAUNFK v{version} ]", (190, 90, 255), on))
        return

    for i, line in enumerate(ART):
        t = i / (len(ART) - 1)
        # Gradiente morado eléctrico -> magenta
        rgb = (160 + int(95 * t), 30 + int(20 * t), 255 - int(40 * t))
        if animate and on:
            for level in (0.6, 0.3, 0.1):  # efecto "descifrado"
                noisy = "".join(
                    random.choice(GLITCH) if c != " " and random.random() < level else c
                    for c in line
                )
                print("\r" + _color(noisy, rgb, on), end="", flush=True)
                time.sleep(0.03)
            print("\r", end="")
        print(_color(line, rgb, on))

    bar = "═" * WIDTH
    print(_color(bar, (90, 90, 90), on))
    print(
        _color("[+]", (190, 90, 255), on)
        + f" v{version}  "
        + _color("::", (90, 90, 90), on)
        + " by j0t4x17  "
        + _color("::", (90, 90, 90), on)
        + " CTF decision engine"
    )
    print(_color(bar, (90, 90, 90), on))
