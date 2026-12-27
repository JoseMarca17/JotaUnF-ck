from pathlib import Path

from typer.testing import CliRunner

from juf.cli import _repl_execute_slash, app
from juf.core import recipes

runner = CliRunner()


def test_execute_recipe_cyberchef_style():
    # Encode b64 -> reverse -> hex
    encoded, trace = recipes.execute_recipe(b"TH{pipe_ok}", "b64:enc | reverse:enc | hex:enc")
    assert len(trace) == 3

    decoded, _ = recipes.execute_recipe(encoded, "hex:dec | reverse:dec | b64:dec")
    assert decoded == b"TH{pipe_ok}"


def test_save_and_delete_recipe(tmp_path: Path):
    store = tmp_path / "recipes.json"
    recipes.save_recipe("mi_ctf", "b64:dec | gzip:dec", path=store)
    loaded = recipes.load_saved_recipes(path=store)
    assert loaded["mi_ctf"] == "b64:dec | gzip:dec"
    assert recipes.delete_recipe("mi_ctf", path=store) is True
    assert recipes.load_saved_recipes(path=store) == {}


def test_cli_enc_dec_and_hash():
    res_enc = runner.invoke(app, ["enc", "b64", "hola"])
    assert res_enc.exit_code == 0
    assert res_enc.stdout.strip() == "aG9sYQ=="

    res_dec = runner.invoke(app, ["dec", "b64", "aG9sYQ=="])
    assert res_dec.exit_code == 0
    assert res_dec.stdout.strip() == "hola"

    res_ascii = runner.invoke(app, ["dec", "dec", "72 111 108 97"])
    assert res_ascii.exit_code == 0
    assert res_ascii.stdout.strip() == "Hola"

    res_hash = runner.invoke(app, ["hash", "md5", "hello"])
    assert res_hash.exit_code == 0
    assert res_hash.stdout.strip() == "5d41402abc4b2a76b9719d911017c592"


def test_cli_pipe_and_id():
    res_pipe = runner.invoke(app, ["pipe", "b64:enc | hex:enc", "TH{ok}"])
    assert res_pipe.exit_code == 0
    res_back = runner.invoke(app, ["pipe", "hex:dec | b64:dec", res_pipe.stdout.strip()])
    assert res_back.exit_code == 0
    assert res_back.stdout.strip() == "TH{ok}"

    res_id = runner.invoke(app, ["id", "5d41402abc4b2a76b9719d911017c592"])
    assert res_id.exit_code == 0
    assert "MD5" in res_id.stdout


def test_repl_slash_commands_with_files(tmp_path: Path):
    src = tmp_path / "in.txt"
    dst = tmp_path / "out.txt"
    src.write_bytes(b"SG9sYSByZXBs")

    assert _repl_execute_slash(f"/dec b64 -f {src} -o {dst}") is True
    assert dst.read_bytes() == b"Hola repl"

    dst_hash = tmp_path / "hash.txt"
    assert _repl_execute_slash(f"/hash md5 -f {dst} -o {dst_hash}") is True
    assert len(dst_hash.read_text().strip()) == 32

    dst_pipe = tmp_path / "pipe.txt"
    assert _repl_execute_slash(f'/pipe "b64:dec | reverse:enc" -f {src} -o {dst_pipe}') is True
    assert dst_pipe.read_bytes() == b"lper aloH"

