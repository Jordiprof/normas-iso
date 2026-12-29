"""Comprueba que una etiqueta corresponde al código que se va a publicar y extrae sus notas.

Uso, desde la raíz: python .github/scripts/comprobar_version.py vX.Y.Z notas.md
"""

import re
import sys
import tomllib
from pathlib import Path


def _notas(version: str) -> str:
    texto = Path("CHANGELOG.md").read_text(encoding="utf-8")
    patron = rf"^## \[{re.escape(version)}\][^\n]*\n(.*?)(?=^## \[|\Z)"
    seccion = re.search(patron, texto, re.MULTILINE | re.DOTALL)
    return seccion[1].strip().removesuffix("---").strip() if seccion else ""


def problemas(tag: str) -> list[str]:
    if not re.fullmatch(r"v\d+\.\d+\.\d+", tag):
        return [f"la etiqueta {tag!r} no tiene la forma vX.Y.Z"]
    version = tag[1:]
    declarada = tomllib.loads(Path("pyproject.toml").read_text(encoding="utf-8"))
    codigo = Path("src/kit_iso/__init__.py").read_text(encoding="utf-8")
    readme = Path("README.md").read_text(encoding="utf-8")
    citadas = set(re.findall(r"Normas-ISO(?:\.git)?@v(\d+\.\d+\.\d+)", readme))
    fallos = {
        "pyproject.toml declara otra versión": declarada["project"]["version"] != version,
        "kit_iso.__version__ es otra": f'__version__ = "{version}"' not in codigo,
        "el README enseña a instalar otra versión": citadas != {version},
        "CHANGELOG.md no tiene notas de esta versión": not _notas(version),
        "CHANGELOG.md aún tiene cambios sin publicar": bool(_notas("Sin publicar")),
    }
    return [motivo for motivo, falla in fallos.items() if falla]


def main() -> None:
    tag, salida = sys.argv[1:]
    if fallos := problemas(tag):
        sys.exit(f"No se publica {tag!r}: " + "; ".join(fallos))
    Path(salida).write_text(_notas(tag[1:]) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
