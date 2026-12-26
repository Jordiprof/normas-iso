"""Lo que se publica: versión coherente, permisos mínimos, SBOM, procedencia y textos honestos."""

import re
import subprocess
import sys
import tomllib
from pathlib import Path

import pytest

from kit_iso import __version__

yaml = pytest.importorskip("yaml")

REPO = Path(__file__).resolve().parent.parent
GUION = REPO / ".github" / "scripts" / "comprobar_version.py"
PUBLICAR = REPO / ".github" / "workflows" / "publicar.yml"


def _leer(nombre):
    return (REPO / nombre).read_text(encoding="utf-8")


def _comprobar(tag, tmp_path):
    return subprocess.run(
        [sys.executable, str(GUION), tag, str(tmp_path / "notas.md")],
        capture_output=True,
        text=True,
        encoding="utf-8",
        cwd=REPO,
        check=False,
    )


def test_version_coherente_y_notas_del_changelog(tmp_path):
    r = _comprobar(f"v{__version__}", tmp_path)
    assert r.returncode == 0, r.stderr
    notas = (tmp_path / "notas.md").read_text(encoding="utf-8")
    assert notas.strip()
    assert "\n## [" not in notas


@pytest.mark.parametrize("tag", ["v0.0.1", __version__, "main", f"v{__version__}\nx", ""])
def test_etiqueta_que_no_corresponde_no_se_publica(tmp_path, tag):
    assert _comprobar(tag, tmp_path).returncode != 0
    assert not (tmp_path / "notas.md").exists()


def test_publicar_separa_construir_de_firmar():
    """El código de terceros que construye el paquete no debe ver permisos de firma ni escritura."""
    datos = yaml.safe_load(PUBLICAR.read_text(encoding="utf-8"))
    assert datos["permissions"] == {}
    trabajos = datos["jobs"]
    assert trabajos["construir"]["permissions"] == {"contents": "read"}
    assert trabajos["publicar"]["permissions"] == {
        "contents": "write",
        "id-token": "write",
        "attestations": "write",
    }
    assert set(trabajos["publicar"]["needs"]) == {"pruebas", "construir"}
    usos = [p.get("uses", "") for p in trabajos["publicar"]["steps"]]
    assert sum(u.startswith("actions/attest@") for u in usos) == 2  # procedencia y SBOM
    assert not any(u.startswith("actions/checkout@") for u in usos)
    assert not any("pip" in p.get("run", "") for p in trabajos["publicar"]["steps"])


def test_security_txt_apunta_a_este_repositorio():
    repo = tomllib.loads(_leer("pyproject.toml"))["project"]["urls"]["Repository"]
    politica = re.search(r"^Policy: (\S+)$", _leer(".well-known/security.txt"), re.MULTILINE)
    assert politica[1].lower() == f"{repo}/blob/main/SECURITY.md".lower()


def test_los_textos_no_prometen_cumplimiento():
    """El kit ayuda a comprobar controles inspirados en normas: ni cumple ni certifica."""
    for nombre in ("README.md", "src/kit_iso/recursos/AGENTS.kit-iso.md", "action.yml"):
        texto = _leer(nombre)
        assert not re.search(r"cumplimiento normativo", texto, re.IGNORECASE), nombre
        assert re.search(r"no certifica", texto.replace("*", ""), re.IGNORECASE), nombre
    proyecto = tomllib.loads(_leer("pyproject.toml"))["project"]
    assert "cumplimiento" not in proyecto["description"]
    assert "inspirados en" in proyecto["description"]
