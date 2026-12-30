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


def test_version_coherente(tmp_path):
    """Entre versiones, lo único que puede impedir publicar es que haya cambios pendientes."""
    r = _comprobar(f"v{__version__}", tmp_path)
    motivos = r.stderr.strip().partition(": ")[2]
    assert motivos in ("", "CHANGELOG.md aún tiene cambios sin publicar")
    assert r.returncode == (1 if motivos else 0)


@pytest.mark.parametrize("tag", ["v0.0.1", __version__, "main", f"v{__version__}\nx", ""])
def test_etiqueta_que_no_corresponde_no_se_publica(tmp_path, tag):
    assert _comprobar(tag, tmp_path).returncode != 0
    assert not (tmp_path / "notas.md").exists()


@pytest.mark.parametrize(
    ("archivo", "antes", "despues", "motivo"),
    [
        ("pyproject.toml", 'version = "9.8.7"', 'version = "9.8.6"', "pyproject"),
        ("src/kit_iso/__init__.py", "9.8.7", "9.8.6", "__version__"),
        ("README.md", "9.8.7", "9.8.6", "README"),
        ("CHANGELOG.md", "[9.8.7]", "[9.8.6]", "no tiene notas"),
        ("CHANGELOG.md", "## [Sin publicar]", "## [Sin publicar]\n\n- algo", "sin publicar"),
        ("README.md", "x", "x", None),
    ],
)
def test_cada_incoherencia_impide_publicar(tmp_path, archivo, antes, despues, motivo):
    (tmp_path / "src" / "kit_iso").mkdir(parents=True)
    textos = {
        "pyproject.toml": '[project]\nversion = "9.8.7"\n',
        "src/kit_iso/__init__.py": '__version__ = "9.8.7"\n',
        "README.md": "uses: Jordiprof/Normas-ISO@v9.8.7\nNormas-ISO.git@v9.8.7\n",
        "CHANGELOG.md": "# C\n\n## [Sin publicar]\n\n## [9.8.7] — hoy\n\nNotas\n\n## [9.8.0]\n\nX\n",
    }
    textos[archivo] = textos[archivo].replace(antes, despues)
    for nombre, texto in textos.items():
        (tmp_path / nombre).write_text(texto, encoding="utf-8")
    r = subprocess.run(
        [sys.executable, "-X", "utf8", str(GUION), "v9.8.7", "notas.md"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        cwd=tmp_path,
        check=False,
    )
    assert (r.returncode == 0) is (motivo is None), r.stderr
    if motivo:
        assert motivo in r.stderr
        assert ";" not in r.stderr  # solo ese motivo
    else:
        assert (tmp_path / "notas.md").read_text(encoding="utf-8") == "Notas\n"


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
    assert set(trabajos["publicar"]["needs"]) == {"pruebas", "seguridad", "construir"}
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
