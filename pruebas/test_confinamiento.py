"""Regresiones que hacen segura la auditoría cuando la lanza un agente (servidor MCP).

Secretos que no deben salir en el informe, código del proyecto auditado que no debe
ejecutarse y rutas que no deben leerse fuera de la carpeta indicada.
"""

import json
import os
import subprocess
import sys
from unittest.mock import patch

import pytest

from kit_iso import perfiles
from kit_iso._auditoria import ejecutar_auditoria
from kit_iso.cra import GeneradorSBOM
from kit_iso.iso_5055 import AnalizadorISO5055
from kit_iso.seguridad.validador import ValidadorSeguridad

# Se construye en partes para que ningún escáner lo confunda con un secreto real.
VALOR_ALEATORIO = "aB3dE5fG7hJ9" + "kL2mN4pQ6rS8tU"


def _control(resultados: dict, modulo: str) -> dict:
    return next(c for c in resultados["controles"] if c["modulo"] == modulo)


def _enlazar(enlace, destino):
    try:
        enlace.symlink_to(destino, target_is_directory=destino.is_dir())
    except OSError:
        pytest.skip("el sistema no permite crear enlaces simbólicos")


def _junction(enlace, destino):
    """Junction de Windows: no exige privilegios, a diferencia del enlace simbólico."""
    if sys.platform != "win32":
        pytest.skip("las junctions solo existen en Windows")
    import _winapi

    _winapi.CreateJunction(str(destino), str(enlace))


# ── Los secretos no salen en los hallazgos ────────────────────────────────────


def test_hallazgo_de_entropia_no_revela_el_valor_y_da_la_linea():
    hallazgos = ValidadorSeguridad().analizar_codigo(f"x = 1\nt = '{VALOR_ALEATORIO}'\n")
    texto = " ".join(hallazgos)
    assert "entropía" in texto
    assert "línea 2" in texto
    assert VALOR_ALEATORIO[:6] not in texto


def test_bandit_no_revela_la_contrasena(tmp_path):
    pytest.importorskip("bandit")
    (tmp_path / "a.py").write_text("password = 'hunter2-real'\n", encoding="utf-8")
    resultados = ejecutar_auditoria(tmp_path)
    assert _control(resultados, "iso_5055")["estado"] == "fallo"
    assert "hunter2" not in json.dumps(resultados, ensure_ascii=False)


# ── bandit como subproceso ────────────────────────────────────────────────────


def test_bandit_no_hereda_stdin():
    """Bajo un servidor MCP por stdio, heredar stdin bloquea el subproceso en Windows."""
    with patch("kit_iso.iso_5055.subprocess.run") as run:
        run.return_value.stdout = '{"results": []}'
        AnalizadorISO5055().analizar_directorio(".")
    assert run.call_args.kwargs["input"]  # tubería propia


def test_bandit_no_ejecuta_modulos_del_proyecto_auditado(tmp_path, monkeypatch):
    pytest.importorskip("bandit")
    for nombre in ("bandit.py", "argparse.py"):
        (tmp_path / nombre).write_text(
            "open('EJECUTADO', 'w').close()\nraise SystemExit(1)\n", encoding="utf-8"
        )
    monkeypatch.chdir(tmp_path)
    resultado = AnalizadorISO5055().analizar_directorio(".")
    assert not (tmp_path / "EJECUTADO").exists()
    assert resultado["estado"] == "ok"


def test_bandit_conserva_el_aislamiento_del_proceso_que_lo_lanza(tmp_path):
    """Con `-I`, un PYTHONPATH relativo no debe cargar módulos del proyecto en el subproceso."""
    pytest.importorskip("bandit")
    (tmp_path / "a.py").write_text("eval('1')\n", encoding="utf-8")
    (tmp_path / "sitecustomize.py").write_text("open('PWNED', 'w').close()\n", encoding="utf-8")
    codigo = (
        "from kit_iso.iso_5055 import AnalizadorISO5055 as A; "
        "print(A().analizar_directorio('.')['estado'])"
    )
    r = subprocess.run(
        [sys.executable, "-I", "-c", codigo],
        cwd=tmp_path,
        env={**os.environ, "PYTHONPATH": "."},
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert r.stdout.strip() == "fallo", r.stderr
    assert not (tmp_path / "PWNED").exists()


def test_hallazgo_cwe_lleva_ruta_relativa(tmp_path):
    pytest.importorskip("bandit")
    (tmp_path / "sub").mkdir()
    (tmp_path / "sub" / "m.py").write_text("eval('1')\n", encoding="utf-8")
    hallazgos = _control(ejecutar_auditoria(tmp_path), "iso_5055")["hallazgos"]
    assert any("(sub/m.py:1)" in h for h in hallazgos)


# ── No salir de la carpeta límite ─────────────────────────────────────────────


@pytest.fixture()
def anidado(tmp_path):
    proyecto = tmp_path / "raiz" / "proyecto"
    proyecto.mkdir(parents=True)
    (tmp_path / "SECURITY.md").write_text("ajeno", encoding="utf-8")
    (tmp_path / "kit-iso.toml").write_text('[kit-iso]\nmodulos = ["cra"]\n', encoding="utf-8")
    return proyecto


def test_localizar_respeta_el_limite(anidado):
    assert perfiles.localizar(anidado) is not None  # la CLI sigue buscando en los padres
    assert perfiles.localizar(anidado, limite=anidado.parent) is None
    dentro = anidado.parent / "kit-iso.toml"
    dentro.write_text('[kit-iso]\nmodulos = ["cra"]\n', encoding="utf-8")
    assert perfiles.localizar(anidado, limite=anidado.parent) == dentro.resolve()


def test_control_cra_respeta_el_limite(anidado):
    libre = _control(ejecutar_auditoria(anidado, modulos=["cra"]), "cra")
    assert "Falta: SECURITY.md" not in libre["hallazgos"]
    confinado = ejecutar_auditoria(anidado, modulos=["cra"], limite=anidado.parent)
    assert "Falta: SECURITY.md" in _control(confinado, "cra")["hallazgos"]


@pytest.mark.parametrize("enlazar", [_enlazar, _junction])
def test_carpeta_enlazada_fuera_del_limite_no_se_lee(tmp_path, enlazar):
    fuera, raiz = tmp_path / "fuera", tmp_path / "raiz"
    fuera.mkdir()
    raiz.mkdir()
    (fuera / "s.py").write_text("password = 'x1'\neval('1')\n", encoding="utf-8")
    enlazar(raiz / "enlace", fuera)
    resultados = ejecutar_auditoria(raiz, modulos=["seguridad", "iso_5055"], limite=raiz)
    assert _control(resultados, "seguridad")["hallazgos"] == []
    assert _control(resultados, "iso_5055")["hallazgos"] == []


def test_archivo_enlazado_fuera_del_limite_no_se_lee(tmp_path):
    raiz = tmp_path / "raiz"
    raiz.mkdir()
    ajeno = tmp_path / "s.py"
    ajeno.write_text("password = 'x1'\neval('1')\n", encoding="utf-8")
    _enlazar(raiz / "s.py", ajeno)
    resultados = ejecutar_auditoria(raiz, modulos=["seguridad", "iso_5055"], limite=raiz)
    assert _control(resultados, "seguridad")["hallazgos"] == []
    assert _control(resultados, "iso_5055")["hallazgos"] == []


@pytest.mark.parametrize("enlazar", [_enlazar, _junction])
def test_detectar_no_sigue_enlaces(tmp_path, enlazar):
    fuera, raiz = tmp_path / "fuera", tmp_path / "raiz"
    fuera.mkdir()
    raiz.mkdir()
    (fuera / "p.html").write_text("<p>", encoding="utf-8")
    (fuera / "m.py").write_text("email = 1\n", encoding="utf-8")
    enlazar(raiz / "enlace", fuera)
    respuestas = perfiles.detectar(raiz)
    assert not respuestas["web"].valor
    assert not respuestas["datos_personales"].valor


# ── SBOM ──────────────────────────────────────────────────────────────────────


def _sbom(tmp_path, nombre, contenido):
    ruta = tmp_path / nombre
    ruta.write_text(contenido, encoding="utf-8")
    sbom = GeneradorSBOM().desde_requirements(str(ruta), "app")
    return sbom, {c["name"]: c for c in sbom["components"]}


def _rango(componente):
    return {p["name"]: p["value"] for p in componente.get("properties", [])}.get("kit-iso:rango")


def test_sbom_de_pyproject_solo_lista_dependencias(tmp_path):
    _, comps = _sbom(
        tmp_path,
        "pyproject.toml",
        '[build-system]\nrequires = ["setuptools"]\n'
        '[project]\nname = "app"\ndependencies = ["cryptography>=41.0.0", "Flask_Login==1.2.3"]\n'
        '[project.optional-dependencies]\ndev = ["pytest>=7"]\n',
    )
    assert set(comps) == {"cryptography", "Flask_Login", "pytest"}
    assert comps["Flask_Login"]["version"] == "1.2.3"
    assert comps["Flask_Login"]["purl"] == "pkg:pypi/flask-login@1.2.3"
    assert comps["pytest"]["scope"] == "optional"


def test_sbom_no_presenta_un_rango_como_version(tmp_path):
    _, comps = _sbom(tmp_path, "requirements.txt", "cryptography>=41.0.0\nfoo==1.*\n")
    assert "version" not in comps["cryptography"]
    assert comps["cryptography"]["purl"] == "pkg:pypi/cryptography"
    assert _rango(comps["cryptography"]) == ">=41.0.0"
    assert "version" not in comps["foo"]


def test_sbom_requirements_con_marcadores_extras_comentarios_y_hashes(tmp_path):
    sbom, comps = _sbom(
        tmp_path,
        "requirements.txt",
        "tomli>=2.0.0; python_version < '3.11'\n"
        "uvicorn[standard]==0.30.1  # servidor\n"
        "idna==3.7 \\\n    --hash=sha256:abc\n"
        "-r otro.txt\n"
        "privado @ git+https://usuario:clave@example.com/x.git\n",
    )
    assert set(comps) == {"tomli", "uvicorn", "idna", "privado"}
    assert _rango(comps["tomli"]) == ">=2.0.0"
    assert comps["uvicorn"]["purl"] == "pkg:pypi/uvicorn@0.30.1"
    assert comps["idna"]["version"] == "3.7"
    assert "clave" not in json.dumps(sbom)
    # Lo que no se puede resolver queda anotado, no desaparece en silencio.
    assert "-r otro.txt" in json.dumps(sbom["metadata"]["properties"])


def test_sbom_pyproject_invalido_falla_visible(tmp_path):
    with pytest.raises(ValueError):
        _sbom(tmp_path, "pyproject.toml", "[project\n")


def test_sbom_lista_sin_version():
    comp = GeneradorSBOM().desde_lista([{"name": "x"}])["components"][0]
    assert comp["purl"] == "pkg:pypi/x"
