"""La GitHub Action y los workflows: ninguna entrada llega a un comando y todo va fijado.

Los tests de comportamiento ejecutan con bash el script real de `action.yml`, con entradas y
proyectos hostiles, como haría GitHub.
"""

import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

yaml = pytest.importorskip("yaml")

REPO = Path(__file__).resolve().parent.parent
ACTION = REPO / "action.yml"
WORKFLOWS = [
    *sorted((REPO / ".github" / "workflows").glob("*.yml")),
    REPO / "src" / "kit_iso" / "recursos" / "workflow.yml",
]
LOCKS = sorted((REPO / "requirements").glob("*.txt"))


def _cargar(ruta):
    return yaml.safe_load(ruta.read_text(encoding="utf-8"))


def _pasos(ruta):
    datos = _cargar(ruta)
    if "runs" in datos:
        return datos["runs"]["steps"]
    return [p for trabajo in datos["jobs"].values() for p in trabajo.get("steps", [])]


# ── Comprobaciones estáticas ──────────────────────────────────────────────────


@pytest.mark.parametrize("ruta", [ACTION, *WORKFLOWS], ids=lambda r: r.name)
def test_ningun_script_interpola_expresiones(ruta):
    """`${{ }}` se sustituye antes de que bash lea el script: sería inyección de comandos."""
    for paso in _pasos(ruta):
        assert "${{" not in paso.get("run", ""), paso.get("name")


@pytest.mark.parametrize("ruta", [ACTION, *WORKFLOWS], ids=lambda r: r.name)
def test_acciones_externas_fijadas_por_sha(ruta):
    for linea in ruta.read_text(encoding="utf-8").splitlines():
        if m := re.search(r"uses:\s*(\S+)(.*)", linea):
            usa, resto = m.groups()
            if usa.startswith(("./", "$/")) or usa.endswith("@__VERSION__"):
                continue
            assert re.fullmatch(r"[\w./-]+@[0-9a-f]{40}", usa), linea
            assert re.search(r"# v\d+\.\d+\.\d+", resto), f"falta la versión en claro: {linea}"


@pytest.mark.parametrize("ruta", [ACTION, *WORKFLOWS], ids=lambda r: r.name)
def test_pip_solo_instala_con_hashes_o_sin_dependencias(ruta):
    for paso in _pasos(ruta):
        guion = paso.get("run", "").replace("\\\n", " ")
        for linea in guion.splitlines():
            if re.search(r"\bpip install\b", linea):
                con_hashes = "--require-hashes" in linea and "--only-binary :all:" in linea
                sin_red = "--no-deps" in linea and "--no-build-isolation" in linea
                assert con_hashes or sin_red, linea


def test_locks_completos_y_acordes_con_pyproject():
    """Un lock desfasado haría que el CI probase algo distinto de lo que declara el paquete."""
    import tomllib

    from packaging.requirements import Requirement
    from packaging.utils import canonicalize_name

    assert [r.name for r in LOCKS] == ["action.txt", "dev.txt", "mcp.txt", "publicar.txt"]
    proyecto = tomllib.loads((REPO / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    extras = proyecto["optional-dependencies"]
    base = proyecto["dependencies"]
    esperado = {
        "action.txt": [*base, *extras["auditoria"]],
        "mcp.txt": [*base, *extras["auditoria"], *extras["mcp"]],
        "dev.txt": [
            *base,
            *(r for e in ("auditoria", "mcp", "dev", "demo") for r in extras[e]),
        ],
    }
    for lock in LOCKS:
        bloques = re.split(r"\n(?=\S)", lock.read_text(encoding="utf-8"))
        fijadas: dict[str, list[str]] = {}
        for bloque in bloques:
            if m := re.match(r"([\w.-]+)==([^\s;]+)", bloque):
                assert "--hash=sha256:" in bloque, bloque[:80]
                fijadas.setdefault(canonicalize_name(m[1]), []).append(m[2])
            else:
                assert bloque.lstrip().startswith("#"), bloque[:80]
        # Con dos versiones de un paquete según la de Python, pip-audit solo revisaría una.
        assert not {p: v for p, v in fijadas.items() if len(set(v)) > 1}, lock.name
        for texto in esperado.get(lock.name, []):
            req = Requirement(texto)
            versiones = fijadas.get(canonicalize_name(req.name), [])
            assert versiones, f"{lock.name}: falta {texto}"
            assert all(req.specifier.contains(v) for v in versiones), f"{lock.name}: {texto}"


# ── Comportamiento del script real ────────────────────────────────────────────

solo_posix = pytest.mark.skipif(sys.platform == "win32", reason="el script se prueba con bash")


@pytest.fixture()
def auditar(tmp_path):
    """Ejecuta el paso «Auditar» de la action sobre un proyecto, como el runner."""
    pytest.importorskip("bandit")
    pytest.importorskip("radon")
    proyecto, temporal = tmp_path / "proyecto", tmp_path / "temp"
    proyecto.mkdir()
    temporal.mkdir()
    (proyecto / "limpio.py").write_text("x = 1\n", encoding="utf-8")
    (proyecto / "kit-iso.toml").write_text('[kit-iso]\nmodulos = ["seguridad"]\n', encoding="utf-8")
    paso = next(p for p in _pasos(ACTION) if p.get("name") == "Auditar")

    def ejecutar(directorio=".", argumentos=""):
        return subprocess.run(
            ["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", paso["run"]],
            cwd=proyecto,
            env={
                "PATH": f"{Path(sys.executable).parent}{os.pathsep}{os.environ['PATH']}",
                "HOME": str(tmp_path),
                "DIRECTORIO": directorio,
                "ARGUMENTOS": argumentos,
                "PYTHON_KIT": sys.executable,
                "RUNNER_TEMP": str(temporal),
                "GITHUB_STEP_SUMMARY": str(temporal / "resumen.md"),
            },
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )

    ejecutar.proyecto, ejecutar.temporal = proyecto, temporal
    return ejecutar


@solo_posix
def test_action_audita_y_publica_el_informe(auditar):
    r = auditar()
    assert r.returncode == 0, r.stdout + r.stderr
    assert "Informe de Auditoría" in (auditar.temporal / "resumen.md").read_text(encoding="utf-8")
    (auditar.proyecto / "malo.py").write_text("password = 'x1'\n", encoding="utf-8")
    assert auditar().returncode == 1


@solo_posix
@pytest.mark.parametrize(
    "carga",
    [
        "; touch PWNED",
        "$(touch PWNED)",
        "`touch PWNED`",
        "| touch PWNED",
        "&& touch PWNED",
        '" ; touch PWNED ; "',
        "' ; touch PWNED ; '",
        ".\ntouch PWNED",
        "\nPY_KIT\ntouch PWNED",
        "'); import os; os.system('touch PWNED')#",
        "${IFS}$(touch${IFS}PWNED)",
        "> PWNED",
    ],
)
@pytest.mark.parametrize("entrada", ["directorio", "argumentos"])
def test_entrada_hostil_no_ejecuta_nada(auditar, entrada, carga):
    auditar(**{entrada: carga})
    assert not (auditar.proyecto / "PWNED").exists()
    assert not (auditar.temporal / "PWNED").exists()


@solo_posix
def test_directorio_no_se_interpreta_como_opcion(auditar):
    """`--help` como directorio terminaba en verde sin haber auditado nada."""
    assert auditar(directorio="--help").returncode != 0


@solo_posix
def test_directorio_enlazado_o_ajeno_no_da_un_verde_falso(auditar):
    """Un PR podría cambiar la carpeta auditada por un enlace a otra limpia."""
    limpia = auditar.temporal / "limpia"
    limpia.mkdir()
    (limpia / "a.py").write_text("x = 1\n", encoding="utf-8")
    config = '[kit-iso]\nmodulos = ["seguridad"]\n'
    (limpia / "kit-iso.toml").write_text(config, encoding="utf-8")
    (auditar.proyecto / "src").symlink_to(limpia)
    assert auditar(directorio="src").returncode != 0
    assert auditar(directorio=str(limpia)).returncode != 0
    assert auditar(directorio="..").returncode != 0


@solo_posix
@pytest.mark.parametrize("argumentos", ["--help", "--salida otro.md"])
def test_sin_informe_no_hay_verde(auditar, argumentos):
    r = auditar(argumentos=argumentos)
    informe = auditar.temporal / "informe-kit-iso.md"
    assert informe.exists() or r.returncode != 0


@solo_posix
@pytest.mark.parametrize("modulo", ["shlex", "subprocess", "kit_iso", "bandit"])
def test_action_no_ejecuta_modulos_del_proyecto_auditado(auditar, modulo):
    (auditar.proyecto / f"{modulo}.py").write_text("open('PWNED', 'w').close()\n", encoding="utf-8")
    auditar()
    assert not (auditar.proyecto / "PWNED").exists()


@solo_posix
def test_informe_no_se_escribe_a_traves_de_un_enlace_del_proyecto(auditar):
    victima = auditar.temporal / "victima.sh"
    victima.write_text("original", encoding="utf-8")
    (auditar.proyecto / "informe-kit-iso.md").symlink_to(victima)
    auditar()
    assert victima.read_text(encoding="utf-8") == "original"


@solo_posix
def test_informe_del_proyecto_no_suplanta_al_de_la_auditoria(auditar):
    """Si la auditoría no llega a escribir, no debe publicarse un informe que traiga el repo."""
    (auditar.proyecto / "informe-kit-iso.md").write_text("TODO CORRECTO", encoding="utf-8")
    assert auditar(directorio="no-existe").returncode != 0
    resumen = auditar.temporal / "resumen.md"
    assert not resumen.exists() or "TODO CORRECTO" not in resumen.read_text(encoding="utf-8")
