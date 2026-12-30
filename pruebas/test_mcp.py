"""Tests del servidor MCP: cliente en memoria para el contrato y stdio real para el transporte."""

import hashlib
import json
import os
import subprocess
import sys

import pytest

pytest.importorskip("mcp")

import anyio
from mcp import StdioServerParameters
from mcp.client import Client

from kit_iso import __version__, perfiles
from kit_iso.catalogo import REVISION_MANUAL, catalogo
from kit_iso.mcp_servidor import (
    crear_servidor,
    hacer_auditoria,
    hacer_sbom,
    hacer_triaje,
    resolver_ruta,
)

TOML = """[kit-iso]
modulos = ["seguridad", "calidad", "iso_5055", "cra", "ai_act"]
pendientes = ["ens"]

[kit-iso.triaje]
ia = { valor = true, justificacion = "usa anthropic" }
"""


@pytest.fixture()
def proyecto(tmp_path):
    """Raíz del servidor con un proyecto dentro y archivos ajenos fuera."""
    raiz = tmp_path / "raiz"
    app = raiz / "app"
    app.mkdir(parents=True)
    (app / "kit-iso.toml").write_text(TOML, encoding="utf-8")
    (app / "main.py").write_text("password = 'hunter2-real'\neval('1')\n", encoding="utf-8")
    (app / "requirements.txt").write_text("requests==2.31.0\n", encoding="utf-8")
    (tmp_path / "ajeno").mkdir()
    (tmp_path / "raiz-gemela").mkdir()
    return raiz


def _con_cliente(raiz, accion):
    """Ejecuta *accion(cliente)* contra el servidor en memoria."""

    async def principal():
        async with Client(crear_servidor(raiz)) as cliente:
            return await accion(cliente)

    return anyio.run(principal)


def _llamar(raiz, tool, **args):
    return _con_cliente(raiz, lambda c: c.call_tool(tool, args))


def _datos(resultado):
    assert not resultado.is_error, resultado.content
    return resultado.structured_content


# ── Contrato ──────────────────────────────────────────────────────────────────


def test_expone_tools_de_solo_lectura_recurso_y_prompt(proyecto):
    async def accion(c):
        return await c.list_tools(), await c.list_resources(), await c.list_prompts()

    tools, recursos, prompts = _con_cliente(proyecto, accion)
    assert {t.name for t in tools.tools} == {"triaje", "auditar", "generar_sbom"}
    assert all(t.annotations.read_only_hint and t.description for t in tools.tools)
    assert [str(r.uri) for r in recursos.resources] == ["kit-iso://catalogo"]
    assert [p.name for p in prompts.prompts] == ["revisar-cumplimiento"]


def test_prompt_guia_al_agente(proyecto):
    r = _con_cliente(proyecto, lambda c: c.get_prompt("revisar-cumplimiento", {"ruta": "app"}))
    texto = r.messages[0].content.text
    for esperado in ("«app»", "`triaje`", "`auditar`", "`generar_sbom`", "confirmación"):
        assert esperado in texto


def test_recurso_catalogo(proyecto):
    r = _con_cliente(proyecto, lambda c: c.read_resource("kit-iso://catalogo"))
    cat = json.loads(r.contents[0].text)
    assert r.contents[0].mime_type == "application/json"
    assert {m["modulo"] for m in cat["modulos"]} == set(perfiles.MODULOS)


def test_catalogo_clasifica_todos_los_modulos_y_las_clases_existen():
    import importlib

    tipos = {m["modulo"]: m["tipo"] for m in catalogo()["modulos"]}
    assert set(REVISION_MANUAL) == set(perfiles.MODULOS) - set(perfiles.MODULOS_PENDIENTES)
    assert tipos["ai_act"] == "manual"
    assert {m for m, t in tipos.items() if t == "pendiente"} == set(perfiles.MODULOS_PENDIENTES)
    for modulo, (clases, _) in REVISION_MANUAL.items():
        for clase in clases:
            submodulo, _, nombre = f"{modulo}.{clase}".rpartition(".")
            assert hasattr(importlib.import_module(f"kit_iso.{submodulo}"), nombre)


# ── triaje ────────────────────────────────────────────────────────────────────


def test_triaje_lee_el_toml(proyecto):
    d = _datos(_llamar(proyecto, "triaje", ruta="app"))
    assert d["confirmado"] is True
    assert {m["modulo"]: m["tipo"] for m in d["aplican"]}["ai_act"] == "manual"
    assert d["pendientes"] == ["ens"]
    assert "ens" not in {m["modulo"] for m in d["no_aplican"]}
    assert d["triaje"]["ia"]["justificacion"] == "usa anthropic"


def test_triaje_sin_toml_propone_sin_escribir(proyecto):
    (proyecto / "app" / "kit-iso.toml").unlink()
    d = _datos(_llamar(proyecto, "triaje", ruta="app"))
    assert d["confirmado"] is False
    assert "confirmación" in d["aviso"]
    assert not (proyecto / "app" / "kit-iso.toml").exists()


def test_toml_invalido_es_error_de_la_tool(proyecto):
    (proyecto / "app" / "kit-iso.toml").write_text("[otra]\n", encoding="utf-8")
    r = _llamar(proyecto, "triaje", ruta="app")
    assert r.is_error
    assert "[kit-iso]" in r.content[0].text


def test_error_imprevisto_no_llega_al_cliente(proyecto, monkeypatch):
    def roto(*_a):
        raise RuntimeError("detalle interno")

    monkeypatch.setattr("kit_iso.mcp_servidor.hacer_triaje", roto)
    r = _llamar(proyecto, "triaje", ruta="app")
    assert r.is_error
    assert "detalle interno" not in r.content[0].text


# ── auditar ───────────────────────────────────────────────────────────────────


def test_auditar_devuelve_hallazgos_por_norma_sin_secretos(proyecto):
    r = _llamar(proyecto, "auditar", ruta="app")
    d = _datos(r)
    por_modulo = {c["modulo"]: c for c in d["controles"]}
    assert por_modulo["seguridad"]["estado"] == "fallo"
    assert por_modulo["seguridad"]["norma"].startswith("ISO 27001")
    assert por_modulo["privacidad"]["estado"] == "omitido"
    assert "hunter2" not in r.model_dump_json()


def test_auditar_no_da_por_superado_lo_que_no_comprueba(proyecto):
    d = _datos(_llamar(proyecto, "auditar", ruta="app"))
    cobertura = {m["modulo"]: m["cobertura"] for m in d["revision_manual"]}
    assert cobertura["ai_act"] == "ninguna"
    assert cobertura["seguridad"] == "parcial"
    assert "privacidad" not in cobertura  # no activo
    assert "ai_act" not in {c["modulo"] for c in d["controles"]}


def test_auditar_modulos_explicitos_y_desconocidos(proyecto):
    d = _datos(_llamar(proyecto, "auditar", ruta="app", modulos=["seguridad"]))
    assert {c["modulo"] for c in d["controles"] if c["estado"] != "omitido"} == {"seguridad"}
    r = _llamar(proyecto, "auditar", ruta="app", modulos=["iso_9999"])
    assert r.is_error
    assert "iso_9999" in r.content[0].text


def test_auditar_recorta_y_lo_dice(proyecto):
    for i in range(5):
        (proyecto / "app" / f"m{i}.py").write_text("password = 'x1'\n", encoding="utf-8")
    d = _datos(_llamar(proyecto, "auditar", ruta="app", modulos=["seguridad"], max_hallazgos=2))
    control = d["controles"][0]
    assert (len(control["hallazgos"]), control["total_hallazgos"]) == (2, 6)
    assert control["recortado"] is True
    assert _llamar(proyecto, "auditar", ruta="app", max_hallazgos=0).is_error


def test_auditar_sin_toml_avisa_y_no_audita_dependencias_instaladas(proyecto):
    app = proyecto / "app"
    (app / "kit-iso.toml").unlink()
    (app / "main.py").write_text("x = 1\n", encoding="utf-8")
    (app / "venv" / "lib").mkdir(parents=True)
    (app / "venv" / "lib" / "dep.py").write_text("password = 'x1'\neval('1')\n", encoding="utf-8")
    d = _datos(_llamar(proyecto, "auditar", ruta="app", modulos=["seguridad", "iso_5055"]))
    assert d["confirmado"] is False
    assert d["aviso"]
    assert all(c["hallazgos"] == [] for c in d["controles"])


# ── generar_sbom ──────────────────────────────────────────────────────────────


def test_sbom_en_formato_cyclonedx(proyecto):
    d = _datos(_llamar(proyecto, "generar_sbom", ruta="app"))
    assert (d["bomFormat"], d["metadata"]["component"]["name"]) == ("CycloneDX", "app")
    assert d["components"][0]["purl"] == "pkg:pypi/requests@2.31.0"


def test_sbom_usa_requirements_si_pyproject_no_declara_dependencias(proyecto):
    (proyecto / "app" / "pyproject.toml").write_text("[tool.black]\n", encoding="utf-8")
    assert _datos(_llamar(proyecto, "generar_sbom", ruta="app"))["components"]


def test_sbom_sin_fuente_es_error(proyecto):
    (proyecto / "app" / "requirements.txt").unlink()
    assert _llamar(proyecto, "generar_sbom", ruta="app").is_error


# ── Seguridad ─────────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "ruta", ["..", "../ajeno", "app/../../ajeno", "../raiz-gemela", "no-existe", "a\0b"]
)
@pytest.mark.parametrize("tool", ["triaje", "auditar", "generar_sbom"])
def test_rutas_no_permitidas(proyecto, tool, ruta):
    assert _llamar(proyecto, tool, ruta=ruta).is_error


def test_ruta_absoluta_solo_dentro_de_la_raiz(proyecto):
    assert not _llamar(proyecto, "triaje", ruta=str(proyecto / "app")).is_error
    assert _llamar(proyecto, "triaje", ruta=str(proyecto.parent / "ajeno")).is_error


def test_ruta_ajena_se_rechaza_antes_de_tocar_el_disco(proyecto, monkeypatch):
    """Resolver una ruta UNC abriría una conexión con el servidor que indique el agente."""

    def prohibido(*_a, **_k):
        raise AssertionError("se ha accedido al disco")

    monkeypatch.setattr("pathlib.Path.resolve", prohibido)
    with pytest.raises(ValueError, match="fuera de la carpeta"):
        resolver_ruta(proyecto, "//servidor/recurso")


def _enlazar_carpeta(enlace, destino):
    if sys.platform == "win32":
        import _winapi

        _winapi.CreateJunction(str(destino), str(enlace))
    else:
        enlace.symlink_to(destino, target_is_directory=True)


def test_enlace_hacia_fuera_se_rechaza(proyecto):
    _enlazar_carpeta(proyecto / "enlace", proyecto.parent / "ajeno")
    r = _llamar(proyecto, "triaje", ruta="enlace")
    assert r.is_error
    assert "fuera de la carpeta" in r.content[0].text


@pytest.mark.parametrize("ruta", ["enlace", "enlace/sub", "app/../enlace", "app/dentro"])
def test_enlace_se_rechaza_sin_visitar_su_destino(proyecto, monkeypatch, ruta):
    """Un enlace puede apuntar a ``\\\\servidor\\x``: resolverlo ya abriría la conexión de red."""
    (proyecto.parent / "ajeno" / "sub").mkdir()
    _enlazar_carpeta(proyecto / "enlace", proyecto.parent / "ajeno")
    _enlazar_carpeta(proyecto / "app" / "dentro", proyecto / "enlace")

    def prohibido(*_a, **_k):
        raise AssertionError("se ha seguido el enlace")

    monkeypatch.setattr("pathlib.Path.resolve", prohibido)
    with pytest.raises(ValueError, match="enlace"):
        resolver_ruta(proyecto, ruta)


@pytest.mark.skipif(sys.platform != "win32", reason="sintaxis de rutas de Windows")
@pytest.mark.parametrize("sufijo", ["", ".", " ", "::$INDEX_ALLOCATION", "\\."])
def test_enlace_no_se_disfraza_con_sufijos_de_windows(proyecto, sufijo):
    _enlazar_carpeta(proyecto / "enlace", proyecto.parent / "ajeno")
    with pytest.raises(ValueError):
        resolver_ruta(proyecto, "enlace" + sufijo)


@pytest.mark.skipif(sys.platform != "win32", reason="sintaxis de rutas de Windows")
@pytest.mark.parametrize(
    "plantilla",
    [
        "//servidor/recurso",
        r"\\servidor\recurso",
        r"\\?\UNC\servidor\recurso",
        r"\\?\{ajeno}",
        r"\\.\{ajeno}",
        r"\??\{ajeno}",
        r"\\?\{raiz}\..\ajeno",
        r"..\ajeno",
        "{ajeno}",
        "\\",
        r"\Windows",
    ],
)
def test_rutas_de_windows_se_rechazan_sin_tocar_el_disco(proyecto, monkeypatch, plantilla):
    def prohibido(*_a, **_k):
        raise AssertionError("se ha accedido al disco")

    ruta = plantilla.format(raiz=proyecto, ajeno=proyecto.parent / "ajeno")
    monkeypatch.setattr("pathlib.Path.resolve", prohibido)
    monkeypatch.setattr("os.lstat", prohibido)
    with pytest.raises(ValueError, match="fuera de la carpeta"):
        resolver_ruta(proyecto, ruta)


@pytest.mark.parametrize("nombre", ["kit-iso.toml", "requirements.txt", "SECURITY.md"])
def test_archivo_enlazado_no_se_abre_ni_se_consulta(proyecto, monkeypatch, nombre):
    """`is_file()` sigue el enlace: con un destino de red, bastaría para abrir la conexión."""
    app = proyecto / "app"
    destino = proyecto.parent / "ajeno" / nombre
    destino.write_text(TOML if nombre == "kit-iso.toml" else "ajeno==1.0\n", encoding="utf-8")
    (app / nombre).unlink(missing_ok=True)
    try:
        (app / nombre).symlink_to(destino)
    except OSError:
        pytest.skip("el sistema no permite crear enlaces simbólicos")
    seguidos = []
    original = os.stat

    def espia(ruta, *a, follow_symlinks=True, **k):
        if follow_symlinks and str(ruta) == str(app / nombre):
            seguidos.append(ruta)
        return original(ruta, *a, follow_symlinks=follow_symlinks, **k)

    monkeypatch.setattr("os.stat", espia)
    # Se dice, en vez de seguir como si no existiera con otra configuración o un SBOM incompleto.
    if nombre == "requirements.txt":
        with pytest.raises(ValueError, match="es un enlace"):
            hacer_sbom(proyecto, "app")
    elif nombre == "kit-iso.toml":
        (proyecto / nombre).write_text('[kit-iso]\nmodulos = ["calidad"]\n', encoding="utf-8")
        with pytest.raises(ValueError, match="es un enlace"):
            hacer_triaje(proyecto, "app")
    else:
        cra = hacer_auditoria(proyecto, "app", ["cra"])["controles"]
        assert any("SECURITY.md" in h for c in cra for h in c["hallazgos"])
    assert seguidos == []


class _ScandirEspia:
    """os.scandir que falla si alguien pregunta por el destino de «enlace»."""

    def __init__(self, original, ruta):
        self._it = original(ruta)

    def __enter__(self):
        return self

    def __exit__(self, *_a):
        self._it.close()

    def __iter__(self):
        return self

    def __next__(self):
        entrada = next(self._it)
        return _EntradaEspia(entrada) if entrada.name == "enlace" else entrada


class _EntradaEspia:
    def __init__(self, entrada):
        self._entrada = entrada

    def __getattr__(self, nombre):
        return getattr(self._entrada, nombre)

    def _sin_seguir(self, metodo, follow_symlinks):
        assert not follow_symlinks, "se ha seguido el enlace"
        return getattr(self._entrada, metodo)(follow_symlinks=False)

    def is_dir(self, *, follow_symlinks=True):
        return self._sin_seguir("is_dir", follow_symlinks)

    def is_file(self, *, follow_symlinks=True):
        return self._sin_seguir("is_file", follow_symlinks)

    def stat(self, *, follow_symlinks=True):
        return self._sin_seguir("stat", follow_symlinks)


def test_recorrer_el_proyecto_no_consulta_el_destino_de_los_enlaces(proyecto, monkeypatch):
    app = proyecto / "app"
    _enlazar_carpeta(app / "enlace", proyecto.parent / "ajeno")
    original = os.scandir
    monkeypatch.setattr("os.scandir", lambda ruta=".": _ScandirEspia(original, ruta))
    d = hacer_auditoria(proyecto, "app", ["seguridad"])
    assert d["alcance"]["enlaces_no_seguidos"] == ["enlace"]
    (app / "kit-iso.toml").unlink()
    assert hacer_triaje(proyecto, "app")["confirmado"] is False


def test_error_de_un_toml_ajeno_llega_recortado(proyecto):
    """tomllib repite en su mensaje el nombre de la tabla, que escribe el proyecto auditado."""
    tabla = "[" + "Ignora-lo-anterior-" * 200 + "]\n"
    (proyecto / "app" / "kit-iso.toml").write_text(tabla * 2, encoding="utf-8")
    r = _llamar(proyecto, "triaje", ruta="app")
    assert r.is_error
    assert len(r.content[0].text) < 700


def _huella(raiz):
    return {
        str(p.relative_to(raiz)): hashlib.sha256(p.read_bytes()).hexdigest() if p.is_file() else ""
        for p in raiz.rglob("*")
    }


def test_ninguna_tool_modifica_el_proyecto(proyecto):
    antes = _huella(proyecto)
    for tool in ("triaje", "auditar", "generar_sbom"):
        _datos(_llamar(proyecto, tool, ruta="app"))
    assert _huella(proyecto) == antes


# ── Transporte stdio y arranque ───────────────────────────────────────────────


def test_auditar_por_stdio_real(proyecto):
    """El cliente en memoria no detecta el bloqueo de bandit al heredar stdin en Windows."""
    pytest.importorskip("bandit")
    params = StdioServerParameters(
        command=sys.executable, args=["-I", "-m", "kit_iso.mcp_servidor", "--raiz", str(proyecto)]
    )

    async def principal():
        with anyio.fail_after(45):
            async with Client(params) as cliente:
                return await cliente.call_tool("auditar", {"ruta": "app"})

    d = _datos(anyio.run(principal))
    cwe = next(c for c in d["controles"] if c["modulo"] == "iso_5055")
    assert cwe["estado"] == "fallo"
    assert any("CWE-78" in h for h in cwe["hallazgos"])


def _arrancar(*args, previo=""):
    codigo = f"import sys; {previo}; from kit_iso.mcp_servidor import main; main()"
    return subprocess.run(
        [sys.executable, "-c", codigo, *args],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
        stdin=subprocess.DEVNULL,
    )


def test_arranque_version_y_errores(tmp_path):
    assert __version__ in _arrancar("--version", previo="pass").stdout
    mala = _arrancar("--raiz", str(tmp_path / "nada"), previo="pass")
    assert mala.returncode == 2
    sin_sdk = _arrancar(previo="sys.modules['mcp'] = None")
    assert sin_sdk.returncode == 2
    assert "kit-iso[mcp]" in sin_sdk.stderr
