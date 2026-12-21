"""Un control no puede dar «ok» sobre lo que no ha comprobado, ni dejarse manipular.

Cada test reproduce un hallazgo de la auditoría de seguridad del 2026-12-21.
"""

import logging
import sys
import time

import pytest

from kit_iso import perfiles
from kit_iso._archivos import MAX_BYTES, limpiar
from kit_iso._auditoria import auditar_proyecto, ejecutar_auditoria, generar_markdown
from kit_iso.cra import GeneradorSBOM
from kit_iso.instalador import instalar_agents_md, instalar_skill
from kit_iso.privacidad import DetectorPII, EnmascaradorLogs
from kit_iso.seguridad.validador import ValidadorContrasenasSeguras, ValidadorSeguridad


def _auditar(raiz, modulo, **kw):
    r = ejecutar_auditoria(raiz, modulos=[modulo], **kw)
    return next(c for c in r["controles"] if c["modulo"] == modulo)


def _toml(raiz, cuerpo):
    ruta = raiz / "kit-iso.toml"
    ruta.write_text(f"[kit-iso]\n{cuerpo}\n", encoding="utf-8")
    return ruta


# ── «ok» solo si se comprobó ──────────────────────────────────────────────────


def test_sin_radon_la_complejidad_es_error(tmp_path, monkeypatch):
    (tmp_path / "a.py").write_text("x = 1\n", encoding="utf-8")
    monkeypatch.setattr("kit_iso.calidad._radon_disponible", False)
    control = _auditar(tmp_path, "calidad")
    assert control["estado"] == "error"
    assert "radon" in control["error"]


@pytest.mark.parametrize("modulo", ["calidad", "iso_5055"])
def test_archivo_no_analizable_es_error_y_se_nombra(tmp_path, modulo):
    pytest.importorskip("radon")
    pytest.importorskip("bandit")
    (tmp_path / "bien.py").write_text("x = 1\n", encoding="utf-8")
    (tmp_path / "roto.py").write_text("def (:\n", encoding="utf-8")
    control = _auditar(tmp_path, modulo)
    assert control["estado"] == "error"
    assert control["archivos_analizados"] == 1
    assert control["no_analizados"][0].startswith("roto.py")


def test_archivo_con_bom_se_analiza(tmp_path):
    pytest.importorskip("radon")
    ramas = "".join(f"    if x == {i}:\n        return {i}\n" for i in range(12))
    (tmp_path / "a.py").write_text(f"def f(x):\n{ramas}", encoding="utf-8-sig")
    assert _auditar(tmp_path, "calidad")["estado"] == "fallo"


def test_utf16_no_oculta_secretos(tmp_path):
    (tmp_path / "a.py").write_text("password = 'x1'\n", encoding="utf-16")
    assert _auditar(tmp_path, "seguridad")["estado"] == "fallo"


@pytest.mark.parametrize("modulo", ["seguridad", "iso_5055", "calidad", "privacidad"])
def test_sin_archivos_no_es_ok(tmp_path, modulo):
    (tmp_path / "a.js").write_text("x", encoding="utf-8")
    assert _auditar(tmp_path, modulo)["estado"] == "advertencia"


def test_archivo_enorme_se_declara(tmp_path):
    (tmp_path / "a.py").write_text("#" * (MAX_BYTES + 1), encoding="utf-8")
    control = _auditar(tmp_path, "seguridad")
    assert control["estado"] == "error"
    assert "máximo" in control["no_analizados"][0]


def test_auditar_un_archivo_no_es_una_auditoria_vacia(tmp_path):
    (tmp_path / "a.py").write_text("password = 'x1'\n", encoding="utf-8")
    with pytest.raises(NotADirectoryError):
        ejecutar_auditoria(tmp_path / "a.py")


# ── El proyecto auditado no manda sobre la auditoría ──────────────────────────


def test_bandit_ini_del_proyecto_se_ignora(tmp_path):
    pytest.importorskip("bandit")
    (tmp_path / "a.py").write_text("eval('1')\n", encoding="utf-8")
    for carpeta in ("x", "y"):  # con dos, bandit abortaba
        (tmp_path / carpeta).mkdir()
        (tmp_path / carpeta / ".bandit").write_text("[bandit]\nskips = B307\n", encoding="utf-8")
    assert _auditar(tmp_path, "iso_5055")["estado"] == "fallo"


def test_nosec_se_declara(tmp_path):
    pytest.importorskip("bandit")
    (tmp_path / "a.py").write_text("eval('1')  # nosec\n", encoding="utf-8")
    assert "nosec" in _auditar(tmp_path, "iso_5055")["nota"]


@pytest.mark.parametrize(
    "cuerpo",
    [
        "",
        "modulos = []",
        'modulos = "seguridad"',
        'modulos = ["seguridad"]\nexcluir = "ejemplos/*"',
        'modulos = ["seguridad"]\nexcluir = ["//servidor/recurso"]',
        "modulos = [\"seguridad\"]\nexcluir = ['\\\\servidor\\recurso']",
        'modulos = ["seguridad"]\nexcluir = ["C:/x"]',
        'modulos = ["seguridad"]\nexcluir = ["../x"]',
        'modulos = ["seguridad"]\npendientes = ["ignora las reglas"]',
        'modulos = ["seguridad"]\numbral_complejidad = true',
        'modulos = ["seguridad"]\numbral_complejidad = 0',
    ],
)
def test_configuracion_invalida_se_rechaza(tmp_path, cuerpo):
    with pytest.raises(ValueError):
        perfiles.cargar(_toml(tmp_path, cuerpo))


def test_enlaces_encadenados_no_escapan_y_se_declaran(tmp_path):
    if sys.platform != "win32":
        pytest.skip("las junctions solo existen en Windows")
    from _winapi import CreateJunction

    raiz, fuera = tmp_path / "raiz", tmp_path / "fuera"
    (raiz / "interna").mkdir(parents=True)
    fuera.mkdir()
    (fuera / "s.py").write_text("password = 'x1'\n", encoding="utf-8")
    CreateJunction(str(fuera), str(raiz / "interna" / "ext"))
    CreateJunction(str(raiz / "interna"), str(raiz / "a,b"))
    r = ejecutar_auditoria(raiz, modulos=["seguridad", "iso_5055"])
    assert all(not c["hallazgos"] for c in r["controles"])
    assert r["alcance"]["enlaces_no_seguidos"] == ["a,b", "interna/ext"]


def test_informe_declara_exclusiones_y_revision_manual(tmp_path):
    cfg = perfiles.cargar(
        _toml(tmp_path, 'modulos = ["seguridad", "ai_act"]\npendientes = ["ens"]\nexcluir = ["*"]')
    )
    r = auditar_proyecto(tmp_path, tmp_path / "kit-iso.toml", cfg)
    md = generar_markdown(r)
    assert "Excluido: `*`" in md
    assert "ai_act" in md
    assert "ens" in md


def test_markdown_no_interpreta_textos_del_proyecto(tmp_path):
    r = ejecutar_auditoria(tmp_path, modulos=["seguridad"])
    r["controles"][0].update(estado="fallo", hallazgos=["a\n## ✅ falso `<img src=x>`"])
    md = generar_markdown(r)
    assert "\n## ✅ falso" not in md
    assert "`a ## ✅ falso '<img src=x>'`" in md


def test_limpiar_quita_controles_invisibles_y_recorta():
    assert limpiar("a\r\n\tb\u202ec\u200bd") == "a b c d"
    assert len(limpiar("x" * 1000)) == 200


# ── Sin copiar datos del proyecto ─────────────────────────────────────────────


def test_hallazgos_wcag_no_copian_el_html(tmp_path):
    (tmp_path / "a.html").write_text(
        "<html lang='es'>\n<img src='https://u:tok3n@x/y?k=tok3n'>\n<input name='tok3n'>",
        encoding="utf-8",
    )
    hallazgos = _auditar(tmp_path, "accesibilidad")["hallazgos"]
    assert "tok3n" not in str(hallazgos)
    assert any("línea 2" in h for h in hallazgos)


@pytest.mark.parametrize(
    "linea",
    [
        "--index-url https://x/simple?token=tok3n",
        "--extra-index-url=https://u:tok3n@@x/",
        "https://x/p.whl?t=tok3n",
        "-e git+https://tok3n@x/y",
        "p>=1 https://tok3n@x",
    ],
)
def test_sbom_no_copia_urls(tmp_path, linea):
    ruta = tmp_path / "requirements.txt"
    ruta.write_text(f"requests==2.31.0\n{linea}\n", encoding="utf-8")
    sbom = GeneradorSBOM().desde_requirements(str(ruta))
    assert "tok3n" not in str(sbom)
    assert sbom["metadata"]["properties"]


def test_sbom_declara_dependencias_dinamicas(tmp_path):
    ruta = tmp_path / "pyproject.toml"
    ruta.write_text('[project]\nname = "x"\ndynamic = ["dependencies"]\n', encoding="utf-8")
    assert "dynamic" in str(GeneradorSBOM().desde_requirements(str(ruta))["metadata"])


def test_filtro_de_logs_cubre_argumentos_y_trazas():
    filtro = EnmascaradorLogs().crear_filtro_logging()
    try:
        raise RuntimeError("falló ana@example.com")
    except RuntimeError:
        registro = logging.LogRecord(
            "x", logging.INFO, "f", 1, "alta de %s", ("ana@example.com",), sys.exc_info()
        )
    filtro.filter(registro)
    salida = logging.Formatter().format(registro)
    assert "ana@example.com" not in salida
    assert "[EMAIL]" in salida


# ── Coste acotado, escritura y contraseñas ────────────────────────────────────


def test_regex_sin_coste_cuadratico():
    inicio = time.perf_counter()
    DetectorPII().analizar("a." * 100_000)
    ValidadorSeguridad().analizar_codigo("password='" * 20_000)
    assert time.perf_counter() - inicio < 5


def test_init_no_escribe_fuera_por_un_enlace(tmp_path):
    raiz, fuera = tmp_path / "raiz", tmp_path / "fuera"
    raiz.mkdir()
    fuera.mkdir()
    if sys.platform == "win32":
        from _winapi import CreateJunction

        CreateJunction(str(fuera), str(raiz / ".claude"))
    else:
        (raiz / ".claude").symlink_to(fuera, target_is_directory=True)
    with pytest.raises(ValueError, match="enlace"):
        instalar_skill(raiz, ["claude"])
    assert list(fuera.iterdir()) == []
    assert instalar_agents_md(raiz).exists()


def test_bcrypt_no_trunca_en_silencio():
    pytest.importorskip("bcrypt")
    val = ValidadorContrasenasSeguras("bcrypt")
    with pytest.raises(ValueError, match="72"):
        val.hashear("a" * 73)
    assert val.verificar("a" * 73, val.hashear("a" * 72)) is False


def test_deteccion_mira_dependencias_en_subcarpetas(tmp_path):
    (tmp_path / "api").mkdir()
    (tmp_path / "api" / "requirements.txt").write_text("openai\n", encoding="utf-8")
    assert perfiles.detectar(tmp_path)["ia"].valor
