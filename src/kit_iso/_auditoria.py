"""Lógica central de auditoría automatizada: ejecuta todos los controles y consolida resultados."""

import ast
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from kit_iso import __version__, perfiles
from kit_iso._archivos import Inventario, analizar, inventariar, limpiar, pasa_por_enlace

# ── Helpers ───────────────────────────────────────────────────────────────────


@dataclass(frozen=True)
class _Contexto:
    """Lo que necesita un control: los archivos ya inventariados y los parámetros."""

    directorio: Path
    inventario: Inventario
    umbral: int
    limite: Path | None


def _resultado(
    ctx: _Contexto, ext: str, hallazgos: list[str], no_analizados: list[str], **extra: object
) -> dict:
    """Resultado de un control que escanea archivos.

    Solo es ``ok`` si se analizó algo y no quedó ningún archivo sin analizar.
    """
    total = len(ctx.inventario.archivos[ext])
    no_analizados = [*ctx.inventario.ilegibles, *no_analizados]
    control: dict = {
        "estado": "ok",
        "hallazgos": hallazgos,
        "alcance": f"*{ext}",
        "archivos_analizados": max(total - len(no_analizados), 0),
        "no_analizados": no_analizados,
        **extra,
    }
    if hallazgos:
        control["estado"] = "fallo"
    elif no_analizados:
        control["estado"] = "error"
        control["error"] = f"{len(no_analizados)} elemento(s) sin analizar"
    elif total == 0:
        excluidos = ctx.inventario.excluidos[ext]
        control["estado"] = "advertencia"
        control["nota"] = f"Nada que comprobar: no hay archivos {ext} en el alcance" + (
            f" ({excluidos} excluido(s) por configuración)." if excluidos else "."
        )
    return control


def _sin_docstrings(codigo: str) -> str:
    """Devuelve el código con los docstrings blanqueados (mismo nº de caracteres/posiciones).

    Los docstrings son documentación: los emails o teléfonos de ejemplo que contienen
    no son datos personales reales. Si el código no parsea, se devuelve sin cambios.
    """
    try:
        arbol = ast.parse(codigo)
    except SyntaxError:
        return codigo

    lineas = codigo.splitlines(keepends=True)
    for nodo in ast.walk(arbol):
        docstring = _nodo_docstring(nodo)
        if docstring is None:
            continue
        # Blanquear las líneas del docstring preservando longitudes y saltos de línea
        fin = docstring.end_lineno if docstring.end_lineno is not None else docstring.lineno
        for i in range(docstring.lineno - 1, fin):
            original = lineas[i]
            salto = "\n" if original.endswith("\n") else ""
            lineas[i] = " " * (len(original) - len(salto)) + salto
    return "".join(lineas)


def _nodo_docstring(nodo: ast.AST) -> ast.Expr | None:
    """Devuelve la expresión docstring de un módulo/clase/función, o None."""
    if not isinstance(nodo, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
        return None
    cuerpo = nodo.body
    if not cuerpo:
        return None
    primero = cuerpo[0]
    es_str = isinstance(primero, ast.Expr) and isinstance(primero.value, ast.Constant)
    if es_str and isinstance(primero.value.value, str):  # type: ignore[attr-defined]
        return primero  # type: ignore[return-value]
    return None


# ── Controles individuales ────────────────────────────────────────────────────


def _control_secretos(ctx: _Contexto) -> dict:
    """ISO 27001 A.8.12 — Secretos hardcodeados en código fuente."""
    from kit_iso.seguridad.validador import ValidadorSeguridad

    return _resultado(
        ctx, ".py", *analizar(ctx.inventario, ".py", ValidadorSeguridad().analizar_codigo)
    )


def _control_cwe(ctx: _Contexto) -> dict:
    """ISO/IEC 5055 — Debilidades CWE detectadas via bandit."""
    from kit_iso.iso_5055 import AnalizadorISO5055

    inv = ctx.inventario
    if not inv.archivos[".py"]:
        return _resultado(ctx, ".py", [], [])
    r = AnalizadorISO5055().analizar_archivos(inv.archivos[".py"])
    if r.get("error"):
        return {"estado": "error", "hallazgos": [], "error": r["error"]}
    hallazgos = [
        f"{h['cwe']} — {h['descripcion'][:60]} ({inv.relativa(h['archivo'])}:{h['linea']})"
        for h in r["hallazgos_cwe"]
    ]
    extra = {
        "resumen_por_cwe": r["resumen_por_cwe"],
        "resumen_por_categoria": r["resumen_por_categoria"],
    }
    if r["supresiones_nosec"]:
        extra["nota"] = (
            f"El código silencia bandit con {r['supresiones_nosec']} comentario(s) nosec: revísalos."
        )
    fallidos = [f"{inv.relativa(f['archivo'])}: {f['motivo']}" for f in r["no_analizados"]]
    return _resultado(ctx, ".py", hallazgos, fallidos, **extra)


def _control_complejidad(ctx: _Contexto) -> dict:
    """ISO 25010 — Complejidad ciclomática de McCabe."""
    from kit_iso.calidad import HerramientasCalidad

    hc = HerramientasCalidad(umbral_complejidad=ctx.umbral)
    hc.medir_complejidad("")  # sin radon falla aquí, una vez, y no en silencio en cada archivo
    control = _resultado(
        ctx,
        ".py",
        *analizar(ctx.inventario, ".py", lambda c: hc.medir_complejidad(c)["sobre_umbral"]),
    )
    control["control"] = f"Complejidad ciclomática (umbral McCabe: {ctx.umbral})"
    return control


def _control_pii(ctx: _Contexto) -> dict:
    """ISO 27701 + GDPR — PII en código fuente.

    Los docstrings se excluyen del escaneo: sus emails/teléfonos son ejemplos de
    documentación, no datos personales reales.
    """
    from kit_iso.privacidad import DetectorPII

    det = DetectorPII()

    def buscar(codigo: str) -> list[str]:
        return [
            f"{h['tipo']} (pos. {h['posicion']})"
            for h in det.analizar(_sin_docstrings(codigo))["hallazgos"]
            if h["tipo"] != "password_log"  # ya cubierto por ISO 27001
        ]

    return _resultado(ctx, ".py", *analizar(ctx.inventario, ".py", buscar))


def _control_cra(ctx: _Contexto) -> dict:
    """CRA Art. 14 + ISO 29147 — Artefactos de divulgación."""
    buscar_en = perfiles.carpeta_y_padres(ctx.directorio, 2, ctx.limite)
    artefactos = {
        "SECURITY.md": ("SECURITY.md", "SECURITY"),
        ".well-known/security.txt": (".well-known/security.txt",),
        "pyproject.toml o requirements.txt (fuente SBOM)": ("pyproject.toml", "requirements.txt"),
    }
    faltan, en_padres = [], []
    for descripcion, nombres in artefactos.items():
        encontrado = next(
            (d / n for d in buscar_en for n in nombres if _con_contenido(d, n, ctx.limite)), None
        )
        if encontrado is None:
            faltan.append(f"Falta: {descripcion}")
        elif not encontrado.is_relative_to(ctx.directorio):
            en_padres.append(encontrado.name)
    control: dict = {"estado": "fallo" if faltan else "ok", "hallazgos": faltan}
    if en_padres:
        control["nota"] = f"Encontrado en una carpeta superior: {', '.join(en_padres)}."
    return control


def _con_contenido(carpeta: Path, nombre: str, limite: Path | None) -> bool:
    ruta = carpeta / nombre
    if limite is not None and pasa_por_enlace(carpeta, ruta):
        return False
    return ruta.is_file() and ruta.stat().st_size > 0


def _control_wcag(ctx: _Contexto) -> dict:
    """WCAG 2.1 / ISO 40500 — Accesibilidad HTML."""
    from kit_iso.accesibilidad import HerramientasAccesibilidad

    acc = HerramientasAccesibilidad()

    def validar(html: str) -> list[str]:
        return [
            f"[{h['criterio']}] {h['mensaje']}"
            for h in acc.validar_html_accesible(html)["hallazgos"]
        ]

    return _resultado(ctx, ".html", *analizar(ctx.inventario, ".html", validar))


# ── API pública ───────────────────────────────────────────────────────────────


# Cada control pertenece a un módulo del kit; `kit-iso.toml` decide qué módulos aplican.
# (módulo, norma, nombre del control, función)
_CONTROLES: tuple[tuple[str, str, str, Callable[[_Contexto], dict]], ...] = (
    ("seguridad", "ISO 27001 A.8.12", "Secretos hardcodeados en código fuente", _control_secretos),
    ("iso_5055", "ISO/IEC 5055", "Calidad de código — debilidades CWE (bandit)", _control_cwe),
    ("calidad", "ISO 25010 — Mantenibilidad", "Complejidad ciclomática", _control_complejidad),
    ("privacidad", "ISO 27701 + GDPR Art. 5", "PII en código fuente", _control_pii),
    (
        "cra",
        "CRA Art. 14 + ISO 29147",
        "Artefactos de divulgación de vulnerabilidades",
        _control_cra,
    ),
    ("accesibilidad", "WCAG 2.1 / ISO 40500", "Accesibilidad HTML", _control_wcag),
)

MODULOS_AUDITABLES: tuple[str, ...] = tuple(m for m, *_ in _CONTROLES)
CONTROLES_POR_MODULO: dict[str, list[dict[str, str]]] = {
    m: [{"norma": norma, "control": nombre}] for m, norma, nombre, _ in _CONTROLES
}


def _omitido(modulo: str, norma: str, nombre: str) -> dict:
    return {
        "norma": norma,
        "control": nombre,
        "modulo": modulo,
        "estado": "omitido",
        "hallazgos": [],
        "nota": f"No aplica a este proyecto: módulo '{modulo}' no activo en kit-iso.toml.",
    }


def _ejecutar_control(
    modulo: str, norma: str, nombre: str, fn: Callable[[_Contexto], dict], ctx: _Contexto
) -> dict:
    """Ejecuta un control y sanea los textos que proceden del proyecto auditado."""
    control: dict = {"norma": norma, "control": nombre, "modulo": modulo}
    try:
        control.update(fn(ctx))
    # Un control roto se informa como error, no detiene al resto.
    except Exception as e:  # noqa: BLE001
        control.update(estado="error", hallazgos=[], error=limpiar(str(e)))
    for clave in ("hallazgos", "no_analizados"):
        if clave in control:
            control[clave] = [limpiar(h) for h in control[clave]]
    return control


def _resumen(controles: list[dict]) -> dict:
    estados = [c["estado"] for c in controles]
    return {
        "total_controles": len(controles),
        "pasados": estados.count("ok"),
        "fallidos": estados.count("fallo") + estados.count("error"),
        "advertencias": estados.count("advertencia"),
        "omitidos": estados.count("omitido"),
    }


def _alcance(ctx: _Contexto, excluir: list[str]) -> dict:
    return {
        "excluir": [limpiar(g) for g in excluir],
        "umbral_complejidad": ctx.umbral,
        "enlaces_no_seguidos": [limpiar(e) for e in ctx.inventario.enlaces],
    }


def ejecutar_auditoria(
    directorio: Path | str,
    umbral_complejidad: int = 10,
    excluir: list[str] | None = None,
    modulos: Iterable[str] | None = None,
    limite: Path | str | None = None,
) -> dict:
    """Ejecuta los controles automatizados sobre *directorio*.

    Args:
        directorio: raíz a auditar.
        umbral_complejidad: complejidad ciclomática máxima aceptable (McCabe).
        excluir: globs de rutas relativas a saltar (p.ej. ``["ejemplos/*", "*_demo.py"]``).
            Aplica a todos los controles que escanean archivos (bandit incluido);
            no al de artefactos CRA.
        modulos: módulos del kit activos (normalmente los de ``kit-iso.toml``). Los controles
            de módulos no activos se registran con estado ``"omitido"``: siguen en el informe
            para que quede constancia de que no aplican, pero no cuentan como fallo.
            ``None`` ejecuta todos.
        limite: carpeta por encima de la cual no se buscan artefactos. ``None`` mantiene la
            búsqueda en padres. Los enlaces que haya dentro de *directorio* no se siguen: se
            declaran. Con *limite* tampoco valen como artefactos CRA.

    Returns:
        {
            "version_kit": "1.2.0",
            "timestamp": "2026-09-15T...",
            "directorio": "/ruta/absoluta",
            "modulos": ["calidad", "seguridad", ...],
            "resumen": {"total_controles": 6, "pasados": 4, "fallidos": 1,
                        "advertencias": 0, "omitidos": 1},
            "controles": [{"norma": ..., "control": ..., "modulo": ..., "estado": ...,
                           "hallazgos": [...]}, ...],
            "alcance": {"excluir": [...], "umbral_complejidad": 10, "enlaces_no_seguidos": [...]}
        }

    Raises:
        NotADirectoryError: si *directorio* no es una carpeta.
    """
    directorio = Path(directorio).resolve()
    if not directorio.is_dir():
        raise NotADirectoryError(f"'{directorio}' no es un directorio.")
    activos = None if modulos is None else set(modulos)
    excluir = list(excluir or [])
    ctx = _Contexto(
        directorio,
        inventariar(directorio, excluir, (".py", ".html")),
        umbral_complejidad,
        Path(limite).resolve() if limite is not None else None,
    )
    controles = [
        (
            _ejecutar_control(modulo, norma, nombre, fn, ctx)
            if activos is None or modulo in activos
            else _omitido(modulo, norma, nombre)
        )
        for modulo, norma, nombre, fn in _CONTROLES
    ]

    return {
        "version_kit": __version__,
        "timestamp": datetime.now(UTC).isoformat(),
        "directorio": str(directorio),
        "modulos": sorted(activos) if activos is not None else sorted(MODULOS_AUDITABLES),
        "resumen": _resumen(controles),
        "controles": controles,
        "alcance": _alcance(ctx, excluir),
    }


def _pendientes(cfg: perfiles.Configuracion | None, modulos: Iterable[str] | None) -> list[str]:
    """Normas que el proyecto necesita y el kit aún no implementa, sin repetir."""
    pedidas = [m for m in modulos or [] if m in perfiles.MODULOS_PENDIENTES]
    return list(dict.fromkeys([*(cfg.pendientes if cfg else []), *pedidas]))


def auditar_proyecto(
    directorio: Path | str,
    ruta_config: Path | None = None,
    cfg: perfiles.Configuracion | None = None,
    umbral_complejidad: int | None = None,
    excluir: list[str] | None = None,
    modulos: Iterable[str] | None = None,
    limite: Path | None = None,
) -> dict:
    """Audita con la configuración de `kit-iso.toml`; los argumentos explícitos prevalecen.

    Es la entrada común de la CLI y del servidor MCP. Al resultado de `ejecutar_auditoria` le
    añade ``revision_manual`` y ``pendientes`` (lo que ningún control ha comprobado) y ``config``.
    """
    from kit_iso.catalogo import revision_manual  # el catálogo se deriva de los controles

    if cfg is not None:
        if umbral_complejidad is None:
            umbral_complejidad = cfg.umbral_complejidad
        excluir = excluir or cfg.excluir
        modulos = cfg.modulos if modulos is None else modulos
    activos = list(perfiles.MODULOS) if modulos is None else list(modulos)

    resultados = ejecutar_auditoria(
        directorio,
        umbral_complejidad=10 if umbral_complejidad is None else umbral_complejidad,
        excluir=excluir,
        modulos=modulos,
        limite=limite,
    )
    resultados["revision_manual"] = revision_manual(activos)
    resultados["pendientes"] = _pendientes(cfg, modulos)
    if ruta_config is not None:
        resultados["config"] = str(ruta_config)
    return resultados


def _codigo(texto: str) -> str:
    """Texto del proyecto como código en línea: ni Markdown ni HTML se interpretan."""
    return "`" + limpiar(texto).replace("`", "'") + "`"


def generar_markdown(resultados: dict) -> str:
    """Convierte un dict de resultados en un informe Markdown."""
    _ICONO = {"ok": "✅", "fallo": "❌", "error": "⚠️", "advertencia": "⚠️", "omitido": "⏭️"}

    lineas = [
        f"# Informe de Auditoría — kit-iso v{resultados['version_kit']}",
        "",
        f"**Directorio auditado:** `{resultados['directorio']}`  ",
        f"**Fecha:** {resultados['timestamp'][:10]}  ",
        "",
        "## Resumen ejecutivo",
        "",
        "| Norma | Control | Estado |",
        "|-------|---------|--------|",
    ]

    for c in resultados["controles"]:
        icono = _ICONO.get(c["estado"], "❓")
        lineas.append(f"| {c['norma']} | {c['control']} | {icono} {c['estado']} |")

    r = resultados["resumen"]
    omitidos = r.get("omitidos", 0)
    aplicables = r["total_controles"] - omitidos
    resumen_linea = (
        f"> **{r['pasados']}/{aplicables} controles pasados** — "
        f"Fallidos: {r['fallidos']} · Advertencias: {r['advertencias']}"
    )
    if omitidos:
        resumen_linea += f" · Omitidos (no aplican): {omitidos}"
    lineas += [
        "",
        resumen_linea,
        "",
        "---",
        "",
    ]

    for c in resultados["controles"]:
        lineas += _seccion_control(c, _ICONO.get(c["estado"], "❓"))
    lineas += _seccion_alcance(resultados)

    return "\n".join(lineas)


def _seccion_control(c: dict, icono: str) -> list[str]:
    lineas = [f"## {icono} {c['norma']} — {c['control']}", ""]
    if nota := c.get("nota"):
        lineas += [f"_{nota}_", ""]
    if c["estado"] == "omitido":
        return lineas + [""]
    if c.get("error"):
        lineas += [f"> **Error al ejecutar el control:** `{c['error']}`", ""]
    elif c.get("hallazgos"):
        lineas += [f"- {_codigo(h)}" for h in c["hallazgos"]]
    elif c["estado"] == "ok":
        lineas.append("_Sin hallazgos — control superado._")
    return [*lineas, *_detalles_control(c), ""]


def _detalles_control(c: dict) -> list[str]:
    lineas = []
    if sin_analizar := c.get("no_analizados"):
        lineas += ["", "**Sin analizar:**", *(f"- {_codigo(a)}" for a in sin_analizar)]
    if resumen_cwe := c.get("resumen_por_cwe"):
        lineas += ["", "**Resumen por CWE:**"]
        lineas += [f"- `{cwe}`: {n} hallazgo(s)" for cwe, n in sorted(resumen_cwe.items())]
    return lineas


def _seccion_alcance(resultados: dict) -> list[str]:
    """Lo que la auditoría ha dejado fuera o no ha comprobado."""
    lineas = []
    if manual := resultados.get("revision_manual"):
        lineas += [
            "## Revisión manual pendiente",
            "",
            "_Ningún control automatizado lo comprueba._",
        ]
        lineas += [
            "",
            *(f"- **{m['modulo']}** ({m['norma']}): {m['comprobar']}" for m in manual),
            "",
        ]
    if pendientes := resultados.get("pendientes"):
        lineas += [f"**Normas sin implementar en el kit:** {', '.join(pendientes)}", ""]
    alcance = resultados.get("alcance", {})
    fuera = [f"- Excluido: {_codigo(g)}" for g in alcance.get("excluir", [])]
    fuera += [f"- Enlace no seguido: {_codigo(e)}" for e in alcance.get("enlaces_no_seguidos", [])]
    if fuera:
        lineas += ["## Fuera del alcance", "", *fuera, ""]
    return lineas
