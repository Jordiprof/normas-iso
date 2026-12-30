"""Triaje, perfiles y configuración por proyecto (`kit-iso.toml`).

Decide **qué módulos del kit aplican** a un proyecto concreto. El triaje nunca adivina
en silencio: cada respuesta puede pre-rellenarse con heurísticas (`detectar`) pero se
guarda junto a su justificación, para que quede escrito por qué cada módulo está o no.
"""

from __future__ import annotations

import json
import tomllib
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from kit_iso import __version__
from kit_iso._archivos import es_enlace, leer, limpiar, recorrer

NOMBRE_CONFIG = "kit-iso.toml"

# ── Módulos ───────────────────────────────────────────────────────────────────

MODULOS: dict[str, str] = {
    "seguridad": "ISO 27001 — secretos, cifrado, hashing, headers, TLS",
    "calidad": "ISO 25010 — complejidad ciclomática, cobertura, rendimiento",
    "iso_5055": "ISO/IEC 5055 — debilidades CWE (bandit)",
    "accesibilidad": "ISO 40500 / WCAG 2.1 — accesibilidad HTML",
    "usabilidad": "ISO 9241 — validación de inputs y métricas de usabilidad",
    "base_datos": "ISO 27001 — acceso seguro a base de datos",
    "privacidad": "ISO 27701 + RGPD — PII, enmascarado de logs, cloud",
    "ai_act": "AI Act + ISO 42001/23894 — transparencia y gobernanza IA",
    "cra": "CRA + ISO 29147/30111 — SBOM y divulgación de vulnerabilidades",
    "iso_25012": "ISO/IEC 25012 — calidad de datos",
    "ens": "ENS (RD 311/2022) — PENDIENTE en el kit",
}

MODULOS_BASE: tuple[str, ...] = ("seguridad", "calidad", "iso_5055")
MODULOS_PENDIENTES: frozenset[str] = frozenset({"ens"})

# ── Detección (heurísticas) ───────────────────────────────────────────────────

_IGNORAR_DIRS = {
    ".git",
    ".hg",
    ".svn",
    "node_modules",
    "venv",
    ".venv",
    "env",
    "__pycache__",
    "dist",
    "build",
    ".tox",
    ".mypy_cache",
    ".ruff_cache",
    "site-packages",
}
# Lo mismo, como globs para `excluir` (en la raíz y anidado).
EXCLUSIONES_HABITUALES: tuple[str, ...] = tuple(
    g for d in sorted(_IGNORAR_DIRS) for g in (f"{d}/*", f"*/{d}/*")
)
_ARCHIVOS_DEPS = (
    "pyproject.toml",
    "requirements.txt",
    "requirements-dev.txt",
    "setup.py",
    "setup.cfg",
    "Pipfile",
    "package.json",
    "environment.yml",
)
_MAX_ARCHIVOS = 5000


@dataclass
class Indicadores:
    """Resumen barato del proyecto sobre el que se aplican las heurísticas."""

    extensiones: dict[str, int] = field(default_factory=dict)
    directorios: set[str] = field(default_factory=set)
    dependencias: str = ""  # texto en minúsculas de los archivos de dependencias
    raiz: set[str] = field(default_factory=set)  # nombres de archivo en la raíz
    parcial: bool = False  # se alcanzó el límite de archivos


def indicadores(directorio: Path | str) -> Indicadores:
    """Recorre el proyecto una sola vez y recoge extensiones, directorios y dependencias."""
    directorio = Path(directorio)
    ind = Indicadores()
    ind.raiz = {p.name for p in directorio.iterdir()} if directorio.is_dir() else set()

    _recorrer(directorio, ind)
    return ind


def _texto_o_vacio(ruta: Path) -> str:
    """Para heurísticas: un archivo ilegible o enorme no aporta indicios, no detiene el triaje."""
    try:
        return leer(ruta)
    except (OSError, ValueError):
        return ""


def _anotar_archivo(ruta: Path, ind: Indicadores) -> None:
    if ruta.name in _ARCHIVOS_DEPS:  # también en subcarpetas: monorepos
        ind.dependencias += _texto_o_vacio(ruta).lower() + "\n"
    if ext := ruta.suffix.lower():
        ind.extensiones[ext] = ind.extensiones.get(ext, 0) + 1


def _recorrer(directorio: Path, ind: Indicadores) -> None:
    """Cuenta extensiones y directorios saltando venv, node_modules, ocultos, etc."""
    vistos = 0
    pila = [directorio]
    while pila and vistos < _MAX_ARCHIVOS:
        actual = pila.pop()
        try:
            hijos = list(actual.iterdir())
        except OSError:
            continue
        for h in hijos:
            if es_enlace(h):  # podría salir del proyecto o formar un ciclo
                continue
            if h.is_dir():
                if h.name not in _IGNORAR_DIRS and not h.name.startswith("."):
                    ind.directorios.add(h.name.lower())
                    pila.append(h)
                continue
            vistos += 1
            _anotar_archivo(h, ind)
    ind.parcial = bool(pila)


def _deps(ind: Indicadores, *nombres: str) -> list[str]:
    return [n for n in nombres if n in ind.dependencias]


def _detectar_web(ind: Indicadores) -> tuple[bool, str]:
    html = ind.extensiones.get(".html", 0) + ind.extensiones.get(".jinja", 0)
    frameworks = _deps(
        ind, "flask", "django", "fastapi", "jinja2", "react", "vue", "svelte", "next"
    )
    if html or "templates" in ind.directorios or frameworks:
        partes = []
        if html:
            partes.append(f"{html} archivo(s) .html")
        if "templates" in ind.directorios:
            partes.append("carpeta templates/")
        if frameworks:
            partes.append("dependencias: " + ", ".join(frameworks))
        return True, "; ".join(partes)
    return False, "sin .html, templates/ ni frameworks web"


def _detectar_bd(ind: Indicadores) -> tuple[bool, str]:
    drivers = _deps(
        ind, "psycopg", "sqlalchemy", "mysql", "sqlite", "prisma", "pymongo", "asyncpg", "peewee"
    )
    sql = ind.extensiones.get(".sql", 0)
    if drivers or sql:
        partes = []
        if drivers:
            partes.append("dependencias: " + ", ".join(drivers))
        if sql:
            partes.append(f"{sql} archivo(s) .sql")
        return True, "; ".join(partes)
    return False, "sin drivers de BD ni archivos .sql"


def _detectar_datos_personales(directorio: Path, ind: Indicadores) -> tuple[bool, str]:
    """Busca campos típicos de PII en código y esquemas (no datos reales: nombres de campo)."""
    import re

    patron = re.compile(
        r"\b(email|correo|dni|nif|nie|telefono|phone|iban|direccion|address)\b", re.IGNORECASE
    )
    coincidencias: list[str] = []
    for ext in (".py", ".ts", ".js", ".sql", ".prisma", ".json", ".yaml", ".yml"):
        for f in _archivos_por_extension(directorio, ext, limite=400):
            if patron.search(_texto_o_vacio(f)):
                coincidencias.append(f.relative_to(directorio).as_posix())
                if len(coincidencias) >= 5:
                    break
        if len(coincidencias) >= 5:
            break
    if coincidencias:
        return True, "campos de datos personales en: " + ", ".join(coincidencias)
    return False, "sin campos típicos de datos personales (email, dni, teléfono...)"


def _detectar_ia(ind: Indicadores) -> tuple[bool, str]:
    libs = _deps(
        ind,
        "openai",
        "anthropic",
        "langchain",
        "langgraph",
        "transformers",
        "torch",
        "ollama",
        "google-genai",
        "litellm",
        "llama",
    )
    if libs:
        return True, "dependencias de IA: " + ", ".join(libs)
    return False, "sin librerías de IA/LLM en las dependencias"


def _detectar_producto(ind: Indicadores) -> tuple[bool, str]:
    partes = []
    if "[project]" in ind.dependencias or "setup.py" in ind.raiz:
        partes.append("paquete Python distribuible (pyproject/setup.py)")
    if '"bin"' in ind.dependencias:
        partes.append("package.json con bin")
    if "Dockerfile" in ind.raiz:
        partes.append("Dockerfile")
    if partes:
        return True, "; ".join(partes)
    return False, "sin empaquetado ni Dockerfile: no parece un producto distribuido"


def _detectar_datasets(ind: Indicadores) -> tuple[bool, str]:
    libs = _deps(ind, "pandas", "polars", "pyarrow", "duckdb", "scikit-learn", "sklearn")
    datos = ind.extensiones.get(".csv", 0) + ind.extensiones.get(".parquet", 0)
    if libs or datos:
        partes = []
        if libs:
            partes.append("dependencias: " + ", ".join(libs))
        if datos:
            partes.append(f"{datos} archivo(s) .csv/.parquet")
        return True, "; ".join(partes)
    return False, "sin librerías de datos ni archivos .csv/.parquet"


def _archivos_por_extension(directorio: Path, ext: str, limite: int) -> list[Path]:
    encontrados: list[Path] = []
    for actual, carpetas, archivos, _enlaces in recorrer(directorio):
        carpetas[:] = [c for c in carpetas if c not in _IGNORAR_DIRS and not c.startswith(".")]
        for nombre in archivos:
            ruta = Path(actual, nombre)
            if ruta.suffix.lower() != ext:
                continue
            encontrados.append(ruta)
            if len(encontrados) >= limite:
                return encontrados
    return encontrados


# ── Preguntas del triaje ──────────────────────────────────────────────────────


@dataclass(frozen=True)
class Pregunta:
    id: str
    texto: str
    modulos: tuple[str, ...]
    detector: Callable[[Path, Indicadores], tuple[bool, str]] | None = None


PREGUNTAS: tuple[Pregunta, ...] = (
    Pregunta(
        "web",
        "¿Tiene interfaz web / HTML?",
        ("accesibilidad", "usabilidad"),
        lambda _d, i: _detectar_web(i),
    ),
    Pregunta("base_datos", "¿Usa base de datos?", ("base_datos",), lambda _d, i: _detectar_bd(i)),
    Pregunta(
        "datos_personales", "¿Trata datos personales?", ("privacidad",), _detectar_datos_personales
    ),
    Pregunta("ia", "¿Usa IA / LLM?", ("ai_act",), lambda _d, i: _detectar_ia(i)),
    Pregunta(
        "producto",
        "¿Se distribuye como producto con software (CRA)?",
        ("cra",),
        lambda _d, i: _detectar_producto(i),
    ),
    Pregunta(
        "datasets",
        "¿Trabaja con datasets / analítica?",
        ("iso_25012",),
        lambda _d, i: _detectar_datasets(i),
    ),
    Pregunta("sector_publico", "¿Es para el sector público español (ENS)?", ("ens",), None),
)

PERFILES: dict[str, dict[str, bool]] = {
    "minimo": {},
    "web": {"web": True, "datos_personales": True},
    "api-datos-personales": {"base_datos": True, "datos_personales": True},
    "agente-llm": {"ia": True, "datos_personales": True},
    "producto-cra": {"producto": True},
    "sector-publico": {"web": True, "datos_personales": True, "sector_publico": True},
}


@dataclass
class Respuesta:
    valor: bool
    justificacion: str = ""


def detectar(directorio: Path | str) -> dict[str, Respuesta]:
    """Pre-rellena el triaje con heurísticas. Cada respuesta lleva su evidencia."""
    directorio = Path(directorio)
    ind = indicadores(directorio)
    respuestas: dict[str, Respuesta] = {}
    for p in PREGUNTAS:
        if p.detector is None:
            respuestas[p.id] = Respuesta(
                False, "no detectable automáticamente; confirmar con el responsable"
            )
        else:
            valor, evidencia = p.detector(directorio, ind)
            if ind.parcial and not valor:
                evidencia += f" (búsqueda parcial: más de {_MAX_ARCHIVOS} archivos; confírmalo)"
            respuestas[p.id] = Respuesta(valor, evidencia)
    return respuestas


def respuestas_de_perfil(perfil: str) -> dict[str, Respuesta]:
    if perfil not in PERFILES:
        raise ValueError(f"Perfil desconocido: {perfil!r}. Disponibles: {', '.join(PERFILES)}")
    activas = PERFILES[perfil]
    return {p.id: Respuesta(activas.get(p.id, False), f"perfil '{perfil}'") for p in PREGUNTAS}


def modulos_desde_respuestas(respuestas: dict[str, Respuesta]) -> tuple[list[str], list[str]]:
    """Traduce respuestas → (módulos activos, módulos pendientes en el kit)."""
    activos: list[str] = list(MODULOS_BASE)
    pendientes: list[str] = []
    for p in PREGUNTAS:
        r = respuestas.get(p.id)
        if not (r and r.valor):
            continue
        for m in p.modulos:
            if m in MODULOS_PENDIENTES:
                if m not in pendientes:
                    pendientes.append(m)
            elif m not in activos:
                activos.append(m)
    return activos, pendientes


# ── Configuración ─────────────────────────────────────────────────────────────


@dataclass
class Configuracion:
    modulos: list[str]
    pendientes: list[str] = field(default_factory=list)
    perfil: str = "personalizado"
    umbral_complejidad: int = 10
    excluir: list[str] = field(default_factory=list)
    triaje: dict[str, Respuesta] = field(default_factory=dict)
    version: str = __version__

    @classmethod
    def desde_respuestas(
        cls,
        respuestas: dict[str, Respuesta],
        perfil: str = "personalizado",
        umbral_complejidad: int = 10,
        excluir: list[str] | None = None,
    ) -> Configuracion:
        modulos, pendientes = modulos_desde_respuestas(respuestas)
        return cls(
            modulos=modulos,
            pendientes=pendientes,
            perfil=perfil,
            umbral_complejidad=umbral_complejidad,
            excluir=list(excluir or []),
            triaje=dict(respuestas),
        )


def _toml_str(valor: str) -> str:
    return json.dumps(valor, ensure_ascii=False)


def _toml_lista(valores: list[str]) -> str:
    return "[" + ", ".join(_toml_str(v) for v in valores) + "]"


def a_toml(cfg: Configuracion) -> str:
    """Serializa la configuración (formato plano; sin dependencia de escritura TOML)."""
    lineas = [
        "# Configuración de kit-iso — generada por `kit-iso init`.",
        "# Lista los módulos del kit que aplican a ESTE proyecto y por qué. Se commitea.",
        "",
        "[kit-iso]",
        f"version = {_toml_str(cfg.version)}",
        f"perfil = {_toml_str(cfg.perfil)}",
        f"modulos = {_toml_lista(cfg.modulos)}",
        f"pendientes = {_toml_lista(cfg.pendientes)}",
        f"umbral_complejidad = {cfg.umbral_complejidad}",
        f"excluir = {_toml_lista(cfg.excluir)}",
    ]
    if cfg.triaje:
        lineas += ["", "[kit-iso.triaje]"]
        for p in PREGUNTAS:
            r = cfg.triaje.get(p.id)
            if r is None:
                continue
            valor = "true" if r.valor else "false"
            lineas.append(
                f"{p.id} = {{ valor = {valor}, justificacion = {_toml_str(r.justificacion)} }}"
            )
    return "\n".join(lineas) + "\n"


def guardar(cfg: Configuracion, ruta: Path | str) -> Path:
    ruta = Path(ruta)
    ruta.write_text(a_toml(cfg), encoding="utf-8")
    return ruta


def _lista_textos(seccion: dict, clave: str, ruta: Path) -> list[str]:
    """Lista de textos de la configuración. ``list("a/*")`` la partiría en letras: se rechaza."""
    valor = seccion.get(clave, [])
    if not isinstance(valor, list) or not all(isinstance(v, str) for v in valor):
        raise ValueError(f"{ruta}: '{clave}' debe ser una lista de textos")
    return valor


def _validar_modulos(modulos: list[str], ruta: Path) -> None:
    desconocidos = [limpiar(m, 40) for m in modulos if m not in MODULOS]
    if desconocidos:
        raise ValueError(f"{ruta}: módulos desconocidos: {', '.join(desconocidos)}")


def _glob_valido(glob: str) -> bool:
    """Solo rutas relativas al proyecto: ni absolutas, ni de red, ni con ``..``."""
    return bool(glob) and glob[0] not in "/\\" and ":" not in glob and ".." not in glob


def _umbral(seccion: dict, ruta: Path) -> int:
    umbral = seccion.get("umbral_complejidad", 10)
    if type(umbral) is not int or umbral < 1:
        raise ValueError(f"{ruta}: 'umbral_complejidad' debe ser un entero positivo")
    return umbral


def _respuestas(seccion: dict, ruta: Path) -> dict[str, Respuesta]:
    triaje = seccion.get("triaje", {})
    if not isinstance(triaje, dict):
        raise ValueError(f"{ruta}: [kit-iso.triaje] no es una tabla")  # noqa: TRY004
    return {
        k: Respuesta(v.get("valor") is True, str(v.get("justificacion", "")))
        for k, v in triaje.items()
        if isinstance(v, dict)
    }


def cargar(ruta: Path | str) -> Configuracion:
    """Lee un `kit-iso.toml`. Lanza ValueError si está mal formado.

    El archivo lo aporta el proyecto auditado: un error de tipos se rechaza en vez de
    interpretarse, porque podría vaciar la auditoría y dejarla en verde.
    """
    ruta = Path(ruta)
    seccion = tomllib.loads(leer(ruta)).get("kit-iso")
    if not isinstance(seccion, dict):
        # Error de formato del archivo, no de tipo de un argumento.
        raise ValueError(f"{ruta}: falta la sección [kit-iso]")  # noqa: TRY004
    modulos = _lista_textos(seccion, "modulos", ruta)
    if not modulos:
        raise ValueError(f"{ruta}: 'modulos' falta o está vacío; no se auditaría nada")
    pendientes = _lista_textos(seccion, "pendientes", ruta)
    _validar_modulos([*modulos, *pendientes], ruta)
    excluir = _lista_textos(seccion, "excluir", ruta)
    if malos := [limpiar(g, 60) for g in excluir if not _glob_valido(g)]:
        raise ValueError(f"{ruta}: 'excluir' solo admite rutas relativas: {', '.join(malos)}")
    return Configuracion(
        modulos=modulos,
        pendientes=pendientes,
        perfil=str(seccion.get("perfil", "personalizado")),
        umbral_complejidad=_umbral(seccion, ruta),
        excluir=excluir,
        triaje=_respuestas(seccion, ruta),
        version=str(seccion.get("version", "")),
    )


def carpeta_y_padres(directorio: Path, niveles: int, limite: Path | None = None) -> list[Path]:
    """*directorio* y hasta *niveles* padres, sin subir por encima de *limite* si se indica."""
    carpetas = [directorio, *directorio.parents[:niveles]]
    return [c for c in carpetas if limite is None or c.is_relative_to(limite)]


def localizar(directorio: Path | str, limite: Path | None = None) -> Path | None:
    """Devuelve la ruta de `kit-iso.toml` buscando en *directorio* y sus padres (hasta 3).

    Con *limite* (ruta resuelta) no se busca por encima de esa carpeta ni se siguen enlaces: si
    la configuración que tocaría usar es uno, ValueError. Seguir buscando auditaría con otra.
    """
    actual = Path(directorio).resolve()
    for candidato in carpeta_y_padres(actual, 3, limite.resolve() if limite else None):
        f = candidato / NOMBRE_CONFIG
        if limite is not None and es_enlace(f):
            raise ValueError(f"{f} es un enlace y no se sigue. Pon en su lugar el archivo real.")
        if f.is_file():
            return f
    return None
