"""Lectura segura del proyecto auditado, que se trata como contenido no confiable.

No sigue enlaces, limita el tamaño y deja constancia de lo que no se ha podido leer: un control
solo puede dar «ok» sobre lo que ha analizado de verdad.
"""

from __future__ import annotations

import codecs
import os
import stat
import unicodedata
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from fnmatch import fnmatch
from pathlib import Path

MAX_BYTES = 2_000_000
_REPARSE_JUNCTION = 0xA0000003  # IO_REPARSE_TAG_MOUNT_POINT


def es_enlace(ruta: str | Path) -> bool:
    """True si es enlace simbólico o junction de Windows (que `is_symlink` no reconoce)."""
    try:
        info = os.lstat(ruta)
    except OSError:
        return False
    return stat.S_ISLNK(info.st_mode) or getattr(info, "st_reparse_tag", 0) == _REPARSE_JUNCTION


def pasa_por_enlace(raiz: Path, ruta: Path) -> bool:
    """True si algún tramo de *ruta* por debajo de *raiz* es un enlace.

    Baja carpeta a carpeta y para en el primero: así nunca se visita su destino, que podría ser
    una ruta de red (``\\\\servidor\\x``) y abrir una conexión con solo consultarla.
    """
    actual = raiz
    for tramo in ruta.relative_to(raiz).parts:
        actual /= tramo
        if es_enlace(actual):
            return True
    return False


def leer(ruta: Path) -> str:
    """Texto de un archivo normal de hasta `MAX_BYTES`. ValueError si no lo es o lo supera."""
    info = ruta.stat()
    if not stat.S_ISREG(info.st_mode):
        raise ValueError("no es un archivo normal")
    if info.st_size > MAX_BYTES:
        raise ValueError(f"supera el máximo de {MAX_BYTES // 1_000_000} MB")
    datos = ruta.read_bytes()
    if datos.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        return datos.decode("utf-16")
    try:
        return datos.decode("utf-8-sig")
    except UnicodeDecodeError:
        return datos.decode("latin-1")


def limpiar(texto: str, maximo: int = 200) -> str:
    """Una sola línea, sin caracteres de control ni invisibles, y con longitud limitada."""
    visible = "".join(" " if unicodedata.category(c)[0] in "CZ" else c for c in texto[: maximo * 4])
    visible = " ".join(visible.split())
    return visible if len(visible) <= maximo else visible[: maximo - 1] + "…"


@dataclass
class Inventario:
    """Archivos de un proyecto por extensión, y lo que se ha dejado fuera."""

    raiz: Path
    archivos: dict[str, list[Path]] = field(default_factory=dict)
    excluidos: dict[str, int] = field(default_factory=dict)
    enlaces: list[str] = field(default_factory=list)
    ilegibles: list[str] = field(default_factory=list)

    def relativa(self, ruta: str | Path) -> str:
        ruta = Path(ruta)
        return (
            ruta.relative_to(self.raiz).as_posix() if ruta.is_relative_to(self.raiz) else str(ruta)
        )


def _excluido(rel: str, globs: list[str]) -> bool:
    return any(fnmatch(rel, g) for g in globs)


def _podar_enlaces(actual: str, carpetas: list[str], inv: Inventario) -> None:
    """Quita de *carpetas* los enlaces (os.walk ya no entra en ellos) y los anota."""
    for nombre in sorted(carpetas):
        ruta = Path(actual, nombre)
        if es_enlace(ruta):
            carpetas.remove(nombre)
            inv.enlaces.append(inv.relativa(ruta))
    carpetas.sort()


def _clasificar(ruta: Path, inv: Inventario, globs: list[str]) -> None:
    ext = ruta.suffix.lower()
    if ext not in inv.archivos:
        return
    rel = inv.relativa(ruta)
    if _excluido(rel, globs):
        inv.excluidos[ext] += 1
    elif es_enlace(ruta):
        inv.enlaces.append(rel)
    else:
        inv.archivos[ext].append(ruta)


def inventariar(
    raiz: Path, excluir: Iterable[str] | None, extensiones: Iterable[str]
) -> Inventario:
    """Recorre *raiz* sin seguir enlaces.

    Los globs de *excluir* se comparan con la ruta relativa en formato POSIX
    (p. ej. ``ejemplos/*``, ``*_test.py``).
    """
    globs = list(excluir or [])
    inv = Inventario(raiz)
    for ext in extensiones:
        inv.archivos[ext] = []
        inv.excluidos[ext] = 0

    def ilegible(error: OSError) -> None:
        inv.ilegibles.append(f"{inv.relativa(error.filename)}: carpeta ilegible")

    for actual, carpetas, nombres in os.walk(raiz, onerror=ilegible):
        _podar_enlaces(actual, carpetas, inv)
        for nombre in sorted(nombres):
            _clasificar(Path(actual, nombre), inv, globs)
    inv.enlaces = [
        e for e in inv.enlaces if not _excluido(e, globs) and not _excluido(f"{e}/x", globs)
    ]
    return inv


def analizar(
    inv: Inventario, ext: str, funcion: Callable[[str], Iterable[str]]
) -> tuple[list[str], list[str]]:
    """Aplica *funcion* al texto de cada archivo. Devuelve (hallazgos, archivos no analizados)."""
    hallazgos: list[str] = []
    fallidos: list[str] = []
    for ruta in inv.archivos[ext]:
        rel = inv.relativa(ruta)
        try:
            hallazgos += [f"{rel}: {h}" for h in funcion(leer(ruta))]
        # Cualquier fallo de un analizador con contenido ajeno se declara; nunca se traga.
        except Exception as e:  # noqa: BLE001
            motivo = str(e) if type(e) is ValueError else type(e).__name__
            fallidos.append(f"{rel}: {motivo}")
    return hallazgos, fallidos
