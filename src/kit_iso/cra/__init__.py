"""Cyber Resilience Act (CRA, Reg. EU 2024/2847) + ISO 29147/30111 — SBOM, divulgación de vulnerabilidades, secure-by-design."""

import json
import re
import tomllib
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path
from typing import ClassVar

from kit_iso._archivos import leer, limpiar

# ── SBOM (CRA Art. 13.5) ──────────────────────────────────────────────────────


# Nombre, extras y especificador de una dependencia PEP 508; el marcador (`; ...`) se descarta.
_DEPENDENCIA = re.compile(r"([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*([^;]*)")
_ESPECIFICADOR = re.compile(r"\(?\s*[=~!<>][A-Za-z0-9.*+!_=~<>,\s-]{0,120}\)?")
_VERSION_EXACTA = re.compile(r"={2,3}\s*([A-Za-z0-9.!+_-]+)")


def _componente(nombre: str, version: str | None, rango: str = "", opcional: bool = False) -> dict:
    """Componente CycloneDX. Sin versión exacta no se inventa: el rango va en `properties`."""
    purl = "pkg:pypi/" + re.sub(r"[-_.]+", "-", nombre).lower()
    comp: dict = {"type": "library", "name": nombre}
    if version:
        comp["version"] = version
        purl += f"@{version}"
    comp["purl"] = purl
    if opcional:
        comp["scope"] = "optional"
    if rango and not version:
        comp["properties"] = [{"name": "kit-iso:rango", "value": rango}]
    return comp


def _parsear_dependencia(texto: str, opcional: bool = False) -> dict | None:
    """Convierte ``nombre[extra]>=1.0; marcador`` en componente; None si no es una dependencia."""
    m = _DEPENDENCIA.fullmatch(texto.split(";", 1)[0].strip())
    if not m:
        return None
    nombre, espec = m.group(1), m.group(2).strip()
    if espec.startswith("@"):
        # La URL puede llevar credenciales: se anota que existe, no se copia.
        return _componente(nombre, None, "referencia directa (URL)", opcional)
    if espec and not _ESPECIFICADOR.fullmatch(espec):
        return None
    exacta = _VERSION_EXACTA.fullmatch(espec)
    return _componente(nombre, exacta.group(1) if exacta else None, espec, opcional)


def _describir_ignorada(linea: str) -> str:
    """Qué era la línea, sin copiar URLs: pueden llevar credenciales en cualquier parte."""
    if linea.startswith("-"):
        opcion = re.split(r"[\s=]", linea, maxsplit=1)[0]
        return limpiar(linea) if opcion in ("-r", "-c") and "://" not in linea else opcion
    return "referencia directa (URL)" if "://" in linea else limpiar(linea)


def _lineas_requirements(texto: str) -> list[str]:
    """Líneas útiles: une continuaciones y quita comentarios y opciones (`--hash=...`)."""
    lineas = re.sub(r"\\\r?\n", " ", texto).splitlines()
    limpias = (re.split(r"(?:^|\s)#|\s--", linea, maxsplit=1)[0].strip() for linea in lineas)
    return [linea for linea in limpias if linea]


def _dependencias_pyproject(texto: str) -> tuple[list[tuple[str, bool]], list[str]]:
    """Dependencias PEP 621 como (requisito, es_opcional), y campos dinámicos sin resolver.

    Lanza ValueError si el TOML es inválido.
    """
    proyecto = tomllib.loads(texto).get("project", {})
    deps = [(d, False) for d in proyecto.get("dependencies", [])]
    for grupo in proyecto.get("optional-dependencies", {}).values():
        deps += [(d, True) for d in grupo]
    dinamicos = {"dependencies", "optional-dependencies"} & set(proyecto.get("dynamic", []))
    return deps, [f"{campo} (dynamic)" for campo in sorted(dinamicos)]


class GeneradorSBOM:
    """Genera un SBOM (Software Bill of Materials) en formato CycloneDX JSON.

    El CRA exige SBOM legible por máquina para productos con elementos digitales
    (Art. 13.5, aplicación plena diciembre 2027).

    Ejemplo::

        gen = GeneradorSBOM()
        sbom = gen.desde_requirements("requirements.txt", "mi-aplicacion")
        print(gen.a_json(sbom))
    """

    def desde_requirements(self, ruta: str, nombre_componente: str = "aplicacion") -> dict:
        """Genera SBOM CycloneDX 1.5 desde requirements.txt o pyproject.toml (PEP 621).

        Solo las versiones fijadas (``==``) llevan ``version``; un rango se conserva en la
        propiedad ``kit-iso:rango``. Las líneas que no son dependencias (``-r otro.txt``) se
        anotan en ``metadata.properties``. En pyproject, los extras llevan ``scope: optional``.
        """
        path = Path(ruta)
        if not path.exists():
            return self._sbom([], nombre_componente)
        texto = leer(path)
        ignoradas: list[str] = []
        if path.suffix == ".toml":
            requisitos, ignoradas = _dependencias_pyproject(texto)
        else:
            requisitos = [(linea, False) for linea in _lineas_requirements(texto)]

        # Una misma dependencia puede repetirse (runtime + extras): gana la primera, la de runtime.
        componentes: dict[str, dict] = {}
        for requisito, opcional in requisitos:
            comp = _parsear_dependencia(requisito, opcional)
            if comp is None:
                ignoradas.append(_describir_ignorada(requisito))
            else:
                componentes.setdefault(comp["purl"], comp)
        return self._sbom(list(componentes.values()), nombre_componente, ignoradas)

    def desde_lista(self, dependencias: list[dict], nombre_componente: str = "aplicacion") -> dict:
        """Genera SBOM desde lista de dicts ``[{"name": ..., "version": ...}]``."""
        componentes = [_componente(d["name"], d.get("version")) for d in dependencias]
        return self._sbom(componentes, nombre_componente)

    @staticmethod
    def _sbom(componentes: list[dict], nombre: str, ignoradas: list[str] | None = None) -> dict:
        metadata: dict = {
            "timestamp": datetime.now(UTC).isoformat(),
            "component": {"type": "application", "name": nombre},
            "norma": "CRA Art. 13.5 + ISO/IEC 29147",
        }
        if ignoradas:
            metadata["properties"] = [
                {"name": "kit-iso:no-resuelta", "value": linea} for linea in ignoradas
            ]
        return {
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "version": 1,
            "metadata": metadata,
            "components": componentes,
        }

    def a_json(self, sbom: dict, sangria: int = 2) -> str:
        return json.dumps(sbom, ensure_ascii=False, indent=sangria)


# ── Política de divulgación (CRA Art. 14 + ISO 29147) ───────────────────────


class GeneradorPoliticaVulnerabilidades:
    """Genera SECURITY.md y security.txt para cumplir CRA Art. 14 + ISO 29147.

    Ejemplo::

        gen = GeneradorPoliticaVulnerabilidades()
        txt = gen.security_txt("seguridad@empresa.com", "https://empresa.com/security")
        md  = gen.security_md("Mi Proyecto", "seguridad@empresa.com")
    """

    def security_txt(
        self,
        contacto_email: str,
        url_politica: str,
        idioma: str = "es",
        expires_dias: int = 365,
    ) -> str:
        """Genera /.well-known/security.txt según RFC 9116 (CRA Art. 14 + ISO 29147)."""
        expira = (datetime.now(UTC) + timedelta(days=expires_dias)).strftime("%Y-%m-%dT%H:%M:%SZ")
        return (
            f"Contact: mailto:{contacto_email}\n"
            f"Policy: {url_politica}\n"
            f"Expires: {expira}\n"
            f"Preferred-Languages: {idioma}, en\n"
            f"# Divulgación coordinada — CRA Art. 14 + ISO/IEC 29147\n"
        )

    def security_md(
        self,
        nombre_proyecto: str,
        contacto_email: str,
        url_politica: str | None = None,
    ) -> str:
        """Genera SECURITY.md con proceso de divulgación coordinada."""
        politica_url = url_politica or f"mailto:{contacto_email}"
        return f"""# Política de seguridad — {nombre_proyecto}

## Divulgación responsable (CRA Art. 14 + ISO/IEC 29147)

Si encuentras una vulnerabilidad, **no la hagas pública** hasta coordinar con nosotros.

### Cómo reportar

Envía los detalles a **{contacto_email}** incluyendo:
- Descripción de la vulnerabilidad e impacto potencial
- Pasos detallados para reproducirla
- Versión o commit afectado
- Propuesta de mitigación (opcional)

### Plazos de respuesta (ISO/IEC 30111)

| Evento | Plazo máximo |
|--------|-------------|
| Acuse de recibo | 24 horas |
| Confirmación o descarte | 7 días |
| Plan de mitigación | 30 días |
| Resolución y publicación coordinada | 90 días |

### Notificación a ENISA (CRA Art. 14 — productos UE)

| Fase | Plazo desde detección |
|------|-----------------------|
| Aviso inicial | 24 horas |
| Notificación completa | 72 horas |
| Informe final | 14 días |

### Política completa

{politica_url}
"""


# ── Secure-by-design checklist (CRA Art. 13) ─────────────────────────────────


class ChecklistSecureByDesign:
    """Evaluación de controles de diseño seguro por defecto (CRA Art. 13 + ENISA).

    Ejemplo::

        cl = ChecklistSecureByDesign()
        resultado = cl.evaluar({
            "autenticacion_fuerte": True,
            "cifrado_datos_transito": True,
            "sbom_disponible": False,
        })
        # → {"estado": "fallo", "puntuacion": 60.0, "pendientes": [...]}
    """

    CONTROLES: ClassVar[list[tuple[str, str]]] = [
        ("autenticacion_fuerte", "Autenticación fuerte por defecto (MFA, sin contraseñas débiles)"),
        ("cifrado_datos_reposo", "Datos sensibles cifrados en reposo"),
        ("cifrado_datos_transito", "Comunicaciones cifradas en tránsito (TLS 1.2+)"),
        (
            "superficie_ataque_minima",
            "Superficie de ataque mínima (puertos cerrados, features off por defecto)",
        ),
        ("actualizaciones_seguridad", "Mecanismo de actualización de seguridad disponible"),
        (
            "sin_credenciales_defecto",
            "Sin credenciales por defecto (se exige cambio en primer uso)",
        ),
        ("logs_seguridad", "Logs de seguridad habilitados (sin PII en logs)"),
        ("sbom_disponible", "SBOM disponible y actualizado (CRA Art. 13.5)"),
        ("politica_vulnerabilidades", "Política de divulgación publicada (CRA Art. 14)"),
        ("tests_seguridad_ci", "Tests de seguridad automatizados en el pipeline CI/CD"),
    ]

    def evaluar(self, controles_implementados: dict[str, bool]) -> dict:
        """Evalúa el cumplimiento secure-by-design.

        Returns::

            {
                "estado": "ok" | "fallo",
                "norma": "CRA Art. 13",
                "puntuacion": 80.0,
                "cumplidos": [...],
                "pendientes": [...]
            }
        """
        cumplidos = []
        pendientes = []
        for nombre, descripcion in self.CONTROLES:
            if controles_implementados.get(nombre, False):
                cumplidos.append({"control": nombre, "descripcion": descripcion})
            else:
                pendientes.append({"control": nombre, "descripcion": descripcion})

        total = len(self.CONTROLES)
        return {
            "estado": "ok" if not pendientes else "fallo",
            "norma": "CRA Art. 13 — Secure-by-Design",
            "puntuacion": round(len(cumplidos) / total * 100, 1),
            "cumplidos": cumplidos,
            "pendientes": pendientes,
        }


# ── Plantillas de reporte de vulnerabilidad (CRA Art. 14 + ISO 30111) ─────────


class PlantillaReporteVulnerabilidad:
    """Genera los tres documentos del proceso de notificación CRA Art. 14.

    Flujo obligatorio para productos con elementos digitales en la UE:
        1. Aviso inicial a ENISA — 24 h desde detección
        2. Notificación completa — 72 h desde detección
        3. Informe final — 14 días desde detección

    Ejemplo::

        p = PlantillaReporteVulnerabilidad()
        aviso = p.aviso_inicial_24h("RCE en parser", "mi-app", "2.1.0", "crítica")
        notif = p.notificacion_72h(aviso, "Desbordamiento de buffer en...", "Deshabilitar endpoint /parse")
        informe = p.informe_final_14dias(notif, "Publicado parche v2.1.1", "CVE-2026-XXXX")
    """

    @staticmethod
    def _ts() -> str:
        return datetime.now(UTC).strftime("%Y-%m-%d %H:%M UTC")

    def aviso_inicial_24h(
        self,
        descripcion_breve: str,
        producto: str,
        version: str,
        severidad: str,
    ) -> str:
        """Aviso inicial a ENISA (plazo: 24 h desde detección — CRA Art. 14.2(a))."""
        return (
            f"# Aviso Inicial — CRA Art. 14.2(a)\n"
            f"Fecha: {self._ts()}\n"
            f"Estado: AVISO INICIAL (≤ 24 h)\n\n"
            f"Producto: {producto} v{version}\n"
            f"Descripción breve: {descripcion_breve}\n"
            f"Severidad estimada: {severidad}\n\n"
            f"_[Completar con detalles a medida que avance la investigación]_\n"
        )

    def notificacion_72h(
        self, aviso_inicial: str, analisis: str, mitigacion_provisional: str
    ) -> str:
        """Notificación completa a ENISA (plazo: 72 h desde detección — CRA Art. 14.2(b))."""
        return (
            f"{aviso_inicial}\n---\n"
            f"# Actualización 72 h — CRA Art. 14.2(b)\n"
            f"Fecha: {self._ts()}\n\n"
            f"Análisis técnico: {analisis}\n"
            f"Mitigación provisional: {mitigacion_provisional}\n"
        )

    def informe_final_14dias(
        self, notificacion: str, resolucion: str, cve: str = "pendiente"
    ) -> str:
        """Informe final a ENISA (plazo: 14 días desde detección — CRA Art. 14.2(c))."""
        return (
            f"{notificacion}\n---\n"
            f"# Informe Final 14 días — CRA Art. 14.2(c)\n"
            f"Fecha: {self._ts()}\n\n"
            f"CVE asignado: {cve}\n"
            f"Resolución: {resolucion}\n"
        )
