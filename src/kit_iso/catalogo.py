"""Catálogo de normas y controles, derivado del triaje (`perfiles`) y de los controles reales.

Distingue lo que `auditar` comprueba solo de lo que exige revisión manual: el kit no da por
superada una norma sin un control automatizado que lo demuestre.
"""

from __future__ import annotations

from collections.abc import Iterable

from kit_iso import __version__, perfiles
from kit_iso._auditoria import CONTROLES_POR_MODULO

# Qué hay que comprobar a mano en cada módulo y con qué clases. Incluye los que tienen control
# automatizado: ese control cubre solo una parte de la norma.
REVISION_MANUAL: dict[str, tuple[tuple[str, ...], str]] = {
    "seguridad": (
        (
            "ToolkitSeguridad",
            "validador.ValidadorContrasenasSeguras",
            "validador.ValidadorSecurityHeaders",
            "validador.ValidadorTLS",
        ),
        (
            "Cifrado, hashing de contraseñas, cabeceras HTTP y TLS. Los secretos solo se buscan "
            "en archivos .py: revisa también configuración, .env y otros lenguajes."
        ),
    ),
    "calidad": (
        ("HerramientasCalidad",),
        "Cobertura de tests y rendimiento. La complejidad solo se mide en Python.",
    ),
    "iso_5055": (
        ("AnalizadorISO5055",),
        "Debilidades en código que no sea Python, que bandit no analiza.",
    ),
    "accesibilidad": (
        ("HerramientasAccesibilidad",),
        (
            "Criterios WCAG más allá de los seis automatizados (teclado, foco, lectores de "
            "pantalla) y plantillas que no sean .html (JSX, Vue, Jinja)."
        ),
    ),
    "privacidad": (
        ("EnmascaradorLogs", "ChecklistCloudPrivacidad"),
        (
            "Datos personales en logs y en la nube, base legal, plazos y derechos. El control "
            "automatizado solo mira archivos .py."
        ),
    ),
    "cra": (
        ("GeneradorSBOM", "ChecklistSecureByDesign"),
        "Contenido real de la política de divulgación, SBOM completo y seguridad por diseño.",
    ),
    "usabilidad": (
        ("HerramientasUsabilidad",),
        "Validación de entradas, mensajes de error útiles y métricas de uso.",
    ),
    "base_datos": (
        ("BaseDatosSegura",),
        "Consultas parametrizadas, identificadores en lista blanca y commit/rollback.",
    ),
    "ai_act": (
        (
            "ClasificadorRiesgoIA",
            "TransparenciaIA",
            "RegistroDecisionesIA",
            "DocumentacionTecnicaAnexoIV",
            "RegistroModelosIA",
            "RegistroRiesgosIA",
        ),
        (
            "Nivel de riesgo del sistema, aviso de que se habla con una IA (art. 50), registro de "
            "eventos (art. 12), inventario de modelos (ISO 42001) y riesgos (ISO 23894)."
        ),
    ),
    "iso_25012": (
        ("ValidadorCalidadDatos",),
        "Completitud, exactitud y consistencia de los conjuntos de datos.",
    ),
}


def norma_de(modulo: str) -> str:
    """Norma o normas que cubre un módulo (la parte anterior al guion de `perfiles.MODULOS`)."""
    return perfiles.MODULOS[modulo].split(" — ", 1)[0]


def tipo_de(modulo: str) -> str:
    """``automatizado``, ``manual`` o ``pendiente`` (norma aún no implementada en el kit)."""
    if modulo in perfiles.MODULOS_PENDIENTES:
        return "pendiente"
    return "automatizado" if modulo in CONTROLES_POR_MODULO else "manual"


def _activado_por(modulo: str) -> str:
    if modulo in perfiles.MODULOS_BASE:
        return "siempre"
    return next(p.texto for p in perfiles.PREGUNTAS if modulo in p.modulos)


def revision_manual(modulos: Iterable[str]) -> list[dict]:
    """Lo que `auditar` no comprueba de *modulos*, con las indicaciones para revisarlo.

    ``cobertura`` es ``ninguna`` si no hay control automatizado y ``parcial`` si lo hay.
    """
    pendientes = []
    for modulo in modulos:
        if modulo not in REVISION_MANUAL:
            continue
        clases, comprobar = REVISION_MANUAL[modulo]
        pendientes.append(
            {
                "modulo": modulo,
                "norma": norma_de(modulo),
                "estado": "revision_manual",
                "cobertura": "parcial" if tipo_de(modulo) == "automatizado" else "ninguna",
                "clases": [f"kit_iso.{modulo}.{c}" for c in clases],
                "comprobar": comprobar,
            }
        )
    return pendientes


def catalogo() -> dict:
    """Todos los módulos con su norma, cuándo aplican y qué controles automatizados tienen."""
    return {
        "version_kit": __version__,
        "aviso": "El kit aporta controles técnicos verificables; no certifica ninguna norma.",
        "modulos": [
            {
                "modulo": modulo,
                "norma": norma_de(modulo),
                "descripcion": descripcion,
                "tipo": tipo_de(modulo),
                "aplica_si": _activado_por(modulo),
                "controles": CONTROLES_POR_MODULO.get(modulo, []),
                "revision_manual": revision_manual([modulo]),
            }
            for modulo, descripcion in perfiles.MODULOS.items()
        ],
    }
