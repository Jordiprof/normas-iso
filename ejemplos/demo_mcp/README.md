# Demo: auditar un proyecto desde Claude Code

Proyecto pequeño con fallos puestos a propósito (una contraseña falsa, un `eval`, SQL concatenado y HTML poco accesible). Sirve para enseñar el [servidor MCP](../../README.md#servidor-mcp) en poco más de un minuto. **No copies este código.**

## Preparación

1. Instala el kit con los extras `auditoria` y `mcp`, y activa ese entorno en la terminal.
2. Copia esta carpeta fuera del repositorio, para que Claude Code no lea el resto del kit.
3. Abre `claude` en la copia y aprueba el servidor `kit-iso` cuando lo pida. `/mcp` debe mostrarlo conectado.

## Guion (60–90 segundos)

| Tiempo | En pantalla | Qué contar |
|---|---|---|
| 0–10 s | `app.py` abierto | «Este proyecto tiene fallos. ¿Qué normas incumple?» |
| 10–25 s | `¿Qué normas aplican a este proyecto y por qué? Usa kit-iso.` | El triaje sale de `kit-iso.toml`, con su justificación |
| 25–50 s | `Audítalo y ordena los hallazgos por gravedad.` | Cada hallazgo con su norma; el valor de la contraseña no aparece |
| 50–75 s | `Corrige el eval y vuelve a auditar.` | El agente corrige, y la herramienta lo comprueba |
| 75–90 s | `¿Qué ha quedado sin comprobar?` | `revision_manual`: el kit dice lo que no sabe, y no certifica nada |

Para una revisión completa, usa el prompt `/mcp__kit-iso__revisar-cumplimiento`.
