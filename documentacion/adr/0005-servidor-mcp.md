# ADR 0005 — Servidor MCP de solo lectura sobre la misma lógica que la CLI

**Estado:** Aceptada · **Fecha:** 2026-12 · **Reversibilidad:** Media (nombres y parámetros de las tools, la URI del recurso y el nombre del prompt son contrato público desde v1.2.0).

## Contexto

La skill enseña a un agente a usar la CLI, pero exige que el agente pueda lanzar comandos e interprete su salida. MCP ofrece lo mismo como herramientas con entrada y salida estructuradas. Quien llama pasa a ser un modelo, que puede haber leído texto hostil: las rutas que pide y los informes que recibe dejan de ser de confianza.

## Decisión

- **Capa fina.** `mcp_servidor.py` solo valida rutas, limita el tamaño y declara el contrato. La auditoría usa `auditar_proyecto`, compartida con la CLI. Las normas salen de `catalogo.py`, derivado de `perfiles.MODULOS` y de los controles reales.
- **Solo lectura.** Sin `kit-iso.toml`, `triaje` devuelve una propuesta con `confirmado: false`; no la escribe.
- **Una raíz por servidor** (`--raiz`). La ruta se comprueba sobre el texto, antes de tocar el disco, y otra vez tras resolver enlaces. El parámetro `limite` impide además buscar en carpetas superiores y seguir enlaces hacia fuera.
- **Lo no comprobado se dice.** Las normas activas sin control automatizado salen en `revision_manual`, nunca como superadas.
- **SDK `mcp>=1.30,<2`**, en el extra `[mcp]`.

## Alternativas consideradas

- **SDK 2.x** (`MCPServer`): descartada por ahora. Exige Python 3.11 y el kit admite 3.10. Migrar afecta a `crear_servidor` y a los tests.
- **Lanzar la CLI como subproceso y devolver su texto**: descartada. Pierde la estructura y obliga a interpretar códigos de salida.
- **Una tool que escriba `kit-iso.toml`**: descartada. El triaje lo confirma una persona (ADR 0004).
- **HTTP**: descartada. El código auditado está en la máquina del usuario; stdio no abre puertos.

## Consecuencias

- ✅ Los arreglos que exigía el MCP (secretos fuera de los hallazgos, bandit sin heredar stdin ni ejecutar módulos del proyecto) benefician también a la CLI.
- ✅ Las operaciones son funciones normales, separadas del SDK.
- ⚠️ La rama 1.x del SDK dejará de mantenerse; habrá que migrar al retirar Python 3.10.
- ⚠️ El cliente en memoria no reproduce los problemas de stdio: hay un test con el transporte real.
