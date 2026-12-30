# ADR 0005 — Servidor MCP de solo lectura sobre la misma lógica que la CLI

**Estado:** Aceptada · **Fecha:** 2026-12 · **Reversibilidad:** Media (nombres y parámetros de las tools, la URI del recurso y el nombre del prompt son contrato público desde v1.2.0).

## Contexto

La skill enseña a un agente a usar la CLI, pero exige que el agente pueda lanzar comandos e interprete su salida. MCP ofrece lo mismo como herramientas con entrada y salida estructuradas. Quien llama pasa a ser un modelo, que puede haber leído texto hostil: las rutas que pide y los informes que recibe dejan de ser de confianza.

## Decisión

- **Capa fina.** `mcp_servidor.py` solo valida rutas, limita el tamaño y declara el contrato. La auditoría usa `auditar_proyecto`, compartida con la CLI. Las normas salen de `catalogo.py`, derivado de `perfiles.MODULOS` y de los controles reales.
- **Solo lectura.** Sin `kit-iso.toml`, `triaje` devuelve una propuesta con `confirmado: false`; no la escribe.
- **Una raíz por servidor** (`--raiz`). La ruta se comprueba sobre el texto, antes de tocar el disco, y una ruta que pase por un enlace se rechaza sin visitar su destino: podría ser un recurso de red. El parámetro `limite` impide además buscar en carpetas superiores. Los enlaces no se siguen nunca.
- **Lo no comprobado se dice.** Las normas activas sin control automatizado salen en `revision_manual`, nunca como superadas. Un control solo es `ok` si analizó algo y nada quedó sin analizar.
- **El proyecto auditado no es de confianza.** No configura las herramientas (`.bandit` se ignora), su `kit-iso.toml` se valida y lo que excluye se declara en la respuesta.
- **SDK `mcp>=2.3,<3`**, en el extra `[mcp]` (ver la revisión de abajo).

## Alternativas consideradas

- **SDK 2.x** (`MCPServer`): descartada en v1.2.0 y adoptada después; ver la revisión.
- **Lanzar la CLI como subproceso y devolver su texto**: descartada. Pierde la estructura y obliga a interpretar códigos de salida.
- **Una tool que escriba `kit-iso.toml`**: descartada. El triaje lo confirma una persona (ADR 0004).
- **HTTP**: descartada. El código auditado está en la máquina del usuario; stdio no abre puertos.

## Consecuencias

- ✅ Los arreglos que exigía el MCP (secretos fuera de los hallazgos, bandit sin heredar stdin ni ejecutar módulos del proyecto) benefician también a la CLI.
- ✅ Las operaciones son funciones normales, separadas del SDK.
- ⚠️ El cliente en memoria no reproduce los problemas de stdio: hay un test con el transporte real.

## Revisión 2026-12-26 — migración al SDK 2.x

El PR 5 de Dependabot subía el límite a `<3` y rompía el CI: la 2.x renombra `FastMCP` a `MCPServer`, pasa los campos a `snake_case` y quita el cliente en memoria que usaban los tests.

**Se adapta el código en vez de mantener `<2`.** La 1.x aún recibe parches de seguridad, pero sin fecha de fin publicada, y el servidor solo usa cinco piezas del SDK. Se exige `>=2.3` porque es la versión más antigua probada; no se admiten las dos ramas a la vez para no mantener dos caminos.

- La 2.x oculta al cliente el texto de los errores imprevistos. Los mensajes escritos para quien llama (`ValueError`) se convierten en `ToolError`; el resto queda solo en el registro.
- Comprobado: la suite con 2.3.0 y 2.4.0, y un cliente del SDK 1.30 por stdio contra el servidor 2.x.
- Quien instale `kit-iso[mcp]` en un entorno con `mcp<2` tendrá un conflicto de versiones: conviene un entorno propio para el kit.
