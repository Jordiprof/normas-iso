# Registros de decisión de arquitectura (ADR)

Cada archivo documenta una **decisión estructural** del kit: por qué se tomó, qué alternativas se descartaron y si es reversible. Formato ligero (Contexto · Decisión · Alternativas · Consecuencias · Reversibilidad).

| # | Decisión | Estado |
|---|----------|--------|
| [0001](0001-un-modulo-por-norma.md) | Un módulo por norma | Aceptada |
| [0002](0002-separacion-auditoria-cli.md) | Separar la lógica de auditoría de la CLI | Aceptada |
| [0003](0003-clave-fernet-persistente.md) | Clave Fernet persistente por variable de entorno | Aceptada |
| [0004](0004-perfiles-y-distribucion-multiagente.md) | Perfiles por proyecto (`kit-iso.toml`) y distribución multi-agente (AGENTS.md + Agent Skills) | Aceptada |
| [0005](0005-servidor-mcp.md) | Servidor MCP de solo lectura sobre la misma lógica que la CLI | Aceptada |
