#!/usr/bin/env bash
# Regenera los cinco locks con hashes. Uso, desde la raíz: bash requirements/actualizar.sh [--upgrade]
# Sin --upgrade conserva las versiones ya fijadas que sigan siendo válidas.
# No admite versiones con menos de 7 días: es el margen en el que se suele descubrir y retirar
# un paquete malicioso. Para un parche de seguridad urgente: ESPERA="0 days" bash requirements/actualizar.sh
set -euo pipefail

compilar() {
  local salida="$1"
  shift
  uv pip compile --quiet --universal --python-version 3.11.5 --generate-hashes \
    --exclude-newer "${ESPERA:-7 days}" \
    --custom-compile-command "bash requirements/actualizar.sh" \
    "${OPCIONES[@]}" "$@" --output-file "requirements/$salida"
}

OPCIONES=("$@")
compilar action.txt pyproject.toml requirements/base.in --extra auditoria
compilar mcp.txt pyproject.toml requirements/base.in --extra auditoria --extra mcp
compilar dev.txt pyproject.toml requirements/base.in --extra auditoria --extra mcp --extra dev --extra demo
compilar publicar.txt requirements/base.in requirements/publicar.in
compilar seguridad.txt requirements/base.in requirements/seguridad.in
