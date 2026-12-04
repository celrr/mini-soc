#!/bin/bash
# Fase 4: pide a Claude (claude -p) un BORRADOR de informe de incidente.
# La IA SOLO redacta: el borrador lo revisa, corrige y firma SIEMPRE una persona.
# Uso (desde la carpeta mini-soc): ./ia/borrador_informe.sh
set -euo pipefail

ALERTAS="alerts/alerts.jsonl"
LOG="logs/auth.log"
PLANTILLA="docs/plantilla_informe.md"
PROMPT="ia/prompt_informe.md"
ACCIONES="respuesta/acciones.log"
CARPETA="ia/borradores"
SALIDA="$CARPETA/borrador_$(date -u +%Y%m%dT%H%M%SZ).md"

# 1. Comprobar que tenemos todo lo necesario
command -v claude >/dev/null || { echo "Falta el comando claude (Claude Code)." >&2; exit 1; }
for fichero in "$ALERTAS" "$LOG" "$PLANTILLA" "$PROMPT"; do
  [[ -s "$fichero" ]] || { echo "Falta o está vacío: $fichero" >&2; exit 1; }
done

# 2. Minimización de datos: solo las IPs de las alertas y solo las líneas de login
IPS=$(python3 -c 'import json, sys
print("\n".join(sorted({json.loads(l)["ip"] for l in open(sys.argv[1]) if l.strip()})))' "$ALERTAS")
EXTRACTO=$(grep -wF "$IPS" "$LOG" | grep -E "Failed password|Accepted|Invalid user" || true)

if [[ -f "$ACCIONES" ]]; then
  REGISTRO=$(cat "$ACCIONES")
else
  REGISTRO="(no hay acciones de contención registradas)"
fi

# 3. Pedir el borrador. --tools "" = la IA no puede ejecutar ni editar nada: solo escribe texto
mkdir -p "$CARPETA"
echo "Pidiendo el borrador a Claude (puede tardar un par de minutos)..."
{
  echo "<!-- BORRADOR GENERADO CON IA el $(date -u +%Y-%m-%dT%H:%M:%SZ). NO es un informe final: revisar, corregir y firmar. -->"
  echo
  {
    echo "### PLANTILLA";                       cat "$PLANTILLA"
    echo; echo "### ALERTAS (alerts.jsonl)";    cat "$ALERTAS"
    echo; echo "### EXTRACTO DE auth.log";      echo "$EXTRACTO"
    echo; echo "### REGISTRO DE ACCIONES";      echo "$REGISTRO"
  } | claude -p "$(cat "$PROMPT")" --tools ""
} > "$SALIDA"

echo "Borrador guardado en: $SALIDA"
echo "IMPORTANTE: revísalo y corrígelo antes de usarlo. La IA puede equivocarse."
