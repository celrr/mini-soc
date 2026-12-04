#!/bin/bash
# Contención (fase 3): bloquea una IP en la víctima con iptables (DROP).
# Uso (desde la carpeta mini-soc): ./respuesta/bloquear_ip.sh <IP>
# Lo lanza SIEMPRE una persona después de revisar la alerta: no es automático.
set -euo pipefail

CONTENEDOR="victima"
REGISTRO="respuesta/acciones.log"
IP="${1:-}"

# 1. Comprobar que nos han pasado algo con forma de IP
if [[ ! "$IP" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]; then
  echo "Uso: $0 <IP>   (ejemplo: $0 172.28.0.20)" >&2
  exit 1
fi

# 2. Confirmación humana antes de tocar el firewall
read -r -p "¿Bloquear $IP en $CONTENEDOR? (s/N) " RESPUESTA
if [[ "$RESPUESTA" != "s" ]]; then
  echo "Cancelado: no se ha bloqueado nada."
  exit 0
fi

# 3. Si la regla ya existe (-C la comprueba), no la duplicamos
if docker exec "$CONTENEDOR" iptables -C INPUT -s "$IP" -j DROP 2>/dev/null; then
  echo "$IP ya estaba bloqueada."
  ACCION="YA_BLOQUEADA"
else
  docker exec "$CONTENEDOR" iptables -I INPUT -s "$IP" -j DROP
  echo "$IP bloqueada."
  ACCION="BLOQUEO"
fi

# 4. Dejar constancia de lo que se ha hecho (hora en UTC, quién y qué)
echo "$(date -u +%Y-%m-%dT%H:%M:%SZ) $ACCION $IP en $CONTENEDOR por $(whoami)" >> "$REGISTRO"

# 5. Enseñar cómo queda el firewall
docker exec "$CONTENEDOR" iptables -L INPUT -n -v --line-numbers

# Recordatorio: la regla vive en memoria y se pierde si se reinicia la víctima.
