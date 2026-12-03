"""Detector de fuerza bruta SSH para el mini-SOC.

Lee un auth.log, extrae los intentos de login y aplica dos reglas:
  - Regla 1 (T1110.001): 5 o más fallos desde una IP en 2 minutos.
  - Regla 2 (T1078): 5 o más fallos desde una IP seguidos de un login correcto
    desde esa misma IP en los 10 minutos siguientes.
Las alertas se escriben en formato JSON Lines (una alerta por línea).

Uso:
    python3 detector/detector.py [ruta_auth.log] [ruta_alerts.jsonl]
"""

import json
import re
import sys
from datetime import datetime, timedelta

# --- Configuración de las reglas ---------------------------------------------
UMBRAL_FALLOS = 5                            # fallos necesarios para alertar
VENTANA_FUERZA_BRUTA = timedelta(minutes=2)  # regla 1
VENTANA_COMPROMISO = timedelta(minutes=10)   # regla 2: fallos antes del éxito

# --- Patrones del log ----------------------------------------------------------
# Cabecera común: "2026-12-03T11:44:07.362141+00:00 victima sshd[33]: <mensaje>"
PATRON_LINEA = re.compile(r"^(?P<hora>\S+) \S+ sshd\[\d+\]: (?P<mensaje>.*)$")

# "Failed password for soporte from 172.28.0.20 port 57736 ssh2"
# "Failed password for invalid user admin from 172.28.0.20 port 33870 ssh2"
PATRON_FALLO = re.compile(
    r"^Failed password for (?:invalid user )?(?P<usuario>\S+) "
    r"from (?P<ip>[\d.]+) port \d+"
)

# "Accepted password for soporte from 172.28.0.20 port 57722 ssh2"
PATRON_EXITO = re.compile(
    r"^Accepted (?:password|publickey) for (?P<usuario>\S+) "
    r"from (?P<ip>[\d.]+) port \d+"
)


def parsear_linea(linea):
    """Convierte una línea del log en un evento (dict) o None si no nos interesa."""
    cabecera = PATRON_LINEA.match(linea.strip())
    if not cabecera:
        return None

    mensaje = cabecera.group("mensaje")
    for patron, resultado in ((PATRON_FALLO, "fallo"), (PATRON_EXITO, "exito")):
        coincidencia = patron.match(mensaje)
        if coincidencia:
            return {
                "hora": datetime.fromisoformat(cabecera.group("hora")),
                "ip": coincidencia.group("ip"),
                "usuario": coincidencia.group("usuario"),
                "resultado": resultado,
            }
    return None


def leer_eventos(ruta):
    """Lee el fichero de log y devuelve la lista de eventos ordenada por hora."""
    eventos = []
    with open(ruta, encoding="utf-8", errors="replace") as fichero:
        for linea in fichero:
            evento = parsear_linea(linea)
            if evento:
                eventos.append(evento)
    eventos.sort(key=lambda e: e["hora"])
    return eventos




def crear_alerta(hora, regla, ip, usuarios, intentos, gravedad, tecnica):
    """Construye una alerta con los campos acordados."""
    return {
        "timestamp": hora.isoformat(),
        "regla": regla,
        "ip": ip,
        "usuario": ", ".join(sorted(usuarios)),
        "intentos": intentos,
        "gravedad": gravedad,
        "mitre": tecnica,
    }


def regla_fuerza_bruta(eventos):
    """Regla 1: UMBRAL_FALLOS o más fallos desde una IP dentro de la ventana."""
    alertas = []
    fallos_por_ip = {}       # ip -> lista de eventos de fallo dentro de la ventana
    ips_alertadas = set()    # para no repetir la alerta de la misma IP

    for evento in eventos:
        if evento["resultado"] != "fallo":
            continue
        ip = evento["ip"]
        ventana = fallos_por_ip.setdefault(ip, [])
        ventana.append(evento)
        # Sacamos de la ventana los fallos demasiado antiguos
        while evento["hora"] - ventana[0]["hora"] > VENTANA_FUERZA_BRUTA:
            ventana.pop(0)

        if len(ventana) >= UMBRAL_FALLOS and ip not in ips_alertadas:
            ips_alertadas.add(ip)
            alertas.append(crear_alerta(
                hora=evento["hora"],
                regla="Fuerza bruta SSH",
                ip=ip,
                usuarios={e["usuario"] for e in ventana},
                intentos=len(ventana),
                gravedad="media",
                tecnica="T1110.001",
            ))
    return alertas


def regla_acceso_comprometido(eventos):
    """Regla 2: login correcto precedido de UMBRAL_FALLOS o más fallos de la misma IP."""
    alertas = []
    for i, evento in enumerate(eventos):
        if evento["resultado"] != "exito":
            continue
        fallos_previos = [
            e for e in eventos[:i]
            if e["resultado"] == "fallo"
            and e["ip"] == evento["ip"]
            and evento["hora"] - e["hora"] <= VENTANA_COMPROMISO
        ]
        if len(fallos_previos) >= UMBRAL_FALLOS:
            alertas.append(crear_alerta(
                hora=evento["hora"],
                regla="Posible acceso comprometido",
                ip=evento["ip"],
                usuarios={evento["usuario"]},
                intentos=len(fallos_previos),
                gravedad="alta",
                tecnica="T1078",
            ))
    return alertas




def analizar(eventos):
    """Aplica todas las reglas y devuelve las alertas ordenadas por hora."""
    alertas = regla_fuerza_bruta(eventos) + regla_acceso_comprometido(eventos)
    return sorted(alertas, key=lambda a: a["timestamp"])


def guardar_alertas(alertas, ruta):
    """Escribe las alertas en JSON Lines: una alerta JSON por línea."""
    with open(ruta, "w", encoding="utf-8") as fichero:
        for alerta in alertas:
            fichero.write(json.dumps(alerta, ensure_ascii=False) + "\n")


def main():
    ruta_log = sys.argv[1] if len(sys.argv) > 1 else "logs/auth.log"
    ruta_alertas = sys.argv[2] if len(sys.argv) > 2 else "alerts/alerts.jsonl"

    eventos = leer_eventos(ruta_log)
    alertas = analizar(eventos)
    guardar_alertas(alertas, ruta_alertas)

    print(f"Eventos analizados: {len(eventos)}")
    print(f"Alertas generadas: {len(alertas)} -> {ruta_alertas}")
    for alerta in alertas:
        print(f"  [{alerta['gravedad'].upper()}] {alerta['regla']} "
              f"desde {alerta['ip']} ({alerta['mitre']}, {alerta['intentos']} fallos)")


if __name__ == "__main__":
    main()
