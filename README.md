# mini-soc 🛡️

Laboratorio de SOC (Security Operations Center) en Docker que simula un ataque de fuerza bruta por SSH, lo detecta analizando logs y responde bloqueando al atacante.

## 🎯 Objetivo

Reproducir a pequeña escala el ciclo de trabajo de un analista SOC:

1. **Ataque:** un contenedor atacante hace reconocimiento con nmap y lanza fuerza bruta por SSH con Hydra contra un contenedor víctima.
2. **Detección:** un detector en Python analiza `auth.log` y genera alertas en JSON.
3. **Respuesta:** se contiene el incidente bloqueando la IP atacante con iptables.
4. **Informe:** se documenta el incidente siguiendo las fases del NIST SP 800-61.

## 🧭 Técnicas MITRE ATT&CK cubiertas

| Técnica | Nombre | Cómo se detecta |
|---|---|---|
| [T1046](https://attack.mitre.org/techniques/T1046/) | Network Service Discovery | Parcial: el escaneo de versión (`nmap -sV`) deja conexiones sin login en `auth.log`; el SYN scan no deja rastro |
| [T1110.001](https://attack.mitre.org/techniques/T1110/001/) | Brute Force: Password Guessing | 5 o más fallos de login desde la misma IP en 2 minutos |
| [T1078](https://attack.mitre.org/techniques/T1078/) | Valid Accounts | Varios fallos seguidos de un login correcto desde la misma IP |

## 🧰 Tecnologías

Docker y Docker Compose · Ubuntu · OpenSSH · rsyslog · nmap · Hydra · Python · iptables · tcpdump / Wireshark

## 📁 Estructura

| Carpeta | Contenido |
|---|---|
| `victima/` | Contenedor Ubuntu con servidor SSH y usuario con contraseña débil |
| `atacante/` | Contenedor con nmap, Hydra y diccionarios |
| `logs/` | Logs de la víctima, accesibles desde fuera mediante un volumen |
| `detector/` | Detector en Python, muestras de logs y tests |
| `alerts/` | Alertas generadas (`alerts.jsonl`) |
| `respuesta/` | Scripts de contención y capturas de tráfico |
| `ia/` | Borrador de informe asistido por IA (siempre revisado por una persona) |
| `docs/` | Plantilla de informe de incidente |

## 🚧 Estado

- [x] Fase 1 · Laboratorio en Docker
- [ ] Fase 2 · Detector en Python
- [ ] Fase 3 · Respuesta y contención
- [ ] Fase 4 · Informe e IA

## ⚠️ Aviso ético

Este proyecto es **exclusivamente educativo**. Todo se ejecuta en local, dentro de una red Docker interna sin salida a Internet, y solo contra contenedores propios. Las técnicas descritas no deben usarse nunca contra sistemas sin autorización expresa.
