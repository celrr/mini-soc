# mini-soc 🛡️

Laboratorio de SOC (Security Operations Center) en Docker que reproduce el ciclo completo de un incidente: un atacante hace reconocimiento y fuerza bruta por SSH, un detector en Python lo detecta analizando logs, se contiene bloqueando al atacante con iptables y se documenta en un informe siguiendo el NIST SP 800-61, con un borrador asistido por IA que revisa una persona.

## 🎯 Objetivo

Reproducir a pequeña escala el trabajo de un analista SOC:

1. **Ataque:** un contenedor atacante hace reconocimiento con nmap y fuerza bruta por SSH con Hydra contra un contenedor víctima.
2. **Detección:** un detector en Python analiza `auth.log` y genera alertas en JSON mapeadas a MITRE ATT&CK.
3. **Respuesta:** se contiene el incidente bloqueando la IP atacante con iptables, con confirmación humana y registro de cada acción.
4. **Informe:** se documenta el incidente con las fases del NIST SP 800-61; una IA redacta el borrador y el analista lo revisa y firma.

## 🗺️ Arquitectura

```mermaid
flowchart LR
    subgraph LAB["Red Docker interna 172.28.0.0/24 (sin salida a Internet)"]
        A["Atacante · 172.28.0.20<br/>nmap · Hydra"]
        V["Víctima · 172.28.0.10<br/>sshd · rsyslog · iptables"]
    end
    A -- "1. Reconocimiento y fuerza bruta SSH" --> V
    V -- "volumen" --> L[("logs/auth.log")]
    L --> D["2. detector.py<br/>T1110.001 · T1078"]
    D --> AL[("alerts/alerts.jsonl")]
    AL --> AN{{"Analista"}}
    AN -- "3. bloquear_ip.sh (iptables DROP)" --> V
    AL --> IA["ia/borrador_informe.sh<br/>claude -p sin herramientas"]
    IA -- "borrador" --> AN
    AN -- "4. revisa y firma" --> INF["docs/informe_INC-2026-001.md"]
```

## 🧭 Técnicas MITRE ATT&CK

| Técnica | Nombre | Cómo se detecta |
|---|---|---|
| [T1046](https://attack.mitre.org/techniques/T1046/) | Network Service Discovery | Parcial: el escaneo de versión (`nmap -sV`) deja conexiones sin login en `auth.log`; el SYN scan solo se ve en la captura de red |
| [T1110.001](https://attack.mitre.org/techniques/T1110/001/) | Brute Force: Password Guessing | 5 o más fallos desde la misma IP en una ventana deslizante de 2 minutos (gravedad media) |
| [T1078](https://attack.mitre.org/techniques/T1078/) | Valid Accounts | Login correcto precedido de 5 o más fallos de la misma IP en 10 minutos (gravedad alta) |

## 📊 Resultados

| Fase | Resultado |
|---|---|
| Ataque | Hydra encuentra la contraseña débil de `soporte` en ~30 s: 47 fallos + 1 acceso |
| Detección | Alerta media de fuerza bruta 2 s después del primer fallo (hora del evento) y alerta alta en el momento del acceso |
| Red | 15 conexiones TCP en grupos de 4 (`-t 4`); cliente `libssh_0.10.6`; tras el intercambio de claves todo va cifrado |
| Contención | Tras el bloqueo, nmap ve el puerto `filtered` y Hydra no conecta (`Timeout`) |
| Tests | 7 tests: el ataque genera las 2 alertas; un usuario que falla 2 veces y un ataque lento no generan ninguna |

## 🧰 Tecnologías

Docker y Docker Compose · Ubuntu · OpenSSH · rsyslog · nmap · Hydra · Python (sin librerías externas) · iptables · tcpdump / Wireshark · Bash · Claude Code

## 🚀 Cómo ejecutarlo

**Requisitos:** Docker Desktop, Python 3 y Git. Opcionales: Wireshark (para la captura) y [Claude Code](https://docs.claude.com/en/docs/claude-code/overview) con sesión iniciada (para el borrador con IA).

**1. Levantar el laboratorio**
```bash
git clone https://github.com/celrr/mini-soc.git
cd mini-soc
docker compose up -d --build
docker compose ps
```

**2. Atacar (desde el contenedor atacante)**
```bash
docker exec atacante nmap -sV -p 22 172.28.0.10
docker exec atacante hydra -L users.txt -P passwords.txt -t 4 -f -V ssh://172.28.0.10
```

**3. Detectar**
```bash
python3 detector/detector.py
head -1 alerts/alerts.jsonl | python3 -m json.tool
python3 -m unittest discover -s detector/tests -v
```

**4. Capturar el tráfico (opcional, en otra terminal antes del ataque; Ctrl+C para parar)**
```bash
docker exec -it victima tcpdump -i eth0 -Z root -w /var/log/ataque.pcap port 22
mv logs/ataque.pcap respuesta/capturas/
```

**5. Contener y comprobar**
```bash
./respuesta/bloquear_ip.sh 172.28.0.20
docker exec atacante timeout 60 hydra -L users.txt -P passwords.txt -t 4 -f -V ssh://172.28.0.10
```

**6. Borrador del informe con IA (se revisa antes de usarlo)**
```bash
./ia/borrador_informe.sh
```

**7. Apagar**
```bash
docker compose down
```

## 📁 Estructura

| Ruta | Contenido |
|---|---|
| `docker-compose.yml` | Los dos contenedores y la red interna aislada |
| `victima/` | Ubuntu con SSH, rsyslog e iptables, y un usuario con contraseña débil **a propósito** |
| `atacante/` | Ubuntu con nmap, Hydra y diccionarios |
| `logs/` | `auth.log` de la víctima, accesible desde fuera mediante un volumen (no se sube) |
| `detector/` | `detector.py`, logs de muestra y tests |
| `alerts/` | Alertas generadas en JSON Lines (no se suben) |
| `respuesta/` | `bloquear_ip.sh`, registro de acciones y capturas de tráfico (no se suben) |
| `ia/` | Script y prompt del borrador con IA (los borradores sin revisar no se suben) |
| `docs/` | Plantilla NIST e informe del incidente revisado |

## 🔐 Decisiones de seguridad

- **Aislamiento:** red Docker `internal` (sin salida a Internet) y SSH sin publicar fuera del laboratorio.
- **Mínimo privilegio:** la víctima solo tiene la capability `NET_ADMIN` para iptables, nunca `privileged`; los diccionarios se montan en solo lectura.
- **Humano en el bucle:** el bloqueo pide confirmación y la IA solo redacta borradores, sin herramientas (`--tools ""`).
- **Trazabilidad:** cada acción de contención se registra con hora UTC, acción e IP; las evidencias se identifican con su hash SHA-256.
- **Datos:** logs, alertas, capturas y borradores quedan fuera de git; a la IA solo se le envían los datos mínimos.

## ⚠️ Limitaciones conocidas

- Un ataque **lento** (menos de 5 fallos cada 2 minutos) o **distribuido** entre varias IPs evade la regla de fuerza bruta.
- Una IP que vuelve a atacar más tarde **no genera una nueva alerta** de fuerza bruta (la supresión no caduca).
- El detector analiza el log por lotes, no en tiempo real.
- La regla de iptables **no sobrevive a un reinicio** de la víctima.

## 🔭 Próximos pasos

GitHub Actions para los tests · reglas en formato Sigma · detección de password spraying (T1110.003) y de reconocimiento (T1046) · contención persistente con caducidad · endurecimiento de SSH · Suricata · detección de post-explotación con auditd · integración con Wazuh.

## 💡 Qué aprendí

- A **pensar como atacante y como defensor**: cada acción del ataque deja (o no) un rastro, y ese rastro es lo que se detecta.
- Que **cada fuente ve una parte**: con SSH cifrado, la red dice quién, cuándo y con qué herramienta; el log dice qué usuario y si entró. Tras bloquear, el log calla y la evidencia pasa al firewall.
- A **diseñar reglas de detección**: ventanas deslizantes, correlación, umbrales, falsos positivos y negativos, y fatiga de alertas.
- Que **detectar sin responder no sirve**: en mi propio incidente, una alerta alta sin respuesta permitió un segundo acceso.
- Que la **contención tiene que ser persistente, verificada y registrada**.
- A **usar la IA con criterio**: acelera la redacción y señala discrepancias, pero interpreta mal sin contexto; el analista valida y firma.
- A **conocer las limitaciones de mi propio código** y saber cómo mejorarlo.

## 🚧 Estado

- [x] Fase 1 · Laboratorio en Docker
- [x] Fase 2 · Detector en Python
- [x] Fase 3 · Respuesta y contención
- [x] Fase 4 · Informe e IA

## ⚠️ Aviso ético

Este proyecto es **exclusivamente educativo**. Todo se ejecuta en local, dentro de una red Docker interna sin salida a Internet, y solo contra contenedores propios. Las técnicas descritas no deben usarse nunca contra sistemas sin autorización expresa.
