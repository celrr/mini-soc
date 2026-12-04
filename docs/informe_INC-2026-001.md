# Informe de incidente · INC-2026-001

> Incidente **simulado** en el laboratorio mini-soc (red Docker interna, sin salida a Internet).
> Plantilla: ciclo de gestión de incidentes del NIST SP 800-61. Todas las horas en **UTC**.
> Borrador generado con IA (`ia/borrador_informe.sh`) y **revisado y corregido por el analista** (ver "Nota sobre el uso de IA").

## Datos del incidente

| Campo | Valor |
|---|---|
| ID | INC-2026-001 |
| Fecha y hora de detección (UTC) | 2026-12-03T11:43:40Z (hora del evento que disparó la primera alerta; el detector se ejecuta por lotes y no registra la hora real de análisis) |
| Detectado por | Detector propio (`detector/detector.py`), reglas T1110.001 y T1078 |
| Analista | Analista SOC (autor del laboratorio) |
| Gravedad | Alta |
| Estado | Contenido · erradicación pendiente de aprobación |
| Técnicas MITRE ATT&CK | T1046 (Network Service Discovery), T1110.001 (Password Guessing), T1078 (Valid Accounts) |
| Sistemas afectados | Host `victima` (172.28.0.10), servicio SSH (OpenSSH 9.6p1), cuenta `soporte` |

## Resumen ejecutivo

Un equipo de la red interna escaneó uno de nuestros servidores y después probó contraseñas de forma automática hasta adivinar la de la cuenta "soporte". Lo consiguió dos días seguidos (3 y 4 de diciembre). El sistema de detección avisó con gravedad alta las dos veces, pero el primer aviso no tuvo respuesta, y por eso hubo un segundo acceso. El 4 de diciembre se bloqueó al equipo atacante y se comprobó que ya no puede conectarse. Queda pendiente cambiar la contraseña comprometida y revisar qué hizo el atacante dentro, así que el riesgo no está eliminado del todo.

## Línea temporal (UTC)

| Hora (UTC) | Evento | Fuente |
|---|---|---|
| 2026-12-03 11:23:21 – 11:36:16 | Reconocimiento: 3 conexiones SSH cerradas sin intentar login (escaneo de versión, `nmap -sV`) | auth.log |
| 2026-12-03 11:43:36 | Conexión de comprobación de la herramienta (usuario `admin`, sin contraseña, puerto 33870) | auth.log |
| 2026-12-03 11:43:38 – 11:44:06 | Fuerza bruta: 16 fallos `admin`, 16 `root`, 12 `soporte` (4 conexiones en paralelo) | auth.log |
| 2026-12-03 11:43:40 | **Alerta MEDIA** · Fuerza bruta SSH (T1110.001) | alerts.jsonl |
| 2026-12-03 11:44:07 | **Acceso con éxito** a `soporte` (puerto 57722) | auth.log |
| 2026-12-03 11:44:07 | **Alerta ALTA** · Posible acceso comprometido (T1078) | alerts.jsonl |
| 2026-12-03 11:44:09 | 3 fallos más de `soporte` (hilos de la herramienta que seguían en marcha) | auth.log |
| *(sin respuesta a la alerta ALTA)* | | |
| 2026-12-04 10:47:35 | Reconocimiento: escaneo SYN + escaneo de versión del puerto 22 (puerto origen 47480) | auth.log + captura |
| 2026-12-04 10:48:10 | Conexión de comprobación de la herramienta (puerto 36278) | auth.log + captura |
| 2026-12-04 10:48:12 – 10:48:39 | Segunda oleada: 16 fallos `admin`, 16 `root`, 12 `soporte`. Tráfico grabado con tcpdump | auth.log + captura |
| 2026-12-04 10:48:40 | **Segundo acceso con éxito** a `soporte` (puerto 51962) | auth.log + captura |
| 2026-12-04 10:48:40 | **Alerta ALTA** · Posible acceso comprometido (T1078). *No hubo alerta de fuerza bruta: ver limitaciones* | alerts.jsonl |
| 2026-12-04 11:45:15 | Víctima recreada con la capability NET_ADMIN para poder usar iptables | auth.log |
| 2026-12-04 11:45 – 11:51 | **Contención manual**: `iptables -I INPUT -s 172.28.0.20 -j DROP`. *Hora exacta no registrada* | analista |
| 2026-12-04 11:51:55 | Verificación: la herramienta no puede conectar (Timeout); 11 paquetes bloqueados | analista |
| 2026-12-04 11:59:46 | Reinicio de la víctima: **la regla se pierde** (vive en memoria) | auth.log |
| 2026-12-04 12:04:52 | Bloqueo de nuevo con `respuesta/bloquear_ip.sh` | acciones.log |
| 2026-12-04 12:04:59 | Segunda línea BLOQUEO: **registro erróneo** de la primera versión del script (la IP ya estaba bloqueada) | acciones.log |
| 2026-12-04 12:08:46 | Comprobación con el script corregido: YA_BLOQUEADA | acciones.log |

## 1. Preparación

- **Qué había antes del incidente:**
  - Logs de autenticación SSH (`auth.log`) fuera del contenedor, mediante un volumen.
  - Detector con reglas de fuerza bruta (T1110.001) y de acceso tras fallos (T1078), con tests.
  - Red interna aislada: sin salida a Internet y SSH no publicado fuera del laboratorio.
- **Qué faltaba:**
  - Contraseña débil en `soporte` y SSH con autenticación por contraseña.
  - Sin MFA, sin bloqueo automático tras fallos y sin límite de conexiones por IP.
  - Sin procedimiento ni tiempo máximo de respuesta para alertas ALTAS.
  - La víctima no tenía permiso para gestionar su firewall (NET_ADMIN), que tuvo que añadirse durante el incidente.

## 2. Detección y análisis

### Alertas
| Hora (UTC) | Regla | Gravedad | MITRE | Detalle |
|---|---|---|---|---|
| 2026-12-03 11:43:40 | Fuerza bruta SSH | media | T1110.001 | IP 172.28.0.20; 5 fallos en la ventana (foto del momento: `admin`) |
| 2026-12-03 11:44:07 | Posible acceso comprometido | alta | T1078 | IP 172.28.0.20, `soporte`, 44 fallos previos de la IP |
| 2026-12-04 10:48:40 | Posible acceso comprometido | alta | T1078 | IP 172.28.0.20, `soporte`, 44 fallos previos de la IP |

### Análisis
- **¿Es un verdadero positivo?** Sí. Hay dos `Accepted password for soporte from 172.28.0.20`, cada uno justo después de decenas de fallos desde la misma IP.
- **Qué hizo el atacante:** reconocimiento del puerto 22 (T1046), comprobación de la herramienta, fuerza bruta con 4 hilos en paralelo en el orden `admin` → `root` → `soporte` (T1110.001) y acceso con credenciales válidas (T1078). Repitió el mismo patrón los dos días: misma herramienta y mismo diccionario.
- **Recuento:** por oleada, 44 fallos antes del acceso + 3 después = 47 fallos y 1 éxito. Los 3 fallos posteriores son hilos de la herramienta que ya estaban en marcha.
- **Correlación red-log:** la conexión del acceso del 4 dic (puerto 51962) es la única del último grupo que duró menos en la captura (7,9 s frente a 10,4 s): la herramienta la cerró al acertar.
- **Alcance:** cuenta `soporte` comprometida en `victima`. `root` atacada sin éxito; `admin` no existe. **Actividad posterior al acceso: no investigada** (pendiente).

### Indicadores de compromiso (IOC)
| Tipo | Valor | Comentario |
|---|---|---|
| IP | 172.28.0.20 | Origen del reconocimiento, de las dos oleadas y de los dos accesos |
| Cuenta | soporte | Comprometida el 3 y el 4 de diciembre |
| Cuenta | root | Atacada (16 fallos por oleada), sin acceso |
| Cuenta | admin | Inexistente (`Invalid user`) |
| Cliente SSH | `SSH-2.0-libssh_0.10.6` | Banner del atacante en la captura: herramienta automática (Hydra), no un cliente de una persona |
| Patrón | 3 grupos de 4 conexiones simultáneas, unos 4 intentos por conexión | Huella de `hydra -t 4` |

### Evidencias
Hashes calculados el 2026-12-04 durante la elaboración del informe. `auth.log` sigue creciendo: el hash corresponde a ese momento.

| Evidencia | Ubicación | Hash SHA-256 |
|---|---|---|
| Log de autenticación | `logs/auth.log` | `e1f1224e051e136601b7e1e4b4fb5b80e697fdab0bf45d35be2ff3f3e2988bc9` |
| Alertas del detector | `alerts/alerts.jsonl` | `cebc3ebb6d3b33d20a3cc0f0b51e4f2d8dd52500a4e0968ace7e23192347c37c` |
| Registro de contención | `respuesta/acciones.log` | `dafb17e0859edab327cbc0508a809989b6973d3d9ba5c10ed59e3e87805e1c75` |
| Captura de tráfico (2.ª oleada) | `respuesta/capturas/ataque.pcap` | `43566ab5a58fd7103b521538520f7868c11abb60975fa779b4cd18b024a5282b` |

## 3. Contención, erradicación y recuperación

### Contención
| Hora (UTC) | Acción | Quién | Verificación |
|---|---|---|---|
| 2026-12-04 ~11:45-11:51 | Bloqueo manual de 172.28.0.20 con iptables (DROP) en `victima` | Analista | nmap: puerto 22 `filtered`; Hydra: `Timeout connecting`; contadores: 11 paquetes / 628 bytes bloqueados |
| 2026-12-04 11:59:46 | *Reinicio de la víctima: regla perdida* | — | `iptables -L` vacío tras el reinicio |
| 2026-12-04 12:04:52 | Bloqueo de nuevo con `bloquear_ip.sh` | Analista | Regla 1 de INPUT activa |
| 2026-12-04 12:08:46 | Comprobación con el script: YA_BLOQUEADA | Analista | Sin reglas duplicadas (`iptables -C`) |

**Observaciones:**
- Contención unas **24 h después** de la primera alerta ALTA y unos 60 min después del segundo acceso.
- **5 minutos sin protección** (11:59:46 – 12:04:52) por el reinicio.
- El bloqueo manual **no quedó registrado**: su hora se reconstruye a partir de otras fuentes.
- No consta que se cerraran sesiones SSH abiertas de `soporte`.

### Erradicación
- **PROPUESTA (requiere aprobación):** cambiar la contraseña de `soporte` y cerrar sus sesiones activas.
- **PROPUESTA (requiere aprobación):** buscar persistencia: `~/.ssh/authorized_keys` de `soporte` y `root`, tareas cron, usuarios y grupos nuevos.
- **PROPUESTA (requiere aprobación):** revisar qué hizo `soporte` tras cada acceso (historial de shell, `last`/`wtmp`, `sudo`).

### Recuperación
- **PROPUESTA (requiere aprobación):** SSH solo con claves (o con MFA), `MaxAuthTries` bajo y `AllowUsers`.
- **PROPUESTA (requiere aprobación):** hacer el bloqueo persistente (iptables-save/restore o firewall perimetral) y vigilar `victima` durante un periodo definido.

## 4. Actividad post-incidente (lecciones aprendidas)

- **Qué funcionó:**
  - Las dos alertas ALTAS detectaron los dos accesos.
  - Cruzar log y captura permitió identificar la herramienta (libssh/Hydra), su patrón y la conexión exacta del acceso.
  - La contención se verificó con tres pruebas independientes (nmap, Hydra y contadores).
- **Qué falló o faltó:**
  - **Detectar sin responder:** la alerta ALTA del 3 dic no tuvo respuesta → segundo acceso.
  - **La regla de fuerza bruta no volvió a alertar** el 4 dic: el conjunto `ips_alertadas` no caduca, y una IP que vuelve más tarde no genera alerta nueva.
  - El campo `intentos` de T1078 cuenta los fallos de la IP (44), no los del usuario (12), y puede confundir.
  - La hora de la alerta es la del evento, no la de la detección: no se puede medir el MTTD real.
  - La contención no era persistente (5 min de exposición) y el bloqueo manual no se registró.
  - El primer registro de acciones no reflejaba lo que se había hecho de verdad (ya corregido).
- **Acciones de mejora:**
  | Mejora | Responsable | Prioridad |
  |---|---|---|
  | Procedimiento y tiempo máximo de respuesta para alertas ALTAS | Equipo SOC | alta |
  | SSH solo con claves / MFA y contraseña nueva para `soporte` | Sistemas | alta |
  | Supresión de alertas con caducidad en vez de `ips_alertadas` permanente | Analista (detector) | alta |
  | Bloqueo persistente y registro de **todas** las acciones, también las manuales | Analista (respuesta) | alta |
  | Separar en la alerta T1078 los fallos del usuario y los de la IP | Analista (detector) | media |
  | Guardar en la alerta la hora de detección además de la del evento | Analista (detector) | media |
  | Regla de password spraying (por usuario) y de reconocimiento (T1046) | Analista (detector) | media |

## Nota sobre el uso de IA

El primer borrador se generó con `ia/borrador_informe.sh` (Claude Code, `claude -p`), sin herramientas (`--tools ""`) y solo con datos minimizados: alertas, líneas de login de la IP atacante y registro de acciones. En la revisión se corrigió:
- **Interpretaciones erróneas del detector:** la regla 1 es por IP, no por usuario; y la ventana de 10 min de la regla 2 explica que el contador "se reinicie".
- **Contexto que la IA no tenía:** reconocimiento previo, herramienta y banner, captura de red, verificación de la contención, bloqueo manual y pérdida de la regla al reiniciar.
- **Un registro erróneo** del script de bloqueo, que la IA interpretó como un bloqueo duplicado.

La IA aceleró la redacción y señaló discrepancias útiles, pero **no sustituye al analista**: el informe solo es válido tras esta revisión.

---
*Revisado por: [XXXXXXX] · Fecha de revisión: 2026-12-04*
