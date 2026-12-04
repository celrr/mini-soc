# Informe de incidente · [ID, ej. INC-2026-001]

> Plantilla basada en el ciclo de gestión de incidentes del NIST SP 800-61.
> Todas las horas en **UTC**. Lo marcado con `[...]` se rellena.

## Datos del incidente

| Campo | Valor |
|---|---|
| ID | [INC-AAAA-NNN] |
| Fecha y hora de detección (UTC) | [AAAA-MM-DDTHH:MM:SSZ] |
| Detectado por | [regla / herramienta / persona] |
| Analista | [nombre] |
| Gravedad | [baja / media / alta / crítica] |
| Estado | [abierto / contenido / cerrado] |
| Técnicas MITRE ATT&CK | [ej. T1110.001, T1078] |
| Sistemas afectados | [host, IP, servicio] |

## Resumen ejecutivo

[3-4 frases para alguien NO técnico: qué pasó, qué impacto tuvo, qué se hizo y si sigue habiendo riesgo.]

## Línea temporal (UTC)

| Hora (UTC) | Evento | Fuente |
|---|---|---|
| [hora] | [qué pasó] | [auth.log / alerts.jsonl / captura / acciones.log] |

## 1. Preparación

- **Qué había antes del incidente:** [logs, detector, segmentación de red...]
- **Qué faltaba:** [ej. sin MFA, contraseña débil...]

## 2. Detección y análisis

### Alertas
| Hora (UTC) | Regla | Gravedad | MITRE | Detalle |
|---|---|---|---|---|
| [hora] | [regla] | [gravedad] | [técnica] | [IP, usuarios, nº de fallos] |

### Análisis
- **¿Es un verdadero positivo?** [sí/no y por qué]
- **Qué hizo el atacante:** [reconocimiento, fuerza bruta, acceso...]
- **Alcance:** [cuentas y sistemas comprometidos]

### Indicadores de compromiso (IOC)
| Tipo | Valor | Comentario |
|---|---|---|
| IP | [IP] | [origen del ataque] |
| Cuenta | [usuario] | [comprometida / atacada] |
| Herramienta | [ej. banner SSH] | [cómo se identificó] |

### Evidencias
| Evidencia | Ubicación | Hash SHA-256 |
|---|---|---|
| [log / captura] | [ruta] | [hash] |

## 3. Contención, erradicación y recuperación

### Contención
| Hora (UTC) | Acción | Quién | Verificación |
|---|---|---|---|
| [hora] | [ej. bloqueo de IP con iptables] | [analista] | [cómo se comprobó que funciona] |

### Erradicación
- [ej. cambiar la contraseña de la cuenta comprometida]
- [ej. revisar persistencia: claves SSH, cron, usuarios nuevos]

### Recuperación
- [ej. vuelta a la normalidad del servicio y vigilancia reforzada]

## 4. Actividad post-incidente (lecciones aprendidas)

- **Qué funcionó:** [...]
- **Qué falló o faltó:** [...]
- **Acciones de mejora:**
  | Mejora | Responsable | Prioridad |
  |---|---|---|
  | [mejora] | [quién] | [alta/media/baja] |

## Anexos

- Comandos utilizados durante la respuesta.
- Extractos relevantes de logs.

---
*Revisado por: [nombre] · Fecha de revisión: [fecha]*
