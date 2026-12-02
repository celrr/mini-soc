#!/bin/bash
# Script de arranque de la víctima
# En un contenedor no hay systemd: arrancamos los servicios a mano.
set -e

# 1. rsyslog primero: crea /dev/log, por donde sshd envía sus mensajes
rm -f /run/rsyslogd.pid
rsyslogd

# 2. sshd en primer plano (-D): es el proceso principal del contenedor
exec /usr/sbin/sshd -D
