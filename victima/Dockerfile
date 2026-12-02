# Víctima del laboratorio: Ubuntu con SSH vulnerable a propósito
FROM ubuntu:24.04

RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      openssh-server rsyslog iptables tcpdump iproute2 \
 && rm -rf /var/lib/apt/lists/*


# Usuario de prueba con contraseña DÉBIL (solo para el laboratorio)
RUN useradd -m -s /bin/bash soporte \
 && echo 'soporte:verano2024' | chpasswd


# Configuración de SSH del laboratorio
COPY sshd_lab.conf /etc/ssh/sshd_config.d/lab.conf
RUN mkdir -p /run/sshd


# En un contenedor no hay logs del kernel: desactivamos imklog para que rsyslog no dé errores
RUN sed -i 's/^module(load="imklog"/#module(load="imklog"/' /etc/rsyslog.conf

# Script de arranque
COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh

EXPOSE 22
ENTRYPOINT ["/entrypoint.sh"]
