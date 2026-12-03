# Atacante del laboratorio: Ubuntu con Hydra y nmap
FROM ubuntu:24.04

# hydra: fuerza bruta de contraseñas (T1110.001)
# nmap: reconocimiento de hosts, puertos y versiones (T1046)
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends hydra nmap \
 && rm -rf /var/lib/apt/lists/*

# Carpeta de trabajo: aquí estarán los diccionarios
WORKDIR /wordlists

# Hydra no es un servicio: dejamos el contenedor "esperando"
# para lanzar los ataques a mano con docker exec
CMD ["sleep", "infinity"]
