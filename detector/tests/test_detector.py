"""Tests del detector: python3 -m unittest discover -s detector/tests -v"""

import sys
import unittest
from pathlib import Path

# Para poder importar detector.py desde la carpeta de tests
CARPETA_DETECTOR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(CARPETA_DETECTOR))

import detector  # noqa: E402

MUESTRAS = CARPETA_DETECTOR / "samples"


def alertas_de(nombre_muestra):
    return detector.analizar(detector.leer_eventos(MUESTRAS / nombre_muestra))


class TestParser(unittest.TestCase):

    def test_fallo_usuario_existente(self):
        evento = detector.parsear_linea(
            "2026-12-03T11:44:03.926096+00:00 victima sshd[34]: "
            "Failed password for soporte from 172.28.0.20 port 57736 ssh2")
        self.assertEqual(evento["resultado"], "fallo")
        self.assertEqual(evento["usuario"], "soporte")
        self.assertEqual(evento["ip"], "172.28.0.20")

    def test_fallo_usuario_inexistente(self):
        evento = detector.parsear_linea(
            "2026-12-03T11:43:38.100000+00:00 victima sshd[15]: "
            "Failed password for invalid user admin from 172.28.0.20 port 33870 ssh2")
        self.assertEqual(evento["usuario"], "admin")
        self.assertEqual(evento["resultado"], "fallo")

    def test_exito(self):
        evento = detector.parsear_linea(
            "2026-12-03T11:44:07.362141+00:00 victima sshd[33]: "
            "Accepted password for soporte from 172.28.0.20 port 57722 ssh2")
        self.assertEqual(evento["resultado"], "exito")

    def test_lineas_que_no_son_intentos(self):
        for linea in (
            "2026-12-03T11:43:36.426194+00:00 victima sshd[15]: Invalid user admin from 172.28.0.20 port 33870",
            "2026-12-03T11:44:09.899031+00:00 victima sshd[35]: Connection closed by authenticating user soporte 172.28.0.20 port 57734 [preauth]",
            "texto que no es un log",
        ):
            self.assertIsNone(detector.parsear_linea(linea))


class TestReglas(unittest.TestCase):

    def test_ataque_genera_las_dos_alertas(self):
        alertas = alertas_de("ataque.log")
        tecnicas = [a["mitre"] for a in alertas]
        self.assertEqual(tecnicas, ["T1110.001", "T1078"])
        compromiso = alertas[1]
        self.assertEqual(compromiso["gravedad"], "alta")
        self.assertEqual(compromiso["usuario"], "soporte")
        self.assertEqual(compromiso["ip"], "172.28.0.20")

    def test_usuario_normal_no_genera_alertas(self):
        """Falso positivo: 2 fallos y un login correcto de un usuario normal."""
        self.assertEqual(alertas_de("usuario_normal.log"), [])

    def test_ataque_lento_fuera_de_ventana(self):
        """5 fallos repartidos en más de 2 minutos no disparan la regla 1."""
        self.assertEqual(alertas_de("ataque_lento.log"), [])


if __name__ == "__main__":
    unittest.main()
