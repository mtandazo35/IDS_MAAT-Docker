"""Contrato de la imagen web sin construir contenedores."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

RAIZ = Path(__file__).resolve().parents[1]
WEB = RAIZ / 'images/web'
DOCKERFILE = WEB / 'Dockerfile'
ENTRADA = WEB / 'rootfs/usr/local/bin/entrypoint-web'
PLANTILLA = WEB / 'rootfs/usr/local/share/ids-web/nginx.conf'


class ImagenWeb(unittest.TestCase):
    def test_imagen_y_dependencias(self):
        texto = DOCKERFILE.read_text(encoding='utf-8')
        for cadena in ('node:22-bookworm-slim', 'FROM ${BASE_IMAGE}', 'npm ci', 'npm install', 'apt-get install -y --no-install-recommends nginx curl', '10510:10510', 'ids-maat.componente="web"'):
            self.assertIn(cadena, texto)

    def test_rutas_y_cabeceras(self):
        texto = PLANTILLA.read_text(encoding='utf-8')
        for cadena in ('/app/assets/', '/app/', '/api/', 'location / {', 'immutable', 'client_max_body_size 20m', 'server_tokens off', 'X-Forwarded-For', 'X-Forwarded-Proto', 'X-Forwarded-Host', 'Upgrade', 'Connection', 'X-Content-Type-Options', 'Referrer-Policy', 'X-Frame-Options SAMEORIGIN', '"codigo": "SIN_SERVICIO"', 'no-disponible.html'):
            self.assertIn(cadena, texto)

    def test_validacion_y_tls(self):
        with tempfile.TemporaryDirectory() as temporal:
            base = Path(temporal)
            (base / 'run').mkdir()
            (base / 'tls').mkdir()
            plantilla = str(PLANTILLA)
            script = ENTRADA.read_text(encoding='utf-8').replace('/run/ids-web', str(base / 'run')).replace('/tls/', str(base / 'tls') + '/').replace('/usr/local/share/ids-web/nginx.conf', plantilla)
            # Sustituye solo la ejecución final; se conserva toda la validación real.
            script = script.replace("exec nginx -e stderr -g 'daemon off;' -c", 'cat')
            def ejecutar(upstream):
                entorno = dict(os.environ, IDS_WEB_UPSTREAM=upstream)
                return subprocess.run(['bash', '-c', script], env=entorno, capture_output=True, text=True, check=False)
            for valor in ('https://192.0.2.1:80', 'http://example.com:80', 'http://192.0.2.256:80', 'http://192.0.2.1:0', 'http://192.0.2.1:80;evil'):
                self.assertNotEqual(ejecutar(valor).returncode, 0, valor)
            http = ejecutar('http://192.0.2.1:5637')
            self.assertEqual(http.returncode, 0, http.stderr)
            self.assertIn('listen 8080;', http.stdout)
            (base / 'tls/cert.pem').touch()
            (base / 'tls/key.pem').touch()
            tls = ejecutar('http://192.0.2.1:5637')
            self.assertEqual(tls.returncode, 0, tls.stderr)
            self.assertIn('listen 8080 ssl;', tls.stdout)
