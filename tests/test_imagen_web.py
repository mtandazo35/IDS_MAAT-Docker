"""Contrato de la imagen web sin construir contenedores."""
import base64
import hashlib
import os
import re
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
        for cadena in ('/assets/', 'location = / {', '/api/', 'location / {', 'immutable', 'client_max_body_size 20m', 'server_tokens off', 'X-Forwarded-For', 'X-Forwarded-Proto', 'X-Forwarded-Host', 'Upgrade', 'Connection', 'X-Content-Type-Options', 'Referrer-Policy', 'X-Frame-Options SAMEORIGIN', '"codigo": "SIN_SERVICIO"', 'no-disponible.html'):
            self.assertIn(cadena, texto)

    def test_solo_se_ejecuta_lo_que_sirve_el_panel(self):
        """La página lleva CSP y su huella es la del único script escrito dentro de index.html."""
        pagina = (WEB / 'rootfs/usr/local/share/ids-web/pagina.conf').read_text(encoding='utf-8')
        csp = re.search(r'Content-Security-Policy "([^"]+)" always;', pagina).group(1)
        dentro = re.findall(r'<script>(.*?)</script>', (RAIZ / 'frontend/index.html').read_text(encoding='utf-8'), re.S)
        self.assertEqual(len(dentro), 1)
        huella = base64.b64encode(hashlib.sha256(dentro[0].encode('utf-8')).digest()).decode()
        self.assertIn("script-src 'self' 'sha256-%s';" % huella, csp)
        self.assertNotIn("script-src 'self' 'unsafe-inline'", csp)
        for regla in ("default-src 'self'", "object-src 'none'", "base-uri 'self'", "frame-ancestors 'self'"):
            self.assertIn(regla, csp)

    def _pantallas(self):
        """Las expresiones de Nginx que entregan index.html."""
        texto = PLANTILLA.read_text(encoding='utf-8')
        return [re.compile(e) for e, cuerpo in re.findall(r'location ~ (\S+) \{(.*?)\}', texto, re.S)
                if 'try_files /index.html' in cuerpo]

    def test_el_informe_pdf_espera_mas_que_el_resto(self):
        texto = PLANTILLA.read_text(encoding='utf-8')
        for ruta in ('/api/v1/informe.pdf', '/informe.pdf'):
            cuerpo = re.search(r'location = %s \{(.*?)\n        \}' % re.escape(ruta), texto, re.S).group(1)
            for cadena in ('proxy_pass @UPSTREAM@;', 'proxy_read_timeout 300s;', 'X-Forwarded-For',
                           'X-Forwarded-Proto', 'X-Forwarded-Host', 'error_page 502 503 504'):
                self.assertIn(cadena, cuerpo)
        self.assertEqual(texto.count('proxy_read_timeout'), 2)

    def test_cada_pantalla_del_router_sale_en_la_raiz(self):
        router = (RAIZ / 'frontend/src/rutas/Router.tsx').read_text(encoding='utf-8')
        self.assertNotIn('basename', router)
        self.assertIn("base: '/',", (RAIZ / 'frontend/vite.config.ts').read_text(encoding='utf-8'))
        rutas = [r for r in re.findall(r'path="([^"]+)"', router) if r not in ('*', '/')]
        self.assertGreater(len(rutas), 10)
        ejemplos = {':opId': '0f3c-1', ':pid': 'p001', '*': 'dns-ids'}
        for ruta in rutas:
            real = '/'.join(ejemplos.get(x, x) for x in ruta.split('/'))
            self.assertTrue(any(e.search(real) for e in self._pantallas()), real)

    def test_lo_que_no_es_pantalla_sigue_en_el_panel(self):
        for ruta in ('/destinos.rsc', '/blocklist.rsc', '/conducta.csv', '/informe.pdf',
                     '/actualizando', '/actualizacion.json', '/logout', '/cuarentena/ficha', '/r/report-1.html',
                     '/vendor/tailwind.css', '/puntos/p001/logs', '/operaciones/x', '/ventana-estado', '/mi-foto'):
            self.assertFalse(any(e.search(ruta) for e in self._pantallas()), ruta)

    def test_la_redireccion_de_app_no_sale_del_sitio(self):
        texto = PLANTILLA.read_text(encoding='utf-8')
        expresion = re.search(r'location ~ (\^/app\S+) \{ return 302', texto).group(1)
        self.assertEqual(re.search(expresion, '/app/puntos/p001').group(1), 'puntos/p001')
        self.assertTrue(re.search(expresion, '/app'))
        for mala in ('/app/\\\\ejemplo.com', '/app/x\r\nSet-Cookie: a', '/app/@x', '/aplicacion'):
            self.assertIsNone(re.search(expresion, mala), mala)

    def test_validacion_y_tls(self):
        with tempfile.TemporaryDirectory() as temporal:
            base = Path(temporal)
            (base / 'run').mkdir()
            (base / 'tls').mkdir()
            plantilla = str(PLANTILLA)
            script = ENTRADA.read_text(encoding='utf-8').replace('/run/ids-web', str(base / 'run')).replace('/tls/', str(base / 'tls') + '/').replace('/usr/local/share/ids-web/nginx.conf', plantilla)
            # Sustituye solo la ejecución final; se conserva toda la validación real.
            script = script.replace("exec nginx -e stderr -g 'daemon off;' -c", 'cat')
            def ejecutar(upstream, dominio=None):
                entorno = dict(os.environ, IDS_WEB_UPSTREAM=upstream)
                entorno.pop('IDS_WEB_DOMINIO', None)
                if dominio is not None:
                    entorno['IDS_WEB_DOMINIO'] = dominio
                return subprocess.run(['bash', '-c', script], env=entorno, capture_output=True, text=True, check=False)
            for valor in ('https://192.0.2.1:80', 'http://example.com:80', 'http://192.0.2.256:80', 'http://192.0.2.1:0', 'http://192.0.2.1:80;evil'):
                self.assertNotEqual(ejecutar(valor).returncode, 0, valor)
            http = ejecutar('http://192.0.2.1:5637')
            self.assertEqual(http.returncode, 0, http.stderr)
            self.assertIn('listen 8080;', http.stdout)
            self.assertNotRegex(http.stdout, r'@[A-Z_]+@')
            self.assertNotIn('Strict-Transport-Security', http.stdout)
            self.assertNotIn('listen 8081', http.stdout)
            # sin certificado (detrás de un proxy) se respetan las X-Forwarded-* que él pone
            self.assertIn('default $http_x_forwarded_proto', http.stdout)
            # con dominio, aún sin certificado: el 80 ya entrega el reto de Let's Encrypt
            dom = ejecutar('http://192.0.2.1:5637', 'ids.example.net')
            self.assertEqual(dom.returncode, 0, dom.stderr)
            self.assertIn('listen 8081;', dom.stdout)
            self.assertIn('location ^~ /.well-known/acme-challenge/ { root /acme;', dom.stdout)
            self.assertIn('return 301 https://ids.example.net$request_uri;', dom.stdout)
            for malo in ('a.example;evil', 'sin-punto', '.example.net', 'example.net.', 'a..example.net',
                         'A.example.net', '-a.example.net', 'a-.example.net', 'a.example.net|x', 'a b.example.net'):
                self.assertEqual(ejecutar('http://192.0.2.1:5637', malo).returncode, 1, malo)
            (base / 'tls/cert.pem').touch()
            (base / 'tls/key.pem').touch()
            tls = ejecutar('http://192.0.2.1:5637')
            self.assertEqual(tls.returncode, 0, tls.stderr)
            self.assertIn('listen 8080 ssl http2;', tls.stdout)
            self.assertNotRegex(tls.stdout, r'@[A-Z_]+@')
            self.assertIn('error_page 497 =301 https://$http_host$request_uri;', tls.stdout)
            self.assertIn('ssl_protocols TLSv1.2 TLSv1.3;', tls.stdout)
            # HSTS en el server y en cada location con add_header propio (que anula los del server)
            hsts = 'add_header Strict-Transport-Security "max-age=15552000" always;'
            self.assertEqual(tls.stdout.count(hsts), PLANTILLA.read_text(encoding='utf-8').count('@HSTS@'))
            self.assertNotIn('includeSubDomains', tls.stdout)
            # TLS aquí: el esquema y el host son los de la conexión, no los que mande el navegador
            self.assertIn('map $scheme $proto_reenviado { default $scheme; }', tls.stdout)
            self.assertIn('map $scheme $host_reenviado { default $http_host; }', tls.stdout)
            self.assertNotIn('$http_x_forwarded_proto', tls.stdout)
