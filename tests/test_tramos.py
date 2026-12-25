"""Pruebas de ingesta incremental y consultas de tramos."""
import gzip
import json
import os
import re
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'images', 'panel',
                               'rootfs', 'usr', 'local', 'lib', 'ids-panel'))
import tramos


def evento(segundo=0, tipo='alert', **cambios):
    dato = {'timestamp': '2026-12-24T12:%02d:%02d+0000' % (segundo // 60, segundo % 60),
            'flow_id': 123, 'event_type': tipo, 'src_ip': '192.0.2.1',
            'src_port': 12, 'dest_ip': '198.51.100.2', 'dest_port': 53,
            'proto': 'UDP', 'alert': {'signature_id': 1, 'rev': 2,
                                      'signature': 'Prueba "texto" \\ ruta',
                                      'category': 'Categoría', 'severity': 3},
            'dns': {'rrname': 'Ejemplo.test.'}, 'tls': {'sni': 'example.com'}}
    dato.update(cambios)
    return json.dumps(dato, ensure_ascii=False, separators=(',', ':')) + '\n'


class TramosTest(unittest.TestCase):
    def setUp(self):
        self.temporal = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporal.cleanup)
        self.db = os.path.join(self.temporal.name, 'tramos.db')
        self.log = os.path.join(self.temporal.name, 'eve.json')
        self.ahora = tramos._parse_ts('2026-12-24T12:30:00+0000')

    def escribir(self, texto, modo='a', ruta=None):
        with open(ruta or self.log, modo, encoding='utf-8', newline='\n') as archivo:
            archivo.write(texto)

    def ingerir(self, archivos=None, **opciones):
        return tramos.ingerir(self.db, archivos or [self.log],
                              lambda dominio: dominio == 'ejemplo.test',
                              ahora=self.ahora, **opciones)

    def lineas(self, desde=0):
        return list(tramos.lineas([('p001', self.db)], desde))

    def test_compactacion_y_dns(self):
        original = evento()
        self.escribir(original + evento(1, 'dns') + evento(2, 'dns', dns={'rrname': 'otro.test'}))
        resultado = self.ingerir()
        self.assertEqual((resultado['alertas'], resultado['dns']), (1, 1))
        compactas = [linea for _, linea in self.lineas()]
        alerta = next(linea for linea in compactas if '"event_type":"alert"' in linea)
        for patron in tramos._PATRONES.values():
            a, b = patron.search(original), patron.search(alerta)
            self.assertEqual(a.group(1) if a else None, b.group(1) if b else None)
        dns = next(linea for linea in compactas if '"event_type":"dns"' in linea)
        for clave in ('timestamp', 'src_ip', 'dest_ip', 'rrname'):
            self.assertEqual(tramos._valor(evento(1, 'dns'), clave), tramos._valor(dns, clave))
        self.assertEqual(json.loads(alerta)['alert']['signature'], 'Prueba "texto" \\ ruta')

    def test_incremental_parcial_y_truncado(self):
        self.escribir(evento() + evento(1)[:-1])
        self.assertEqual(self.ingerir()['alertas'], 1)
        self.assertEqual(self.ingerir()['leidas'], 0)
        self.escribir('\n' + evento(2))
        self.assertEqual(self.ingerir()['alertas'], 2)
        self.escribir(evento(3), 'w')
        self.assertEqual(self.ingerir()['alertas'], 1)

    def test_rotacion_y_gzip(self):
        self.escribir(evento())
        self.ingerir()
        rotado = self.log + '-1'
        os.rename(self.log, rotado)
        self.escribir(evento(1))
        comprimido = rotado + '.gz'
        with gzip.open(comprimido, 'wt', encoding='utf-8') as archivo:
            archivo.write(evento())
        resultado = self.ingerir([rotado, comprimido, self.log])
        self.assertEqual(resultado['alertas'], 1)
        self.assertEqual(len(self.lineas()), 2)

    def test_limite_y_orden(self):
        self.escribir(evento() + evento(301) + evento(601))
        self.assertTrue(self.ingerir(limite_lineas=1)['cortado'])
        self.assertEqual(self.ingerir()['alertas'], 2)
        resultado = self.lineas(self.ahora - 1800)
        tiempos = [tramos._valor(linea, 'timestamp') for _, linea in resultado]
        self.assertEqual(tiempos, sorted(tiempos, reverse=True))
        self.assertEqual(len(self.lineas(tramos._parse_ts('2026-12-24T12:05:00+0000'))), 2)

    def test_tope_ips_y_poda(self):
        self.escribir(evento() + evento(1, src_ip='203.0.113.3'))
        with patch.object(tramos, 'MAX_IPS_TRAMO', 2):
            self.ingerir(limite_lineas=1)
            self.ingerir()
        self.assertEqual(len(set(tramos.ips([('p001', self.db)], 0))), 2)
        tramos.podar(self.db, self.ahora + tramos.CONSERVAR_S)
        self.assertEqual(self.lineas(), [])
        self.assertEqual(tramos.cobertura(self.db)[0], None)

    def test_corrupta_y_lectura_inexistente(self):
        self.assertEqual(list(tramos.lineas([('p001', self.db)], 0)), [])
        self.assertEqual(list(tramos.ips([('p001', self.db)], 0)), [])
        self.assertFalse(os.path.exists(self.db))
        with open(self.db, 'wb') as archivo:
            archivo.write(b'base corrupta')
        self.escribir(evento())
        self.assertEqual(self.ingerir()['alertas'], 1)
        self.assertTrue(any(re.match(r'tramos\.db\.corrupta-\d+', nombre)
                            for nombre in os.listdir(self.temporal.name)))

    def test_presupuesto_y_retoma_gzip(self):
        comprimido = self.log + '-1.gz'
        contenido = evento() + evento(1) + evento(2)
        with gzip.open(comprimido, 'wb') as archivo:
            archivo.write(contenido.encode('utf-8'))
        self.escribir(evento(3))
        # El reloj corta tras una línea del comprimido; el vivo ya se leyó entero.
        with patch.object(tramos.time, 'monotonic', side_effect=[0, 0, 0, 2]):
            resultado = self.ingerir([comprimido, self.log], presupuesto_s=1)
        self.assertTrue(resultado['cortado'])
        self.assertEqual(resultado['alertas'], 2)
        self.assertTrue(tramos.relleno_pendiente(self.db))
        con = tramos._ro(self.db)
        try:
            offsets = json.loads(tramos._estado(con, 'offsets'))
        finally:
            con.close()
        st = os.stat(comprimido)
        pos = offsets['%d:%d' % (st.st_dev, st.st_ino)]['pos']
        with gzip.open(comprimido, 'rb') as archivo:
            archivo.readline()
            self.assertEqual(pos, archivo.tell())
        self.assertEqual(self.ingerir([comprimido, self.log], presupuesto_s=10)['alertas'], 2)
        self.assertFalse(tramos.relleno_pendiente(self.db))
        con = tramos._ro(self.db)
        try:
            offsets = json.loads(tramos._estado(con, 'offsets'))
        finally:
            con.close()
        with gzip.open(comprimido, 'rb') as archivo:
            archivo.read()
            self.assertEqual(offsets['%d:%d' % (st.st_dev, st.st_ino)]['pos'], archivo.tell())
        self.assertEqual(len(self.lineas()), 4)
        self.assertEqual(self.ingerir([comprimido, self.log], presupuesto_s=10)['alertas'], 0)

    def test_presupuesto_cero_y_offset_vivo(self):
        comprimido = self.log + '-1.gz'
        with gzip.open(comprimido, 'wb') as archivo:
            archivo.write(evento().encode('utf-8'))
        self.escribir(evento(1) + evento(2)[:-1])
        resultado = self.ingerir([comprimido, self.log], presupuesto_s=0)
        self.assertTrue(resultado['cortado'])
        self.assertEqual(resultado['alertas'], 1)
        self.escribir('\n')
        self.assertEqual(self.ingerir([comprimido, self.log], presupuesto_s=0)['alertas'], 1)
        con = tramos._ro(self.db)
        try:
            offsets = json.loads(tramos._estado(con, 'offsets'))
        finally:
            con.close()
        st = os.stat(self.log)
        with open(self.log, 'rb') as archivo:
            archivo.read()
            self.assertEqual(offsets['%d:%d' % (st.st_dev, st.st_ino)]['pos'], archivo.tell())
        self.assertEqual(self.ingerir([comprimido, self.log], presupuesto_s=10)['alertas'], 1)
        self.assertEqual(len(self.lineas()), 3)

    def test_ventana_completa_y_relleno_antiguo_con_presupuesto_cero(self):
        reciente = self.log + '.1.gz'
        borde = self.log + '.2.gz'
        antiguo = self.log + '.3.gz'
        for ruta, contenido, edad in ((reciente, evento(301) + evento(601), 300),
                                     (borde, evento(), 1700),   # rotado dentro de la ventana: trae el borde
                                     (antiguo, evento(1), 2500)):
            with gzip.open(ruta, 'wb') as archivo:
                archivo.write(contenido.encode('utf-8'))
            os.utime(ruta, (self.ahora - edad, self.ahora - edad))
        self.escribir(evento(1200))
        os.utime(self.log, (self.ahora, self.ahora))
        desde = self.ahora - 1800
        resultado = self.ingerir([antiguo, borde, reciente, self.log],
                                 presupuesto_s=0, necesario_desde=desde)
        self.assertEqual(resultado['alertas'], 4)
        self.assertFalse(resultado['cortado'])
        self.assertEqual(len(self.lineas(desde)), 4)
        self.assertTrue(tramos.relleno_pendiente(self.db))
        self.assertFalse(tramos.relleno_pendiente(self.db, desde))
        self.assertLessEqual(tramos.cobertura(self.db, desde)[0], desde)
        self.assertEqual(self.ingerir([antiguo, borde, reciente, self.log],
                                     presupuesto_s=10, necesario_desde=desde)['alertas'], 1)


if __name__ == '__main__':
    unittest.main()
