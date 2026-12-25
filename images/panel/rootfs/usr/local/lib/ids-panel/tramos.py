"""Almacenamiento incremental de eventos en tramos de cinco minutos.

El generador (html_report.py) releia entero el eve.json/dns.json de la ventana en cada vuelta y por
cada punto: cambiar de ventana tardaba minutos (el user, 2026-12-24). Aqui cada pasada lee SOLO lo
nuevo de los logs de un punto y guarda lo que el informe necesita (alertas compactas, DNS a dominios
relevantes e IPs vistas) en tramos de 5 min; el informe de cualquier ventana se arma leyendo la base.
Una base por punto: nodos/<pid>/tramos.db."""
import datetime
import gzip
import heapq
import json
import os
import re
import sqlite3
import stat
import time
import zlib
from pathlib import Path

TRAMO_S = 300
CONSERVAR_S = 25 * 3600
MAX_IPS_TRAMO = 20000

_PATRONES = {k: re.compile(v) for k, v in {
    'timestamp': r'"timestamp":"([^"]+)"', 'src_ip': r'"src_ip":"([^"]+)"',
    'dest_ip': r'"dest_ip":"([^"]+)"', 'src_port': r'"src_port":(\d+)',
    'dest_port': r'"dest_port":(\d+)', 'proto': r'"proto":"([^"]+)"',
    'signature': r'"signature":"((?:[^"\\]|\\.)*)"',
    'category': r'"category":"((?:[^"\\]|\\.)*)"', 'severity': r'"severity":(\d+)',
    'signature_id': r'"signature_id":(\d+)', 'rev': r'"rev":(\d+)',
    'flow_id': r'"flow_id":(\d+)', 'rrname': r'"rrname":"([^"]+)"',
    'sni': r'"sni":"([^"]+)"',
}.items()}
_NUMEROS = {'src_port', 'dest_port', 'severity', 'signature_id', 'rev', 'flow_id'}
_ERRORES_ARCHIVO = (OSError, EOFError, zlib.error)


def _valor(texto, clave):
    encontrado = _PATRONES[clave].search(texto)
    return encontrado.group(1) if encontrado else None


def _campo(clave, valor):
    return '"%s":%s' % (clave, valor if clave in _NUMEROS else '"%s"' % valor)


def _compactar(texto, tipo):
    claves = ('timestamp', 'flow_id', 'src_ip', 'src_port', 'dest_ip', 'dest_port', 'proto')
    if tipo == 'dns':
        claves = ('timestamp', 'src_ip', 'dest_ip')
    partes = [_campo(k, v) for k in claves if (v := _valor(texto, k)) is not None]
    partes.append('"event_type":"%s"' % tipo)
    if tipo == 'alert':
        campos = ('signature_id', 'rev', 'signature', 'category', 'severity')
        alerta = [_campo(k, v) for k in campos if (v := _valor(texto, k)) is not None]
        partes.append('"alert":{%s}' % ','.join(alerta))
    for clave, objeto in (('rrname', 'dns'), ('sni', 'tls')):
        if clave == 'sni' and tipo != 'alert':
            continue
        valor = _valor(texto, clave)
        if valor is not None:
            partes.append('"%s":{%s}' % (objeto, _campo(clave, valor)))
    return '{%s}' % ','.join(partes)


def _parse_ts(valor):
    try:
        fecha = datetime.datetime.fromisoformat(valor)
        return fecha.timestamp() if fecha.utcoffset() is not None else None
    except (ValueError, OverflowError, OSError):
        return None


def _abrir(ruta):
    if os.path.islink(ruta):
        raise OSError('No se admiten enlaces')
    fd = os.open(ruta, os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0) |
                 getattr(os, 'O_NONBLOCK', 0) | getattr(os, 'O_BINARY', 0))
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        os.close(fd)
        raise OSError('No es un archivo regular')
    return os.fdopen(fd, 'rb')


def _conexion(ruta):
    nueva = not os.path.exists(ruta)
    if not nueva and not stat.S_ISREG(os.stat(ruta, follow_symlinks=False).st_mode):
        raise OSError('La base no es un archivo regular')
    if nueva:
        fd = os.open(ruta, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        os.close(fd)
        os.chmod(ruta, 0o600)
    con = sqlite3.connect(ruta)
    try:
        if con.execute('PRAGMA quick_check').fetchone() != ('ok',):
            raise sqlite3.DatabaseError('Base dañada')
        if not nueva:
            version = con.execute("SELECT valor FROM estado WHERE clave='version'").fetchone()
            if version != ('1',):
                raise sqlite3.DatabaseError('Versión incompatible')
        con.execute('CREATE TABLE IF NOT EXISTS estado(clave TEXT PRIMARY KEY, valor TEXT)')
        for tabla in ('lineas', 'ips'):
            con.execute('CREATE TABLE IF NOT EXISTS %s(inicio INTEGER NOT NULL, datos BLOB NOT NULL)' % tabla)
            con.execute('CREATE INDEX IF NOT EXISTS idx_%s_inicio ON %s(inicio)' % (tabla, tabla))
        con.execute("INSERT OR IGNORE INTO estado VALUES('version','1')")
        con.commit()
        return con
    except sqlite3.DatabaseError:
        con.close()
        raise


def _abrir_db(ruta):
    try:
        return _conexion(ruta)
    except sqlite3.DatabaseError:
        destino = '%s.corrupta-%d' % (ruta, int(time.time()))
        if os.path.exists(destino):
            destino += '-%d' % time.time_ns()
        os.rename(ruta, destino)
        return _conexion(ruta)


def _estado(con, clave, defecto=None):
    fila = con.execute('SELECT valor FROM estado WHERE clave=?', (clave,)).fetchone()
    return fila[0] if fila else defecto


def _guardar(con, clave, valor):
    con.execute('INSERT OR REPLACE INTO estado VALUES(?,?)', (clave, str(valor)))


def _ro(ruta):
    return sqlite3.connect(Path(ruta).resolve().as_uri() + '?mode=ro', uri=True)


def _buscar_inicio(f, corte, parse_ts):
    f.seek(0, os.SEEK_END)
    lo, hi = 0, f.tell()
    while hi - lo > 4 * 1024 * 1024:
        medio = (lo + hi) // 2
        f.seek(medio)
        f.readline()
        ts = None
        for _ in range(20):
            linea = f.readline()
            if not linea:
                break
            valor = _valor(linea.decode('utf-8', 'replace'), 'timestamp')
            if valor is not None:
                ts = parse_ts(valor)
                if ts is not None:
                    break
        if ts is None:
            break
        if ts < corte:
            lo = medio
        else:
            hi = medio
    f.seek(max(0, lo - 4 * 1024 * 1024))
    if f.tell():
        f.readline()


def ingerir(ruta_db, ficheros, relevante, ahora=None, limite_lineas=None, parse_ts=None,
            presupuesto_s=None, necesario_desde=None):
    """Ingiere novedades de los ficheros y devuelve las estadísticas de la pasada."""
    ahora = time.time() if ahora is None else ahora
    parse_ts = parse_ts or _parse_ts
    if presupuesto_s is None:
        try:
            presupuesto_s = float(os.environ.get('IDS_TRAMOS_RELLENO_S', '2.5'))
        except ValueError:
            presupuesto_s = 2.5
    presupuesto_s = max(0, presupuesto_s)
    resultado = dict(leidas=0, alertas=0, dns=0, sin_ts=0, cortado=False, desde=None)
    con = _abrir_db(ruta_db)
    try:
        with con:
            offsets = json.loads(_estado(con, 'offsets', '{}'))
            primera = not offsets
            marcas = {f: float(v) if v is not None else None for f in ('eve', 'dns')
                      for v in [_estado(con, 'marca_' + f)]}
            # el umbral de un archivo NUEVO (un rotado recien comprimido, con lineas ya leidas del vivo)
            # es la marca de ANTES de esta pasada: lo que se lea en ella del vivo es posterior a la
            # rotacion y no debe tapar la cola que aun no se habia leido del vivo viejo
            marcas_inicio = dict(marcas)
            pendientes, conjuntos, nuevas_ips, dominios = {}, {}, {}, {}
            plazo = None
            relleno_pendiente = False

            def volcar():
                for inicio, datos in pendientes.items():
                    con.execute('INSERT INTO lineas VALUES(?,?)', (inicio, zlib.compress('\n'.join(datos).encode(), 6)))
                pendientes.clear()
                for inicio, datos in nuevas_ips.items():
                    if datos:
                        con.execute('INSERT INTO ips VALUES(?,?)', (inicio, zlib.compress('\n'.join(datos).encode(), 6)))
                conjuntos.clear()
                nuevas_ips.clear()

            archivos = []
            for ruta in set(map(os.fspath, ficheros)):
                try:
                    st = os.stat(ruta, follow_symlinks=False)
                    if stat.S_ISREG(st.st_mode):
                        archivos.append((st.st_mtime, ruta))
                except OSError:
                    continue
            # Orden: primero lo vivo (lo mas nuevo) y despues los rotados del mas nuevo al mas viejo.
            # Con el tope de lineas, una carga atrasada (la primera: 25 h) rellena hacia atras y el
            # informe de una ventana corta sale completo ya en la primera vuelta. Al reves (lo viejo
            # primero) la primera prueba en el .149 se quedo en lo de ayer con la ventana vacia.
            archivos.sort(key=lambda a: (a[1].endswith('.gz'), -a[0]))
            necesarios = set()
            if necesario_desde is not None:
                for familia in ('eve', 'dns'):
                    rotados = sorted((a for a in archivos if
                                      os.path.basename(a[1]).startswith(familia + '.json') and
                                      os.path.basename(a[1]) != familia + '.json'), reverse=True)
                    # un rotado termina en su mtime: si es anterior a la ventana, todo lo que tiene
                    # cae fuera; el que contiene el borde es el más viejo con mtime >= necesario_desde
                    for mtime, ruta in rotados:
                        if mtime >= necesario_desde:
                            necesarios.add(ruta)
                    necesarios.update(ruta for _, ruta in archivos if
                                      os.path.basename(ruta) == familia + '.json')
                archivos.sort(key=lambda a: (a[1] not in necesarios,
                                             os.path.basename(a[1]) not in ('eve.json', 'dns.json'),
                                             -a[0]))
            necesarios_completos = bool(archivos)
            if primera:
                # Se apuntan TODOS como conocidos y sin umbral: si el tope corta, los que falten se
                # siguen leyendo enteros en las pasadas siguientes (sin esto, al no estar apuntados,
                # se tomarian por rotados nuevos y su contenido, mas viejo que la marca, se saltaria).
                for mtime, ruta in archivos:
                    try:
                        st = os.stat(ruta, follow_symlinks=False)
                    except OSError:
                        continue
                    if ruta.endswith('.gz') and mtime < ahora - CONSERVAR_S and ruta not in necesarios:
                        continue
                    try:
                        with _abrir(ruta) as _f:
                            _h = zlib.crc32(_f.read(min(512, st.st_size)))
                    except _ERRORES_ARCHIVO:
                        continue
                    offsets['%d:%d' % (st.st_dev, st.st_ino)] = dict(
                        pos=0, tam=st.st_size, huella=_h, fin=False, umbral=None,
                        corte=ahora - CONSERVAR_S, bisecar=not ruta.endswith('.gz'))
            for _, ruta in archivos:
                obligatorio = necesario_desde is not None and ruta in necesarios
                limitado = not obligatorio and (necesario_desde is not None or ruta.endswith('.gz'))
                if limite_lineas is not None and resultado['leidas'] >= limite_lineas:
                    resultado['cortado'] = True
                    relleno_pendiente = True
                    if obligatorio:
                        necesarios_completos = False
                    break
                gz = ruta.endswith('.gz')
                if limitado and plazo is None:
                    plazo = time.monotonic() + presupuesto_s
                familia = 'eve' if os.path.basename(ruta).startswith('eve') else 'dns'
                try:
                    with _abrir(ruta) as bruto:
                        st = os.fstat(bruto.fileno())
                        if primera and gz and st.st_mtime < ahora - CONSERVAR_S and not obligatorio:
                            continue
                        clave = '%d:%d' % (st.st_dev, st.st_ino)
                        previo = offsets.get(clave)
                        conocido = previo is not None
                        bruto.seek(0)
                        huella = zlib.crc32(bruto.read(min(512, st.st_size)))
                        if previo and (st.st_size < previo['tam'] or
                                       zlib.crc32(_prefijo(bruto, min(512, previo['tam']))) != previo['huella']):
                            previo = None
                        if gz and previo and previo.get('fin'):
                            continue
                        if limitado and time.monotonic() >= plazo:
                            resultado['cortado'] = True
                            relleno_pendiente = True
                            break
                        nuevo = previo is None
                        # El umbral se conserva si una lectura se interrumpe a mitad del archivo.
                        umbral = marcas_inicio[familia] if nuevo and not conocido else (previo.get('umbral') if previo else None)
                        corte = (ahora - CONSERVAR_S if primera else None) if nuevo else previo.get('corte')
                        pos = 0 if nuevo else previo['pos']
                        bruto.seek(0)
                        flujo = gzip.GzipFile(fileobj=bruto, mode='rb') if gz else bruto
                        try:
                            if pos:
                                flujo.seek(pos)
                            elif previo and previo.get('bisecar') and not gz:
                                _buscar_inicio(flujo, ahora - CONSERVAR_S, parse_ts)
                                pos = flujo.tell()
                            fin = False
                            leidas_archivo = 0
                            while limite_lineas is None or resultado['leidas'] < limite_lineas:
                                if limitado and time.monotonic() >= plazo and leidas_archivo:
                                    resultado['cortado'] = True
                                    relleno_pendiente = True
                                    break
                                try:
                                    linea = flujo.readline()
                                except _ERRORES_ARCHIVO:
                                    # .gz truncado o a medio comprimir (logrotate aun escribiendo):
                                    # se guarda lo leido pero NO se da por terminado, se reintenta
                                    if gz:
                                        resultado['cortado'] = True
                                        relleno_pendiente = True
                                    break
                                if not linea:
                                    fin = True
                                    break
                                if not gz and not linea.endswith(b'\n'):
                                    break
                                pos += len(linea)
                                leidas_archivo += 1
                                resultado['leidas'] += 1
                                if resultado['leidas'] % 50000 == 0:
                                    volcar()
                                texto = linea.decode('utf-8', 'replace')
                                valor = _valor(texto, 'timestamp') if '"timestamp":"' in texto else None
                                ts = parse_ts(valor) if valor is not None else None
                                if ts is None:
                                    resultado['sin_ts'] += 1
                                    continue
                                if (corte is not None and ts < corte) or (umbral is not None and ts <= umbral):
                                    continue
                                marcas[familia] = max(marcas[familia] or ts, ts)
                                inicio = int(ts // TRAMO_S) * TRAMO_S
                                src_ip = _valor(texto, 'src_ip') if '"src_ip":"' in texto else None
                                if src_ip is not None:
                                    if inicio not in conjuntos:
                                        existentes = set()
                                        for (datos,) in con.execute('SELECT datos FROM ips WHERE inicio=?', (inicio,)):
                                            existentes.update(zlib.decompress(datos).decode().splitlines())
                                        conjuntos[inicio] = existentes
                                        nuevas_ips[inicio] = set()
                                    for ip in (src_ip, _valor(texto, 'dest_ip') if '"dest_ip":"' in texto else None):
                                        if ip and len(conjuntos[inicio]) < MAX_IPS_TRAMO:
                                            if ip not in conjuntos[inicio]:
                                                conjuntos[inicio].add(ip)
                                                nuevas_ips[inicio].add(ip)
                                tipo = None
                                if '"event_type":"alert"' in texto:
                                    tipo = 'alert'
                                    resultado['alertas'] += 1
                                elif '"event_type":"dns"' in texto:
                                    nombre = _valor(texto, 'rrname')
                                    if nombre:
                                        nombre = nombre.lower().rstrip('.')
                                        if nombre not in dominios:
                                            dominios[nombre] = relevante(nombre)
                                        if dominios[nombre]:
                                            tipo = 'dns'
                                            resultado['dns'] += 1
                                if tipo:
                                    pendientes.setdefault(inicio, []).append(_compactar(texto, tipo))
                            offsets[clave] = dict(pos=pos, tam=st.st_size, huella=huella,
                                                  fin=fin if gz else False, umbral=umbral, corte=corte)
                            if resultado['cortado'] or (limite_lineas is not None and
                                                        resultado['leidas'] >= limite_lineas and not fin):
                                resultado['cortado'] = True
                                relleno_pendiente = True
                                if obligatorio:
                                    necesarios_completos = False
                                break
                        finally:
                            if gz:
                                flujo.close()
                except _ERRORES_ARCHIVO:
                    if obligatorio:
                        necesarios_completos = False
                    continue
            volcar()
            _guardar(con, 'offsets', json.dumps(offsets))
            _guardar(con, 'relleno_pendiente', int(relleno_pendiente))
            if necesario_desde is not None:
                cubierto_desde = max(necesario_desde, ahora - CONSERVAR_S)
                _guardar(con, 'cobertura_desde', cubierto_desde if necesarios_completos else '')
                if necesarios_completos and cubierto_desde <= necesario_desde:
                    resultado['cortado'] = False
            for familia, marca in marcas.items():
                if marca is not None:
                    _guardar(con, 'marca_' + familia, marca)
            _podar(con, ahora)
            resultado['desde'] = _cobertura(con)[0]
        return resultado
    finally:
        con.close()


def _prefijo(f, longitud):
    f.seek(0)
    return f.read(longitud)


def _cobertura(con):
    inicio = con.execute('SELECT MIN(inicio) FROM (SELECT inicio FROM lineas UNION ALL SELECT inicio FROM ips)').fetchone()[0]
    marcas = [float(v) for (v,) in con.execute("SELECT valor FROM estado WHERE clave IN ('marca_eve','marca_dns')")]
    return inicio, max(marcas) if marcas else None


def cobertura(ruta_db, necesario_desde=None):
    """Devuelve el tramo más antiguo y la marca de tiempo más reciente."""
    try:
        con = _ro(ruta_db)
        try:
            inicio, marca = _cobertura(con)
            cubierto = _estado(con, 'cobertura_desde', '')
            if necesario_desde is not None and cubierto and float(cubierto) <= necesario_desde:
                inicio = min(inicio, necesario_desde) if inicio is not None else necesario_desde
            return inicio, marca
        finally:
            con.close()
    except (sqlite3.DatabaseError, OSError, ValueError):
        return None, None


def relleno_pendiente(ruta_db, necesario_desde=None):
    """Indica si la última pasada dejó archivos por leer."""
    con = _ro(ruta_db)
    try:
        cubierto = _estado(con, 'cobertura_desde', '')
        if necesario_desde is not None and cubierto and float(cubierto) <= necesario_desde:
            return False
        return _estado(con, 'relleno_pendiente', '0') == '1'
    finally:
        con.close()


def _leer(rutas_db, tabla, desde, hasta=None):
    for pid, ruta in rutas_db:
        try:
            con = _ro(ruta)
            try:
                consulta = 'SELECT datos FROM %s WHERE inicio>=?' % tabla
                args = [int(desde // TRAMO_S) * TRAMO_S]
                if hasta is not None:
                    consulta += ' AND inicio<?'
                    args.append(hasta)
                consulta += ' ORDER BY inicio DESC'
                consulta = consulta.replace('SELECT datos', 'SELECT inicio, datos')
                for inicio, datos in con.execute(consulta, args):
                    for linea in zlib.decompress(datos).decode('utf-8').splitlines():
                        yield inicio, pid, linea
            finally:
                con.close()
        except (sqlite3.DatabaseError, OSError, ValueError, zlib.error, UnicodeError):
            continue


def lineas(rutas_db, desde, hasta=None):
    """Genera líneas compactas desde el tramo indicado, primero las más recientes."""
    generadores = [_leer([(pid, ruta)], 'lineas', desde, hasta) for pid, ruta in rutas_db]
    for _, pid, linea in heapq.merge(*generadores, key=lambda fila: fila[0], reverse=True):
        yield pid, linea


def ips(rutas_db, desde):
    """Genera las IP vistas desde el tramo indicado."""
    for _, pid, ip in _leer(rutas_db, 'ips', desde):
        yield pid, ip


def _podar(con, ahora):
    for tabla in ('lineas', 'ips'):
        con.execute('DELETE FROM %s WHERE inicio<?' % tabla, (ahora - CONSERVAR_S,))


def podar(ruta_db, ahora=None):
    """Elimina los tramos anteriores al período de conservación."""
    con = _abrir_db(ruta_db)
    try:
        with con:
            _podar(con, time.time() if ahora is None else ahora)
    finally:
        con.close()
