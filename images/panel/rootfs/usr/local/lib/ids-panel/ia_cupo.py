"""Cupo diario de la IA y textos de error del proveedor (issue #18).

- `cerrojo(ruta)`: cerrojo de archivo (fcntl.flock) alrededor de leer-sumar-escribir ia-estado.json.
  El cerrojo de hilo (_IA_LOCK) solo protege dentro de un proceso; con esto, dos procesos que usen
  la IA a la vez (el panel y una orden suelta) no pisan la cuenta del otro.
- `visible(gastadas, cuota)`: lo que se enseña como «N de M». Si el tope se baja con consultas ya
  hechas ese día (pasó el 26/12: el tope pasó de 300 a 90 con 92 gastadas), N no puede salir por
  encima de M; el panel ya no pregunta más hasta el día siguiente.
- `limpiar_ids(texto)`: quita de un mensaje del proveedor los identificadores de la cuenta
  (`org_…`, `user_…`, `proj_…`), que Groq y otros meten en el texto de un 429.
"""
import contextlib
import re

try:
    import fcntl
except ImportError:          # Windows (pruebas locales): sin cerrojo de archivo, queda el de hilo
    fcntl = None

_IDS = re.compile(r"\b(?:org|user|proj|project|team|acct|organization)[_-][A-Za-z0-9]{6,}\b")
OCULTO = "(id de la cuenta)"


@contextlib.contextmanager
def cerrojo(ruta):
    """Cerrojo exclusivo sobre `<ruta>.lock` mientras dura el bloque. Si no se puede abrir el
    archivo (disco de solo lectura, ruta rara), sigue sin él: el contador no puede tumbar el panel."""
    f = None
    if fcntl is not None:
        try:
            f = open(str(ruta) + ".lock", "a")
            fcntl.flock(f.fileno(), fcntl.LOCK_EX)
        except OSError:
            if f is not None:
                f.close()
            f = None
    try:
        yield
    finally:
        if f is not None:
            try:
                fcntl.flock(f.fileno(), fcntl.LOCK_UN)
            finally:
                f.close()


def visible(gastadas, cuota):
    try:
        gastadas, cuota = int(gastadas or 0), int(cuota or 0)
    except (TypeError, ValueError):
        return 0
    return max(0, min(gastadas, cuota)) if cuota > 0 else max(0, gastadas)


def limpiar_ids(texto):
    return _IDS.sub(OCULTO, str(texto or ""))
