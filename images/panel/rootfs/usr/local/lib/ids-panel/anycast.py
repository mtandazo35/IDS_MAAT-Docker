"""Servicios públicos anycast: DNS que se anuncian desde muchos sitios a la vez (issue #17).

Una base GeoIP da el país donde está REGISTRADO el bloque, no el nodo que responde: 1.1.1.0/24
figura en APNIC (Australia) y el mapa dibujaba cientos de alertas «hacia Australia» que en
realidad iban a un nodo de Cloudflare cercano. Estas IPs no tienen ubicación física conocida:
el mapa las aparta en «Infraestructura global (anycast)» y conserva todas sus alertas.

Reglas del catálogo:
- solo IPs exactas publicadas por cada proveedor (IPv4 e IPv6); nunca un ASN ni un prefijo
  entero, porque en el mismo ASN hay servidores normales con ubicación real;
- una IP que no está aquí sigue con su país GeoIP;
- estar aquí no la vuelve «segura»: no es una lista blanca ni apaga ninguna regla.

Fuentes (comprobadas el 2026-12-26):
- Cloudflare: https://developers.cloudflare.com/1.1.1.1/ip-addresses/
- Google: https://developers.google.com/speed/public-dns/docs/using
- Quad9: https://quad9.net/service/service-addresses-and-features/
- OpenDNS / Cisco Umbrella: https://umbrella.cisco.com/blog/enhancing-support-dns-encryption-with-dns-over-https
"""
import ipaddress

CATEGORIA = "Infraestructura global (anycast)"

# (proveedor, servicio, [IPs]) — la etiqueta corta es la que ya usaba el panel en Ajustes → DNS
_SERVICIOS = (
    ("Cloudflare", "DNS público", "Cloudflare",
     ("1.1.1.1", "1.0.0.1", "2606:4700:4700::1111", "2606:4700:4700::1001")),
    ("Cloudflare", "DNS que bloquea malware", "Cloudflare (bloquea malware)",
     ("1.1.1.2", "1.0.0.2", "2606:4700:4700::1112", "2606:4700:4700::1002")),
    ("Cloudflare", "DNS familiar", "Cloudflare (familiar)",
     ("1.1.1.3", "1.0.0.3", "2606:4700:4700::1113", "2606:4700:4700::1003")),
    ("Google", "DNS público", "Google",
     ("8.8.8.8", "8.8.4.4", "2001:4860:4860::8888", "2001:4860:4860::8844")),
    ("Quad9", "DNS seguro", "Quad9",
     ("9.9.9.9", "149.112.112.112", "2620:fe::fe", "2620:fe::9")),
    ("OpenDNS", "DNS público", "OpenDNS",
     ("208.67.222.222", "208.67.220.220", "2620:119:35::35", "2620:119:53::53")),
    ("OpenDNS", "DNS familiar (FamilyShield)", "OpenDNS FamilyShield",
     ("208.67.222.123", "208.67.220.123", "2620:119:35::123", "2620:119:53::123")),
)


def _normal(ip):
    """IP en su forma canónica (IPv6 comprimida y en minúsculas) o "" si no es una IP."""
    try:
        return str(ipaddress.ip_address(str(ip).strip().split("%", 1)[0]))
    except ValueError:
        return ""


CATALOGO = {}
for _prov, _serv, _etq, _ips in _SERVICIOS:
    for _ip in _ips:
        CATALOGO[_normal(_ip)] = {"proveedor": _prov, "servicio": _serv, "etiqueta": _etq}
del _prov, _serv, _etq, _ips, _ip


def servicio(ip):
    """Datos del servicio anycast de esa IP exacta, o None si no es una del catálogo."""
    s = CATALOGO.get(_normal(ip)) if ip else None
    return dict(s) if s else None


def etiquetas(solo_ipv4=False):
    """{ip: etiqueta corta} — la de «proveedor» en la lista de resolutores de Ajustes → DNS."""
    return {ip: s["etiqueta"] for ip, s in CATALOGO.items() if not (solo_ipv4 and ":" in ip)}


def es_anycast(ip):
    """¿Es una IP del catálogo? Rápido para el bucle de alertas: la forma ya canónica (la habitual
    en el EVE) no pasa por ipaddress; solo las demás se normalizan."""
    if not ip:
        return False
    return ip in CATALOGO or (":" in ip and _normal(ip) in CATALOGO)
