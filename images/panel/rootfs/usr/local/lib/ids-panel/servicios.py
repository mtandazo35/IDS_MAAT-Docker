"""Nombre del servicio de un puerto destino (53/UDP -> DNS, 443/TCP -> HTTPS...).

Lo usan el generador del informe (html_report) y el panel (respaldo del Top con la cola en
vivo), para que las dos tablas digan lo mismo. Es una etiqueta de lectura, no una regla: un
puerto puede llevar otra cosa, pero lo habitual es esto. Puerto no conocido -> "".
"""

# (puerto, protocolo) cuando el nombre cambia con el protocolo; si no, solo el puerto
_POR_PROTO = {
    (443, "udp"): "QUIC (HTTPS)",
    (53, "tcp"): "DNS",
}

_POR_PUERTO = {
    19: "Chargen", 20: "FTP (datos)", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP",
    53: "DNS", 67: "DHCP", 68: "DHCP", 69: "TFTP", 80: "HTTP", 110: "POP3", 111: "RPC",
    123: "NTP", 135: "RPC de Windows", 137: "NetBIOS", 138: "NetBIOS", 139: "NetBIOS",
    143: "IMAP", 161: "SNMP", 162: "SNMP (trap)", 389: "LDAP", 443: "HTTPS", 445: "SMB",
    465: "SMTPS", 500: "IPsec (IKE)", 514: "Syslog", 587: "SMTP (envío)", 636: "LDAPS",
    853: "DNS sobre TLS", 993: "IMAPS", 995: "POP3S", 1080: "SOCKS", 1194: "OpenVPN",
    1433: "SQL Server", 1701: "L2TP", 1723: "PPTP", 1883: "MQTT", 1900: "SSDP (UPnP)",
    2323: "Telnet", 3306: "MySQL", 3389: "Escritorio remoto (RDP)", 3478: "STUN",
    3702: "WS-Discovery", 4500: "IPsec (NAT-T)", 5060: "SIP (VoIP)", 5061: "SIP (VoIP)",
    5222: "XMPP", 5353: "mDNS", 5355: "LLMNR", 5432: "PostgreSQL", 5900: "VNC",
    6379: "Redis", 7547: "TR-069 (CWMP)", 8080: "HTTP alternativo", 8291: "Winbox (MikroTik)",
    8443: "HTTPS alternativo", 8728: "API MikroTik", 8729: "API MikroTik (TLS)",
    11211: "Memcached", 27017: "MongoDB", 51820: "WireGuard",
}

_POR_PROTO_SOLO = {"icmp": "ICMP", "ipv6-icmp": "ICMPv6", "icmpv6": "ICMPv6"}


def servicio_de(puerto, protocolo=""):
    """Servicio habitual del puerto destino; "" si no se conoce."""
    pr = (protocolo or "").strip().lower()
    if pr in _POR_PROTO_SOLO:
        return _POR_PROTO_SOLO[pr]
    try:
        p = int(str(puerto).strip())
    except (TypeError, ValueError):
        return ""
    if 6881 <= p <= 6889:
        return "BitTorrent"
    return _POR_PROTO.get((p, pr)) or _POR_PUERTO.get(p, "")
