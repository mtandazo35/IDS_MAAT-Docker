# Licencias de las fuentes de inteligencia

Qué fuentes usa el IDS, qué permiten sus condiciones y cuáles entran en la **edición comercial**. Sale de
[`compliance/feeds.json`](../../compliance/feeds.json), que es el registro: la tabla se genera, no se edita.

> Es una lectura técnica de las condiciones publicadas, **no un dictamen jurídico**. No se guardan aquí claves
> ni contratos.

## Ediciones

| Edición | Qué hace |
|---|---|
| `laboratorio` (por defecto) | Todo igual que siempre, bajo las condiciones de cada fuente |
| `comercial` | Denegado por defecto: solo usa las fuentes **aprobadas** o autorizadas en ese servidor |

La edición es del servidor (`/etc/ids-maat/ids.conf`) y solo la cambia root. El panel la enseña, no la cambia.

```sh
ids-orq edicion                                        # la actual
ids-orq edicion comercial                              # cambia, reinicia el panel y rehace las reglas
ids-orq edicion comercial --autorizar abuseipdb        # además, una fuente con contrato o permiso
ids-orq edicion laboratorio                            # vuelta atrás
```

`--autorizar` admite varias, separadas por comas, y **sustituye** la lista anterior; sin él se conserva.
Úselo solo con un contrato o permiso que cubra ese uso, y guárdelo fuera de Git. Una lista DNS propia se
autoriza con la clave `lista:…` que muestra el panel; si cambia su URL, hay que autorizarla otra vez.

## Dónde se aplica

| Camino | En comercial, con una fuente no permitida |
|---|---|
| Feeds del panel | No se descarga; se borran su copia y sus líneas en las listas (reputación, dominios, phishing, puertos) |
| Reglas de Suricata | No entra en los datasets y se borra su caché. Sin ET Open aprobada no se genera la release |
| Listas DNS (RPZ) | No se descarga, se borra su copia y sale de la zona |
| AbuseIPDB | Ni lista, ni consultas, ni denuncias, ni caché |
| Shadowserver | No se descarga ni se enseñan los hallazgos; el archivo se conserva |
| DNSBL | No se consulta. El panel dice cuáles faltan: «sin consultar» no es «limpia» |
| MikroTik | Los destinos malos salen de las listas ya filtradas |

Si `feeds.conf` cambia la URL de una fuente aprobada, en comercial se bloquea: la aprobación es de la URL revisada.

## Pasar un servidor a comercial

1. Anote qué bloqueo va a perder: con las aprobaciones actuales, casi todo el de phishing y malware por DNS.
2. Ejecute `ids-orq edicion comercial`. La salida dice si las reglas se rehicieron.
3. **Si las reglas fallan, siguen activas las anteriores**, con datos de fuentes no permitidas: corrija y
   repita `ids-orq reglas actualizar`.
4. Compruebe en **Ajustes → Feeds y reputación** que las fuentes no permitidas salen como «bloqueada».

Lo que **no** se borra: alertas, informes, denuncias ya hechas y hallazgos de Shadowserver, porque son
evidencia. Las releases de reglas anteriores siguen en disco hasta su limpieza normal, y los respaldos hasta que
caducan. Las direcciones que ya estén en el MikroTik salen al caducar su plazo o en la siguiente importación.

## Aprobar una fuente

1. Cambie en `compliance/feeds.json` su `estado`, `motivo`, `revisado` y la `evidencia`.
2. Rellene `aprobado_por` con quien responde de la decisión.
3. Ejecute `python scripts/licencias_feeds.py sincronizar`.

El CI comprueba que toda fuente usada en el código tenga ficha. Para publicar la edición comercial, la variable
`IDS_EDICION=comercial` del repositorio activa `python scripts/licencias_feeds.py comercial`, que **para la
release** si una fuente aprobada no tiene evidencia, firma o una revisión de menos de un año.

## Pendiente de decisión

- **Firma** de ET Open y Feodo: su licencia es abierta, pero falta el responsable en `aprobado_por`.
- **OpenPhish, AbuseIPDB, abuse.ch, Spamhaus:** pedir permiso o precio.
- **HaGeZi, IPsum, Phishing.Database, ET Open:** ¿basta su licencia si agregan datos de terceros?
- **DNSBL:** faltan las condiciones de SpamCop (página de políticas), Barracuda y UCEPROTECT; PSBL, confirmarlo.
- **Shadowserver:** ¿se pueden mostrar sus informes a los clientes de un servicio de pago?
- La base geográfica DB-IP (CC BY 4.0, exige enlace) no es una fuente de amenazas: ver [OWNERSHIP.md](OWNERSHIP.md).

## Fuentes

<!-- tabla: generada -->
| Fuente | Usos | Licencia | Uso comercial | Redistribución | Estado | Motivo | Evidencia |
|---|---|---|---|---|---|---|---|
| ET Open (reglas de Suricata) (`et-open`) | reglas | BSD (sids 2000000-2799999) y GPLv2 (sids 1-3464 y 100000000-100000908) | si | permitida conservando los avisos | **aprobado** | Licencia abierta. Trae grupos derivados de otras listas (CINS, Dshield, Spamhaus, Tor): confirmarlo en la revisión jurídica. | [1](https://community.emergingthreats.net/t/frequently-asked-questions/56), [2](https://rules.emergingthreats.net/open/suricata-7.0.3/LICENSE) |
| Feodo Tracker (`feodo`) | panel | CC0 | si | permitida | **aprobado** | CC0 para uso comercial y no comercial. A la fecha de revisión la lista está casi vacía. | [1](https://abuse.ch/terms-of-use/) |
| PSBL (DNSBL) (`dnsbl-psbl`) | dnsbl | Sin licencia formal: «Anybody is free to use PSBL» | no lo menciona | no aplica | **condicionado** | Su web dice que cualquiera puede usarla, sin mencionar el uso comercial. Confirmarlo con el operador. | [1](https://psbl.org/howto/) |
| HaGeZi TIF medium (`hagezi-tif-medium`) | dns | GPL-3.0 | si, salvo datos de terceros | permitida con la licencia y su texto | **condicionado** | La GPL-3.0 permite el uso comercial, pero el autor avisa de que no puede ceder derechos sobre los datos de terceros. | [1](https://github.com/hagezi/dns-blocklists/blob/main/sources.md) |
| HaGeZi TIF mini (`hagezi-tif-mini`) | reglas | GPL-3.0 | si, salvo datos de terceros | permitida con la licencia y su texto | **condicionado** | La GPL-3.0 permite el uso comercial, pero el autor avisa de que no puede ceder derechos sobre los datos de terceros. | [1](https://github.com/hagezi/dns-blocklists/blob/main/sources.md) |
| IPsum (`ipsum`) | panel | Unlicense | si, salvo datos de terceros | permitida | **condicionado** | Dominio público, pero agrega más de 30 listas cuyas licencias no declara. | [1](https://github.com/stamparm/ipsum/blob/master/LICENSE), [2](https://github.com/stamparm/ipsum) |
| Phishing.Database (`phishing-database`) | panel | MIT | si, salvo datos de terceros | permitida con el aviso MIT | **condicionado** | MIT, pero no garantizan que ninguna entrada esté sujeta a condiciones de terceros. | [1](https://github.com/Phishing-Database/Phishing.Database) |
| CINS Army (`cins`) | panel | No consta | no consta | no consta | **pendiente** | Su web dice que se use como se quiera, sin licencia. El acuerdo enlazado en cinsarmy.com es del producto Sentinel y no aclara la lista. | [1](https://cinsscore.com/) |
| CIRCL OSINT (`circl-osint`) | panel | No consta en su web (el código anota CC-BY 4.0) | no consta | no consta | **pendiente** | No se encontró la licencia en la web del feed ni en la de MISP. Pedir confirmación a CIRCL. | [1](https://www.misp-project.org/feeds/) |
| Barracuda (DNSBL) (`dnsbl-barracuda`) | dnsbl | No revisada | no revisado | no aplica | **pendiente** | No se pudieron leer sus condiciones: barracudacentral.org rechaza la consulta automática (403). Revisarlas a mano. | — |
| SORBS (DNSBL) (`dnsbl-sorbs`) | dnsbl | No aplica (servicio cerrado) | no aplica | no aplica | **pendiente** | Servicio cerrado el 5 de junio de 2024: no hay nada que consultar. | [1](https://en.wikipedia.org/wiki/SORBS) |
| SpamCop (DNSBL) (`dnsbl-spamcop`) | dnsbl | No consta | no consta | no aplica | **pendiente** | Sus páginas de uso no hablan de uso comercial ni de límites, y piden un donativo. Falta leer su página de políticas. | [1](https://www.spamcop.net/bl.shtml) |
| UCEPROTECT-1 (DNSBL) (`dnsbl-uceprotect-1`) | dnsbl | No revisada | no revisado | no aplica | **pendiente** | No se pudieron leer sus condiciones: la página de licencia de uceprotect.net no respondió. Revisarlas a mano. | — |
| ET Compromised IPs (`et-compromised`) | panel | No consta | no consta | no consta | **pendiente** | La lista no lleva licencia y el LICENSE de ET solo habla de las reglas. | [1](https://rules.emergingthreats.net/blockrules/compromised-ips.txt) |
| Phishing Army (`phishing-army`) | panel, reglas | Sin licencia de datos | no lo restringe, pero no cubre a sus fuentes | no consta | **pendiente** | Agrega datos de OpenPhish, que veta el uso comercial, y deja a cada empresa revisar todas sus fuentes. | [1](https://phishing.army/license/), [2](https://www.openphish.com/terms.html) |
| Shadowserver (`shadowserver`) | panel | Contenido restringido | no lo aclara para servicio a terceros | prohibida a terceros | **pendiente** | Permite defender la propia organización; no aclara mostrar los informes a clientes de un servicio de pago. | [1](https://www.shadowserver.org/privacy-and-terms/) |
| Spamhaus ASN-DROP (`spamhaus-asndrop`) | panel | Condiciones propias de DROP | gratis para cualquier empresa, sin licencia de propiedad intelectual | no autorizada | **pendiente** | Gratis para cualquier empresa, pero no concede licencia y prohíbe usar su nombre en material comercial. Pedir confirmación por escrito. | [1](https://www.spamhaus.org/blocklists/do-not-route-or-peer/), [2](https://www.spamhaus.org/blocklists/drop-fair-use-policy/), [3](https://www.spamhaus.org/faqs/do-not-route-or-peer-drop/) |
| Spamhaus DROP (`spamhaus-drop`) | panel | Condiciones propias de DROP | gratis para cualquier empresa, sin licencia de propiedad intelectual | no autorizada | **pendiente** | Gratis para cualquier empresa, pero no concede licencia y prohíbe usar su nombre en material comercial. Pedir confirmación por escrito. | [1](https://www.spamhaus.org/blocklists/do-not-route-or-peer/), [2](https://www.spamhaus.org/blocklists/drop-fair-use-policy/), [3](https://www.spamhaus.org/faqs/do-not-route-or-peer-drop/) |
| Spamhaus DROP (IPv6) (`spamhaus-drop-v6`) | panel | Condiciones propias de DROP | gratis para cualquier empresa, sin licencia de propiedad intelectual | no autorizada | **pendiente** | Gratis para cualquier empresa, pero no concede licencia y prohíbe usar su nombre en material comercial. Pedir confirmación por escrito. | [1](https://www.spamhaus.org/blocklists/do-not-route-or-peer/), [2](https://www.spamhaus.org/blocklists/drop-fair-use-policy/), [3](https://www.spamhaus.org/faqs/do-not-route-or-peer-drop/) |
| ThreatFox (dominios) (`threatfox`) | panel | Condiciones de abuse.ch | puede exigir suscripción | no consta | **pendiente** | El uso comercial puede exigir una suscripción de pago con Spamhaus. | [1](https://abuse.ch/terms-of-use/) |
| ThreatFox (IP y puerto de C2) (`threatfox-c2`) | panel | Condiciones de abuse.ch | puede exigir suscripción | no consta | **pendiente** | El uso comercial puede exigir una suscripción de pago con Spamhaus. | [1](https://abuse.ch/terms-of-use/) |
| Salidas de Tor (`tor-exit`) | panel | No consta para esta lista | no consta | no consta | **pendiente** | La declaración CC0 del proyecto es de metrics.torproject.org; esta lista no dice nada. | [1](https://metrics.torproject.org/) |
| URLhaus (`urlhaus`) | panel | Condiciones de abuse.ch | puede exigir suscripción | no consta | **pendiente** | El uso comercial puede exigir una suscripción de pago con Spamhaus. | [1](https://abuse.ch/terms-of-use/) |
| urlhaus-filter (`urlhaus-filter`) | reglas | CC0-1.0 y MIT | la lista, sí; los datos de origen, dudoso | permitida por la lista | **pendiente** | Declara URLhaus como CC0, pero las condiciones actuales de abuse.ch dicen que su uso comercial puede exigir suscripción. | [1](https://gitlab.com/malware-filter/urlhaus-filter/-/raw/main/README.md), [2](https://abuse.ch/terms-of-use/) |
| AbuseIPDB (lista, consultas y denuncias) (`abuseipdb`) | panel, consulta | Condiciones propias | solo con plan de pago | prohibida la reventa de datos | **prohibido** | El plan gratuito no permite uso comercial. Con plan de pago hay que confirmar que cubre dar servicio a terceros. | [1](https://www.abuseipdb.com/legal) |
| Spamhaus ZEN (DNSBL) (`dnsbl-spamhaus-zen`) | dnsbl | Condiciones propias | no por los servidores públicos | no aplica | **prohibido** | Los servidores públicos son solo para uso no comercial; hace falta el servicio de pago. | [1](https://www.spamhaus.org/blocklists/dnsbl-fair-use-policy/) |
| OpenPhish (`openphish`) | panel, reglas | Condiciones propias | no | prohibida sin permiso escrito | **prohibido** | Sus condiciones vetan el uso comercial, incluida la protección de clientes, sin consentimiento escrito. | [1](https://www.openphish.com/terms.html) |
<!-- fin de la tabla -->
