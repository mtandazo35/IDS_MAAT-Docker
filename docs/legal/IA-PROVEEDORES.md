# Proveedores de IA

Qué permite cada proveedor de IA y qué datos recibe. Sale de [`compliance/ia.json`](../../compliance/ia.json): la
tabla se genera, no se edita.

> Es una lectura técnica de las condiciones publicadas, **no un dictamen jurídico**.

## Regla

- **Laboratorio** (por defecto): no cambia nada.
- **Comercial**: ninguna consulta sale hacia un modelo que no esté aprobado. Hoy no hay ninguno aprobado, así que
  la IA queda apagada hasta que se autorice un modelo concreto en ese servidor.

El control está en el único punto por el que salen las consultas (`ia_proveedores.abrir`), no solo en la pantalla.
Un modelo sin aprobar tampoco se puede guardar, ni aparece en la lista para elegir, ni entra en el reparto.

## Autorizar un modelo en un servidor

Ajustes → IA enseña en cada ficha su estado y, si está bloqueada, la clave exacta. Con ella, como root:

```sh
ids-orq edicion comercial --autorizar ia:api.groq.com:openai/gpt-oss-20b
```

`--autorizar` **sustituye** la lista anterior: incluya también lo que ya estuviera autorizado (`ids-orq edicion` lo
enseña). La clave lleva el servidor y el modelo; cambiar cualquiera de los dos pide otra autorización.

Antes de autorizar: aceptar las condiciones con la cuenta de la empresa, activar la opción de no conservar datos si
existe y tener por escrito el visto bueno del cliente si los datos salen del país.

## Qué sale hacia la IA

Firmas, puertos, categorías, textos de denuncias y dominios consultados. **Nunca** direcciones IP, MAC, correos ni
nombres de la red local: se tapan antes de salir (`ia_privacidad.py`). Un dominio con una IP dentro no se envía. Aun
así, la lista de dominios puede decir algo de una persona: por eso se recomienda una IA en la propia red.

La respuesta solo se usa si cumple un formato cerrado, y ninguna acción sobre el router depende de la IA sola.

## Aprobar un modelo para todos

En `compliance/ia.json`: `estado` a `aprobado`, el modelo en `modelos_aprobados`, la `evidencia`, la fecha y el
responsable en `aprobado_por`. Después, `python scripts/licencias_feeds.py sincronizar`. La versión comercial no se
publica si falta la evidencia, la firma o si la revisión tiene más de un año.

## Proveedores

<!-- tabla: generada -->
| Proveedor | Uso comercial | Entrena con los datos | Conservación | Ubicación | Estado | Motivo | Evidencia |
|---|---|---|---|---|---|---|---|
| Groq | Permitido dentro de una aplicación propia ofrecida a usuarios finales; prohibido revender el servicio o la cuenta | No, sin permiso del cliente | No guarda las consultas por defecto; registros de abuso y fiabilidad, hasta 30 días. Tiene opción de no conservar nada | Estados Unidos (Google Cloud) | **condicionado** | Se puede usar en un producto propio. Falta aceptar la transferencia a Estados Unidos y activar la opción de no conservar datos en la cuenta. | [1](https://console.groq.com/docs/legal/services-agreement), [2](https://console.groq.com/docs/your-data) |
| OpenRouter | Permitido dentro de productos propios; prohibido revender el acceso. Hay que cumplir además las condiciones de cada modelo | OpenRouter lo evita donde puede, pero algunos modelos guardan las consultas o entrenan con ellas | OpenRouter no guarda las consultas salvo que se active; la de cada modelo es distinta. Tiene opción de no conservar nada | Depende del modelo | **condicionado** | Depende de cada modelo: algunos entrenan con lo que reciben. Revisar el modelo concreto y activar en la cuenta la opción de no conservar datos. | [1](https://openrouter.ai/terms), [2](https://openrouter.ai/docs/guides/privacy/data-collection) |
| OpenCode (saldo y Go) | No: solo uso interno propio, nunca en beneficio de terceros | Los modelos gratis y las cuentas sin pago pueden usar los datos para mejorar | De 0 a 55 días según el modelo | Europa y Estados Unidos; algún modelo, en China | **prohibido** | Sus condiciones solo permiten el uso interno, no dar servicio a terceros. Haría falta un acuerdo por escrito. | [1](https://opencode.ai/legal/terms-of-service), [2](https://opencode.ai/docs/go/) |
| Ollama (red propia) | Depende de la licencia del modelo que se instale | No: los datos no salen de la red | La de la máquina propia | La red del comprador | **condicionado** | Es la opción más privada: los datos no salen de la red. Falta comprobar la licencia del modelo instalado. | — |
| Otro servicio | Sin revisar | Sin revisar | Sin revisar | Sin revisar | **pendiente** | Nadie ha revisado sus condiciones. Que use el mismo formato que OpenAI no da derecho a usarlo. | — |
<!-- fin de la tabla -->
