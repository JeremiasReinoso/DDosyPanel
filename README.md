# Hyperglass Shield — Panel de Defensa DDoS y Auditoría Web

Panel de operaciones de seguridad (defensivo) con estética tipo **hyperglass**:
gestión y mitigación de ataques DDoS, reglas de firewall y auditorías de
seguridad sobre sitios web propios o autorizados. 100 % Python en el backend
(FastAPI) con interfaz web oscura en tiempo real.

## Características

- **Panel en vivo**: tráfico Gb/s y Mp/s, volumen de ataque, ataques activos,
  reglas aplicadas, con gráfico de series temporales en canvas.
- **Gestión de ataques DDoS**: detección simulada de eventos (SYN/UDP/ACK
  flood, amplificación DNS, HTTP flood, Slowloris), historial de mitigaciones
  y botón de mitigación manual.
- **Prueba de carga autorizada**: solicitudes HTTP GET secuenciales a hosts
  incluidos en una lista permitida, con máximo 50 solicitudes, una por segundo,
  sin seguir redirecciones y con opción de detener el trabajo.
- **Reglas de mitigación**: bloqueo de IP, bloqueo CIDR, rate-limit,
  desafío (JS/CAPTCHA) y bloqueo geográfico. En modo `iptables` aplican
  bloqueos reales en el firewall del host (requiere root); en modo `sim`
  (defecto) actúan solo sobre la simulación.
- **Auditoría web**: análisis de cabeceras de seguridad (CSP, HSTS,
  X-Frame-Options…), TLS (versión y caducidad del certificado), flags de
  cookies, contenido mixto, banners del servidor, rutas sensibles expuestas y
  escaneo de puertos comunes. Produce nota 0-100, grado A-F y recomendaciones.

## Uso

```bash
pip install -r requirements.txt
python3 main.py
```

Abre http://127.0.0.1:8787

Variables de entorno:

| Variable        | Defecto   | Descripción                                        |
|-----------------|-----------|----------------------------------------------------|
| `SHIELD_PORT`   | `8787`    | Puerto del panel                                   |
| `MITIGATION_MODE` | `sim`   | `sim` = simulación segura · `iptables` = bloqueos reales |
| `SHIELD_LOAD_TEST_ALLOWLIST` | *(vacío)* | Hosts adicionales autorizados para pruebas, separados por comas |

Las pruebas de carga solo permiten `localhost`, `127.0.0.1` y `::1` de forma
predeterminada. Para probar un entorno propio, agrega su hostname exacto a
`SHIELD_LOAD_TEST_ALLOWLIST` (por ejemplo, `staging.midominio.com`). Cada prueba
se limita a 50 solicitudes GET, secuenciales, con un intervalo mínimo de un
segundo y timeout de 3 segundos; no se siguen redirecciones.

En PowerShell, configura la lista antes de iniciar el servidor:

```powershell
$env:SHIELD_LOAD_TEST_ALLOWLIST = "staging.midominio.com"
python main.py
```

## Estructura

```
main.py            Servidor FastAPI + rutas API
core/traffic.py    Motor de tráfico y eventos de ataque
core/mitigation.py Ciclo de vida de ataques y reglas de mitigación
core/auditor.py    Auditoría de seguridad web
static/            Interfaz (index.html, styles.css, app.js)
```

## Alcance y ética

Herramienta **exclusivamente defensiva**: los ataques del panel son eventos
sintéticos; la prueba de carga es una comprobación HTTP de baja tasa y solo
para hosts que el operador haya incluido expresamente en la lista permitida.
Úsala únicamente sobre sistemas propios o con autorización expresa. La
auditoría web debe usarse únicamente sobre sitios propios o autorizados. El
escaneo de puertos se limita a un listado breve de puertos comunes con tiempos
de espera cortos.
