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

## Estructura

```
main.py            Servidor FastAPI + rutas API
core/traffic.py    Motor de tráfico y eventos de ataque
core/mitigation.py Ciclo de vida de ataques y reglas de mitigación
core/auditor.py    Auditoría de seguridad web
static/            Interfaz (index.html, styles.css, app.js)
```

## Alcance y ética

Herramienta **exclusivamente defensiva**: no genera ni lanza tráfico de
ataque. La auditoría web debe usarse únicamente sobre sitios propios o con
autorización expresa por escrito. El escaneo de puertos se limita a un
listado breve de puertos comunes con tiempos de espera cortos.
