# Sysmon Threat Analyzer

Sistema web avanzado para el análisis de logs de Sysmon y detección de amenazas (Blue Team).

## Características Principales

*   **100% Client-Side:** Todo el análisis de datos se realiza en el navegador localmente. No se requiere servidor backend, APIs, ni se envía información a servidores externos.
*   **Diseño Moderno & SOC:** Interfaz tipo "Dark Mode" premium utilizando Tailwind CSS y Recharts para visualizar alertas como en un SIEM profesional.
*   **Parser Dinámico:** Capaz de recibir JSON exportado de Sysmon, identificando automáticamente los tipos de eventos.
*   **Motor de Detección:** Implementa 13 reglas (10 obligatorias + 3 bonus) abarcando tácticas como Evasión de Defensas, Persistencia, Acceso Inicial y Ejecución.
*   **Motor de Correlación:** Motor ligero heurístico que agrupa y eleva la severidad de las amenazas cuando múltiples reglas se disparan en la misma ventana de tiempo para el mismo proceso.
*   **Dashboard Visual:**
    *   Cálculo de Riesgo General (Overall Security Score).
    *   Distribución de Severidad y Tácticas MITRE ATT&CK.
    *   Tabla de alertas detalladas con evidencias.

## Componentes

### Parte A: Recolección (Scripts)
*   `sysmonconfig-custom.xml`: Perfil de Sysmon configurado para detectar actividades maliciosas comunes (RDP, PowerShell, Persistencia, etc.)
*   `Export-SysmonEvents.ps1`: Script que extrae los eventos del visor de eventos y los consolida en formato JSON.

### Parte B: Aplicación Web
Dada la restricción de ejecutar 100% Client-Side y la ausencia de NPM/Node en este entorno de terminal limitado, la aplicación se ha construido mediante **React + Babel Standalone vía CDN**. Esto garantiza que la aplicación cumpla todos los requisitos al cargar un solo archivo HTML y no requerir compilación activa.

## Ejecución

1. Entra a la carpeta `Part_B`.
2. Abre el archivo `index.html` directamente en tu navegador (Edge, Chrome, Firefox). No se requiere servidor web.
3. Arrastra el archivo JSON generado en la Parte A (`sample-events.json` para pruebas).

## Arquitectura de Reglas

Las reglas están definidas utilizando un patrón **Strategy** (ubicado en la constante `RULES` dentro de `App.js`). Cada regla expone un método `evaluate(event)` que retorna evidencia si las condiciones maliciosas se cumplen. Esto permite que el sistema se adapte fácilmente a nuevas amenazas futuras.
