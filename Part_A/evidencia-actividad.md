# Evidencia de Actividad - Sysmon

## Archivos Generados

1. **`sysmonconfig-custom.xml`**: Archivo de configuración de Sysmon. Cumple con el schema 4.83. Contiene reglas para capturar creación de procesos sospechosos (EventID 1), conexiones de red RDP (EventID 3) y eventos de registro relacionados con persistencia (EventID 12 y 13).
2. **`Export-SysmonEvents.ps1`**: Script de PowerShell parametrizable. Exporta los eventos desde el visor de eventos y los procesa extrayendo la metadata del XML de Sysmon en un formato JSON plano, listo para el procesamiento Web.
3. **`sample-events.json`**: JSON de ejemplo con eventos simulados (EncodedCommand, Hidden PowerShell, RDP Público, Persistencia Run, Rundll32, Regsvr32) para probar las capacidades de la aplicación web de detección.

## Instrucciones de Instalación de Sysmon

Para instalar la configuración:
```cmd
Sysmon64.exe -accepteula -i sysmonconfig-custom.xml
```

Para extraer eventos localmente usando el script PowerShell:
```powershell
.\Export-SysmonEvents.ps1 -MaxEvents 5000 -OutputFile .\exported-events.json
```
