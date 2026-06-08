<#
.SYNOPSIS
    Exporta eventos de Sysmon y los convierte a formato JSON plano.
.DESCRIPTION
    Este script extrae eventos del registro de Sysmon, convierte la propiedad Message
    (que contiene datos del evento) en propiedades JSON, e incluye metadatos como hostname
    y fecha de extracción.
.PARAMETER MaxEvents
    Número máximo de eventos a exportar.
.PARAMETER OutputFile
    Ruta del archivo JSON de salida.
#>
param(
    [int]$MaxEvents = 5000,
    [string]$OutputFile = ".\sample-events.json"
)

Write-Host "[*] Iniciando exportación de eventos de Sysmon..."

# Obtener eventos de Sysmon
$events = Get-WinEvent -LogName "Microsoft-Windows-Sysmon/Operational" -MaxEvents $MaxEvents -ErrorAction SilentlyContinue

if (-not $events) {
    Write-Warning "[-] No se encontraron eventos de Sysmon o no se tiene acceso al registro."
    # Para fines académicos, vamos a retornar un objeto vacío o salir
}

$exportedData = [System.Collections.Generic.List[Object]]::new()
$eventCountMap = @{}

foreach ($event in $events) {
    # Inicializar el objeto plano
    $eventData = [ordered]@{
        "System_EventID" = $event.Id
        "System_TimeCreated" = $event.TimeCreated.ToString("yyyy-MM-ddTHH:mm:ssZ")
        "System_Computer" = $event.MachineName
    }
    
    # Llevar conteo de EventIDs (Claves de tipo string para JSON)
    $eventIdStr = $event.Id.ToString()
    if (-not $eventCountMap.ContainsKey($eventIdStr)) {
        $eventCountMap[$eventIdStr] = 0
    }
    $eventCountMap[$eventIdStr]++

    # Procesar las propiedades en el Message
    # Sysmon logs format fields as: "Field: Value" or XML
    # En PowerShell 7.2+, la propiedad Properties se puede usar, o usar ToXml()
    try {
        $xmlData = [xml]$event.ToXml()
        if ($xmlData.Event.EventData.Data) {
            foreach ($dataNode in $xmlData.Event.EventData.Data) {
                $propName = $dataNode.Name
                $propValue = $dataNode.InnerText
                $eventData["EventData_$propName"] = $propValue
            }
        }
    } catch {
        # Fallback a parseo de texto básico si falla XML
        $msgLines = $event.Message -split "`n"
        foreach ($line in $msgLines) {
            if ($line -match "^([^:]+):\s*(.*)$") {
                $propName = $matches[1].Trim()
                $propValue = $matches[2].Trim()
                if ($propName -and $propName -notmatch "\s") {
                    $eventData["EventData_$propName"] = $propValue
                }
            }
        }
    }

    $exportedData.Add($eventData)
}

$metadata = @{
    "ExtractionDate" = (Get-Date).ToString("yyyy-MM-ddTHH:mm:ssZ")
    "Hostname" = $env:COMPUTERNAME
    "TotalEvents" = $exportedData.Count
    "EventIDSummary" = $eventCountMap
    "Events" = $exportedData
}

$metadata | ConvertTo-Json -Depth 10 | Out-File -FilePath $OutputFile -Encoding utf8

Write-Host "[+] Exportación completada. Guardado en $OutputFile"
Write-Host "[+] Resumen de Eventos:"
$eventCountMap.GetEnumerator() | Sort-Object Name | Format-Table -AutoSize
