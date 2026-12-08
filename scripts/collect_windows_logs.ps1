$ErrorActionPreference = "Stop"

$folder = Join-Path $env:USERPROFILE "SentinelLog-Private"
$output = Join-Path $folder "windows_events.csv"
$temp = Join-Path $folder (
    "windows_events_" + [guid]::NewGuid().ToString("N") + ".tmp"
)

New-Item -ItemType Directory -Path $folder -Force | Out-Null

try {
    # Verify access before interpreting an empty query.
    Get-WinEvent -ListLog Security -ErrorAction Stop | Out-Null

    try {
        $records = Get-WinEvent -FilterHashtable @{
            LogName = "Security"
            Id = 4624,4625,4672,4720,1102
            StartTime = (Get-Date).AddDays(-1)
        } -MaxEvents 500 -ErrorAction Stop
    }
    catch {
        if (
            $_.FullyQualifiedErrorId -like "NoMatchingEventsFound,*"
        ) {
            $records = @()
        }
        else {
            throw
        }
    }

    $events = @(
        $records | ForEach-Object {
            $xml = [xml]$_.ToXml()
            $fields = @{}

            foreach ($item in $xml.Event.EventData.Data) {
                if ($item.Name) {
                    $fields[[string]$item.Name] = [string]$item.'#text'
                }
            }

            [PSCustomObject]@{
                TimestampUTC = $_.TimeCreated.ToUniversalTime().ToString("o")
                EventId = $_.Id
                RecordId = $_.RecordId
                Hostname = $_.MachineName
                Username = $fields["TargetUserName"]
                SubjectUser = $fields["SubjectUserName"]
                LogonType = $fields["LogonType"]
                SourceIP = $fields["IpAddress"]
                ProcessName = $fields["ProcessName"]
                TargetLogonId = $fields["TargetLogonId"]
                SubjectLogonId = $fields["SubjectLogonId"]
            }
        }
    )

    if ($events.Count -eq 0) {
        $header = 'TimestampUTC,EventId,RecordId,Hostname,Username,SubjectUser,LogonType,SourceIP,ProcessName,TargetLogonId,SubjectLogonId'

        Set-Content -Path $temp -Value $header -Encoding UTF8
    }
    else {
        $events | Export-Csv $temp -NoTypeInformation -Encoding UTF8
    }

    Move-Item -Path $temp -Destination $output -Force

    Write-Output "Collection successful."
    Write-Output "Events collected: $($events.Count)"

    exit 0
}
catch {
    if (Test-Path $temp) {
        Remove-Item $temp -Force
    }

    Write-Error $_.Exception.Message
    exit 1
}
