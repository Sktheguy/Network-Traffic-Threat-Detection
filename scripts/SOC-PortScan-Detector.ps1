function Find-PotentialPortScan {

    param(
        [object[]]$Connections,

        [ValidateRange(1,65535)]
        [int]$Threshold = 5,

        [ValidateRange(1,86400)]
        [int]$WindowSeconds = 60
    )

    $groups = $Connections |
        Where-Object { $_.Protocol -eq 'TCP' } |
        Group-Object ProcessID, SourceIP, DestinationIP

    foreach ($group in $groups) {

        $ordered = @(
            $group.Group | Sort-Object Timestamp
        )

        foreach ($current in $ordered) {

            $windowStart = $current.Timestamp.AddSeconds(
                -$WindowSeconds
            )

            $window = @(
                $ordered | Where-Object {
                    $_.Timestamp -ge $windowStart -and
                    $_.Timestamp -le $current.Timestamp
                }
            )

            $ports = @(
                $window.DestinationPort |
                Sort-Object -Unique
            )

            if ($ports.Count -ge $Threshold) {

                [PSCustomObject]@{
                    Detection = 'Potential TCP Port Scan'
                    Severity = 'Medium'
                    Timestamp = $current.Timestamp
                    ProcessID = $current.ProcessID
                    Application = $current.Application
                    SourceIP = $current.SourceIP
                    DestinationIP = $current.DestinationIP
                    UniquePorts = $ports.Count
                    Ports = $ports -join ', '
                    WindowSeconds = $WindowSeconds
                    ConnectionCount = $window.Count
                }

                break
            }
        }
    }

}
