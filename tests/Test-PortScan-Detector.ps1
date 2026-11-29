$ErrorActionPreference = 'Stop'

$projectRoot = Split-Path $PSScriptRoot -Parent
$detectorPath = Join-Path $projectRoot 'scripts\SOC-PortScan-Detector.ps1'

. $detectorPath

$baseTime = [datetime]'2026-01-01T12:00:00'

function New-TestConnection {
    param(
        [int]$Offset,
        [int]$Port,
        [int]$ProcessID = 1000,
        [string]$Protocol = 'TCP'
    )

    [PSCustomObject]@{
        Timestamp = $baseTime.AddSeconds($Offset)
        ProcessID = $ProcessID
        Application = 'lab-process.exe'
        SourceIP = '127.0.0.1'
        SourcePort = 61000 + $Offset
        DestinationIP = '127.0.0.1'
        DestinationPort = $Port
        Protocol = $Protocol
        Action = 'Allowed'
    }
}

$tests = @(
    @{
        Name = 'T01 - Single connection'
        Data = @(New-TestConnection -Offset 0 -Port 18080)
        Expected = 0
    }
    @{
        Name = 'T02 - Repeated destination port'
        Data = @(0..9 | ForEach-Object {
            New-TestConnection -Offset ($_ * 3) -Port 18080
        })
        Expected = 0
    }
    @{
        Name = 'T03 - Below threshold'
        Data = @(0..3 | ForEach-Object {
            New-TestConnection -Offset ($_ * 5) -Port (18080 + $_)
        })
        Expected = 0
    }
    @{
        Name = 'T04 - Threshold reached'
        Data = @(0..4 | ForEach-Object {
            New-TestConnection -Offset ($_ * 5) -Port (18080 + $_)
        })
        Expected = 1
    }
    @{
        Name = 'T05 - Outside time window'
        Data = @(0..4 | ForEach-Object {
            New-TestConnection -Offset ($_ * 30) -Port (18080 + $_)
        })
        Expected = 0
    }
    @{
        Name = 'T06 - Process isolation'
        Data = @(0..4 | ForEach-Object {
            New-TestConnection -Offset ($_ * 5) `
                -Port (18080 + $_) -ProcessID (2000 + $_)
        })
        Expected = 0
    }
    @{
        Name = 'T07 - Historical burst'
        Data = @(
            0..4 | ForEach-Object {
                New-TestConnection -Offset ($_ * 5) -Port (18080 + $_)
            }
            New-TestConnection -Offset 180 -Port 18090
        )
        Expected = 1
    }
    @{
        Name = 'T08 - UDP exclusion'
        Data = @(0..4 | ForEach-Object {
            New-TestConnection -Offset ($_ * 5) `
                -Port (18080 + $_) -Protocol 'UDP'
        })
        Expected = 0
    }
)

$results = foreach ($test in $tests) {
    $actual = @(Find-PotentialPortScan `
        -Connections $test.Data `
        -Threshold 5 `
        -WindowSeconds 60).Count

    [PSCustomObject]@{
        Test = $test.Name
        Expected = $test.Expected
        Actual = $actual
        Result = if ($actual -eq $test.Expected) {
            'PASS'
        } else {
            'FAIL'
        }
    }
}

$results | Format-Table -AutoSize

$passed = @($results | Where-Object Result -eq 'PASS').Count
$total = @($results).Count

Write-Host "Test mode: Synthetic telemetry"
Write-Host "Tests passed: $passed / $total"
Write-Host "Pass rate: $([math]::Round(($passed / $total) * 100, 2))%"

if ($passed -ne $total) {
    throw 'Regression test failure detected.'
}
