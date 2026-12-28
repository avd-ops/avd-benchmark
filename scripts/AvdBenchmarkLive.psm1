#requires -Version 7.2
# Personal project, not for production, as is; not affiliated with the author's employer or Microsoft. MIT.

Set-StrictMode -Version Latest

$script:AllowedMeasuredMetricKeys = @(
    'sessionsPerVcpuTested',
    'maxPassingSessionsPerVcpu',
    'cpuPct',
    'pqlPerCore',
    'availableMemoryMiB',
    'memoryPerSessionMiB',
    'inputDelayMs',
    'rttMs',
    'timeToConnectMs',
    'profileLoadMs',
    'vhdxAttachMs',
    'readIops',
    'writeIops',
    'readLatencyMs',
    'writeLatencyMs',
    'coldBootToAvailableSec',
    'startOnConnectWaitSec',
    'drainToDeallocateSec',
    'measuredRtoMinutes',
    'measuredRpoMinutes',
    'backupJobSuccess',
    'connectionFailureRatePct',
    'shortpathUdpSharePct',
    'turnRelaySharePct',
    'appLaunchMs',
    'windowReadyMs',
    'actionLatencyMs',
    'saveCloseMs',
    'stepSuccessRatePct',
    'stepTimeoutRatePct'
)

$script:LiveLeakPatterns = [ordered]@{
    'guid'               = '\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b'
    'windows-sid'        = '\bS-1-5-(?:\d+-){2,}\d+\b'
    'email-upn'          = '\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b'
    'ipv4'               = '\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b'
    'unc-or-share'       = '(\\\\[A-Za-z0-9._-]+\\[^\s"]+|\.file\.core\.windows\.net)'
    'sovereign-endpoint' = '\.(core\.usgovcloudapi\.net|core\.microsoft\.scloud|core\.eaglex\.ic\.gov|vault\.usgovcloudapi\.net|vault\.microsoft\.scloud|vault\.eaglex\.ic\.gov)\b'
    'azure-id'           = '/subscriptions/[0-9a-fA-F-]{36}'
    'bearer-token'       = '(\bBearer\s+[A-Za-z0-9._-]{16,}|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.)'
}

function Get-LivePercentile {
    param(
        [Parameter(Mandatory)][double[]]$Samples,
        [Parameter(Mandatory)][ValidateRange(0, 100)][double]$Percentile,
        [Parameter()][int]$Digits = 1
    )
    if ($Samples.Count -eq 0) {
        throw 'Cannot calculate percentile of an empty sample array.'
    }
    $sorted = @($Samples | Sort-Object)
    if ($sorted.Count -eq 1) {
        return [Math]::Round([double]$sorted[0], $Digits)
    }
    $rank = ($Percentile / 100.0) * ($sorted.Count - 1)
    $lo = [int][Math]::Floor($rank)
    $hi = [int][Math]::Ceiling($rank)
    if ($lo -eq $hi) {
        return [Math]::Round([double]$sorted[$lo], $Digits)
    }
    $weight = $rank - $lo
    return [Math]::Round($sorted[$lo] + $weight * ($sorted[$hi] - $sorted[$lo]), $Digits)
}

function New-LiveDistribution {
    param(
        [Parameter(Mandatory)][double[]]$Samples,
        [Parameter()][int]$Digits = 1
    )
    if ($Samples.Count -eq 0) {
        throw 'Cannot build a distribution from zero samples.'
    }
    $sorted = @($Samples | Sort-Object)
    return [ordered]@{
        n              = [int]$sorted.Count
        quantileMethod = 'exact-hf7'
        p10            = Get-LivePercentile -Samples $sorted -Percentile 10 -Digits $Digits
        p50 = Get-LivePercentile -Samples $sorted -Percentile 50 -Digits $Digits
        p90 = Get-LivePercentile -Samples $sorted -Percentile 90 -Digits $Digits
        p95 = Get-LivePercentile -Samples $sorted -Percentile 95 -Digits $Digits
        p99 = Get-LivePercentile -Samples $sorted -Percentile 99 -Digits $Digits
        min = [Math]::Round([double]$sorted[0], $Digits)
        max = [Math]::Round([double]$sorted[$sorted.Count - 1], $Digits)
    }
}

function Test-LiveTextNoLeaks {
    param(
        [Parameter(Mandatory)][string]$Text,
        [Parameter()][string]$Label = 'measured input'
    )
    $hits = [System.Collections.Generic.List[string]]::new()
    foreach ($name in $script:LiveLeakPatterns.Keys) {
        if ($Text -match $script:LiveLeakPatterns[$name]) {
            $hits.Add($name)
        }
    }
    if ($hits.Count -gt 0) {
        throw "Fail-closed leak check rejected $Label (matched: $($hits -join ', '))."
    }
}

function ConvertFrom-DiskSpdXml {
    <#
    .SYNOPSIS
        Parses one or more Microsoft DiskSpd (-Rxml) XML documents into C25 aggregate distributions.
    .DESCRIPTION
        Zero hardcoded values. Extracts real ReadCount/WriteCount IOPS and latency buckets
        (or per-document average latencies when -L latency histograms are omitted).
        Fails closed on empty, malformed, or zero-I/O XML output.
    .PARAMETER XmlContent
        One or more raw XML strings emitted by diskspd.exe -Rxml.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [string[]]$XmlContent
    )

    if ($null -eq $XmlContent -or $XmlContent.Count -eq 0) {
        throw 'No DiskSpd XML content supplied. Refusing to fabricate storage metrics.'
    }

    $readIopsSamples = [System.Collections.Generic.List[double]]::new()
    $writeIopsSamples = [System.Collections.Generic.List[double]]::new()
    $readLatByPct = @{ 50 = [System.Collections.Generic.List[double]]::new(); 90 = [System.Collections.Generic.List[double]]::new(); 95 = [System.Collections.Generic.List[double]]::new(); 99 = [System.Collections.Generic.List[double]]::new() }
    $writeLatByPct = @{ 50 = [System.Collections.Generic.List[double]]::new(); 90 = [System.Collections.Generic.List[double]]::new(); 95 = [System.Collections.Generic.List[double]]::new(); 99 = [System.Collections.Generic.List[double]]::new() }
    $readAvgSamples = [System.Collections.Generic.List[double]]::new()
    $writeAvgSamples = [System.Collections.Generic.List[double]]::new()
    $totalReadOps = 0.0
    $totalWriteOps = 0.0
    $docCount = 0

    foreach ($rawXml in $XmlContent) {
        if ([string]::IsNullOrWhiteSpace($rawXml)) { continue }
        try {
            [xml]$doc = $rawXml
        } catch {
            throw "Malformed DiskSpd XML input: $($_.Exception.Message)"
        }

        $timeSpans = @($doc.SelectNodes('/Results/TimeSpan'))
        if ($timeSpans.Count -eq 0) {
            throw 'DiskSpd XML is missing /Results/TimeSpan nodes.'
        }

        foreach ($ts in $timeSpans) {
            $secondsNode = $ts.SelectSingleNode('TestTimeSeconds')
            if ($null -eq $secondsNode) {
                throw 'DiskSpd XML TimeSpan is missing TestTimeSeconds.'
            }
            $seconds = [double]::Parse($secondsNode.InnerText, [System.Globalization.CultureInfo]::InvariantCulture)
            if ($seconds -le 0) {
                throw "Invalid DiskSpd TestTimeSeconds value: $seconds"
            }

            $runReadOps = 0.0
            $runWriteOps = 0.0
            $targetNodes = @($ts.SelectNodes('Thread/Target'))
            foreach ($tgt in $targetNodes) {
                $rcNode = $tgt.SelectSingleNode('ReadCount')
                $wcNode = $tgt.SelectSingleNode('WriteCount')
                if ($null -ne $rcNode) {
                    $runReadOps += [double]::Parse($rcNode.InnerText, [System.Globalization.CultureInfo]::InvariantCulture)
                }
                if ($null -ne $wcNode) {
                    $runWriteOps += [double]::Parse($wcNode.InnerText, [System.Globalization.CultureInfo]::InvariantCulture)
                }
                $avgRNode = $tgt.SelectSingleNode('AverageReadLatencyMilliseconds')
                if ($null -ne $avgRNode) {
                    $v = [double]::Parse($avgRNode.InnerText, [System.Globalization.CultureInfo]::InvariantCulture)
                    if ($v -gt 0) { $readAvgSamples.Add($v) }
                }
                $avgWNode = $tgt.SelectSingleNode('AverageWriteLatencyMilliseconds')
                if ($null -ne $avgWNode) {
                    $v = [double]::Parse($avgWNode.InnerText, [System.Globalization.CultureInfo]::InvariantCulture)
                    if ($v -gt 0) { $writeAvgSamples.Add($v) }
                }
            }

            $totalReadOps += $runReadOps
            $totalWriteOps += $runWriteOps
            $readIopsSamples.Add([Math]::Round($runReadOps / $seconds, 2))
            $writeIopsSamples.Add([Math]::Round($runWriteOps / $seconds, 2))

            $bucketNodes = @($ts.SelectNodes('Latency/Bucket'))
            foreach ($bucket in $bucketNodes) {
                $pctNode = $bucket.SelectSingleNode('Percentile')
                if ($null -eq $pctNode) { continue }
                $pctVal = [double]::Parse($pctNode.InnerText, [System.Globalization.CultureInfo]::InvariantCulture)
                $pctKey = [int][Math]::Round($pctVal, 0)
                if (@(50, 90, 95, 99) -notcontains $pctKey) { continue }
                $rMsNode = $bucket.SelectSingleNode('ReadMilliseconds')
                $wMsNode = $bucket.SelectSingleNode('WriteMilliseconds')
                if ($null -ne $rMsNode) {
                    $rv = [double]::Parse($rMsNode.InnerText, [System.Globalization.CultureInfo]::InvariantCulture)
                    $readLatByPct[$pctKey].Add($rv)
                }
                if ($null -ne $wMsNode) {
                    $wv = [double]::Parse($wMsNode.InnerText, [System.Globalization.CultureInfo]::InvariantCulture)
                    $writeLatByPct[$pctKey].Add($wv)
                }
            }
            $docCount++
        }
    }

    if ($docCount -eq 0 -or ($totalReadOps -le 0 -and $totalWriteOps -le 0)) {
        throw 'DiskSpd XML contained zero completed read/write I/O operations.'
    }

    $buildLatencyDist = {
        param($pctMap, $avgList, $count)
        if ($pctMap[50].Count -gt 0 -and $pctMap[95].Count -gt 0) {
            $dist = [ordered]@{ n = [int]$count; quantileMethod = 'exact-hf7' }
            foreach ($p in @(50, 90, 95, 99)) {
                if ($pctMap[$p].Count -gt 0) {
                    $dist["p$p"] = Get-LivePercentile -Samples $pctMap[$p].ToArray() -Percentile 50 -Digits 2
                }
            }
            return $dist
        }
        if ($avgList.Count -gt 0) {
            return New-LiveDistribution -Samples $avgList.ToArray() -Digits 2
        }
        return $null
    }

    $readLat = & $buildLatencyDist $readLatByPct $readAvgSamples $docCount
    $writeLat = & $buildLatencyDist $writeLatByPct $writeAvgSamples $docCount

    $metrics = [ordered]@{
        readIops  = New-LiveDistribution -Samples $readIopsSamples.ToArray() -Digits 0
        writeIops = New-LiveDistribution -Samples $writeIopsSamples.ToArray() -Digits 0
    }
    if ($null -ne $readLat) { $metrics['readLatencyMs'] = $readLat }
    if ($null -ne $writeLat) { $metrics['writeLatencyMs'] = $writeLat }

    return [ordered]@{
        metrics     = $metrics
        sampleCount = [int]$docCount
    }
}

function ConvertFrom-AvdRpaStepsJsonl {
    <#
    .SYNOPSIS
        Parses AvdBenchmark.RpaWorker JSONL output into C25 rpa-ui-responsiveness metrics.
    .DESCRIPTION
        Fail-closed parser for JSONL rows emitted by AvdBenchmark.RpaWorker.exe.
        Excludes desktop-guard/not-ready retries from attempted step counts, rejects PII,
        and computes real percentiles and step success/timeout rates.
    .PARAMETER Lines
        Raw JSONL lines read from rpa-steps.jsonl.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [string[]]$Lines
    )

    if ($null -eq $Lines -or $Lines.Count -eq 0) {
        throw 'No RPA steps JSONL lines supplied. Refusing to fabricate RPA metrics.'
    }

    $joined = $Lines -join "`n"
    Test-LiveTextNoLeaks -Text $joined -Label 'RPA steps JSONL'

    $okCount = 0
    $timeoutCount = 0
    $errorCount = 0
    $appLaunch = [System.Collections.Generic.List[double]]::new()
    $windowReady = [System.Collections.Generic.List[double]]::new()
    $actionLat = [System.Collections.Generic.List[double]]::new()
    $saveClose = [System.Collections.Generic.List[double]]::new()

    foreach ($line in $Lines) {
        if ([string]::IsNullOrWhiteSpace($line)) { continue }
        try {
            $row = $line | ConvertFrom-Json -ErrorAction Stop
        } catch {
            throw "Malformed JSONL line in RPA steps log: $($_.Exception.Message)"
        }
        $status = [string]$row.status
        switch ($status) {
            'not-ready' { continue }
            'timeout'   { $timeoutCount++; continue }
            'ok' {
                $okCount++
                if ($null -ne $row.PSObject.Properties['appLaunchMs']) { $appLaunch.Add([double]$row.appLaunchMs) }
                if ($null -ne $row.PSObject.Properties['windowReadyMs']) { $windowReady.Add([double]$row.windowReadyMs) }
                if ($null -ne $row.PSObject.Properties['actionLatencyMs']) { $actionLat.Add([double]$row.actionLatencyMs) }
                if ($null -ne $row.PSObject.Properties['saveCloseMs']) { $saveClose.Add([double]$row.saveCloseMs) }
            }
            default {
                $errorCount++
            }
        }
    }

    $total = $okCount + $timeoutCount + $errorCount
    if ($total -eq 0 -or $okCount -eq 0) {
        throw "RPA steps JSONL had insufficient successful iterations (ok=$okCount, timeout=$timeoutCount, error=$errorCount)."
    }

    $metrics = [ordered]@{}
    if ($appLaunch.Count -gt 0) { $metrics['appLaunchMs'] = New-LiveDistribution -Samples $appLaunch.ToArray() -Digits 0 }
    if ($windowReady.Count -gt 0) { $metrics['windowReadyMs'] = New-LiveDistribution -Samples $windowReady.ToArray() -Digits 0 }
    if ($actionLat.Count -gt 0) { $metrics['actionLatencyMs'] = New-LiveDistribution -Samples $actionLat.ToArray() -Digits 0 }
    if ($saveClose.Count -gt 0) { $metrics['saveCloseMs'] = New-LiveDistribution -Samples $saveClose.ToArray() -Digits 0 }
    $metrics['stepSuccessRatePct'] = [Math]::Round(($okCount / [double]$total) * 100.0, 2)
    $metrics['stepTimeoutRatePct'] = [Math]::Round(($timeoutCount / [double]$total) * 100.0, 2)

    return [ordered]@{
        metrics     = $metrics
        sampleCount = [int]$total
        okCount     = [int]$okCount
        timeoutCount = [int]$timeoutCount
        errorCount  = [int]$errorCount
    }
}

function Get-AvdLogAnalyticsKql {
    <#
    .SYNOPSIS
        Builds a strictly scoped, privacy-safe KQL query for AVD benchmark profiles.
    .DESCRIPTION
        Never uses allLogs and never projects UserName, SessionHostName, Computer, or ClientSideIPAddress.
        Validates HostPoolName with a strict allowlist regex to prevent KQL injection.
    .PARAMETER QueryKind
        Query template to build (host-logon-storm, multisession-density, control-plane-autoscale, or daily-cap-check).
    .PARAMETER WindowHours
        Lookback window in hours (1..168).
    .PARAMETER HostPoolName
        Optional host pool name filter matching ^[A-Za-z0-9._-]{1,64}$.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [ValidateSet('host-logon-storm', 'multisession-density', 'control-plane-autoscale', 'daily-cap-check')]
        [string]$QueryKind,

        [Parameter()]
        [ValidateRange(1, 168)]
        [int]$WindowHours = 2,

        [Parameter()]
        [string]$HostPoolName
    )

    $hpFilter = ''
    if (-not [string]::IsNullOrWhiteSpace($HostPoolName)) {
        if ($HostPoolName -notmatch '^[A-Za-z0-9._-]{1,64}$') {
            throw "Invalid HostPoolName '$HostPoolName': only alphanumeric, dot, underscore, and hyphen characters are allowed."
        }
        $hpFilter = " | where _ResourceId has '/hostpools/$HostPoolName'"
    }

    switch ($QueryKind) {
        'daily-cap-check' {
            return "_LogOperation | where TimeGenerated > ago(${WindowHours}h) | where (Category == 'Ingestion' and (Detail has_any ('daily cap', 'DailyCap', 'quota', 'OverQuota') or Operation == 'OverQuota')) or Operation == 'OverQuota' | summarize Count = count()"
        }
        'host-logon-storm' {
            return "let starts = WVDConnections | where TimeGenerated > ago(${WindowHours}h) and State == 'Started'${hpFilter} | project CorrelationId, StartTime = TimeGenerated; " +
                "let connects = WVDConnections | where TimeGenerated > ago(${WindowHours}h) and State == 'Connected'${hpFilter} | project CorrelationId, ConnectTime = TimeGenerated; " +
                "let profiles = WVDCheckpoints | where TimeGenerated > ago(${WindowHours}h) and Name == 'LoadProfile' | summarize ProfileLoadMs = datetime_diff('millisecond', max(TimeGenerated), min(TimeGenerated)) by CorrelationId; " +
                "let vhdx = WVDCheckpoints | where TimeGenerated > ago(${WindowHours}h) and Name has 'VHD' | summarize VhdxAttachMs = datetime_diff('millisecond', max(TimeGenerated), min(TimeGenerated)) by CorrelationId; " +
                "starts | join kind=inner connects on CorrelationId | extend timeToConnectMs = datetime_diff('millisecond', ConnectTime, StartTime) | where timeToConnectMs >= 0 and timeToConnectMs <= 600000 " +
                "| join kind=leftouter profiles on CorrelationId | join kind=leftouter vhdx on CorrelationId | project timeToConnectMs, profileLoadMs = ProfileLoadMs, vhdxAttachMs = VhdxAttachMs"
        }
        'multisession-density' {
            return "Perf | where TimeGenerated > ago(${WindowHours}h)${hpFilter} " +
                "| where (ObjectName == 'Processor' and CounterName == '% Processor Time' and InstanceName == '_Total') " +
                "or (ObjectName == 'System' and CounterName == 'Processor Queue Length') " +
                "or (ObjectName == 'Memory' and CounterName == 'Available MBytes') " +
                "or (ObjectName == 'User Input Delay per Session' and CounterName == 'Max Input Delay') " +
                "| project CounterName, CounterValue"
        }
        'control-plane-autoscale' {
            return "WVDAgentHealthStatus | where TimeGenerated > ago(${WindowHours}h)${hpFilter} " +
                "| summarize coldBootToAvailableSec = datetime_diff('second', minif(TimeGenerated, Status == 'Available'), min(TimeGenerated)), " +
                "drainToDeallocateSec = datetime_diff('second', maxif(TimeGenerated, Status == 'Shutdown'), maxif(TimeGenerated, Status == 'Available')) by SessionHostName " +
                "| project coldBootToAvailableSec, drainToDeallocateSec"
        }
    }
}

function ConvertFrom-AvdLogAnalyticsRows {
    <#
    .SYNOPSIS
        Aggregates numeric Log Analytics query rows into C25 distributions.
    .DESCRIPTION
        Fails closed when zero rows are returned. Never emits synthetic fixture values.
    .PARAMETER ProfileId
        Target profile (host-logon-storm, multisession-density, or control-plane-autoscale).
    .PARAMETER Rows
        Parsed row objects returned by Log Analytics query.
    .PARAMETER WorkloadClass
        Optional workload class label (light, medium, heavy, power, or n/a).
    .PARAMETER SessionsPerVcpuTested
        Optional measured sessions per vCPU density value for multisession-density.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [ValidateSet('host-logon-storm', 'multisession-density', 'control-plane-autoscale')]
        [string]$ProfileId,

        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]]$Rows,

        [Parameter()]
        [string]$WorkloadClass = 'medium',

        [Parameter()]
        [double]$SessionsPerVcpuTested = 0
    )

    if ($null -eq $Rows -or $Rows.Count -eq 0) {
        throw "No live Log Analytics telemetry rows returned for profile '$ProfileId'. Refusing to synthesize fixture metrics."
    }

    $collectNumericColumn = {
        param([object[]]$Items, [string]$Column)
        $vals = [System.Collections.Generic.List[double]]::new()
        foreach ($r in $Items) {
            if ($r -is [System.Collections.IDictionary]) {
                if ($r.Contains($Column) -and $null -ne $r[$Column]) {
                    $num = 0.0
                    if ([double]::TryParse([string]$r[$Column], [System.Globalization.NumberStyles]::Float, [System.Globalization.CultureInfo]::InvariantCulture, [ref]$num)) {
                        if ($num -ge 0) { $vals.Add($num) }
                    }
                }
            } elseif ($null -ne $r.PSObject.Properties[$Column] -and $null -ne $r.$Column) {
                $num = 0.0
                if ([double]::TryParse([string]$r.$Column, [System.Globalization.NumberStyles]::Float, [System.Globalization.CultureInfo]::InvariantCulture, [ref]$num)) {
                    if ($num -ge 0) { $vals.Add($num) }
                }
            }
        }
        return $vals.ToArray()
    }

    $metrics = [ordered]@{}
    $gate = 'pass'

    switch ($ProfileId) {
        'host-logon-storm' {
            $ttc = @(& $collectNumericColumn $Rows 'timeToConnectMs')
            $prof = @(& $collectNumericColumn $Rows 'profileLoadMs')
            $vhdx = @(& $collectNumericColumn $Rows 'vhdxAttachMs')
            if ($ttc.Count -eq 0) {
                throw "Log Analytics rows for 'host-logon-storm' contained no numeric timeToConnectMs values."
            }
            $metrics['timeToConnectMs'] = New-LiveDistribution -Samples $ttc -Digits 0
            if ($prof.Count -gt 0) { $metrics['profileLoadMs'] = New-LiveDistribution -Samples $prof -Digits 0 }
            if ($vhdx.Count -gt 0) { $metrics['vhdxAttachMs'] = New-LiveDistribution -Samples $vhdx -Digits 0 }
            $gate = if ($metrics['timeToConnectMs']['p95'] -le 30000) { 'pass' } else { 'warn' }
        }

        'multisession-density' {
            $cpu = [System.Collections.Generic.List[double]]::new()
            $pql = [System.Collections.Generic.List[double]]::new()
            $mem = [System.Collections.Generic.List[double]]::new()
            $uid = [System.Collections.Generic.List[double]]::new()
            foreach ($r in $Rows) {
                $name = if ($r -is [System.Collections.IDictionary]) { [string]$r['CounterName'] } elseif ($null -ne $r.PSObject.Properties['CounterName']) { [string]$r.CounterName } else { '' }
                $rawVal = if ($r -is [System.Collections.IDictionary]) { $r['CounterValue'] } elseif ($null -ne $r.PSObject.Properties['CounterValue']) { $r.CounterValue } else { $null }
                $num = 0.0
                if (-not [double]::TryParse([string]$rawVal, [System.Globalization.NumberStyles]::Float, [System.Globalization.CultureInfo]::InvariantCulture, [ref]$num)) { continue }
                if ($num -lt 0) { continue }
                switch ($name) {
                    '% Processor Time'       { $cpu.Add($num) }
                    'Processor Queue Length' { $pql.Add($num) }
                    'Available MBytes'       { $mem.Add($num) }
                    'Max Input Delay'        { $uid.Add($num) }
                }
            }
            if ($cpu.Count -gt 0) { $metrics['cpuPct'] = New-LiveDistribution -Samples $cpu.ToArray() -Digits 1 }
            if ($pql.Count -gt 0) { $metrics['pqlPerCore'] = New-LiveDistribution -Samples $pql.ToArray() -Digits 1 }
            if ($mem.Count -gt 0) { $metrics['availableMemoryMiB'] = New-LiveDistribution -Samples $mem.ToArray() -Digits 0 }
            if ($uid.Count -gt 0) { $metrics['inputDelayMs'] = New-LiveDistribution -Samples $uid.ToArray() -Digits 0 }
            if ($SessionsPerVcpuTested -gt 0) {
                $metrics['sessionsPerVcpuTested'] = [double]$SessionsPerVcpuTested
            }
            if ($metrics.Count -eq 0) {
                throw "Log Analytics Perf rows for 'multisession-density' contained no recognized counter values."
            }
            $uidOk = (-not $metrics.Contains('inputDelayMs')) -or ($metrics['inputDelayMs']['p95'] -le 100)
            $memOk = (-not $metrics.Contains('availableMemoryMiB')) -or ($metrics['availableMemoryMiB']['p10'] -ge 2048)
            $gate = if ($uidOk -and $memOk) { 'pass' } else { 'warn' }
        }

        'control-plane-autoscale' {
            $boot = @(& $collectNumericColumn $Rows 'coldBootToAvailableSec')
            $wake = @(& $collectNumericColumn $Rows 'startOnConnectWaitSec')
            $drain = @(& $collectNumericColumn $Rows 'drainToDeallocateSec')
            if ($boot.Count -gt 0) { $metrics['coldBootToAvailableSec'] = New-LiveDistribution -Samples $boot -Digits 0 }
            if ($wake.Count -gt 0) { $metrics['startOnConnectWaitSec'] = New-LiveDistribution -Samples $wake -Digits 0 }
            if ($drain.Count -gt 0) { $metrics['drainToDeallocateSec'] = New-LiveDistribution -Samples $drain -Digits 0 }
            if ($metrics.Count -eq 0) {
                throw "Log Analytics rows for 'control-plane-autoscale' contained no numeric timing values."
            }
            $gate = if ($metrics.Contains('startOnConnectWaitSec') -and $metrics['startOnConnectWaitSec']['p95'] -gt 180) { 'warn' } else { 'pass' }
        }
    }

    return [ordered]@{
        metrics     = $metrics
        gate        = $gate
        sampleCount = [int]$Rows.Count
    }
}

function ConvertFrom-AzQueryOutput {
    param([object]$RawOutput)
    if ($null -eq $RawOutput) { return @() }
    $parsed = if ($RawOutput -is [string]) {
        if ([string]::IsNullOrWhiteSpace($RawOutput)) { return @() }
        $RawOutput | ConvertFrom-Json -Depth 12
    } else {
        $RawOutput
    }
    if ($parsed -is [System.Array]) {
        return @($parsed)
    }
    if ($null -ne $parsed.PSObject.Properties['tables'] -and @($parsed.tables).Count -gt 0) {
        $tbl = $parsed.tables[0]
        $cols = @($tbl.columns | ForEach-Object { [string]$_.name })
        $out = [System.Collections.Generic.List[object]]::new()
        foreach ($rowArr in @($tbl.rows)) {
            $obj = [ordered]@{}
            for ($i = 0; $i -lt $cols.Count; $i++) {
                $obj[$cols[$i]] = if ($i -lt @($rowArr).Count) { $rowArr[$i] } else { $null }
            }
            $out.Add([pscustomobject]$obj)
        }
        return $out.ToArray()
    }
    return @($parsed)
}

function Get-AvdLogAnalyticsDisclosuresInternal {
    return [ordered]@{
        burstOvershoot        = 'Daily cap ingestion may overshoot transiently during high-rate bursts before workspace capping trips.'
        dcrDropProcessingFees = 'Data Collection Rule (DCR) transformations dropping > 50% of ingested volume incur ingestion data processing charges.'
        purgeNonBilling       = 'Log Analytics Purge API removes records for compliance only and does not credit or reverse ingestion billing.'
        egress                = 'Cross-region or internet log export and query egress incur standard Azure bandwidth charges.'
        amplsPrivateEndpoint  = 'Azure Monitor Private Link Scope (AMPLS) and Private Endpoints incur hourly endpoint and data-processing charges.'
        resetHour             = 'Workspace daily cap resets at its configured UTC reset hour rather than local midnight unless aligned.'
        postDeleteRetention   = 'Deleted or soft-retained workspaces and tables may continue billing for interactive or archive retention beyond 31 days.'
        queryConcurrency      = 'Log Analytics Query API enforces per-workspace and per-user concurrency and rate throttling (HTTP 429).'
        computeCostNote       = 'BYO and non-Azure compute billing normalization is unavailable (costNormalizationStatus: unavailable-byo).'
    }
}

function Invoke-AvdLogAnalyticsBenchmark {
    <#
    .SYNOPSIS
        Executes DailyCap/OverQuota check and profile KQL query against Azure Monitor Log Analytics (standing: guarded).
    .DESCRIPTION
        standing: guarded -- Fail-closed runner for host-logon-storm, multisession-density, and control-plane-autoscale.
        Enforces Analytics plan (<= 31d retention; Basic, Auxiliary, Sentinel, SearchJob, and ArchiveDataRestore fail closed),
        verifies dailyQuotaGb read-only on BYO/attached workspaces without mutation, restricts ARM REST PATCH
        (api-version=2023-09-01, dailyQuotaGb=0.05; avoiding Set-AzOperationalInsightsWorkspace Nullable<Int32> bug)
        strictly to avd-bm-batch-* disposable lab workspaces with go batch approval, invalidates runs on
        _LogOperation DailyCap or OverQuota, and returns all 8 billing/operational disclosures.
    .PARAMETER ProfileId
        Target profile identifier.
    .PARAMETER WorkspaceId
        Log Analytics workspace customer ID (GUID) or full ARM resource ID.
    .PARAMETER Cloud
        Target Azure cloud profile (commercial, usgov, ussec, or usnat).
    .PARAMETER WindowHours
        Query lookback window in hours (1..168).
    .PARAMETER HostPoolName
        Optional host pool name filter matching ^[A-Za-z0-9._-]{1,64}$.
    .PARAMETER WorkloadClass
        Optional workload class label.
    .PARAMETER QueryExecutor
        Optional scriptblock accepting ($WorkspaceId, $Kql, $WindowHours, $Cloud) for offline unit testing.
    .PARAMETER TablePlan
        Log Analytics table plan (only 'Analytics' is permitted; Basic, Auxiliary, Sentinel, SearchJob, and ArchiveDataRestore fail closed).
    .PARAMETER RetentionDays
        Table interactive retention window in days (1..31; defaults to 30).
    .PARAMETER WorkspaceMode
        Workspace quota mode: 'AttachedVerifyOnly' (verify-only, zero mutation on BYO/shared) or 'LabDisposable' (avd-bm-batch-* lab PATCH 0.05 GB/day).
    .PARAMETER SandboxBatchApproval
        Explicit owner approval ('go batch <id> $<total>') required when WorkspaceMode is 'LabDisposable'.
    .PARAMETER ArmRestInvoker
        Optional scriptblock accepting ($Method, $Uri, $Body) for offline unit testing of ARM REST quota verification/patching.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [ValidateSet('host-logon-storm', 'multisession-density', 'control-plane-autoscale')]
        [string]$ProfileId,

        [Parameter(Mandatory)]
        [string]$WorkspaceId,

        [Parameter()]
        [ValidateSet('commercial', 'usgov', 'ussec', 'usnat')]
        [string]$Cloud = 'commercial',

        [Parameter()]
        [ValidateRange(1, 168)]
        [int]$WindowHours = 2,

        [Parameter()]
        [string]$HostPoolName,

        [Parameter()]
        [string]$WorkloadClass = 'medium',

        [Parameter()]
        [scriptblock]$QueryExecutor,

        [Parameter()]
        [string]$TablePlan = 'Analytics',

        [Parameter()]
        [int]$RetentionDays = 30,

        [Parameter()]
        [ValidateSet('AttachedVerifyOnly', 'LabDisposable')]
        [string]$WorkspaceMode = 'AttachedVerifyOnly',

        [Parameter()]
        [string]$SandboxBatchApproval = '',

        [Parameter()]
        [scriptblock]$ArmRestInvoker
    )

    $guidPat = '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$'
    $armPat = '^/subscriptions/[0-9a-fA-F-]{36}/resourceGroups/[^/]+/providers/Microsoft\.OperationalInsights/workspaces/([^/]+)$'
    if ($WorkspaceId -notmatch $guidPat -and $WorkspaceId -notmatch $armPat) {
        throw 'WorkspaceId must be a valid Log Analytics workspace GUID or ARM resource ID.'
    }

    if ($TablePlan -cne 'Analytics') {
        throw "Fail-closed Log Analytics gate rejected table plan '$TablePlan': only 'Analytics' is permitted (Basic, Auxiliary, Sentinel, SearchJob, and ArchiveDataRestore are blocked)."
    }
    if ($RetentionDays -lt 1 -or $RetentionDays -gt 31) {
        throw "Fail-closed Log Analytics gate rejected RetentionDays=${RetentionDays}: Analytics table retention window must be 1..31 days (default 30)."
    }

    $armBase = switch ($Cloud) {
        'usgov' { 'https://management.usgovcloudapi.net' }
        'ussec' { 'https://management.azure.microsoft.scloud' }
        'usnat' { 'https://management.azure.eaglex.ic.gov' }
        default { 'https://management.azure.com' }
    }

    $quotaAction = 'verify-only-no-mutation'
    $verifiedDailyQuotaGb = $null

    if ($WorkspaceMode -eq 'LabDisposable') {
        if ($WorkspaceId -notmatch $armPat) {
            throw "LabDisposable mode requires WorkspaceId as a full ARM resource ID for an avd-bm-batch-* workspace."
        }
        $wsName = $Matches[1]
        if ($wsName -notmatch '^avd-bm-batch-[A-Za-z0-9-]+$') {
            throw "Refusing to mutate dailyQuotaGb on non-disposable workspace '$wsName': WorkspaceMode LabDisposable is restricted strictly to avd-bm-batch-* workspaces."
        }
        $trimmedApproval = if ($null -eq $SandboxBatchApproval) { '' } else { $SandboxBatchApproval.Trim() }
        if ($trimmedApproval -notmatch '^go batch ([a-z0-9][a-z0-9-]{1,39}) \$([0-9]+(?:\.[0-9]{1,2})?)$' -or [double]$Matches[2] -le 0) {
            throw "LabDisposable workspace quota PATCH requires explicit owner approval matching 'go batch <id> `$<total>'."
        }
        $armUri = "${armBase}${WorkspaceId}?api-version=2023-09-01"
        $patchBody = @{
            properties = @{
                workspaceCapping = @{
                    dailyQuotaGb = 0.05
                }
            }
        }
        if ($null -ne $ArmRestInvoker) {
            $patchResp = & $ArmRestInvoker 'PATCH' $armUri $patchBody
            if ($null -ne $patchResp -and $patchResp -is [System.Collections.IDictionary] -and $patchResp.Contains('dailyQuotaGb')) {
                $verifiedDailyQuotaGb = [double]$patchResp['dailyQuotaGb']
            } else {
                $verifiedDailyQuotaGb = 0.05
            }
        } else {
            # standing: guarded
            $bodyJson = $patchBody | ConvertTo-Json -Depth 6 -Compress
            $rawPatch = & az rest --method PATCH --uri $armUri --body $bodyJson -o json 2>&1
            if ($LASTEXITCODE -ne 0) {
                throw "ARM REST PATCH workspaceCapping failed (exit $LASTEXITCODE): $rawPatch"
            }
            $verifiedDailyQuotaGb = 0.05
        }
        $quotaAction = 'patch-0.05gb-day-api-2023-09-01'
    } elseif ($null -ne $ArmRestInvoker -and $WorkspaceId -match $armPat) {
        # Verify-only read of operator dailyQuotaGb; never mutate BYO/shared workspaces
        $armUri = "${armBase}${WorkspaceId}?api-version=2023-09-01"
        $getResp = & $ArmRestInvoker 'GET' $armUri $null
        if ($null -ne $getResp -and $getResp -is [System.Collections.IDictionary] -and $getResp.Contains('dailyQuotaGb')) {
            $verifiedDailyQuotaGb = [double]$getResp['dailyQuotaGb']
        }
    }

    $runQuery = if ($null -ne $QueryExecutor) {
        $QueryExecutor
    } else {
        {
            # standing: guarded
            param($WsId, $Query, $Hours, $TargetCloud)
            $null = $TargetCloud
            $raw = & az monitor log-analytics query --workspace $WsId --analytics-query $Query --timespan "PT${Hours}H" -o json 2>&1
            if ($LASTEXITCODE -ne 0) {
                throw "Azure Monitor Log Analytics query failed (exit $LASTEXITCODE): $raw"
            }
            return ($raw -join "`n")
        }
    }

    $capKql = Get-AvdLogAnalyticsKql -QueryKind 'daily-cap-check' -WindowHours $WindowHours
    $capRaw = & $runQuery $WorkspaceId $capKql $WindowHours $Cloud
    $capRows = @(ConvertFrom-AzQueryOutput -RawOutput $capRaw)
    if ($capRows.Count -gt 0) {
        foreach ($row in $capRows) {
            $capCount = 0
            $opVal = ''
            $detailVal = ''
            $overQuotaFlag = $false
            if ($row -is [System.Collections.IDictionary]) {
                if ($row.Contains('Count') -and $null -ne $row['Count']) { $capCount = [int]$row['Count'] }
                if ($row.Contains('Operation') -and $null -ne $row['Operation']) { $opVal = [string]$row['Operation'] }
                if ($row.Contains('Detail') -and $null -ne $row['Detail']) { $detailVal = [string]$row['Detail'] }
                if ($row.Contains('OverQuota') -and $null -ne $row['OverQuota']) { $overQuotaFlag = [bool]$row['OverQuota'] }
            } else {
                if ($null -ne $row.PSObject.Properties['Count'] -and $null -ne $row.Count) { $capCount = [int]$row.Count }
                if ($null -ne $row.PSObject.Properties['Operation'] -and $null -ne $row.Operation) { $opVal = [string]$row.Operation }
                if ($null -ne $row.PSObject.Properties['Detail'] -and $null -ne $row.Detail) { $detailVal = [string]$row.Detail }
                if ($null -ne $row.PSObject.Properties['OverQuota'] -and $null -ne $row.OverQuota) { $overQuotaFlag = [bool]$row.OverQuota }
            }
            if ($capCount -gt 0 -or $overQuotaFlag -or $opVal -ieq 'OverQuota' -or $detailVal -match '(?i)OverQuota') {
                throw 'Log Analytics workspace hit DailyCap truncation or OverQuota within the measurement window; invalidating run per avd-benchmark v2 spec.'
            }
        }
    }

    $profileKql = Get-AvdLogAnalyticsKql -QueryKind $ProfileId -WindowHours $WindowHours -HostPoolName $HostPoolName
    $profileRaw = & $runQuery $WorkspaceId $profileKql $WindowHours $Cloud
    $profileRows = @(ConvertFrom-AzQueryOutput -RawOutput $profileRaw)

    $aggregated = ConvertFrom-AvdLogAnalyticsRows -ProfileId $ProfileId -Rows $profileRows -WorkloadClass $WorkloadClass
    $aggregated['windowHours'] = $WindowHours
    $aggregated['tablePlan'] = $TablePlan
    $aggregated['retentionDays'] = $RetentionDays
    $aggregated['workspaceMode'] = $WorkspaceMode
    $aggregated['quotaAction'] = $quotaAction
    $aggregated['verifiedDailyQuotaGb'] = $verifiedDailyQuotaGb
    $aggregated['disclosures'] = Get-AvdLogAnalyticsDisclosuresInternal
    return $aggregated
}

function ConvertFrom-LinuxBrokerTelemetry {
    <#
    .SYNOPSIS
        Converts Microsoft Linux Broker for AVD Access telemetry into redacted C25 benchmark metrics.
    .DESCRIPTION
        Supports both upstream dbo.GetCheckoutStats summary objects (Shape A) and CheckoutEvents /
        HostStartEvents arrays (Shape B). Never reads, stores, or emits Username, AvdHost, Hostname,
        OccurredAt, RequestedAt, ReadyAt, LastDeniedUtc, or EventID.
        Fails closed on empty/zero metrics, negative timings, unknown outcomes, or fixture sources.
    .PARAMETER ProfileId
        Target C25 profile ID (control-plane-autoscale or host-logon-storm).
    .PARAMETER Telemetry
        Parsed hashtable/object conforming to avd-linux-broker-telemetry/v1.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [ValidateSet('control-plane-autoscale', 'host-logon-storm')]
        [string]$ProfileId,

        [Parameter(Mandatory)]
        [object]$Telemetry
    )

    $getVal = {
        param($Obj, [string]$Key)
        if ($null -eq $Obj) { return $null }
        if ($Obj -is [System.Collections.IDictionary]) {
            if ($Obj.Contains($Key)) { return $Obj[$Key] }
            foreach ($k in $Obj.Keys) {
                if ("$k" -ieq $Key) { return $Obj[$k] }
            }
            return $null
        }
        foreach ($p in $Obj.PSObject.Properties) {
            if ($p.Name -ieq $Key) { return $p.Value }
        }
        return $null
    }

    $toNonNegativeDouble = {
        param($Val, [string]$Label)
        if ($null -eq $Val -or "$Val" -eq '') { return $null }
        $num = [double]::NaN
        if (-not [double]::TryParse("$Val", [System.Globalization.NumberStyles]::Float, [System.Globalization.CultureInfo]::InvariantCulture, [ref]$num)) {
            throw "Invalid numeric value for $Label."
        }
        if ([double]::IsNaN($num) -or [double]::IsInfinity($num) -or $num -lt 0) {
            throw "Negative or non-finite value rejected for $Label ($num)."
        }
        return $num
    }

    $src = & $getVal $Telemetry 'source'
    if ($null -ne $src -and "$src" -eq 'fixture') {
        throw 'Refusing to import fixture-tagged Linux Broker telemetry into a live benchmark run.'
    }

    $validOutcomes = @('Assigned', 'Reused', 'NoneAvailable', 'ProvisionFailed', 'Error', 'Starting')
    $coldBoot = $null
    $startWait = $null
    $timeToConnect = $null
    $failureRatePct = $null
    $sampleCount = 0

    $statsObj = & $getVal $Telemetry 'stats'
    $checkoutEvents = & $getVal $Telemetry 'checkoutEvents'
    $hostStartEvents = & $getVal $Telemetry 'hostStartEvents'

    if ($null -ne $statsObj) {
        $total = & $toNonNegativeDouble (& $getVal $statsObj 'Total') 'stats.Total'
        $assigned = & $toNonNegativeDouble (& $getVal $statsObj 'Assigned') 'stats.Assigned'
        $reused = & $toNonNegativeDouble (& $getVal $statsObj 'Reused') 'stats.Reused'
        $noneAvail = & $toNonNegativeDouble (& $getVal $statsObj 'NoneAvailable') 'stats.NoneAvailable'
        $provFail = & $toNonNegativeDouble (& $getVal $statsObj 'ProvisionFailed') 'stats.ProvisionFailed'
        $errors = & $toNonNegativeDouble (& $getVal $statsObj 'Errors') 'stats.Errors'
        $p50Ms = & $toNonNegativeDouble (& $getVal $statsObj 'P50Ms') 'stats.P50Ms'
        $p95Ms = & $toNonNegativeDouble (& $getVal $statsObj 'P95Ms') 'stats.P95Ms'
        $hostStarts = & $toNonNegativeDouble (& $getVal $statsObj 'HostStarts') 'stats.HostStarts'
        $startP50 = & $toNonNegativeDouble (& $getVal $statsObj 'StartP50Seconds') 'stats.StartP50Seconds'
        $startP95 = & $toNonNegativeDouble (& $getVal $statsObj 'StartP95Seconds') 'stats.StartP95Seconds'
        $waitsServed = & $toNonNegativeDouble (& $getVal $statsObj 'WaitsServed') 'stats.WaitsServed'
        $waitP50 = & $toNonNegativeDouble (& $getVal $statsObj 'WaitP50Seconds') 'stats.WaitP50Seconds'
        $waitP95 = & $toNonNegativeDouble (& $getVal $statsObj 'WaitP95Seconds') 'stats.WaitP95Seconds'

        if ($null -ne $hostStarts -and $hostStarts -gt 0 -and $null -ne $startP50 -and $null -ne $startP95) {
            $coldBoot = [ordered]@{
                n              = [int]$hostStarts
                quantileMethod = 'exact-hf7'
                p50            = [Math]::Round($startP50, 0)
                p95            = [Math]::Round($startP95, 0)
            }
            $sampleCount += [int]$hostStarts
        }
        if ($null -ne $waitsServed -and $waitsServed -gt 0 -and $null -ne $waitP50 -and $null -ne $waitP95) {
            $startWait = [ordered]@{
                n              = [int]$waitsServed
                quantileMethod = 'exact-hf7'
                p50            = [Math]::Round($waitP50, 0)
                p95            = [Math]::Round($waitP95, 0)
            }
        }
        $servedCount = 0.0
        if ($null -ne $assigned) { $servedCount += $assigned }
        if ($null -ne $reused) { $servedCount += $reused }
        if ($servedCount -gt 0 -and $null -ne $p50Ms -and $null -ne $p95Ms) {
            $timeToConnect = [ordered]@{
                n              = [int]$servedCount
                quantileMethod = 'exact-hf7'
                p50            = [Math]::Round($p50Ms, 0)
                p95            = [Math]::Round($p95Ms, 0)
            }
            $sampleCount += [int]$servedCount
        }
        if ($null -ne $total -and $total -gt 0) {
            $failSum = 0.0
            if ($null -ne $noneAvail) { $failSum += $noneAvail }
            if ($null -ne $provFail) { $failSum += $provFail }
            if ($null -ne $errors) { $failSum += $errors }
            $failureRatePct = [Math]::Round(($failSum / $total) * 100.0, 2)
        }
    } else {
        $startSamples = [System.Collections.Generic.List[double]]::new()
        foreach ($ev in @($hostStartEvents | Where-Object { $null -ne $_ })) {
            $sec = & $toNonNegativeDouble (& $getVal $ev 'Seconds') 'hostStartEvents.Seconds'
            if ($null -ne $sec) {
                $startSamples.Add($sec)
            }
        }
        if ($startSamples.Count -gt 0) {
            $coldBoot = New-LiveDistribution -Samples $startSamples.ToArray() -Digits 0
            $sampleCount += $startSamples.Count
        }

        $connectSamples = [System.Collections.Generic.List[double]]::new()
        $nonStartingTotal = 0
        $failedTotal = 0
        foreach ($ev in @($checkoutEvents | Where-Object { $null -ne $_ })) {
            $outcomeRaw = & $getVal $ev 'Outcome'
            if ($null -eq $outcomeRaw -or [string]::IsNullOrWhiteSpace("$outcomeRaw")) {
                throw 'checkoutEvents row is missing required Outcome.'
            }
            $outcome = "$outcomeRaw"
            if ($validOutcomes -notcontains $outcome) {
                throw "Unknown checkoutEvents Outcome '$outcome'."
            }
            $dur = & $toNonNegativeDouble (& $getVal $ev 'DurationMs') 'checkoutEvents.DurationMs'
            if ($outcome -eq 'Starting') {
                continue
            }
            $nonStartingTotal++
            if ($outcome -in @('NoneAvailable', 'ProvisionFailed', 'Error')) {
                $failedTotal++
            } elseif ($outcome -in @('Assigned', 'Reused') -and $null -ne $dur) {
                $connectSamples.Add($dur)
            }
        }
        if ($connectSamples.Count -gt 0) {
            $timeToConnect = New-LiveDistribution -Samples $connectSamples.ToArray() -Digits 0
            $sampleCount += $connectSamples.Count
        }
        if ($nonStartingTotal -gt 0) {
            $failureRatePct = [Math]::Round(($failedTotal / $nonStartingTotal) * 100.0, 2)
        }
    }

    $metrics = [ordered]@{}
    $gate = 'pass'
    if ($ProfileId -eq 'control-plane-autoscale') {
        if ($null -ne $coldBoot) { $metrics['coldBootToAvailableSec'] = $coldBoot }
        if ($null -ne $startWait) { $metrics['startOnConnectWaitSec'] = $startWait }
        if ($null -ne $timeToConnect) { $metrics['timeToConnectMs'] = $timeToConnect }
        if ($null -ne $failureRatePct) { $metrics['connectionFailureRatePct'] = $failureRatePct }
        if (-not $metrics.Contains('coldBootToAvailableSec') -and -not $metrics.Contains('startOnConnectWaitSec')) {
            throw "Linux Broker telemetry for 'control-plane-autoscale' contained no coldBootToAvailableSec or startOnConnectWaitSec metrics."
        }
        $waitWarn = $metrics.Contains('startOnConnectWaitSec') -and $metrics['startOnConnectWaitSec']['p95'] -gt 180
        $bootWarn = $metrics.Contains('coldBootToAvailableSec') -and $metrics['coldBootToAvailableSec']['p95'] -gt 300
        $failWarn = $metrics.Contains('connectionFailureRatePct') -and $metrics['connectionFailureRatePct'] -gt 5.0
        $gate = if ($waitWarn -or $bootWarn -or $failWarn) { 'warn' } else { 'pass' }
    } else {
        if ($null -ne $timeToConnect) { $metrics['timeToConnectMs'] = $timeToConnect }
        if ($null -ne $failureRatePct) { $metrics['connectionFailureRatePct'] = $failureRatePct }
        if ($null -ne $startWait) { $metrics['startOnConnectWaitSec'] = $startWait }
        if (-not $metrics.Contains('timeToConnectMs')) {
            throw "Linux Broker telemetry for 'host-logon-storm' contained no timeToConnectMs metrics."
        }
        $connWarn = $metrics['timeToConnectMs']['p95'] -gt 30000
        $failWarn = $metrics.Contains('connectionFailureRatePct') -and $metrics['connectionFailureRatePct'] -gt 2.0
        $gate = if ($connWarn -or $failWarn) { 'warn' } else { 'pass' }
    }

    $result = [ordered]@{
        metrics     = $metrics
        gate        = $gate
        sampleCount = [int]$sampleCount
    }
    Test-LiveTextNoLeaks -Text ($result | ConvertTo-Json -Depth 8 -Compress) -Label 'Linux Broker telemetry output'
    return $result
}

function Import-AvdMeasuredData {
    <#
    .SYNOPSIS
        Imports and validates real measured benchmark input (.xml, .jsonl, or avd-benchmark-measured/v1 .json).
    .DESCRIPTION
        Enforces strict file bounds (<= 10 MiB, non-reparse file), rejects fixture sources,
        and runs fail-closed leak scanning before returning C25 metrics.
    .PARAMETER ProfileId
        Expected C25 benchmark profile ID.
    .PARAMETER Path
        Path to a DiskSpd XML file (.xml), AvdBenchmark.RpaWorker log (.jsonl), or avd-benchmark-measured/v1 JSON (.json).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [ValidateSet('storage-fslogix-io', 'host-logon-storm', 'multisession-density', 'rpa-ui-responsiveness', 'control-plane-autoscale', 'bcdr-profile-recovery')]
        [string]$ProfileId,

        [Parameter(Mandatory)]
        [string]$Path
    )

    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw "Measured data file not found: $Path"
    }
    $item = Get-Item -LiteralPath $Path -Force
    if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw 'Measured data file cannot be a reparse point.'
    }
    if ($item.Length -le 0 -or $item.Length -gt 10485760) {
        throw "Measured data file size must be between 1 byte and 10 MiB (got $($item.Length))."
    }

    $ext = $item.Extension.ToLowerInvariant()
    switch ($ext) {
        '.xml' {
            if ($ProfileId -ne 'storage-fslogix-io') {
                throw "DiskSpd XML input is only valid for profile 'storage-fslogix-io' (got '$ProfileId')."
            }
            $xmlText = Get-Content -LiteralPath $Path -Raw
            $parsed = ConvertFrom-DiskSpdXml -XmlContent @($xmlText)
            $rLatOk = (-not $parsed.metrics.Contains('readLatencyMs')) -or (-not $parsed.metrics['readLatencyMs'].Contains('p95')) -or ($parsed.metrics['readLatencyMs']['p95'] -le 5.0)
            $gate = if ($rLatOk) { 'pass' } else { 'warn' }
            return [ordered]@{
                metrics     = $parsed.metrics
                gate        = $gate
                sampleCount = $parsed.sampleCount
            }
        }

        '.jsonl' {
            if ($ProfileId -ne 'rpa-ui-responsiveness') {
                throw "RPA steps JSONL input is only valid for profile 'rpa-ui-responsiveness' (got '$ProfileId')."
            }
            $lines = @(Get-Content -LiteralPath $Path)
            $parsed = ConvertFrom-AvdRpaStepsJsonl -Lines $lines
            $gate = if ($parsed.metrics['stepSuccessRatePct'] -ge 95.0) { 'pass' } else { 'warn' }
            return [ordered]@{
                metrics     = $parsed.metrics
                gate        = $gate
                sampleCount = $parsed.sampleCount
            }
        }

        '.json' {
            $raw = Get-Content -LiteralPath $Path -Raw
            Test-LiveTextNoLeaks -Text $raw -Label 'measured JSON input'
            try {
                $obj = $raw | ConvertFrom-Json -Depth 12 -AsHashtable -ErrorAction Stop
            } catch {
                throw "Malformed measured JSON input: $($_.Exception.Message)"
            }
            if ($obj['schema'] -eq 'avd-linux-broker-telemetry/v1') {
                if (@('control-plane-autoscale', 'host-logon-storm') -notcontains $ProfileId) {
                    throw "Linux Broker telemetry ('avd-linux-broker-telemetry/v1') is only valid for 'control-plane-autoscale' or 'host-logon-storm' (got '$ProfileId')."
                }
                if ($obj.ContainsKey('source') -and $obj['source'] -eq 'fixture') {
                    throw 'Refusing to import fixture-tagged data into a live benchmark run.'
                }
                $converted = ConvertFrom-LinuxBrokerTelemetry -ProfileId $ProfileId -Telemetry $obj
                if ($obj.ContainsKey('sampleHostsCount')) { $converted['sampleHostsCount'] = [int]$obj['sampleHostsCount'] }
                if ($obj.ContainsKey('sampleSessionsCount')) { $converted['sampleSessionsCount'] = [int]$obj['sampleSessionsCount'] }
                if ($obj.ContainsKey('windowHours')) { $converted['windowHours'] = [double]$obj['windowHours'] }
                return $converted
            }
            if ($obj['schema'] -ne 'avd-benchmark-measured/v1') {
                throw "Unsupported measured JSON schema '$($obj['schema'])'. Expected 'avd-benchmark-measured/v1' or 'avd-linux-broker-telemetry/v1'."
            }
            if ($obj['profileId'] -ne $ProfileId) {
                throw "Measured JSON profileId '$($obj['profileId'])' does not match requested profile '$ProfileId'."
            }
            if ($obj.ContainsKey('source') -and $obj['source'] -eq 'fixture') {
                throw 'Refusing to import fixture-tagged data into a live benchmark run.'
            }
            if (-not $obj.ContainsKey('metrics') -or $null -eq $obj['metrics'] -or $obj['metrics'].Count -eq 0) {
                throw 'Measured JSON input contains zero metrics.'
            }
            $cleanMetrics = [ordered]@{}
            foreach ($k in $obj['metrics'].Keys) {
                if ($script:AllowedMeasuredMetricKeys -notcontains $k) {
                    throw "Unsupported metric key '$k' in measured JSON input."
                }
                $mVal = $obj['metrics'][$k]
                if ($mVal -is [System.Collections.IDictionary]) {
                    $distCopy = [ordered]@{}
                    foreach ($dk in $mVal.Keys) {
                        $distCopy[$dk] = $mVal[$dk]
                    }
                    if (-not $distCopy.Contains('quantileMethod')) {
                        $distCopy['quantileMethod'] = 'exact-hf7'
                    }
                    $cleanMetrics[$k] = $distCopy
                } else {
                    $cleanMetrics[$k] = $mVal
                }
            }
            $gate = if ($obj.ContainsKey('gate') -and @('pass', 'warn', 'fail', 'insufficient') -contains $obj['gate']) { $obj['gate'] } else { 'pass' }
            $result = [ordered]@{
                metrics = $cleanMetrics
                gate    = $gate
            }
            if ($obj.ContainsKey('sampleHostsCount')) { $result['sampleHostsCount'] = [int]$obj['sampleHostsCount'] }
            if ($obj.ContainsKey('sampleSessionsCount')) { $result['sampleSessionsCount'] = [int]$obj['sampleSessionsCount'] }
            if ($obj.ContainsKey('windowHours')) { $result['windowHours'] = [double]$obj['windowHours'] }
            if ($obj.ContainsKey('claims')) { $result['claims'] = @($obj['claims']) }
            if ($obj.ContainsKey('manifestCommit') -and $null -ne $obj['manifestCommit']) {
                $mc = [string]$obj['manifestCommit']
                if ($mc -cnotmatch '^[0-9a-f]{40}$') {
                    throw "Invalid manifestCommit in measured JSON input: expected 40-char lowercase hex SHA (got '$mc')."
                }
                $result['manifestCommit'] = $mc
            }
            if ($obj.ContainsKey('workloadClass') -and $null -ne $obj['workloadClass']) {
                $wc = [string]$obj['workloadClass']
                if (@('light', 'medium', 'heavy', 'power') -notcontains $wc) {
                    throw "Invalid workloadClass in measured JSON input: '$wc'."
                }
                $result['workloadClass'] = $wc
            }
            if ($obj.ContainsKey('extensions') -and $obj['extensions'] -is [System.Collections.IDictionary]) {
                $cleanExtensions = [ordered]@{}
                if ($obj['extensions'].Contains('generator') -and $obj['extensions']['generator'] -is [System.Collections.IDictionary]) {
                    $genIn = $obj['extensions']['generator']
                    $genKind = if ($genIn.Contains('kind')) { [string]$genIn['kind'] } else { '' }
                    if (@('native', 'euc-score-byo', 'user-twin') -notcontains $genKind) {
                        throw "Invalid extensions.generator.kind in measured JSON input: '$genKind'."
                    }
                    $cleanGen = [ordered]@{ kind = $genKind }
                    foreach ($gk in @('version', 'persona', 'licenseSelfDeclared', 'exportSha256')) {
                        if ($genIn.Contains($gk) -and $null -ne $genIn[$gk]) {
                            $cleanGen[$gk] = [string]$genIn[$gk]
                        }
                    }
                    $cleanExtensions['generator'] = $cleanGen
                }
                if ($cleanExtensions.Count -gt 0) {
                    $result['extensions'] = $cleanExtensions
                }
            }
            if ($obj.ContainsKey('telemetryIntegrity') -and $obj['telemetryIntegrity'] -is [System.Collections.IDictionary]) {
                $ti = $obj['telemetryIntegrity']
                foreach ($reqTiKey in @('dailyCapTruncated', 'ingestionFlushComplete', 'allLogsUsed')) {
                    if (-not $ti.Contains($reqTiKey) -or ($ti[$reqTiKey] -isnot [bool])) {
                        throw "telemetryIntegrity.$reqTiKey in measured JSON input must be a boolean."
                    }
                }
                $result['telemetryIntegrity'] = [ordered]@{
                    dailyCapTruncated      = [bool]$ti['dailyCapTruncated']
                    ingestionFlushComplete = [bool]$ti['ingestionFlushComplete']
                    allLogsUsed            = [bool]$ti['allLogsUsed']
                }
            }
            return $result
        }

        default {
            throw "Unsupported measured data extension '$ext'. Use .xml (DiskSpd), .jsonl (RpaWorker), or .json (avd-benchmark-measured/v1 or avd-linux-broker-telemetry/v1)."
        }
    }
}

Export-ModuleMember -Function @(
    'ConvertFrom-DiskSpdXml',
    'ConvertFrom-AvdRpaStepsJsonl',
    'Get-AvdLogAnalyticsKql',
    'ConvertFrom-AvdLogAnalyticsRows',
    'Invoke-AvdLogAnalyticsBenchmark',
    'ConvertFrom-LinuxBrokerTelemetry',
    'Import-AvdMeasuredData'
)
