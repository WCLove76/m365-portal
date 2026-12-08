# Runs one Exchange Online action with app-only certificate auth.
# Input: a JSON object on stdin: { org, appId, certPath, keyPath, action, args }
# Output: one JSON object on stdout: { ok: true, data: ... } or { ok: false, error: "..." }
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$WarningPreference = 'SilentlyContinue'

function Out-Result($obj) {
    [Console]::Out.Write(($obj | ConvertTo-Json -Depth 6 -Compress))
}

try {
    $req = [Console]::In.ReadToEnd() | ConvertFrom-Json
    $a = $req.args
    $cert = [System.Security.Cryptography.X509Certificates.X509Certificate2]::CreateFromPemFile($req.certPath, $req.keyPath)

    $commands = switch ($req.action) {
        'messageTrace'       { @('Get-MessageTraceV2') }
        'messageTraceDetail' { @('Get-MessageTraceDetailV2') }
        'getMailbox'         { @('Get-Mailbox', 'Get-MailboxStatistics') }
        'setMailboxType'     { @('Set-Mailbox', 'Get-Mailbox') }
        'forwarding'         { @('Get-Mailbox', 'Get-AcceptedDomain') }
        'removeForwarding'   { @('Set-Mailbox') }
        default              { throw "Unknown action $($req.action)" }
    }

    Import-Module ExchangeOnlineManagement
    Connect-ExchangeOnline -Certificate $cert -AppId $req.appId -Organization $req.org `
        -ShowBanner:$false -SkipLoadingFormatData -CommandName $commands | Out-Null

    switch ($req.action) {
        'messageTrace' {
            $p = @{
                StartDate  = [datetime]::Parse($a.start).ToUniversalTime()
                EndDate    = [datetime]::Parse($a.end).ToUniversalTime()
                ResultSize = [int]($a.resultSize ?? 1000)
            }
            if ($a.sender)    { $p.SenderAddress = $a.sender }
            if ($a.recipient) { $p.RecipientAddress = $a.recipient }
            if ($a.status)    { $p.Status = $a.status }
            if ($a.subject)   { $p.Subject = $a.subject; $p.SubjectFilterType = 'Contains' }
            $rows = @(Get-MessageTraceV2 @p | Select-Object `
                @{n='received';e={$_.Received.ToUniversalTime().ToString('o')}},
                @{n='sender';e={$_.SenderAddress}}, @{n='recipient';e={$_.RecipientAddress}},
                @{n='subject';e={$_.Subject}}, @{n='status';e={"$($_.Status)"}},
                @{n='traceId';e={"$($_.MessageTraceId)"}}, @{n='size';e={$_.Size}},
                @{n='fromIP';e={$_.FromIP}})
            Out-Result @{ ok = $true; data = $rows }
        }
        'messageTraceDetail' {
            $rows = @(Get-MessageTraceDetailV2 -MessageTraceId $a.traceId -RecipientAddress $a.recipient |
                Select-Object @{n='date';e={$_.Date.ToUniversalTime().ToString('o')}},
                    @{n='event';e={$_.Event}}, @{n='action';e={$_.Action}}, @{n='detail';e={$_.Detail}})
            Out-Result @{ ok = $true; data = $rows }
        }
        'getMailbox' {
            $mb = Get-Mailbox -Identity $a.identity -ErrorAction SilentlyContinue
            if (-not $mb) { Out-Result @{ ok = $true; data = $null }; break }
            $stats = Get-MailboxStatistics -Identity $a.identity -ErrorAction SilentlyContinue
            # TotalItemSize looks like "1.234 GB (1,325,000,000 bytes)" (a string in the REST-based module)
            $sizeStr = if ($stats) { "$($stats.TotalItemSize)" } else { '' }
            Out-Result @{ ok = $true; data = @{
                type          = "$($mb.RecipientTypeDetails)"
                primarySmtp   = "$($mb.PrimarySmtpAddress)"
                archive       = "$($mb.ArchiveStatus)"
                litigationHold = [bool]$mb.LitigationHoldEnabled
                sizeBytes     = if ($sizeStr -match '\(([\d,]+) bytes\)') { [int64]($Matches[1] -replace ',','') } else { $null }
                sizeText      = if ($sizeStr) { $sizeStr -replace ' \(.*','' } else { $null }
            } }
        }
        'setMailboxType' {
            $type = if ($a.type -eq 'Shared') { 'Shared' } else { 'Regular' }
            Set-Mailbox -Identity $a.identity -Type $type
            $mb = Get-Mailbox -Identity $a.identity
            Out-Result @{ ok = $true; data = @{ type = "$($mb.RecipientTypeDetails)" } }
        }
        'forwarding' {
            $domains = @(Get-AcceptedDomain | ForEach-Object { "$($_.DomainName)".ToLower() })
            $rows = @(Get-Mailbox -ResultSize Unlimited -Filter "ForwardingSmtpAddress -ne `$null -or ForwardingAddress -ne `$null" |
                ForEach-Object {
                    $smtp = "$($_.ForwardingSmtpAddress)" -replace '^smtp:',''
                    $target = if ($smtp) { $smtp } else { "$($_.ForwardingAddress)" }
                    $external = $false
                    if ($smtp -and $smtp.Contains('@')) { $external = -not ($domains -contains $smtp.Split('@')[1].ToLower()) }
                    @{
                        upn        = "$($_.UserPrincipalName)"
                        name       = "$($_.DisplayName)"
                        type       = "$($_.RecipientTypeDetails)"
                        forwardTo  = $target
                        external   = $external
                        keepCopy   = [bool]$_.DeliverToMailboxAndForward
                    }
                })
            Out-Result @{ ok = $true; data = $rows }
        }
        'removeForwarding' {
            Set-Mailbox -Identity $a.identity -ForwardingSmtpAddress $null -ForwardingAddress $null -DeliverToMailboxAndForward $false
            Out-Result @{ ok = $true; data = $null }
        }
    }
}
catch {
    Out-Result @{ ok = $false; error = "$($_.Exception.Message)" }
}
finally {
    Disconnect-ExchangeOnline -Confirm:$false -ErrorAction SilentlyContinue | Out-Null
}
