# Runs one Exchange Online action with app-only certificate auth.
# Input: a JSON object on stdin: { org, appId, certPath, keyPath, action, args }
# Output: one JSON object on stdout: { ok: true, data: ... } or { ok: false, error: "..." }
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$WarningPreference = 'SilentlyContinue'

function Out-Result($obj) {
    [Console]::Out.Write(($obj | ConvertTo-Json -Depth 6 -Compress))
}

function Get-CalendarId($identity) {
    # the Calendar folder name is localized (Kalender, Calendrier...), so look it up
    $f = Get-MailboxFolderStatistics -Identity $identity -FolderScope Calendar -ErrorAction Stop |
         Where-Object { $_.FolderType -eq 'Calendar' } | Select-Object -First 1
    $name = if ($f) { $f.Name } else { 'Calendar' }
    return "${identity}:\$name"
}

function Rule-Data($r) {
    @{
        id          = "$($r.Identity)"
        name        = "$($r.Name)"
        enabled     = [bool]$r.Enabled
        description = "$($r.Description)".Trim()
        forwardTo   = @($r.ForwardTo + $r.ForwardAsAttachmentTo + $r.RedirectTo | Where-Object { $_ } | ForEach-Object { "$_" })
        delete      = [bool]$r.DeleteMessage -or [bool]$r.SoftDeleteMessage
        moveTo      = "$($r.MoveToFolder)"
        markRead    = [bool]$r.MarkAsRead
    }
}

function Rule-Suspicious($d) {
    # keep in step with investigate.flag_rule
    if ($d.forwardTo.Count -gt 0 -or $d.delete) { return $true }
    $m = $d.moveTo.ToLower()
    foreach ($f in @('rss', 'archive', 'deleted items', 'conversation history', 'junk')) { if ($m.Contains($f)) { return $true } }
    if ("$($d.name)".Trim(" .,;'-_").Length -le 2) { return $true }
    return $false
}

try {
    $req = [Console]::In.ReadToEnd() | ConvertFrom-Json
    $a = $req.args
    $cert = [System.Security.Cryptography.X509Certificates.X509Certificate2]::CreateFromPemFile($req.certPath, $req.keyPath)

    $commands = switch ($req.action) {
        'messageTrace'       { @('Get-MessageTraceV2') }
        'messageTraceDetail' { @('Get-MessageTraceDetailV2') }
        'messageTimeline'    { @('Get-MessageTraceV2', 'Get-MessageTraceDetailV2') }
        'getMailbox'         { @('Get-Mailbox', 'Get-MailboxStatistics', 'Get-MailboxPermission', 'Get-RecipientPermission',
                                 'Get-MailboxAutoReplyConfiguration', 'Get-MailboxFolderStatistics', 'Get-MailboxFolderPermission') }
        'setAutoReply'       { @('Set-MailboxAutoReplyConfiguration') }
        'setCalendarPermission' { @('Get-MailboxFolderStatistics', 'Get-MailboxFolderPermission', 'Add-MailboxFolderPermission',
                                    'Set-MailboxFolderPermission', 'Remove-MailboxFolderPermission') }
        'setPermission'      { @('Add-MailboxPermission', 'Remove-MailboxPermission', 'Add-RecipientPermission',
                                 'Remove-RecipientPermission', 'Set-Mailbox') }
        'setMailboxType'     { @('Set-Mailbox', 'Get-Mailbox') }
        'forwarding'         { @('Get-Mailbox', 'Get-AcceptedDomain') }
        'inboxRules'         { @('Get-InboxRule') }
        'dkim'               { @('Get-DkimSigningConfig') }
        'baseline'           { @('Get-AdminAuditLogConfig', 'Get-HostedOutboundSpamFilterPolicy', 'Get-OrganizationConfig',
                                 'Get-TransportConfig', 'Get-ExternalInOutlook') }
        'baselineFix'        { @('Set-AdminAuditLogConfig', 'Set-HostedOutboundSpamFilterPolicy', 'Set-OrganizationConfig',
                                 'Set-TransportConfig', 'Set-ExternalInOutlook') }
        'enableDkim'         { @('Get-DkimSigningConfig', 'Set-DkimSigningConfig', 'New-DkimSigningConfig') }
        'prepareDkim'        { @('Get-DkimSigningConfig', 'New-DkimSigningConfig') }
        'disableInboxRule'   { @('Disable-InboxRule', 'Remove-InboxRule') }
        'removeForwarding'   { @('Set-Mailbox') }
        'blockedSenders'     { @('Get-BlockedSenderAddress') }
        'unblockSender'      { @('Remove-BlockedSenderAddress') }
        'inboxRuleScan'      { @('Get-Mailbox', 'Get-InboxRule') }
        'compromiseCleanup'  { @('Get-Mailbox', 'Get-InboxRule', 'Remove-InboxRule', 'Disable-InboxRule', 'Set-Mailbox',
                                 'Get-AcceptedDomain', 'Get-BlockedSenderAddress', 'Get-MessageTraceV2') }
        'sharedMailboxes'    { @('Get-Mailbox', 'Get-MailboxPermission', 'Get-RecipientPermission') }
        'mailProtocols'      { @('Get-CASMailbox', 'Get-Mailbox', 'Get-TransportConfig') }
        'setMailProtocols'   { @('Set-CASMailbox') }
        'addToDistributionGroups'      { @('Add-DistributionGroupMember') }
        'addDistributionGroupMembers'  { @('Add-DistributionGroupMember') }
        'removeFromDistributionGroup'  { @('Remove-DistributionGroupMember') }
        'offboard'           { @('Get-Mailbox', 'Get-MailboxStatistics', 'Set-Mailbox', 'Add-MailboxPermission',
                                 'Set-MailboxAutoReplyConfiguration', 'Get-Recipient', 'Remove-DistributionGroupMember') }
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
            if ($a.messageId) { $p.MessageId = $a.messageId }
            $rows = @(Get-MessageTraceV2 @p | Select-Object `
                @{n='received';e={$_.Received.ToUniversalTime().ToString('o')}},
                @{n='sender';e={$_.SenderAddress}}, @{n='recipient';e={$_.RecipientAddress}},
                @{n='subject';e={$_.Subject}}, @{n='status';e={"$($_.Status)"}},
                @{n='traceId';e={"$($_.MessageTraceId)"}}, @{n='size';e={$_.Size}},
                @{n='fromIP';e={$_.FromIP}}, @{n='toIP';e={$_.ToIP}},
                @{n='messageId';e={"$($_.MessageId)"}})
            Out-Result @{ ok = $true; data = $rows }
        }
        'messageTraceDetail' {
            $rows = @(Get-MessageTraceDetailV2 -MessageTraceId $a.traceId -RecipientAddress $a.recipient |
                Select-Object @{n='date';e={$_.Date.ToUniversalTime().ToString('o')}},
                    @{n='event';e={$_.Event}}, @{n='action';e={$_.Action}}, @{n='detail';e={$_.Detail}})
            Out-Result @{ ok = $true; data = $rows }
        }
        'messageTimeline' {
            # one message (by Internet Message-ID): every recipient's trace row plus the detail events of the first few
            $p = @{
                StartDate  = [datetime]::Parse($a.start).ToUniversalTime()
                EndDate    = [datetime]::Parse($a.end).ToUniversalTime()
                MessageId  = $a.messageId
                ResultSize = 1000
            }
            $trace = @(Get-MessageTraceV2 @p)
            $max = [int]($a.maxDetail ?? 5)
            $rows = @()
            $i = 0
            foreach ($t in $trace) {
                $events = @()
                if ($i -lt $max -or ($a.recipient -and "$($t.RecipientAddress)" -eq $a.recipient)) {
                    $events = @(Get-MessageTraceDetailV2 -MessageTraceId $t.MessageTraceId -RecipientAddress $t.RecipientAddress |
                        Select-Object @{n='date';e={$_.Date.ToUniversalTime().ToString('o')}},
                            @{n='event';e={$_.Event}}, @{n='action';e={$_.Action}}, @{n='detail';e={$_.Detail}})
                    $i++
                }
                $rows += @{
                    received = $t.Received.ToUniversalTime().ToString('o'); sender = "$($t.SenderAddress)"
                    recipient = "$($t.RecipientAddress)"; subject = "$($t.Subject)"; status = "$($t.Status)"
                    traceId = "$($t.MessageTraceId)"; size = $t.Size; fromIP = "$($t.FromIP)"; toIP = "$($t.ToIP)"
                    messageId = "$($t.MessageId)"; events = $events; detailed = ($events.Count -gt 0)
                }
            }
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
                fullAccess    = @(Get-MailboxPermission -Identity $a.identity -ErrorAction SilentlyContinue |
                                  Where-Object { -not $_.IsInherited -and $_.User -notlike 'NT AUTHORITY\*' -and $_.User -notlike 'S-1-5-*' -and "$($_.AccessRights)" -like '*FullAccess*' -and -not $_.Deny } |
                                  ForEach-Object { "$($_.User)" })
                sendAs        = @(Get-RecipientPermission -Identity $a.identity -ErrorAction SilentlyContinue |
                                  Where-Object { $_.Trustee -notlike 'NT AUTHORITY\*' -and "$($_.AccessRights)" -like '*SendAs*' } |
                                  ForEach-Object { "$($_.Trustee)" })
                sendOnBehalf  = @($mb.GrantSendOnBehalfTo | ForEach-Object { "$_" })
                autoReply     = $(try { $ar = Get-MailboxAutoReplyConfiguration -Identity $a.identity
                                    @{ state = "$($ar.AutoReplyState)"; start = $(if ($ar.StartTime) { $ar.StartTime.ToUniversalTime().ToString('o') });
                                       end = $(if ($ar.EndTime) { $ar.EndTime.ToUniversalTime().ToString('o') });
                                       internal = "$($ar.InternalMessage)"; external = "$($ar.ExternalMessage)";
                                       audience = "$($ar.ExternalAudience)" } } catch { $null })
                calendar      = $(try { @(Get-MailboxFolderPermission -Identity (Get-CalendarId $a.identity) |
                                    ForEach-Object { @{ user = "$($_.User)"; rights = "$($_.AccessRights -join ',')" } }) } catch { $null })
            } }
        }
        'setAutoReply' {
            $p = @{ Identity = $a.identity; AutoReplyState = $a.state }
            if ($a.state -ne 'Disabled') {
                $p.InternalMessage = $a.internal
                $p.ExternalMessage = $a.external
                $p.ExternalAudience = $a.audience
            }
            if ($a.state -eq 'Scheduled') {
                $p.StartTime = [datetime]::Parse($a.start).ToUniversalTime()
                $p.EndTime = [datetime]::Parse($a.end).ToUniversalTime()
            }
            Set-MailboxAutoReplyConfiguration @p
            Out-Result @{ ok = $true; data = $null }
        }
        'setCalendarPermission' {
            $cal = Get-CalendarId $a.identity
            if ($a.op -eq 'remove') {
                Remove-MailboxFolderPermission -Identity $cal -User $a.user -Confirm:$false
            } elseif ($a.user -in @('Default', 'Anonymous')) {
                Set-MailboxFolderPermission -Identity $cal -User $a.user -AccessRights $a.rights
            } else {
                $existing = Get-MailboxFolderPermission -Identity $cal -User $a.user -ErrorAction SilentlyContinue
                if ($existing) { Set-MailboxFolderPermission -Identity $cal -User $a.user -AccessRights $a.rights }
                else { Add-MailboxFolderPermission -Identity $cal -User $a.user -AccessRights $a.rights }
            }
            Out-Result @{ ok = $true; data = $null }
        }
        'setMailboxType' {
            $type = if ($a.type -eq 'Shared') { 'Shared' } else { 'Regular' }
            Set-Mailbox -Identity $a.identity -Type $type
            $mb = Get-Mailbox -Identity $a.identity
            Out-Result @{ ok = $true; data = @{ type = "$($mb.RecipientTypeDetails)" } }
        }
        'dkim' {
            $rows = @(Get-DkimSigningConfig | ForEach-Object {
                @{ domain = "$($_.Domain)".ToLower(); enabled = [bool]$_.Enabled; status = "$($_.Status)"
                   selector1 = "$($_.Selector1CNAME)"; selector2 = "$($_.Selector2CNAME)" }
            })
            Out-Result @{ ok = $true; data = $rows }
        }
        'baseline' {
            $out = @{}
            # each read is independent: one failure shouldn't hide the rest
            try { $out.auditLog = [bool](Get-AdminAuditLogConfig).UnifiedAuditLogIngestionEnabled } catch { $out.auditLogError = "$_" }
            try { $out.autoForward = "$((Get-HostedOutboundSpamFilterPolicy -Identity Default).AutoForwardingMode)" } catch { $out.autoForwardError = "$_" }
            try { $org = Get-OrganizationConfig
                  $out.mailboxAudit = -not [bool]$org.AuditDisabled
                  $out.modernAuth = [bool]$org.OAuth2ClientProfileEnabled } catch { $out.orgError = "$_" }
            try { $out.smtpAuthDisabled = [bool](Get-TransportConfig).SmtpClientAuthenticationDisabled } catch { $out.smtpError = "$_" }
            try { $out.externalTag = [bool](@(Get-ExternalInOutlook)[0].Enabled) } catch { $out.externalTagError = "$_" }
            Out-Result @{ ok = $true; data = $out }
        }
        'baselineFix' {
            switch ($a.item) {
                'auditLog'     { Set-AdminAuditLogConfig -UnifiedAuditLogIngestionEnabled $true }
                'autoForward'  { Set-HostedOutboundSpamFilterPolicy -Identity Default -AutoForwardingMode Off }
                'mailboxAudit' { Set-OrganizationConfig -AuditDisabled $false }
                'modernAuth'   { Set-OrganizationConfig -OAuth2ClientProfileEnabled $true }
                'smtpAuth'     { Set-TransportConfig -SmtpClientAuthenticationDisabled $true }
                'externalTag'  { Set-ExternalInOutlook -Enabled $true }
                default        { throw "Unknown baseline item $($a.item)" }
            }
            Out-Result @{ ok = $true; data = $null }
        }
        'enableDkim' {
            $existing = Get-DkimSigningConfig -Identity $a.domain -ErrorAction SilentlyContinue
            if ($existing) { Set-DkimSigningConfig -Identity $a.domain -Enabled $true | Out-Null }
            else { New-DkimSigningConfig -DomainName $a.domain -Enabled $true | Out-Null }
            Out-Result @{ ok = $true; data = $null }
        }
        'prepareDkim' {
            $cfg = Get-DkimSigningConfig -Identity $a.domain -ErrorAction SilentlyContinue
            if (-not $cfg) { $cfg = New-DkimSigningConfig -DomainName $a.domain -Enabled $false }
            Out-Result @{ ok = $true; data = @{ selector1 = "$($cfg.Selector1CNAME)"; selector2 = "$($cfg.Selector2CNAME)" } }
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
        'offboard' {
            # Each step reports its own result so one failure doesn't hide the others.
            $steps = [System.Collections.Generic.List[object]]::new()
            function Step($name, [scriptblock]$do) {
                try { $detail = & $do; $steps.Add(@{ step = $name; ok = $true; detail = "$detail" }) }
                catch { $steps.Add(@{ step = $name; ok = $false; detail = "$($_.Exception.Message)" }) }
            }
            $mb = Get-Mailbox -Identity $a.identity
            $stats = Get-MailboxStatistics -Identity $a.identity -ErrorAction SilentlyContinue
            $sizeStr = if ($stats) { "$($stats.TotalItemSize)" } else { '' }
            $sizeBytes = if ($sizeStr -match '\(([\d,]+) bytes\)') { [int64]($Matches[1] -replace ',','') } else { 0 }
            $needsLicense = ($sizeBytes -gt 50GB) -or [bool]$mb.LitigationHoldEnabled
            if ($a.convertShared) {
                Step 'Convert to shared mailbox' { Set-Mailbox -Identity $a.identity -Type Shared; 'Converted' }
            }
            if ($a.fullAccess) {
                Step "Give $($a.fullAccess) access to the mailbox" {
                    Add-MailboxPermission -Identity $a.identity -User $a.fullAccess -AccessRights FullAccess -AutoMapping $true | Out-Null
                    'Full Access granted; it appears in their Outlook automatically'
                }
            }
            if ($a.forwardTo) {
                Step "Forward new mail to $($a.forwardTo)" {
                    Set-Mailbox -Identity $a.identity -ForwardingAddress $a.forwardTo -DeliverToMailboxAndForward $true
                    'Forwarding on (a copy stays in the mailbox)'
                }
            }
            if ($a.autoReply) {
                Step 'Set automatic reply' {
                    Set-MailboxAutoReplyConfiguration -Identity $a.identity -AutoReplyState Enabled `
                        -InternalMessage $a.autoReply -ExternalMessage $a.autoReply -ExternalAudience All
                    'Auto-reply on for internal and external senders'
                }
            }
            if ($a.hideFromGal) {
                Step 'Hide from the address book' { Set-Mailbox -Identity $a.identity -HiddenFromAddressListsEnabled $true; 'Hidden' }
            }
            if ($a.removeDistributionGroups) {
                Step 'Remove from distribution lists' {
                    $dn = $mb.DistinguishedName
                    $dnq = $dn -replace "'", "''"  # escape quotes (e.g. O'Brien) inside the OPATH filter
                    $groups = @(Get-Recipient -ResultSize Unlimited -Filter "Members -eq '$dnq'" -RecipientTypeDetails MailUniversalDistributionGroup, MailUniversalSecurityGroup)
                    $failed = @()
                    foreach ($g in $groups) {
                        try { Remove-DistributionGroupMember -Identity $g.Identity -Member $a.identity -BypassSecurityGroupManagerCheck -Confirm:$false }
                        catch { $failed += $g.DisplayName }
                    }
                    $done = $groups.Count - $failed.Count
                    if ($failed) { throw "Removed from ${done}; could not remove from: $($failed -join ', ')" }
                    if ($groups.Count -eq 0) { 'Not in any distribution lists' } else { "Removed from ${done}: $(($groups | ForEach-Object DisplayName) -join ', ')" }
                }
            }
            Out-Result @{ ok = $true; data = @{ steps = $steps; needsLicense = $needsLicense; sizeText = ($sizeStr -replace ' \(.*','') } }
        }
        'mailProtocols' {
            $orgSmtpOff = [bool](Get-TransportConfig).SmtpClientAuthenticationDisabled
            $types = @{}
            foreach ($mb in @(Get-Mailbox -ResultSize Unlimited)) {
                $types["$($mb.ExchangeGuid)"] = @{ type = "$($mb.RecipientTypeDetails)"; name = "$($mb.DisplayName)"; uid = "$($mb.ExternalDirectoryObjectId)" }
            }
            $rows = @(foreach ($c in @(Get-CASMailbox -ResultSize Unlimited)) {
                $t = $types["$($c.ExchangeGuid)"]
                @{
                    upn        = "$($c.PrimarySmtpAddress)"
                    name       = $(if ($t) { $t.name } else { "$($c.DisplayName)" })
                    type       = $(if ($t) { $t.type } else { '' })
                    uid        = $(if ($t) { $t.uid } else { '' })
                    pop        = [bool]$c.PopEnabled
                    imap       = [bool]$c.ImapEnabled
                    smtpSetting = $(if ($null -eq $c.SmtpClientAuthenticationDisabled) { 'org' } elseif ($c.SmtpClientAuthenticationDisabled) { 'off' } else { 'on' })
                    activeSync = [bool]$c.ActiveSyncEnabled
                    ews        = $(if ($null -eq $c.EwsEnabled) { $true } else { [bool]$c.EwsEnabled })
                    mapi       = [bool]$c.MAPIEnabled
                    owa        = [bool]$c.OWAEnabled
                }
            })
            Out-Result @{ ok = $true; data = @{ orgSmtpAuthDisabled = $orgSmtpOff; mailboxes = $rows } }
        }
        'setMailProtocols' {
            # one Exchange session for any number of mailboxes; returns a result per mailbox
            $ids = @($(if ($a.identities) { $a.identities } else { $a.identity }))
            $results = @(foreach ($id in $ids) {
                $p = @{ Identity = $id; ErrorAction = 'Stop' }
                if ($null -ne $a.pop)        { $p.PopEnabled = [bool]$a.pop }
                if ($null -ne $a.imap)       { $p.ImapEnabled = [bool]$a.imap }
                if ($null -ne $a.activeSync) { $p.ActiveSyncEnabled = [bool]$a.activeSync }
                if ($null -ne $a.smtp) {
                    # 'org' = follow the organization setting; 'off' = blocked for this mailbox; 'on' = allowed for it
                    $p.SmtpClientAuthenticationDisabled = $(switch ("$($a.smtp)") { 'org' { $null } 'off' { $true } default { $false } })
                }
                try { Set-CASMailbox @p; @{ identity = "$id"; ok = $true; detail = '' } }
                catch { @{ identity = "$id"; ok = $false; detail = "$($_.Exception.Message)" } }
            })
            Out-Result @{ ok = $true; data = $results }
        }
        'sharedMailboxes' {
            $rows = @(foreach ($mb in @(Get-Mailbox -RecipientTypeDetails SharedMailbox, RoomMailbox, EquipmentMailbox -ResultSize Unlimited)) {
                @{
                    name         = "$($mb.DisplayName)"
                    smtp         = "$($mb.PrimarySmtpAddress)"
                    type         = "$($mb.RecipientTypeDetails)"
                    uid          = "$($mb.ExternalDirectoryObjectId)"
                    hidden       = [bool]$mb.HiddenFromAddressListsEnabled
                    fullAccess   = @(Get-MailboxPermission -Identity $mb.Guid.ToString() -ErrorAction SilentlyContinue |
                                     Where-Object { -not $_.IsInherited -and $_.User -notlike 'NT AUTHORITY\*' -and $_.User -notlike 'S-1-5-*' -and "$($_.AccessRights)" -like '*FullAccess*' -and -not $_.Deny } |
                                     ForEach-Object { "$($_.User)" })
                    sendAs       = @(Get-RecipientPermission -Identity $mb.Guid.ToString() -AccessRights SendAs -ErrorAction SilentlyContinue |
                                     Where-Object { $_.Trustee -notlike 'NT AUTHORITY\*' } | ForEach-Object { "$($_.Trustee)" })
                    sendOnBehalf = @($mb.GrantSendOnBehalfTo | ForEach-Object { "$_" })
                }
            })
            Out-Result @{ ok = $true; data = $rows }
        }
        'addDistributionGroupMembers' {
            # several people into one list, one Exchange session
            $results = @(foreach ($m in @($a.members)) {
                try {
                    Add-DistributionGroupMember -Identity $a.group -Member $m -BypassSecurityGroupManagerCheck -ErrorAction Stop
                    @{ member = "$m"; ok = $true; detail = '' }
                } catch {
                    $msg = "$($_.Exception.Message)"; $ok = $msg -match 'already a member'
                    @{ member = "$m"; ok = $ok; detail = $(if ($ok) { 'Already a member' } else { $msg }) }
                }
            })
            Out-Result @{ ok = $true; data = $results }
        }
        'addToDistributionGroups' {
            $results = @(foreach ($grp in $a.groups) {
                try {
                    Add-DistributionGroupMember -Identity $grp.id -Member $a.identity -BypassSecurityGroupManagerCheck -ErrorAction Stop
                    @{ id = $grp.id; name = $grp.name; ok = $true; detail = '' }
                } catch {
                    $m = "$($_.Exception.Message)"
                    $ok = $m -match 'already a member'
                    @{ id = $grp.id; name = $grp.name; ok = $ok; detail = $(if ($ok) { 'Already a member' } else { $m }) }
                }
            })
            Out-Result @{ ok = $true; data = $results }
        }
        'removeFromDistributionGroup' {
            Remove-DistributionGroupMember -Identity $a.group -Member $a.identity -BypassSecurityGroupManagerCheck -Confirm:$false
            Out-Result @{ ok = $true; data = $null }
        }
        'setPermission' {
            $who = $a.user
            switch ("$($a.right)-$($a.op)") {
                'FullAccess-add'      { Add-MailboxPermission -Identity $a.identity -User $who -AccessRights FullAccess -InheritanceType All -AutoMapping ([bool]$a.automap) | Out-Null }
                'FullAccess-remove'   { Remove-MailboxPermission -Identity $a.identity -User $who -AccessRights FullAccess -InheritanceType All -Confirm:$false }
                'SendAs-add'          { Add-RecipientPermission -Identity $a.identity -Trustee $who -AccessRights SendAs -Confirm:$false | Out-Null }
                'SendAs-remove'       { Remove-RecipientPermission -Identity $a.identity -Trustee $who -AccessRights SendAs -Confirm:$false }
                'SendOnBehalf-add'    { Set-Mailbox -Identity $a.identity -GrantSendOnBehalfTo @{ Add = $who } }
                'SendOnBehalf-remove' { Set-Mailbox -Identity $a.identity -GrantSendOnBehalfTo @{ Remove = $who } }
                default { throw "Unknown permission change $($a.right) $($a.op)" }
            }
            Out-Result @{ ok = $true; data = $null }
        }
        'inboxRules' {
            $rules = @(Get-InboxRule -Mailbox $a.identity -IncludeHidden -ErrorAction Stop | ForEach-Object {
                @{
                    id          = "$($_.Identity)"
                    name        = "$($_.Name)"
                    enabled     = [bool]$_.Enabled
                    description = "$($_.Description)".Trim()
                    forwardTo   = @($_.ForwardTo + $_.ForwardAsAttachmentTo + $_.RedirectTo | Where-Object { $_ } | ForEach-Object { "$_" })
                    delete      = [bool]$_.DeleteMessage -or [bool]$_.SoftDeleteMessage
                    moveTo      = "$($_.MoveToFolder)"
                    markRead    = [bool]$_.MarkAsRead
                }
            })
            Out-Result @{ ok = $true; data = $rules }
        }
        'disableInboxRule' {
            if ($a.remove) { Remove-InboxRule -Mailbox $a.identity -Identity $a.rule -Confirm:$false }
            else { Disable-InboxRule -Mailbox $a.identity -Identity $a.rule -Confirm:$false }
            Out-Result @{ ok = $true; data = $null }
        }
        'removeForwarding' {
            Set-Mailbox -Identity $a.identity -ForwardingSmtpAddress $null -ForwardingAddress $null -DeliverToMailboxAndForward $false
            Out-Result @{ ok = $true; data = $null }
        }
        'blockedSenders' {
            $rows = @(Get-BlockedSenderAddress | ForEach-Object {
                @{ sender = "$($_.SenderAddress)"; reason = "$($_.Reason)"
                   created = if ($_.CreatedDatetime) { ([datetime]$_.CreatedDatetime).ToUniversalTime().ToString('o') } else { '' } }
            })
            Out-Result @{ ok = $true; data = $rows }
        }
        'unblockSender' {
            Remove-BlockedSenderAddress -SenderAddress $a.sender -Reason ($a.reason ?? 'Account cleaned up')
            Out-Result @{ ok = $true; data = $null }
        }
        'inboxRuleScan' {
            $rows = [System.Collections.Generic.List[object]]::new()
            $errors = 0
            foreach ($mb in @(Get-Mailbox -ResultSize Unlimited -RecipientTypeDetails UserMailbox,SharedMailbox)) {
                try {
                    foreach ($r in @(Get-InboxRule -Mailbox $mb.UserPrincipalName -IncludeHidden -ErrorAction Stop)) {
                        $d = Rule-Data $r
                        $d.mailbox = "$($mb.UserPrincipalName)"; $d.mailboxName = "$($mb.DisplayName)"
                        $d.mailboxType = "$($mb.RecipientTypeDetails)"
                        $rows.Add($d)
                    }
                } catch { $errors++ }
            }
            Out-Result @{ ok = $true; data = @{ rules = $rows; errors = $errors } }
        }
        'compromiseCleanup' {
            $steps = [System.Collections.Generic.List[object]]::new()
            $out = @{ steps = $steps; rulesRemoved = @(); forwardingWas = ''; blocked = $false; sent = @() }
            $id = $a.identity
            try {
                $removed = @()
                foreach ($r in @(Get-InboxRule -Mailbox $id -IncludeHidden -ErrorAction Stop)) {
                    $d = Rule-Data $r
                    if ($a.removeRules -and (Rule-Suspicious $d)) {
                        Remove-InboxRule -Mailbox $id -Identity $r.Identity -Confirm:$false -ErrorAction Stop
                        $removed += $d
                    }
                }
                $out.rulesRemoved = $removed
                if ($a.removeRules) { $steps.Add(@{ name = 'Suspicious inbox rules'; ok = $true; detail = "$($removed.Count) removed" }) }
            } catch { $steps.Add(@{ name = 'Suspicious inbox rules'; ok = $false; detail = "$($_.Exception.Message)" }) }
            try {
                $mb = Get-Mailbox -Identity $id -ErrorAction Stop
                $fwd = ("$($mb.ForwardingSmtpAddress)" -replace '^smtp:','')
                if (-not $fwd) { $fwd = "$($mb.ForwardingAddress)" }
                $out.forwardingWas = $fwd
                if ($a.removeForwarding -and $fwd) {
                    Set-Mailbox -Identity $id -ForwardingSmtpAddress $null -ForwardingAddress $null -DeliverToMailboxAndForward $false -ErrorAction Stop
                    $steps.Add(@{ name = 'Mailbox forwarding'; ok = $true; detail = "removed (was $fwd)" })
                } elseif ($a.removeForwarding) { $steps.Add(@{ name = 'Mailbox forwarding'; ok = $true; detail = 'none set' }) }
            } catch { $steps.Add(@{ name = 'Mailbox forwarding'; ok = $false; detail = "$($_.Exception.Message)" }) }
            try {
                $out.blocked = [bool](@(Get-BlockedSenderAddress -SenderAddress $id -ErrorAction Stop).Count)
            } catch { }
            try {
                $end = (Get-Date).ToUniversalTime(); $start = $end.AddHours(-[int]($a.traceHours ?? 48))
                $out.sent = @(Get-MessageTraceV2 -SenderAddress $id -StartDate $start -EndDate $end -ResultSize 1000 -ErrorAction Stop |
                    Select-Object @{n='received';e={$_.Received.ToUniversalTime().ToString('o')}},
                        @{n='recipient';e={"$($_.RecipientAddress)"}}, @{n='subject';e={"$($_.Subject)"}},
                        @{n='status';e={"$($_.Status)"}}, @{n='messageId';e={"$($_.MessageId)"}})
            } catch { $steps.Add(@{ name = 'Sent mail lookup'; ok = $false; detail = "$($_.Exception.Message)" }) }
            Out-Result @{ ok = $true; data = $out }
        }
    }
}
catch {
    Out-Result @{ ok = $false; error = "$($_.Exception.Message)" }
}
finally {
    Disconnect-ExchangeOnline -Confirm:$false -ErrorAction SilentlyContinue | Out-Null
}
