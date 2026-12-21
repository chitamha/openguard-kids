#Requires -RunAsAdministrator
<#
.SYNOPSIS
    OpenGuard Kids - Cau hinh khoa DNS 127.0.0.1, chan DoH Firewall & Registry (F2, M3).
    Phan he: agent/installer/setup_dns.ps1 (TV2 - Phu).

.DESCRIPTION
    - Apply   : Ep DNS IPv4 ve 127.0.0.1 (IPv6 ::1), chan DoH (TCP/UDP 443) &
                DoT (TCP 853) toi cac may chu DNS cong cong (tu dong mien tru IP
                Cloud VPS neu trung), tat DoH qua Registry tren Chrome/Edge/Firefox/Windows,
                va xoa DNS cache.
    - Rollback: Khoi phuc DNS DHCP, go luat Firewall va khoa Registry.
    - Status  : Hien thi trang thai DNS adapter, luat Firewall va Registry hien hanh.

.EXAMPLE
    .\setup_dns.ps1 -Mode Apply -ServerUrl "https://ogk.example.com"
    .\setup_dns.ps1 -Mode Status
    .\setup_dns.ps1 -Mode Rollback
#>

[CmdletBinding()]
param(
    [ValidateSet("Apply", "Rollback", "Status")]
    [string]$Mode = "Apply",

    [string[]]$AdapterName = @(),

    [switch]$SkipAdapterDns,

    [string]$LocalDnsV4 = "127.0.0.1",

    [string]$LocalDnsV6 = "::1",

    [string]$ServerUrl = $env:OGK_SERVER_URL,

    [string]$RulePrefix = "OpenGuardKids-BlockDoH"
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$DoHResolverIPs = @(
    "1.1.1.1", "1.0.0.1",
    "8.8.8.8", "8.8.4.4",
    "9.9.9.9", "149.112.112.112",
    "208.67.222.222", "208.67.220.220",
    "45.90.28.0", "45.90.30.0",
    "2606:4700:4700::1111", "2606:4700:4700::1001",
    "2001:4860:4860::8888", "2001:4860:4860::8844",
    "2620:fe::fe", "2620:fe::9"
)

$RegistryPolicies = @(
    @{ Path = "HKLM:\SOFTWARE\Policies\Google\Chrome"; Name = "DnsOverHttpsMode"; Type = "String"; Value = "off" },
    @{ Path = "HKLM:\SOFTWARE\Policies\Microsoft\Edge"; Name = "DnsOverHttpsMode"; Type = "String"; Value = "off" },
    @{ Path = "HKLM:\SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS"; Name = "Enabled"; Type = "DWord"; Value = 0 },
    @{ Path = "HKLM:\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters"; Name = "EnableAutoDoh"; Type = "DWord"; Value = 0 }
)

function Get-TargetAdapters {
    if ($AdapterName.Count -gt 0) {
        return $AdapterName
    }
    $active = Get-NetAdapter | Where-Object {
        $_.Status -eq "Up" -and $_.InterfaceDescription -notmatch "Loopback"
    }
    return @($active | ForEach-Object { $_.Name })
}

function Get-ExemptServerIp {
    param([string]$Url)
    if ([string]::IsNullOrWhiteSpace($Url)) {
        return $null
    }
    $candidate = $Url.Trim()
    if ($candidate -notmatch "^[a-zA-Z][a-zA-Z0-9+.-]*://") {
        $candidate = "http://$candidate"
    }
    try {
        $uri = [System.Uri]$candidate
        $ipObj = $null
        if ([System.Net.IPAddress]::TryParse($uri.Host.Trim("[]"), [ref]$ipObj)) {
            return $ipObj.IPAddressToString
        }
    } catch {
        return $null
    }
    return $null
}

function Remove-DoHFirewallRules {
    Get-NetFirewallRule -DisplayName "$RulePrefix*" -ErrorAction SilentlyContinue |
        Remove-NetFirewallRule -ErrorAction SilentlyContinue
}

function Apply-Configuration {
    $targets = @(Get-TargetAdapters)
    if ($SkipAdapterDns) {
        Write-Host "[1/4] AdapterGuard se chuyen DNS sau khi Tray va proxy san sang."
    } elseif ($targets.Count -eq 0) {
        Write-Warning "Khong tim thay card mang nao dang hoat dong (Up)."
    } else {
        Write-Host "[1/4] Ep DNS ve $LocalDnsV4 / $LocalDnsV6 cho: $($targets -join ', ')"
        foreach ($name in $targets) {
            Set-DnsClientServerAddress -InterfaceAlias $name -ServerAddresses @($LocalDnsV4, $LocalDnsV6)
        }
    }

    Write-Host "[2/4] Tao luat Windows Firewall chan DoH (TCP/UDP 443) & DoT (TCP 853)..."
    Remove-DoHFirewallRules
    $exemptIp = Get-ExemptServerIp -Url $ServerUrl
    $blockedIps = @(
        $DoHResolverIPs | Where-Object {
            $parsed = $null
            $norm = if ([System.Net.IPAddress]::TryParse($_, [ref]$parsed)) { $parsed.IPAddressToString } else { $_ }
            $norm -ne $exemptIp
        }
    )
    $blockedV4 = @($blockedIps | Where-Object { $_ -notmatch ":" })
    $blockedV6 = @($blockedIps | Where-Object { $_ -match ":" })
    if ($exemptIp) {
        Write-Host "      Mien tru IP Cloud VPS: $exemptIp"
    }

    $portSpecs = @(
        @{ Protocol = "TCP"; Port = "443" },
        @{ Protocol = "UDP"; Port = "443" },
        @{ Protocol = "TCP"; Port = "853" }
    )
    $familyGroups = @(
        @{ Suffix = "IPv4"; Addresses = $blockedV4 },
        @{ Suffix = "IPv6"; Addresses = $blockedV6 }
    )
    foreach ($spec in $portSpecs) {
        foreach ($group in $familyGroups) {
            if ($group.Addresses.Count -eq 0) {
                continue
            }
            $ruleName = "$RulePrefix-$($spec.Protocol)-$($spec.Port)-$($group.Suffix)"
            New-NetFirewallRule `
                -DisplayName $ruleName `
                -Direction Outbound `
                -Action Block `
                -Protocol $spec.Protocol `
                -RemotePort $spec.Port `
                -RemoteAddress $group.Addresses `
                -Profile Any `
                -Enabled True | Out-Null
        }
    }

    Write-Host "[3/4] Cau hinh Registry tat DoH (Chrome, Edge, Firefox, Windows)..."
    foreach ($item in $RegistryPolicies) {
        if (-not (Test-Path $item.Path)) {
            New-Item -Path $item.Path -Force | Out-Null
        }
        New-ItemProperty -Path $item.Path -Name $item.Name -PropertyType $item.Type -Value $item.Value -Force | Out-Null
    }

    Write-Host "[4/4] Xoa DNS cache..."
    Clear-DnsClientCache
    Write-Host "[HOAN TAT] Da khoa DNS cuc bo va chan DoH thanh cong."
}

function Rollback-Configuration {
    $targets = @(Get-TargetAdapters)
    if ($targets.Count -eq 0) {
        Write-Warning "Khong tim thay card mang nao dang hoat dong (Up)."
    } else {
        Write-Host "[1/4] Khoi phuc DNS DHCP cho: $($targets -join ', ')"
        foreach ($name in $targets) {
            Set-DnsClientServerAddress -InterfaceAlias $name -ResetServerAddresses
        }
    }

    Write-Host "[2/4] Go luat Windows Firewall ($RulePrefix*)..."
    Remove-DoHFirewallRules

    Write-Host "[3/4] Go khoa Registry tat DoH..."
    foreach ($item in $RegistryPolicies) {
        if (Test-Path $item.Path) {
            Remove-ItemProperty -Path $item.Path -Name $item.Name -ErrorAction SilentlyContinue
        }
    }

    Write-Host "[4/4] Xoa DNS cache..."
    Clear-DnsClientCache
    Write-Host "[HOAN TAT] Da khoi phuc cau hinh DNS & DoH ve mac dinh."
}

function Show-Status {
    Write-Host "=== DNS Adapter hien hanh (IPv4 & IPv6) ==="
    Get-DnsClientServerAddress -AddressFamily IPv4, IPv6 |
        Where-Object { $_.ServerAddresses.Count -gt 0 } |
        Select-Object InterfaceAlias, AddressFamily, ServerAddresses |
        Format-Table -AutoSize

    Write-Host "=== Luat Firewall OpenGuard Kids ==="
    Get-NetFirewallRule -DisplayName "$RulePrefix*" -ErrorAction SilentlyContinue |
        Select-Object DisplayName, Enabled, Direction, Action |
        Format-Table -AutoSize

    Write-Host "=== Khoa Registry DoH ==="
    foreach ($item in $RegistryPolicies) {
        $prop = Get-ItemProperty -Path $item.Path -ErrorAction SilentlyContinue
        $hasProp = ($null -ne $prop) -and ($prop.PSObject.Properties.Name -contains $item.Name)
        $val = if ($hasProp) { $prop.($item.Name) } else { $null }
        $display = if ($null -eq $val) { "<unset>" } else { $val }
        Write-Host ("{0}\{1} = {2}" -f $item.Path, $item.Name, $display)
    }
}

switch ($Mode) {
    "Apply"    { Apply-Configuration }
    "Rollback" { Rollback-Configuration }
    "Status"   { Show-Status }
}
