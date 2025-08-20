# Proxy Troubleshooting Script

# Setup output file
$outputFile = "C:\temp\proxy-analysis-$(Get-Date -Format 'yyyy-MM-dd-HHmmss').txt"
try {
    if (-not (Test-Path "C:\temp")) {
        New-Item -ItemType Directory -Path "C:\temp" -Force | Out-Null
    }
    "Proxy Analysis Report - $(Get-Date)" | Out-File -FilePath $outputFile -Encoding UTF8
    "=" * 50 | Out-File -FilePath $outputFile -Append
} catch {
    Write-Host "Warning: Could not create output file at $outputFile. Continuing with console output only." -ForegroundColor Yellow
    $outputFile = $null
}

function Write-Output {
    param([string]$Message, [string]$Color = "White")
    Write-Host $Message -ForegroundColor $Color
    if ($outputFile) {
        try {
            $Message | Out-File -FilePath $outputFile -Append -Encoding UTF8
        } catch {
            # Silently continue if file write fails
        }
    }
}

Write-Output "--- 1. Checking Current User Internet Settings (Registry) ---" "Yellow"
try {
    $internetSettings = Get-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' -ErrorAction Stop | Select-Object AutoConfigURL, ProxyEnable, ProxyServer, ProxyOverride
    Write-Output "  AutoConfigURL: $($internetSettings.AutoConfigURL)"
    Write-Output "  ProxyEnable: $($internetSettings.ProxyEnable)"
    Write-Output "  ProxyServer: $($internetSettings.ProxyServer)"
    Write-Output "  ProxyOverride: $($internetSettings.ProxyOverride)"
} catch {
    Write-Output "ERROR: Could not read user's Internet Settings from registry: $($_.Exception.Message)" "Red"
}

Write-Output "`n--- 2. Checking WinHTTP Proxy Settings ---" "Yellow"
try {
    $winhttpResult = netsh winhttp show proxy 2>&1
    if ($LASTEXITCODE -eq 0) {
        $winhttpResult | ForEach-Object { Write-Output $_ }
    } else {
        Write-Output "ERROR: netsh winhttp command failed with exit code $LASTEXITCODE" "Red"
        Write-Output "Output: $winhttpResult" "Red"
    }
} catch {
    Write-Output "ERROR: Failed to execute netsh winhttp command: $($_.Exception.Message)" "Red"
}

Write-Output "`n--- 3. Checking VPN Interfaces for Auto-Detect Proxy Settings ---" "Yellow"
try {
    # Get all network adapters and check for VPN characteristics
    $allAdapters = Get-NetAdapter | Where-Object { $_.Status -eq "Up" }
    $vpnAdapters = @()
    
    foreach ($adapter in $allAdapters) {
        # Check for VPN indicators in name or description
        $isVpn = $false
        $vpnIndicators = @("VPN", "TAP", "TUN", "Cisco", "Pulse", "GlobalProtect", "OpenVPN", "WireGuard", "FortiClient", "SonicWall", "Palo Alto", "CheckPoint")
        
        foreach ($indicator in $vpnIndicators) {
            if ($adapter.Name -like "*$indicator*" -or $adapter.InterfaceDescription -like "*$indicator*") {
                $isVpn = $true
                break
            }
        }
        
        # Also check by interface type - some VPN adapters use specific types
        if ($adapter.InterfaceType -eq 53 -or $adapter.InterfaceType -eq 131) { # PPP or Tunnel interfaces
            $isVpn = $true
        }
        
        # Check for virtual/software interfaces that might be VPNs
        if ($adapter.Virtual -eq $true -and $adapter.InterfaceDescription -notlike "*Hyper-V*" -and $adapter.InterfaceDescription -notlike "*VMware*") {
            # Get more details to determine if it's likely a VPN
            try {
                $netConfig = Get-NetIPConfiguration -InterfaceIndex $adapter.InterfaceIndex -ErrorAction SilentlyContinue
                if ($netConfig -and $netConfig.IPv4Address) {
                    # Check if it has a non-standard IP range that might indicate VPN
                    $ip = $netConfig.IPv4Address.IPAddress
                    if ($ip -match "^10\." -or $ip -match "^172\.(1[6-9]|2[0-9]|3[01])\." -or $ip -match "^192\.168\." -or $ip -match "^100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.") {
                        $isVpn = $true
                    }
                }
            } catch {
                # Ignore errors in this detection
            }
        }
        
        if ($isVpn) {
            $vpnAdapters += $adapter
        }
    }
    
    if ($vpnAdapters.Count -gt 0) {
        Write-Output "Found $($vpnAdapters.Count) potential VPN adapter(s):" "Green"
        
        foreach ($adapter in $vpnAdapters) {
            Write-Output "  - $($adapter.Name) ($($adapter.InterfaceDescription)) - Status: $($adapter.Status)" 
            Write-Output "    Interface Type: $($adapter.InterfaceType), Virtual: $($adapter.Virtual)"
            
            # Get IP configuration for this interface
            try {
                $dhcpInfo = Get-NetIPConfiguration -InterfaceIndex $adapter.InterfaceIndex -ErrorAction Stop
                
                if ($dhcpInfo.IPv4Address) {
                    Write-Output "    IPv4 Address: $($dhcpInfo.IPv4Address.IPAddress)"
                    Write-Output "    DHCP Enabled: $($dhcpInfo.NetAdapter.DHCPEnabled)"
                    
                    # Check DHCP options for WPAD
                    if ($dhcpInfo.NetAdapter.DHCPEnabled) {
                        Write-Output "    Checking DHCP options for WPAD on VPN interface $($adapter.Name)..." "Cyan"
                        
                        # Use ipconfig to get detailed DHCP information
                        $ipconfigOutput = ipconfig /all | Select-String -Pattern "$($adapter.Name)" -A 20
                        if ($ipconfigOutput) {
                            Write-Output "    DHCP Configuration details:"
                            $ipconfigOutput | ForEach-Object { Write-Output "      $_" }
                        }
                        
                        # Try to get DHCP option information using netsh
                        try {
                            $netshOutput = netsh interface ipv4 show config name="$($adapter.Name)" 2>&1
                            if ($LASTEXITCODE -eq 0) {
                                Write-Output "    Netsh interface config:"
                                $netshOutput | ForEach-Object { Write-Output "      $_" }
                            }
                        } catch {
                            Write-Output "    Could not retrieve netsh config for this VPN interface"
                        }
                    }
                    
                    # Check DNS servers specific to this VPN interface
                    if ($dhcpInfo.DNSServer) {
                        # Fix DNS server extraction - get actual IP addresses
                        $dnsServers = @()
                        foreach ($dns in $dhcpInfo.DNSServer) {
                            if ($dns -match '\d+\.\d+\.\d+\.\d+') {
                                $dnsServers += $dns
                            } elseif ($dns.ServerAddresses) {
                                $dnsServers += $dns.ServerAddresses
                            }
                        }
                        
                        if ($dnsServers.Count -gt 0) {
                            Write-Output "    DNS servers for this VPN interface: $($dnsServers -join ', ')" "Cyan"
                            
                            foreach ($dnsServer in $dnsServers) {
                                try {
                                    Write-Output "    Checking WPAD resolution via VPN DNS server $dnsServer..."
                                    # Remove TimeoutSec for PowerShell 5.1 compatibility
                                    $wpadResult = Resolve-DnsName -Name wpad -Server $dnsServer -ErrorAction Stop
                                    Write-Output "    SUCCESS: WPAD found via VPN DNS server $dnsServer" "Green"
                                    $wpadResult | ForEach-Object { 
                                        Write-Output "      Name: $($_.Name), Type: $($_.Type), IPAddress: $($_.IPAddress)" 
                                    }
                                    
                                    # Try to download PAC file if WPAD found
                                    if ($wpadResult) {
                                        $wpadIp = $wpadResult | Where-Object { $_.Type -eq "A" } | Select-Object -First 1
                                        if ($wpadIp) {
                                            $pacUrl = "http://$($wpadIp.IPAddress)/wpad.dat"
                                            try {
                                                Write-Output "    Attempting to download PAC file from $pacUrl..."
                                                $pacContent = Invoke-WebRequest -Uri $pacUrl -UseBasicParsing -TimeoutSec 10 -ErrorAction Stop
                                                Write-Output "    SUCCESS: Downloaded PAC file from VPN WPAD server" "Green"
                                                $preview = $pacContent.Content.Substring(0, [Math]::Min(200, $pacContent.Content.Length))
                                                Write-Output "    PAC file preview: $preview"
                                            } catch {
                                                Write-Output "    Could not download PAC file from $pacUrl : $($_.Exception.Message)"
                                            }
                                        }
                                    }
                                } catch {
                                    Write-Output "    No WPAD entry found via VPN DNS server $dnsServer : $($_.Exception.Message)"
                                }
                            }
                        } else {
                            Write-Output "    Could not extract DNS server addresses for this VPN interface"
                        }
                    } else {
                        Write-Output "    No DNS servers configured for this VPN interface"
                    }
                } else {
                    Write-Output "    No IPv4 address assigned to this VPN interface"
                }
                
                Write-Output "" # Add blank line between interfaces
            } catch {
                Write-Output "    ERROR: Could not get IP configuration for VPN interface: $($_.Exception.Message)" "Red"
            }
        }
    } else {
        Write-Output "No VPN adapters detected on this system."
        Write-Output "Listing all active adapters for reference:"
        $allAdapters | ForEach-Object {
            Write-Output "  - $($_.Name) ($($_.InterfaceDescription)) - Type: $($_.InterfaceType), Virtual: $($_.Virtual)"
        }
    }
} catch {
    Write-Output "ERROR: Failed to check VPN interfaces: $($_.Exception.Message)" "Red"
}

Write-Output "`n--- 4. Checking DHCP for Auto-Detect Proxy Settings (General) ---" "Yellow"
try {
    Write-Output "Checking all DHCP-enabled interfaces for WPAD option 252..." "Cyan"
    
    # Get all active adapters and check DHCP status more carefully
    $activeAdapters = Get-NetAdapter | Where-Object { $_.Status -eq "Up" }
    $dhcpAdapters = @()
    
    foreach ($adapter in $activeAdapters) {
        try {
            # Use WMI to get DHCP information more reliably
            $wmiAdapter = Get-WmiObject -Class Win32_NetworkAdapterConfiguration | Where-Object { $_.InterfaceIndex -eq $adapter.InterfaceIndex -and $_.DHCPEnabled -eq $true }
            if ($wmiAdapter) {
                $dhcpAdapters += @{
                    Adapter = $adapter
                    WmiConfig = $wmiAdapter
                }
            }
        } catch {
            # Try alternative method with Get-NetIPConfiguration if WMI fails
            try {
                $config = Get-NetIPConfiguration -InterfaceIndex $adapter.InterfaceIndex -ErrorAction Stop
                if ($config -and $config.NetAdapter.DHCPEnabled) {
                    $dhcpAdapters += @{
                        Adapter = $adapter
                        Config = $config
                    }
                }
            } catch {
                # Skip this adapter if both methods fail
                Write-Output "    Skipping adapter $($adapter.Name) due to configuration access error"
            }
        }
    }
    
    if ($dhcpAdapters.Count -gt 0) {
        Write-Output "Found $($dhcpAdapters.Count) DHCP-enabled adapter(s):"
        
        foreach ($item in $dhcpAdapters) {
            $adapter = $item.Adapter
            
            Write-Output "  - $($adapter.Name) ($($adapter.InterfaceDescription))"
            
            # Use ipconfig to check for DHCP options including option 252
            try {
                Write-Output "    Checking DHCP lease information..."
                $ipconfigAll = ipconfig /all
                $adapterSection = $false
                $dhcpInfo = @()
                $foundAdapter = $false
                
                for ($i = 0; $i -lt $ipconfigAll.Length; $i++) {
                    $line = $ipconfigAll[$i]
                    
                    # Look for adapter by name or description
                    $adapterNamePart = $adapter.InterfaceDescription
                    if ($adapterNamePart.Contains('(')) {
                        $adapterNamePart = $adapterNamePart.Split('(')[0].Trim()
                    }
                    
                    if ($line -like "*$($adapter.Name)*" -or $line -like "*$adapterNamePart*") {
                        $adapterSection = $true
                        $foundAdapter = $true
                        $dhcpInfo += $line
                        continue
                    }
                    
                    if ($adapterSection) {
                        # Check if we're starting a new adapter section
                        if ($line -like "*adapter*" -and $line -like "*:*" -and -not ($line -like "*$($adapter.Name)*")) {
                            break
                        }
                        
                        $dhcpInfo += $line
                        
                        # Stop at empty line followed by another adapter
                        if ($line -match "^\s*$" -and $dhcpInfo.Count -gt 5) {
                            # Check if next non-empty line is another adapter
                            if (($i + 1) -lt $ipconfigAll.Length) {
                                $remainingLines = $ipconfigAll[($i + 1)..($ipconfigAll.Length - 1)]
                                $nextNonEmpty = $remainingLines | Where-Object { $_ -match "\S" } | Select-Object -First 1
                                if ($nextNonEmpty -like "*adapter*") {
                                    break
                                }
                            }
                        }
                    }
                }
                
                if ($foundAdapter -and $dhcpInfo.Count -gt 0) {
                    Write-Output "    DHCP Configuration details:"
                    $dhcpInfo | Where-Object { $_ -match "\S" } | ForEach-Object { 
                        $line = $_.Trim()
                        if ($line -match "DHCP|Lease|Option|Enabled|Server") {
                            Write-Output "      $line"
                        }
                    }
                } else {
                    Write-Output "    Could not find detailed DHCP information for this adapter in ipconfig output"
                }
                
                # Try netsh for additional DHCP information
                try {
                    $netshDhcp = netsh interface ip show config name="$($adapter.Name)" 2>&1
                    if ($LASTEXITCODE -eq 0) {
                        Write-Output "    Netsh DHCP config:"
                        $netshDhcp | Where-Object { $_ -match "DHCP|Configuration" } | ForEach-Object { Write-Output "      $_" }
                    }
                } catch {
                    Write-Output "    Could not retrieve netsh DHCP config"
                }
                
                # If we have WMI data, show DHCP server info
                if ($item.WmiConfig) {
                    $wmiConfig = $item.WmiConfig
                    Write-Output "    DHCP Server: $($wmiConfig.DHCPServer)"
                    if ($wmiConfig.DHCPLeaseObtained) {
                        Write-Output "    DHCP Lease Obtained: $($wmiConfig.DHCPLeaseObtained)"
                    }
                    if ($wmiConfig.DHCPLeaseExpires) {
                        Write-Output "    DHCP Lease Expires: $($wmiConfig.DHCPLeaseExpires)"
                    }
                }
                
            } catch {
                Write-Output "    ERROR checking DHCP information: $($_.Exception.Message)" "Red"
            }
            
            Write-Output ""
        }
    } else {
        Write-Output "No DHCP-enabled adapters found."
        Write-Output "Listing all active adapters for reference:"
        $activeAdapters | ForEach-Object {
            Write-Output "  - $($_.Name) ($($_.InterfaceDescription))"
        }
    }
} catch {
    Write-Output "ERROR: Failed to check DHCP settings: $($_.Exception.Message)" "Red"
}

Write-Output "`n--- 5. Checking for WPAD via DNS (General) ---" "Yellow"
try {
    $wpadResult = Resolve-DnsName -Name wpad -ErrorAction Stop
    Write-Output "SUCCESS: WPAD entry found in DNS." "Green"
    $wpadResult | ForEach-Object { Write-Output "  Name: $($_.Name), Type: $($_.Type), IPAddress: $($_.IPAddress)" }
    
    $pacFileUrl = "http://wpad/wpad.dat"
    Write-Output "`n--- Attempting to download PAC file from $pacFileUrl ---" "Cyan"
    try {
        $pacFileContent = Invoke-WebRequest -Uri $pacFileUrl -UseBasicParsing -TimeoutSec 10 -ErrorAction Stop
        Write-Output "SUCCESS: Downloaded wpad.dat file. First 250 characters:" "Green"
        $contentPreview = $pacFileContent.Content.Substring(0, [Math]::Min(250, $pacFileContent.Content.Length))
        Write-Output $contentPreview
    } catch {
        Write-Output "FAILED to download wpad.dat file from $pacFileUrl. Error: $($_.Exception.Message)" "Red"
    }
} catch {
    Write-Output "No WPAD entry found in DNS. 'Auto detect' is likely not the source. Error: $($_.Exception.Message)" "Red"
}

Write-Output "`n--- 6. Checking for Group Policy Proxy Settings (Registry) ---" "Yellow"
try {
    $policyPath = 'HKCU:\Software\Policies\Microsoft\Internet Explorer\Control Panel'
    if (Test-Path $policyPath) {
        $policySettings = Get-ItemProperty -Path $policyPath -ErrorAction Stop | Select-Object Proxy
        if ($policySettings.Proxy) {
            Write-Output "Group Policy proxy setting found: $($policySettings.Proxy)"
        } else {
            Write-Output "Group Policy path exists but no proxy setting found."
        }
    } else {
        Write-Output "No specific Group Policy proxy settings found in the registry."
    }
} catch {
    Write-Output "ERROR: Failed to check Group Policy proxy settings: $($_.Exception.Message)" "Red"
}

Write-Output "`n--- 7. Generating Full Group Policy Report ---" "Yellow"
try {
    $reportPath = "C:\temp\gpreport-$(Get-Date -Format 'yyyy-MM-dd-HHmmss').html"
    $gpresultOutput = gpresult /h $reportPath /f 2>&1
    if ($LASTEXITCODE -eq 0 -and (Test-Path $reportPath)) {
        Write-Output "SUCCESS: Full Group Policy report has been generated at: $reportPath" "Green"
        Write-Output "Please open this file and check for any Internet Explorer connection settings."
    } else {
        Write-Output "WARNING: gpresult command completed but may have encountered issues." "Yellow"
        Write-Output "Exit code: $LASTEXITCODE"
        Write-Output "Output: $gpresultOutput"
    }
} catch {
    Write-Output "ERROR: Failed to generate Group Policy report: $($_.Exception.Message)" "Red"
}

Write-Output "`n--- 8. Additional System Information ---" "Yellow"
try {
    Write-Output "Current User: $env:USERNAME"
    Write-Output "Computer Name: $env:COMPUTERNAME"
    Write-Output "Domain: $env:USERDOMAIN"
    Write-Output "PowerShell Version: $($PSVersionTable.PSVersion)"
} catch {
    Write-Output "ERROR: Failed to gather system information: $($_.Exception.Message)" "Red"
}

Write-Output "`n--- Diagnosis complete ---" "Blue"
if ($outputFile -and (Test-Path $outputFile)) {
    Write-Output "Full analysis has been saved to: $outputFile" "Green"
}