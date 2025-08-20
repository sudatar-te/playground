# DHCP Packet Capture Script
# Requires Administrator privileges

param(
    [int]$CaptureDurationSeconds = 60,
    [string]$OutputPath = "C:\temp\dhcp-analysis",
    [switch]$UseWireshark = $false,
    [switch]$AnalyzeOnly = $false
)

# Check if running as administrator
if (-NOT ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole] "Administrator")) {
    Write-Host "ERROR: This script requires Administrator privileges for packet capture and DHCP operations." -ForegroundColor Red
    Write-Host "Please run PowerShell as Administrator and try again." -ForegroundColor Yellow
    exit 1
}

# Create output directory
if (-not (Test-Path $OutputPath)) {
    New-Item -ItemType Directory -Path $OutputPath -Force | Out-Null
}

$timestamp = Get-Date -Format "yyyy-MM-dd_HH-mm-ss"
$reportFile = "$OutputPath\dhcp-analysis-report-$timestamp.txt"

function Write-Log {
    param([string]$Message, [string]$Color = "White")
    $logMessage = "$(Get-Date -Format 'HH:mm:ss'): $Message"
    Write-Host $logMessage -ForegroundColor $Color
    $logMessage | Out-File -FilePath $reportFile -Append -Encoding UTF8
}

function Get-DHCPEnabledAdapters {
    Write-Log "Discovering DHCP-enabled network adapters..." "Yellow"
    
    $dhcpAdapters = @()
    $allAdapters = Get-NetAdapter | Where-Object { $_.Status -eq "Up" }
    
    foreach ($adapter in $allAdapters) {
        try {
            # Check DHCP status using WMI
            $wmiConfig = Get-WmiObject -Class Win32_NetworkAdapterConfiguration | 
                Where-Object { $_.InterfaceIndex -eq $adapter.InterfaceIndex -and $_.DHCPEnabled -eq $true }
            
            if ($wmiConfig) {
                $dhcpAdapters += @{
                    Adapter = $adapter
                    WmiConfig = $wmiConfig
                    InterfaceIndex = $adapter.InterfaceIndex
                    Name = $adapter.Name
                    Description = $adapter.InterfaceDescription
                }
                Write-Log "  Found DHCP adapter: $($adapter.Name) ($($adapter.InterfaceDescription))" "Green"
            }
        } catch {
            Write-Log "  Warning: Could not check DHCP status for $($adapter.Name): $($_.Exception.Message)" "Yellow"
        }
    }
    
    return $dhcpAdapters
}

function Start-PacketCapture {
    param($adapters, $duration)
    
    $captureJobs = @()
    
    # Check if tshark is available and UseWireshark is specified
    $tsharkPath = $null
    if ($UseWireshark) {
        $tsharkPath = Get-Command tshark -ErrorAction SilentlyContinue
        if (-not $tsharkPath) {
            Write-Log "tshark not found in PATH. Install Wireshark or use -UseWireshark:$false" "Red"
            return $null
        }
    }
    
    foreach ($adapterInfo in $adapters) {
        $adapter = $adapterInfo.Adapter
        $safeName = $adapter.Name -replace '[^\w\-_]', '_'
        
        if ($UseWireshark -and $tsharkPath) {
            # Method 1: Wireshark tshark capture
            $captureFile = "$OutputPath\dhcp-capture-$safeName-$timestamp.pcap"
            
            Write-Log "Starting tshark capture on $($adapter.Name)..." "Cyan"
            
            $tsharkArgs = @(
                "-i", $adapter.InterfaceIndex,
                "-f", "port 67 or port 68",
                "-w", $captureFile,
                "-a", "duration:$duration"
            )
            
            $job = Start-Job -Name "Capture-$safeName" -ScriptBlock {
                param($tsharkPath, $args, $logFile)
                try {
                    & $tsharkPath @args 2>&1 | Out-File -FilePath $logFile -Append
                } catch {
                    "tshark error: $($_.Exception.Message)" | Out-File -FilePath $logFile -Append
                }
            } -ArgumentList $tsharkPath.Source, $tsharkArgs, "$OutputPath\tshark-$safeName-$timestamp.log"
            
            $captureJobs += @{
                Job = $job
                Adapter = $adapter
                CaptureFile = $captureFile
                Method = "tshark"
            }
            
        } else {
            # Method 2: netsh trace capture
            $traceFile = "$OutputPath\dhcp-trace-$safeName-$timestamp.etl"
            
            Write-Log "Starting netsh trace on $($adapter.Name)..." "Cyan"
            
            $job = Start-Job -Name "NetshTrace-$safeName" -ScriptBlock {
                param($adapterName, $traceFile, $duration, $logFile)
                try {
                    # Start trace
                    $startResult = netsh trace start capture=yes provider=Microsoft-Windows-DHCP-Client,Microsoft-Windows-Kernel-Network tracefile=$traceFile maxsize=100 2>&1
                    "Netsh start result: $startResult" | Out-File -FilePath $logFile -Append
                    
                    # Wait for specified duration
                    Start-Sleep $duration
                    
                    # Stop trace
                    $stopResult = netsh trace stop 2>&1
                    "Netsh stop result: $stopResult" | Out-File -FilePath $logFile -Append
                } catch {
                    "Netsh error: $($_.Exception.Message)" | Out-File -FilePath $logFile -Append
                }
            } -ArgumentList $adapter.Name, $traceFile, $duration, "$OutputPath\netsh-$safeName-$timestamp.log"
            
            $captureJobs += @{
                Job = $job
                Adapter = $adapter
                CaptureFile = $traceFile
                Method = "netsh"
            }
        }
    }
    
    return $captureJobs
}

function Trigger-DHCPRenewals {
    param($adapters)
    
    Write-Log "Triggering DHCP renewals on all interfaces..." "Yellow"
    
    # First, release all DHCP leases
    Write-Log "Releasing all DHCP leases..." "Cyan"
    foreach ($adapterInfo in $adapters) {
        $adapter = $adapterInfo.Adapter
        try {
            Write-Log "  Releasing lease for: $($adapter.Name)"
            $releaseResult = ipconfig /release "$($adapter.Name)" 2>&1
            Start-Sleep 1
        } catch {
            Write-Log "  Warning: Could not release lease for $($adapter.Name): $($_.Exception.Message)" "Yellow"
        }
    }
    
    Start-Sleep 3
    
    # Then renew all DHCP leases
    Write-Log "Renewing all DHCP leases..." "Cyan"
    foreach ($adapterInfo in $adapters) {
        $adapter = $adapterInfo.Adapter
        try {
            Write-Log "  Renewing lease for: $($adapter.Name)"
            $renewResult = ipconfig /renew "$($adapter.Name)" 2>&1
            Start-Sleep 2
        } catch {
            Write-Log "  Warning: Could not renew lease for $($adapter.Name): $($_.Exception.Message)" "Yellow"
        }
    }
    
    # Additional DHCP activity triggers
    Write-Log "Triggering additional DHCP requests..." "Cyan"
    
    # Flush DNS to potentially trigger more network activity
    ipconfig /flushdns 2>&1 | Out-Null
    
    # Register DNS
    ipconfig /registerdns 2>&1 | Out-Null
    
    Start-Sleep 5
}

function Analyze-CapturedPackets {
    param($captureJobs)
    
    Write-Log "`nAnalyzing captured packets for DHCP option 252..." "Yellow"
    
    foreach ($jobInfo in $captureJobs) {
        $adapter = $jobInfo.Adapter
        $captureFile = $jobInfo.CaptureFile
        $method = $jobInfo.Method
        
        Write-Log "`nAnalyzing capture for adapter: $($adapter.Name)" "Cyan"
        
        if (-not (Test-Path $captureFile)) {
            Write-Log "  Capture file not found: $captureFile" "Red"
            continue
        }
        
        if ($method -eq "tshark") {
            # Analyze pcap file with tshark
            try {
                $tsharkPath = Get-Command tshark -ErrorAction Stop
                
                Write-Log "  Analyzing DHCP packets in $captureFile..."
                
                # Extract DHCP options
                $dhcpAnalysis = & $tsharkPath.Source -r $captureFile -Y "dhcp" -T fields -e dhcp.option.type -e dhcp.option.value -e dhcp.option.value_string -e frame.number -e ip.src -e ip.dst 2>$null
                
                if ($dhcpAnalysis) {
                    $option252Found = $false
                    $allOptions = @()
                    
                    foreach ($line in $dhcpAnalysis) {
                        if ($line.Trim()) {
                            $fields = $line -split "`t"
                            if ($fields[0] -eq "252") {
                                $option252Found = $true
                                Write-Log "  SUCCESS: DHCP Option 252 (WPAD) found!" "Green"
                                Write-Log "    Frame: $($fields[3])" "Green"
                                Write-Log "    Source: $($fields[4]) -> Destination: $($fields[5])" "Green"
                                Write-Log "    Value: $($fields[1])" "Green"
                                if ($fields[2]) {
                                    Write-Log "    String Value: $($fields[2])" "Green"
                                }
                            }
                            if ($fields[0] -and $fields[0] -match '^\d+$') {
                                $allOptions += $fields[0]
                            }
                        }
                    }
                    
                    if (-not $option252Found) {
                        Write-Log "  No DHCP Option 252 found" "Yellow"
                        $uniqueOptions = $allOptions | Sort-Object -Unique
                        if ($uniqueOptions) {
                            Write-Log "  Available DHCP options: $($uniqueOptions -join ', ')"
                        }
                    }
                    
                    # Count total DHCP packets
                    $packetCount = & $tsharkPath.Source -r $captureFile -Y "dhcp" | Measure-Object | Select-Object -ExpandProperty Count
                    Write-Log "  Total DHCP packets captured: $packetCount"
                    
                } else {
                    Write-Log "  No DHCP packets found in capture" "Yellow"
                }
                
            } catch {
                Write-Log "  Error analyzing with tshark: $($_.Exception.Message)" "Red"
            }
            
        } elseif ($method -eq "netsh") {
            # For ETL files, provide analysis instructions
            Write-Log "  ETL capture file created: $captureFile"
            Write-Log "  To analyze ETL file:"
            Write-Log "    1. Convert to text: netsh trace convert input=`"$captureFile`" output=`"$($captureFile -replace '.etl', '.txt')`""
            Write-Log "    2. Or open in Network Monitor/Message Analyzer"
            Write-Log "    3. Look for DHCP packets and examine option 252"
            
            # Try to convert ETL to readable format
            try {
                $textFile = $captureFile -replace '.etl', '.txt'
                Write-Log "  Converting ETL to text format..."
                $convertResult = netsh trace convert input="$captureFile" output="$textFile" 2>&1
                if (Test-Path $textFile) {
                    Write-Log "  Converted to: $textFile" "Green"
                } else {
                    Write-Log "  Conversion may have failed: $convertResult" "Yellow"
                }
            } catch {
                Write-Log "  Could not convert ETL file: $($_.Exception.Message)" "Yellow"
            }
        }
    }
}

function Wait-ForCaptureCompletion {
    param($captureJobs, $duration)
    
    Write-Log "Waiting for packet capture to complete (${duration}s)..." "Yellow"
    
    $endTime = (Get-Date).AddSeconds($duration + 10)
    while ((Get-Date) -lt $endTime) {
        $runningJobs = $captureJobs | Where-Object { $_.Job.State -eq "Running" }
        if ($runningJobs.Count -eq 0) {
            Write-Log "All capture jobs completed early." "Green"
            break
        }
        
        Write-Host "." -NoNewline -ForegroundColor Gray
        Start-Sleep 5
    }
    Write-Host "" # New line
    
    # Clean up jobs
    foreach ($jobInfo in $captureJobs) {
        try {
            Stop-Job $jobInfo.Job -ErrorAction SilentlyContinue
            Remove-Job $jobInfo.Job -Force -ErrorAction SilentlyContinue
        } catch {
            # Ignore cleanup errors
        }
    }
}

# Main execution
try {
    Write-Log "=== DHCP Packet Capture and Analysis Script ===" "Blue"
    Write-Log "Start time: $(Get-Date)" "Blue"
    Write-Log "Capture duration: $CaptureDurationSeconds seconds" "Blue"
    Write-Log "Output path: $OutputPath" "Blue"
    Write-Log "Use Wireshark: $UseWireshark" "Blue"
    
    if ($AnalyzeOnly) {
        Write-Log "`nAnalyze-only mode: Skipping capture, analyzing existing files..." "Yellow"
        # You can add logic here to analyze existing capture files
        exit 0
    }
    
    # Step 1: Get DHCP-enabled adapters
    $dhcpAdapters = Get-DHCPEnabledAdapters
    
    if ($dhcpAdapters.Count -eq 0) {
        Write-Log "No DHCP-enabled adapters found. Exiting." "Red"
        exit 1
    }
    
    Write-Log "`nFound $($dhcpAdapters.Count) DHCP-enabled adapter(s)" "Green"
    
    # Step 2: Start packet capture on all interfaces
    $captureJobs = Start-PacketCapture -adapters $dhcpAdapters -duration $CaptureDurationSeconds
    
    if (-not $captureJobs -or $captureJobs.Count -eq 0) {
        Write-Log "Failed to start any packet captures. Exiting." "Red"
        exit 1
    }
    
    Write-Log "`nStarted $($captureJobs.Count) packet capture(s)" "Green"
    
    # Step 3: Wait a moment for captures to initialize
    Write-Log "Waiting 5 seconds for captures to initialize..." "Cyan"
    Start-Sleep 5
    
    # Step 4: Trigger DHCP renewals
    Trigger-DHCPRenewals -adapters $dhcpAdapters
    
    # Step 5: Wait for capture completion
    Wait-ForCaptureCompletion -captureJobs $captureJobs -duration $CaptureDurationSeconds
    
    # Step 6: Analyze captured packets
    Analyze-CapturedPackets -captureJobs $captureJobs
    
    Write-Log "`n=== Analysis Complete ===" "Blue"
    Write-Log "Report saved to: $reportFile" "Green"
    Write-Log "Capture files saved in: $OutputPath" "Green"
    
} catch {
    Write-Log "FATAL ERROR: $($_.Exception.Message)" "Red"
    Write-Log "Stack trace: $($_.ScriptStackTrace)" "Red"
    exit 1
}

# Basic usage with netsh trace (60 second capture)
#.\dhcp-packet-capture.ps1

# Use Wireshark for better analysis (requires tshark in PATH)
#.\dhcp-packet-capture.ps1 -UseWireshark

# Custom duration and output path
#.\dhcp-packet-capture.ps1 -CaptureDurationSeconds 120 -OutputPath "D:\network-analysis"

# Shorter capture for quick testing
#.\dhcp-packet-capture.ps1 -CaptureDurationSeconds 30 -UseWireshark