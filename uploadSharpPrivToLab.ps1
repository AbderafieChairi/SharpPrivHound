#Requires -Version 5.1
<#
.SYNOPSIS
    Upload bin\Release\SharpPriv.exe to the configured LAB desktop.

.DESCRIPTION
    Runs on the host. It ensures the repository is served over HTTP, downloads
    the executable from the LAB, replaces C:\Users\user\Desktop\SharpPriv.exe,
    and verifies the local and remote SHA-256 hashes.
#>
[CmdletBinding()]
param(
    [string]$RepositoryRoot = $PSScriptRoot,
    [string]$ExeRelativePath = 'bin\Release\SharpPriv.exe',
    [string]$LabAddress = '192.168.36.142',
    [string]$LabHttpHost = '192.168.36.1',
    [int]$HttpPort = 5000,
    [string]$LabCredentialUser = 'desktop-6h5k57j\user',
    [string]$LabCredentialPassword = 'user',
    [string]$RemoteExePath = 'C:\Users\user\Desktop\SharpPriv.exe'
)

$ErrorActionPreference = 'Stop'

$repoRoot = (Resolve-Path -LiteralPath $RepositoryRoot).Path
$localExe = Join-Path $repoRoot $ExeRelativePath
if (-not (Test-Path -LiteralPath $localExe -PathType Leaf)) {
    throw "SharpPriv.exe was not found at '$localExe'. Build it before upload."
}

$relativeUri = ($ExeRelativePath -replace '\\', '/')
$localUrl = "http://127.0.0.1:$HttpPort/$relativeUri"
$labUrl = "http://${LabHttpHost}:$HttpPort/$relativeUri"

function Test-TcpPort {
    param([string]$ComputerName, [int]$Port)

    try {
        $client = [System.Net.Sockets.TcpClient]::new()
        $task = $client.ConnectAsync($ComputerName, $Port)
        if (-not $task.Wait(2000)) { return $false }
        return $client.Connected
    }
    catch {
        return $false
    }
    finally {
        if ($null -ne $client) { $client.Dispose() }
    }
}

if (-not (Test-TcpPort -ComputerName '127.0.0.1' -Port $HttpPort)) {
    $python = Get-Command python.exe -ErrorAction SilentlyContinue
    if (-not $python) {
        $python = Get-Command python -ErrorAction SilentlyContinue
    }
    if (-not $python) {
        throw "No Python executable was found. Start 'python -m http.server $HttpPort --directory '$repoRoot'' manually."
    }

    Write-Host "[upload] Starting Python HTTP server on port $HttpPort..." -ForegroundColor Cyan
    Start-Process -FilePath $python.Source `
        -ArgumentList "-m http.server $HttpPort --bind 0.0.0.0 --directory `"$repoRoot`"" `
        -WorkingDirectory $repoRoot `
        -WindowStyle Hidden

    $ready = $false
    for ($i = 0; $i -lt 20; $i++) {
        if (Test-TcpPort -ComputerName '127.0.0.1' -Port $HttpPort) {
            $ready = $true
            break
        }
        Start-Sleep -Milliseconds 250
    }
    if (-not $ready) {
        throw "The Python HTTP server did not start on port $HttpPort."
    }
}

try {
    $hostResponse = Invoke-WebRequest -UseBasicParsing -Uri $localUrl
}
catch {
    throw "The HTTP server is reachable, but '$localUrl' is not available. Confirm that it serves '$repoRoot'. $($_.Exception.Message)"
}
if ($hostResponse.StatusCode -ne 200 -or $hostResponse.RawContentLength -le 0) {
    throw "Unexpected response from '$localUrl'."
}

$securePassword = ConvertTo-SecureString $LabCredentialPassword -AsPlainText -Force
$credential = [pscredential]::new($LabCredentialUser, $securePassword)

$preflight = Invoke-Command -ComputerName $LabAddress -Credential $credential `
    -Authentication Negotiate -ScriptBlock {
        param($HttpHost, $HttpPort)

        [pscustomobject]@{
            Hostname = hostname
            Identity = whoami
            HttpReachable = [bool](Test-NetConnection -ComputerName $HttpHost -Port $HttpPort `
                -InformationLevel Quiet)
        }
    } -ArgumentList $LabHttpHost, $HttpPort

if (-not $preflight.HttpReachable) {
    throw "LAB cannot reach $LabHttpHost`:$HttpPort."
}

$localHash = (Get-FileHash -LiteralPath $localExe -Algorithm SHA256).Hash
Write-Host "[upload] LAB=$LabAddress URL=$labUrl" -ForegroundColor Cyan

$remoteResult = Invoke-Command -ComputerName $LabAddress -Credential $credential `
    -Authentication Negotiate -ArgumentList $labUrl, $RemoteExePath -ScriptBlock {
        param($Url, $Destination)

        $temporary = Join-Path $env:TEMP ("SharpPriv.upload-{0}.exe" -f ([guid]::NewGuid()))
        Remove-Item -LiteralPath $temporary -Force -ErrorAction SilentlyContinue

        try {
            Invoke-WebRequest -UseBasicParsing -Uri $Url -OutFile $temporary
            if (-not (Test-Path -LiteralPath $temporary -PathType Leaf)) {
                throw "Download failed: temporary file was not created."
            }

            $downloadHash = (Get-FileHash -LiteralPath $temporary -Algorithm SHA256).Hash
            $destinationDirectory = Split-Path -Parent $Destination
            if (-not (Test-Path -LiteralPath $destinationDirectory -PathType Container)) {
                throw "Remote destination directory does not exist: '$destinationDirectory'."
            }

            if (Test-Path -LiteralPath $Destination) {
                Set-ItemProperty -LiteralPath $Destination -Name Attributes -Value Normal `
                    -ErrorAction SilentlyContinue
                Remove-Item -LiteralPath $Destination -Force
            }

            [System.IO.File]::Copy($temporary, $Destination, $true)

            $destinationHash = (Get-FileHash -LiteralPath $Destination -Algorithm SHA256).Hash
            [pscustomobject]@{
                DownloadHash = $downloadHash
                DestinationHash = $destinationHash
                Destination = $Destination
                Size = (Get-Item -LiteralPath $Destination).Length
            }
        }
        finally {
            Remove-Item -LiteralPath $temporary -Force -ErrorAction SilentlyContinue
        }
    }

if ($remoteResult.DownloadHash -ne $localHash) {
    throw "Downloaded executable hash does not match the host build."
}
if ($remoteResult.DestinationHash -ne $localHash) {
    throw "Installed executable hash does not match the host build."
}

Write-Host "[upload] Complete: $RemoteExePath" -ForegroundColor Green
Write-Host "[upload] SHA-256: $localHash"
