param(
    [int]$SizeMB = 10
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
$Exe = Join-Path $RepoRoot "croc-custom.exe"
if (-not (Test-Path $Exe)) {
    throw "Khong tim thay $Exe. Hay build bang: go build -o croc-custom.exe ."
}

$Tmp = Join-Path $env:TEMP ("croc_demo_" + [Guid]::NewGuid().ToString("N").Substring(0, 8))
New-Item -ItemType Directory -Path $Tmp | Out-Null

function Get-FileSha256($Path) {
    (Get-FileHash -Path $Path -Algorithm SHA256).Hash
}

function Invoke-CrocPair {
    param(
        [string]$Label,
        [string[]]$SenderArgs,
        [string[]]$ReceiverArgs,
        [string]$OutDir,
        [string]$ExpectedFile,
        [string]$ExpectedHash
    )
    New-Item -ItemType Directory -Path $OutDir -Force | Out-Null
    $SLog = Join-Path $Tmp "${Label}_s.log"
    $RLog = Join-Path $Tmp "${Label}_r.log"
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $sp = Start-Process -FilePath $Exe -ArgumentList $SenderArgs -RedirectStandardOutput $SLog -RedirectStandardError ($SLog + ".err") -NoNewWindow -PassThru
    $null = $sp.Handle
    Start-Sleep -Milliseconds 450
    $rp = Start-Process -FilePath $Exe -ArgumentList $ReceiverArgs -RedirectStandardOutput $RLog -RedirectStandardError ($RLog + ".err") -NoNewWindow -PassThru
    $null = $rp.Handle
    $sp.WaitForExit(60000) | Out-Null
    $rp.WaitForExit(60000) | Out-Null
    $sw.Stop()
    if (-not $sp.HasExited) { $sp.Kill() }
    if (-not $rp.HasExited) { $rp.Kill() }

    $recvPath = Join-Path $OutDir $ExpectedFile
    $hashOk = (Test-Path $recvPath) -and ((Get-FileSha256 $recvPath) -eq $ExpectedHash)
    Write-Host ("[{0}] rc=({1},{2}) time={3:N3}s sha256_ok={4}" -f $Label, $sp.ExitCode, $rp.ExitCode, $sw.Elapsed.TotalSeconds, $hashOk) -ForegroundColor Green

    $combined = (Get-Content $RLog -Raw) + "`n" + (Get-Content $SLog -Raw)
    foreach ($line in ($combined -split "`r?`n")) {
        if ($line -match "QUIC dialed|QUIC streams opened|Connection Migration succeeded|0rtt=true|0-RTT=true|migrated=true|selected quic") {
            Write-Host ("   " + $line.Trim()) -ForegroundColor Cyan
        }
    }
}

$relayProc = $null
try {
    $testFile = Join-Path $Tmp "demo.bin"
    $bytes = New-Object byte[] ($SizeMB * 1024 * 1024)
    $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
    $rng.GetBytes($bytes)
    $rng.Dispose()
    [IO.File]::WriteAllBytes($testFile, $bytes)
    $srcHash = Get-FileSha256 $testFile

    Write-Host "=== KHOI DONG LOCAL SIGNALING RELAY (29609..29613) ===" -ForegroundColor Yellow
    $relayProc = Start-Process -FilePath $Exe -ArgumentList @("--ignore-stdin", "relay", "--ports", "29609,29610,29611,29612,29613") -NoNewWindow -PassThru
    Start-Sleep -Milliseconds 800

    # 1. Relay signaling -> P2P QUIC (Run 1: 1-RTT)
    $code1 = "demo-0rtt-" + (Get-Random -Minimum 1000 -Maximum 9999)
    Invoke-CrocPair -Label "1_QUIC_1RTT" `
        -SenderArgs @("--ignore-stdin", "--yes", "--relay", "127.0.0.1:29609", "--debug", "send", "--no-local", "--transport", "quic", "--code", $code1, $testFile) `
        -ReceiverArgs @("--ignore-stdin", "--yes", "--overwrite", "--relay", "127.0.0.1:29609", "--out", (Join-Path $Tmp "r1"), "--debug", $code1) `
        -OutDir (Join-Path $Tmp "r1") -ExpectedFile "demo.bin" -ExpectedHash $srcHash

    # 2. Cross-CLI 0-RTT Resumption (Run 2 with same --code)
    Invoke-CrocPair -Label "2_QUIC_0RTT_RESUME" `
        -SenderArgs @("--ignore-stdin", "--yes", "--relay", "127.0.0.1:29609", "--debug", "send", "--no-local", "--transport", "quic", "--code", $code1, $testFile) `
        -ReceiverArgs @("--ignore-stdin", "--yes", "--overwrite", "--relay", "127.0.0.1:29609", "--out", (Join-Path $Tmp "r2"), "--debug", $code1) `
        -OutDir (Join-Path $Tmp "r2") -ExpectedFile "demo.bin" -ExpectedHash $srcHash

    # 3. Offline --local QUIC
    Invoke-CrocPair -Label "3_QUIC_OFFLINE_LOCAL" `
        -SenderArgs @("--ignore-stdin", "--yes", "--local", "--debug", "send", "--port", "29630", "--transport", "quic", "--code", "demo-lan-quic", $testFile) `
        -ReceiverArgs @("--ignore-stdin", "--yes", "--overwrite", "--local", "--ip", "127.0.0.1:29630", "--out", (Join-Path $Tmp "r3"), "--debug", "demo-lan-quic") `
        -OutDir (Join-Path $Tmp "r3") -ExpectedFile "demo.bin" -ExpectedHash $srcHash

    # 4. Lossy WAN + Hot Connection Migration
    Invoke-CrocPair -Label "4_QUIC_WAN_MIGRATION" `
        -SenderArgs @("--ignore-stdin", "--yes", "--relay", "127.0.0.1:29609", "--debug", "send", "--no-local", "--transport", "quic", "--quic-sim-loss", "0.02", "--quic-sim-delay", "20ms", "--quic-migrate-after", "150ms", "--code", "demo-mig-quic", $testFile) `
        -ReceiverArgs @("--ignore-stdin", "--yes", "--overwrite", "--relay", "127.0.0.1:29609", "--out", (Join-Path $Tmp "r4"), "--debug", "demo-mig-quic") `
        -OutDir (Join-Path $Tmp "r4") -ExpectedFile "demo.bin" -ExpectedHash $srcHash

    # 5. Adaptive auto-quic + Realistic WAN (Delay + Jitter + Gilbert-Elliott Burst Loss)
    Invoke-CrocPair -Label "5_AUTO_QUIC_WAN_BURST" `
        -SenderArgs @("--ignore-stdin", "--yes", "--relay", "127.0.0.1:29609", "--debug", "send", "--no-local", "--transport", "auto-quic", "--quic-streams", "4", "--quic-sim-delay", "30ms", "--quic-sim-jitter", "6ms", "--quic-sim-loss", "0.02", "--quic-sim-burst-loss", "0.35", "--code", "demo-auto-quic", $testFile) `
        -ReceiverArgs @("--ignore-stdin", "--yes", "--overwrite", "--relay", "127.0.0.1:29609", "--out", (Join-Path $Tmp "r5"), "--debug", "demo-auto-quic") `
        -OutDir (Join-Path $Tmp "r5") -ExpectedFile "demo.bin" -ExpectedHash $srcHash

    Write-Host "=== HOAN TAT DEMO ===" -ForegroundColor Yellow
}
finally {
    if ($relayProc -and -not $relayProc.HasExited) {
        $relayProc.Kill()
        $relayProc.WaitForExit()
    }
    if (Test-Path $Tmp) {
        Remove-Item -Recurse -Force $Tmp -ErrorAction SilentlyContinue
    }
}
