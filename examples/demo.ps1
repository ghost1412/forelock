# End-to-end demo of Forelock on Windows (PowerShell), in a throw-away folder: a
# log and one witness, both with tokens, an anchored file whose proof is
# cosigned, a check of the proof, and a check that a changed file fails.
#
# The witness here is run by you, on this machine, so it adds nothing a stranger
# can rely on. A witness only means something when someone else runs it.
#
# Usage: examples\demo.ps1 [-Binary path\to\forelock.exe]
param([string]$Binary = ".\forelock.exe")
$ErrorActionPreference = "Stop"
$forelock = (Resolve-Path $Binary).Path
$work = Join-Path ([IO.Path]::GetTempPath()) ("forelock-demo-" + [guid]::NewGuid().ToString("N").Substring(0, 8))
New-Item -ItemType Directory -Path $work | Out-Null
Push-Location $work
$procs = @()

function Invoke-Forelock {
    # Runs forelock and returns its output (stdout and stderr) and exit code.
    # Windows PowerShell 5.1 turns a native command's stderr into an error under
    # "Stop", and forelock prints notes there, so relax it for the call.
    $ErrorActionPreference = "Continue"
    $text = & $forelock @args 2>&1 | ForEach-Object { "$_" } | Out-String
    [pscustomobject]@{ Output = $text.TrimEnd(); Code = $LASTEXITCODE }
}

function Run-Forelock {
    # Runs forelock, shows its output, and fails the demo on a bad exit code.
    $r = Invoke-Forelock @args
    Write-Host $r.Output
    if ($r.Code -ne 0) { throw "forelock $($args -join ' ') exited with $($r.Code)" }
}

function Start-Server([string]$name, [string[]]$serverArgs) {
    $p = Start-Process -FilePath $forelock -ArgumentList $serverArgs -PassThru -WindowStyle Hidden `
        -RedirectStandardOutput "$name.out" -RedirectStandardError "$name.err"
    $script:procs += $p
    for ($i = 0; $i -lt 100; $i++) {
        $text = if (Test-Path "$name.out") { Get-Content "$name.out" -Raw } else { $null }
        if ($text) {
            $m = [regex]::Match($text, " on (http://\S+)")
            if ($m.Success) { return $m.Groups[1].Value }
        }
        Start-Sleep -Milliseconds 100
    }
    throw "$name did not start: $(Get-Content "$name.err" -Raw)"
}

try {
    Write-Host "== 1. create a log and a witness (each has its own ML-DSA-65 key)"
    Run-Forelock log init --dir log
    Run-Forelock witness init --dir witness --log-pubkey log\log.pub

    Write-Host "== 2. tokens: who may append to the log, who may ask the witness"
    $logToken = [guid]::NewGuid().ToString("N") + [guid]::NewGuid().ToString("N")
    $witnessToken = [guid]::NewGuid().ToString("N") + [guid]::NewGuid().ToString("N")
    Set-Content -Path log-tokens.txt -Value $logToken -Encoding ascii
    Set-Content -Path witness-tokens.txt -Value $witnessToken -Encoding ascii

    Write-Host "== 3. run the witness and the log"
    $witnessUrl = Start-Server "witness" @("witness", "serve", "--dir", "witness", "--addr", "127.0.0.1:0", "--token-file", "witness-tokens.txt")
    Set-Content -Path sent-tokens.txt -Value "$witnessUrl $witnessToken" -Encoding ascii
    $logUrl = Start-Server "log" @("log", "serve", "--dir", "log", "--addr", "127.0.0.1:0", "--token-file", "log-tokens.txt",
        "--witness", $witnessUrl, "--witness-token-file", "sent-tokens.txt")
    Write-Host "log: $logUrl  witness: $witnessUrl"

    Write-Host "== 4. appending without the token is refused"
    Set-Content -Path contract.txt -Value "I, Alice, agree to the terms." -Encoding ascii
    $r = Invoke-Forelock anchor contract.txt --server $logUrl --pubkey log\log.pub
    if ($r.Code -eq 0 -or $r.Output -notmatch "401") { throw "an append without a token was not refused: $($r.Output)" }
    Write-Host $r.Output

    Write-Host "== 5. anchor with the token and wait for the witness's cosignature"
    $env:FORELOCK_TOKEN = $logToken
    Run-Forelock anchor contract.txt --server $logUrl --pubkey log\log.pub --wait-witnesses
    Remove-Item Env:FORELOCK_TOKEN

    Write-Host "== 6. verify offline: the log key and the witness must both check out"
    Run-Forelock verify contract.txt contract.txt.qproof --pubkey log\log.pub --witness-key witness\witness.pub --quorum 1

    Write-Host "== 7. a changed file must fail"
    Set-Content -Path contract.txt -Value "I, Alice, do not agree." -Encoding ascii
    $r = Invoke-Forelock verify contract.txt contract.txt.qproof --pubkey log\log.pub
    if ($r.Code -eq 0) { throw "a changed file verified" }
    Write-Host $r.Output
    Write-Host "demo OK"
    $global:LASTEXITCODE = 0 # the last command was the failing check, on purpose
}
finally {
    foreach ($p in $procs) { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue }
    Pop-Location
    Start-Sleep -Milliseconds 500
    # Named demo files only, not a recursive delete of a path built from input.
    Get-ChildItem -Path $work -File -Recurse | Remove-Item -Force -ErrorAction SilentlyContinue
}
