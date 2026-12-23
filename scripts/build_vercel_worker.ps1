[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string] $Project,
    [Parameter(Mandatory)] [string] $Scope
)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false

function Assert-CommandSucceeded([string] $Operation) {
    if ($LASTEXITCODE -ne 0) {
        throw "$Operation failed with exit code $LASTEXITCODE."
    }
}

Push-Location (Split-Path -Parent $PSScriptRoot)
try {
    $sha = (git rev-parse HEAD).Trim()
    Assert-CommandSucceeded 'Resolve worker source commit'
    $buildId = [guid]::NewGuid().ToString('N').Substring(0, 10)
    $name = "chainproof-worker-$($sha.Substring(0, 12))-$buildId"
    $stage = ".chainproof/$name"
    $scopeArgs = @('--project', $Project, '--scope', $Scope)
    New-Item -ItemType Directory -Path $stage | Out-Null

    git archive --format=zip --output="$stage/source.zip" $sha chainproof pyproject.toml uv.lock README.md
    Assert-CommandSucceeded 'Archive worker source'
    Expand-Archive -LiteralPath "$stage/source.zip" -DestinationPath "$stage/source"
    uv export --project "$stage/source" --locked --no-dev --no-emit-project --format requirements.txt --output-file "$stage/requirements.txt" --quiet
    Assert-CommandSucceeded 'Export hash-pinned worker requirements'
    uv build --wheel "$stage/source" --out-dir "$stage"
    Assert-CommandSucceeded 'Build worker wheel'
    $wheel = (Get-ChildItem -LiteralPath $stage -Filter '*.whl' -File).Name
    if (@($wheel).Count -ne 1 -or $wheel -notmatch '^chainproof-[A-Za-z0-9_.-]+\.whl$') {
        throw 'Expected exactly one ChainProof wheel.'
    }

    $created = $false
    try {
        vercel sandbox create @scopeArgs --name $name --non-persistent --timeout 150s --vcpus 1 --region iad1 --image vercel/sandbox/python:3.14 --allowed-domain pypi.org --allowed-domain files.pythonhosted.org
        Assert-CommandSucceeded 'Create dedicated build sandbox'
        $created = $true

        vercel sandbox copy @scopeArgs "$stage/requirements.txt" "${name}:requirements.txt"
        Assert-CommandSucceeded 'Copy worker requirements'
        vercel sandbox copy @scopeArgs "$stage/$wheel" "${name}:$wheel"
        Assert-CommandSucceeded 'Copy worker wheel'
        vercel sandbox exec @scopeArgs $name -- sh -c "python3 -m venv /vercel/.venv && /vercel/.venv/bin/python -m pip install --quiet --require-hashes -r requirements.txt && /vercel/.venv/bin/python -m pip install --quiet --no-deps $wheel"
        Assert-CommandSucceeded 'Install locked worker dependencies'

        vercel sandbox config network-policy @scopeArgs $name --network-policy deny-all
        Assert-CommandSucceeded 'Disable worker egress'
        vercel sandbox exec @scopeArgs $name -- /vercel/.venv/bin/python -I -B -c 'import os; import chainproof.cloud.sandbox_worker; assert os.geteuid() != 0'
        Assert-CommandSucceeded 'Check the installed non-root worker'

        $receipt = vercel sandbox snapshot @scopeArgs $name --stop --expiration 0 2>&1 | Out-String
        Assert-CommandSucceeded 'Create non-expiring worker snapshot'
        $snapshot = [regex]::Match($receipt, '\bsnap_[A-Za-z0-9]+\b').Value
        if (-not $snapshot) {
            throw 'Vercel did not return the worker snapshot ID.'
        }
        $snapshot | Set-Content -LiteralPath "$stage/snapshot.txt"
        Write-Output "Worker snapshot $snapshot built from $sha."
        Write-Output "Snapshot receipt saved to $stage/snapshot.txt."
    } finally {
        if ($created) {
            vercel sandbox remove @scopeArgs $name
            if ($LASTEXITCODE -ne 0) {
                Write-Warning "Build sandbox $name could not be removed. Its runtime is capped at 150 seconds."
            }
        }
    }
} finally {
    Pop-Location
}
