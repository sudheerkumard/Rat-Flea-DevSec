# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
# Community (build from source, no registry login): start-lite.ps1 -LocalAuth -TrustLocalCA -Build
# Built-in sign-in (loopback HTTPS), published image: start-lite.ps1 -LocalAuth -TrustLocalCA
# External OIDC/reverse proxy: configure enterprise.env, then start-lite.ps1
# Enable AI + diagram threat modelling, key-less and built in (in-process llama.cpp, no server): start-lite.ps1 -LocalAuth -TrustLocalCA -AiProvider builtin   (default model moondream2; needs llama-cpp-python in the image)
# Or a local, key-less Ollama server: start-lite.ps1 -LocalAuth -TrustLocalCA -AiProvider ollama -AiModel llava   (run: ollama serve; ollama pull llava)
# Or a cloud model: $env:ANTHROPIC_API_KEY='sk-ant-...'; start-lite.ps1 -LocalAuth -TrustLocalCA -AiProvider anthropic -AiModel claude-sonnet-5-5 -AiKeyEnv ANTHROPIC_API_KEY
# Existing local database password mismatch: start-lite.ps1 -LocalAuth -RepairDbAuth -TrustLocalCA
# Stops only this Compose project and preserves volumes: start-lite.ps1 -Stop
param(
  [switch]$LocalAuth,
  [switch]$TrustLocalCA,
  [switch]$RepairDbAuth,
  [switch]$Stop,
  [switch]$Build,
  [string]$Image,
  [switch]$Offline,
  [ValidateRange(0,65535)][int]$ApiPort = 0,
  [string]$AiProvider = "",
  [string]$AiModel = "",
  [string]$AiKeyEnv = "",
  [string]$AiEndpoint = ""
)
$ErrorActionPreference = "Stop"
Write-Host ""
Write-Host "================================================================" -ForegroundColor Cyan
Write-Host "   (o)>   RAT FLEA CYBER" -ForegroundColor Cyan
Write-Host "          RAT Flea DevSec - automated CI/CD security" -ForegroundColor Cyan
Write-Host "================================================================`n" -ForegroundColor Cyan
if ($Offline -and (-not $Image -or $Stop)) { throw "-Offline requires -Image with a known-good loaded image; omit it on -Stop." }
if ($Build -and $Image) { throw "Use -Build (compile from source) or -Image (a prebuilt tag), not both." }
if ($Build -and ($Offline -or $Stop)) { throw "-Build already runs from the locally built image; do not combine it with -Offline or -Stop." }
. (Join-Path $PSScriptRoot "platform-image.ps1")
if ($TrustLocalCA -and -not $LocalAuth) { throw "-TrustLocalCA requires -LocalAuth." }
if (($AiModel -or $AiKeyEnv -or $AiEndpoint) -and -not $AiProvider) { throw "-AiModel / -AiKeyEnv / -AiEndpoint require -AiProvider (anthropic, openai, azure_openai or local)." }
if ($AiProvider) {
  if ($Stop) { throw "-AiProvider configures a running deployment; do not combine it with -Stop." }
  if ($AiProvider -notin @("anthropic", "openai", "azure_openai", "local", "ollama", "builtin")) { throw "-AiProvider must be one of: anthropic, openai, azure_openai, local, ollama, builtin." }
}
if ($RepairDbAuth -and (-not $LocalAuth -or $Stop)) { throw "-RepairDbAuth is only for explicit local Light Core startup with -LocalAuth, not -Stop." }
$Root = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
$EnvFile = Join-Path $Root "config\backend\enterprise.env"
$Compose = @("compose", "-f", (Join-Path $Root "docker-compose.lite.yml"), "--env-file", $EnvFile)
$LocalIdP = Join-Path $Root "config\backend\identity-providers.lite-local.yaml"
$LocalUrl = "https://localhost:8445"
$Original = @{}
foreach ($name in @("RATFLEA_IDP_FILE", "RATFLEA_PUBLIC_URL", "RATFLEA_LOCAL_AUTH", "RATFLEA_LITE_API_PORT", "RATFLEA_LITE_IMAGE", "RATFLEA_PLATFORM_PULL_POLICY")) {
  $Original[$name] = [Environment]::GetEnvironmentVariable($name, "Process")
}
function Assert-DockerExit([string]$Message) {
  if ($LASTEXITCODE -ne 0) { throw $Message }
}
function Set-EnvVar([string]$File, [string]$Name, [string]$Value) {
  # Set or replace a KEY=VALUE line in the env file without disturbing the other secrets.
  $lines = @()
  if (Test-Path -LiteralPath $File) { $lines = @(Get-Content -LiteralPath $File | Where-Object { $_ -notmatch ("^\s*" + [regex]::Escape($Name) + "=") }) }
  $lines += "$Name=$Value"
  Set-Content -LiteralPath $File -Value $lines -Encoding ascii
}
Push-Location $Root
try {
  docker info --format '{{.ServerVersion}}' | Out-Null
  Assert-DockerExit "Docker is not running. Start Docker Desktop and retry."

  if ($Stop) {
    if (-not (Test-Path -LiteralPath $EnvFile -PathType Leaf)) { throw "Existing environment file not found: $EnvFile" }
    # Compose evaluates even unused service settings on down; supply an URL only for this process.
    $env:RATFLEA_PUBLIC_URL = $LocalUrl
    & docker @Compose --profile local-https --profile worker --profile vault --profile dast down
    Assert-DockerExit "Could not stop the Light Core project."
    Write-Host "Light Core stopped. Database and evidence volumes preserved."
    return
  }

  if (-not (Test-Path -LiteralPath $EnvFile -PathType Leaf)) {
    if (Test-Path -LiteralPath $EnvFile) { throw "Expected an environment file, not a directory: $EnvFile" }
    if ($RepairDbAuth) { throw "Database repair requires the existing enterprise.env. Restore the original secret file; no new secrets were generated." }
    if (-not $LocalAuth) { throw "First installation: use -LocalAuth or configure $EnvFile for your OIDC provider." }
    $volumes = @(docker volume ls --format '{{.Name}}')
    Assert-DockerExit "Could not check existing database volumes."
    if ($volumes -contains "rat-flea-devsec-lite_pgdata") {
      throw "Existing Light Core database volume found without enterprise.env. Restore its original secrets before continuing; do not regenerate them."
    }
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    function New-Secret([int]$n) {
      $b = New-Object byte[] $n
      $rng.GetBytes($b)
      return ([Convert]::ToBase64String($b)).TrimEnd("=").Replace("+", "-").Replace("/", "_")
    }
    try {
      $key = New-Object byte[] 32
      $rng.GetBytes($key)
      @(
        "RATFLEA_DB_OWNER_PASSWORD=$(New-Secret 24)"
        "RATFLEA_DB_APP_PASSWORD=$(New-Secret 24)"
        "RATFLEA_SESSION_SECRET=$(New-Secret 48)"
        "RATFLEA_API_KEY_PEPPER=$(New-Secret 48)"
        "RATFLEA_EVIDENCE_SIGNING_KEY=$([Convert]::ToBase64String($key))"
        "RATFLEA_PUBLIC_URL=$LocalUrl"
      ) | Set-Content -LiteralPath $EnvFile -Encoding ascii
    } finally { $rng.Dispose() }
    Write-Host "Generated new Light Core secrets in the git-ignored $EnvFile."
  }

  if ($AiProvider) {
    # Write the AI model configuration into enterprise.env so the API container reads it. Enables the
    # AI features (Explain & fix, triage, Ask) and reading an uploaded architecture diagram for the
    # design-stage threat model. The key value is read from a host environment variable so it never
    # appears on the command line, and stored in the git-ignored env file alongside the other secrets.
    if (-not (Test-Path -LiteralPath $EnvFile -PathType Leaf)) { throw "AI configuration needs $EnvFile; run once with -LocalAuth first to create it." }
    if ($AiProvider -eq "azure_openai" -and -not $AiEndpoint) { throw "-AiProvider azure_openai requires -AiEndpoint https://<resource>.openai.azure.com" }
    # ollama is a key-less local model server. The API runs in a container, so reach the host's Ollama via
    # host.docker.internal unless an endpoint was given (use http://ollama:11434 if you run it as a service).
    if ($AiProvider -eq "ollama" -and -not $AiEndpoint) { $AiEndpoint = "http://host.docker.internal:11434" }
    $aiKey = ""
    if ($AiKeyEnv) {
      foreach ($scope in @("Process", "User", "Machine")) {
        if ([string]::IsNullOrWhiteSpace($aiKey)) { $aiKey = [Environment]::GetEnvironmentVariable($AiKeyEnv, $scope) }
      }
      if ([string]::IsNullOrWhiteSpace($aiKey)) { throw "Host environment variable '$AiKeyEnv' is empty. Set it to your API key first, e.g.  `$env:$AiKeyEnv = 'sk-...'  then re-run." }
    } elseif ($AiProvider -notin @("local", "ollama", "builtin")) {
      throw "-AiProvider $AiProvider needs an API key: pass -AiKeyEnv <HOST_ENV_VAR_NAME> naming a host variable that holds it (never the key itself)."
    }
    Set-EnvVar $EnvFile "RATFLEA_AI_PROVIDER" $AiProvider
    if ($AiModel)    { Set-EnvVar $EnvFile "RATFLEA_AI_MODEL" $AiModel }
    if ($AiEndpoint) { Set-EnvVar $EnvFile "RATFLEA_AI_ENDPOINT" $AiEndpoint }
    if ($aiKey) {
      Set-EnvVar $EnvFile "RATFLEA_AI_KEY" $aiKey
      Set-EnvVar $EnvFile "RATFLEA_AI_KEY_REF" "env://RATFLEA_AI_KEY"
    }
    $modelNote = if ($AiModel) { " (model $AiModel)" } else { " (provider default model)" }
    Write-Host "AI provider '$AiProvider'$modelNote written to $EnvFile. AI features and diagram-based threat modelling are enabled on the next start." -ForegroundColor Green
    if ($AiProvider -eq "ollama") {
      $omodel = if ($AiModel) { $AiModel } else { "llava" }
      Write-Host "Ollama is key-less and runs locally. Make sure it is running on the host and the model is pulled:" -ForegroundColor Yellow
      Write-Host "    ollama serve                 # if it is not already running"
      Write-Host "    ollama pull $omodel          # lightweight vision model (lighter: moondream; better diagrams: llama3.2-vision, qwen2.5vl)"
      Write-Host "Endpoint $AiEndpoint - the API container reaches the host's Ollama via host.docker.internal."
    }
    if ($AiProvider -eq "builtin") {
      $bmodel = if ($AiModel) { $AiModel } else { "moondream2" }
      Write-Host "Built-in in-process model '$bmodel' - no server, no key. It needs the llama-cpp-python wheel in the API image" -ForegroundColor Yellow
      Write-Host "(rebuild with it installed) and downloads the GGUF weights (~1.7 GB for moondream2) on first use."
      Write-Host "Set RATFLEA_AI_MODEL_DIR to a mounted path so the weights persist across restarts, e.g. in enterprise.env:"
      Write-Host "    RATFLEA_AI_MODEL_DIR=/var/lib/ratflea/models"
    }
  }

  if ($LocalAuth) {
    if (-not (Test-Path -LiteralPath $LocalIdP -PathType Leaf)) { throw "Bundled local identity YAML is missing: $LocalIdP. Update the repository." }
    # An explicit local evaluation mode: never modify, replace or delete an existing custom OIDC file.
    # Environment variables take precedence over --env-file for Compose interpolation.
    $env:RATFLEA_IDP_FILE = "./config/backend/identity-providers.lite-local.yaml"
    $env:RATFLEA_PUBLIC_URL = $LocalUrl
    $env:RATFLEA_LOCAL_AUTH = "1"
    $Compose += @("--profile", "local-https")
    Write-Host "Local account sign-in selected; any old OIDC mount is ignored for this startup, not changed."
  }
  if ($Build) {
    $env:RATFLEA_LITE_IMAGE = "ratflea-platform:local"
    Write-Host "Building the Community platform image from source. The first build compiles the bundled scanners and takes about 30-60 minutes; later runs are fast."
    # Warm the base images first. BuildKit's in-build metadata fetch has a short deadline, so a slow or
    # rate-limited Docker Hub makes the build fail before it starts (DeadlineExceeded on golang/python).
    # Pulling them here, with retries, serves them from the local cache during the build and turns a
    # transient registry timeout into a clear, early message instead of a failure minutes in.
    $dockerfile = Get-Content -LiteralPath (Join-Path $Root "Dockerfile") -Raw
    $pyBase = if ($dockerfile -match '(?m)^ARG\s+PY_BASE=(\S+)') { $Matches[1] } else { "python:3.12-slim" }
    $goBase = if ($dockerfile -match '(?m)^FROM\s+(golang:\S+)') { $Matches[1] } else { "golang:1.27-alpine" }
    foreach ($img in @($goBase, $pyBase)) {
      $pulled = $false
      for ($i = 1; $i -le 3; $i++) {
        Write-Host "Pulling base image $img (attempt $i/3)..."
        & docker pull $img 2>&1 | ForEach-Object { "$_" } | Out-Host
        if ($LASTEXITCODE -eq 0) { $pulled = $true; break }
        if ($i -lt 3) { Start-Sleep -Seconds (10 * $i) }
      }
      if (-not $pulled) {
        throw "Could not pull base image '$img' from Docker Hub after 3 attempts. This is a registry/network issue, not a build error: check your internet, VPN or proxy, and if you have hit Docker Hub's anonymous pull rate limit run 'docker login' first. Then re-run with -Build. No containers or volumes were changed."
      }
    }
    $buildCompose = $Compose + @("-f", (Join-Path $Root "docker-compose.build.yml"))
    $oldPref = $ErrorActionPreference; $ErrorActionPreference = "Continue"
    & docker @buildCompose build ratflea-api 2>&1 | ForEach-Object { "$_" } | Out-Host; $bc = $LASTEXITCODE
    $ErrorActionPreference = $oldPref
    if ($bc -ne 0) { throw "Image build failed - see the output above. No containers or volumes were changed." }
  } elseif (-not [string]::IsNullOrWhiteSpace($Image)) { $env:RATFLEA_LITE_IMAGE = $Image }
  if ($ApiPort -gt 0) { $env:RATFLEA_LITE_API_PORT = "$ApiPort" }

  # Validate the effective bind source before Compose starts any container.
  # Resolved config contains credentials, so retain it in memory; never print it.
  $configJson = (& docker @Compose config --format json) -join [Environment]::NewLine
  Assert-DockerExit "Invalid Compose configuration. Check enterprise.env (do not rotate existing database secrets)."
  $config = $configJson | ConvertFrom-Json
  $mount = @($config.services.'ratflea-api'.volumes | Where-Object { $_.target -eq "/etc/ratflea/identity-providers.yaml" })
  if ($mount.Count -ne 1 -or $mount[0].type -ne "bind" -or -not (Test-Path -LiteralPath $mount[0].source -PathType Leaf)) {
    $source = if ($mount.Count) { $mount[0].source } else { "(not configured)" }
    throw "Identity provider mount must be a YAML file, not a directory or missing path: $source. Supply a real OIDC YAML or explicitly use -LocalAuth. No existing files were changed."
  }
  $publicUrl = $config.services.'ratflea-api'.environment.RATFLEA_PUBLIC_URL
  if ($publicUrl -notmatch '^https://') { throw "RATFLEA_PUBLIC_URL must be an HTTPS URL for secure sign-in cookies. Use -LocalAuth for local HTTPS or configure your TLS proxy." }
  $port = @($config.services.'ratflea-api'.ports | Where-Object { $_.target -eq 8080 })[0].published
  if (-not $port) { throw "Could not resolve the API's loopback port." }

  # Verify the exact platform image before touching the database or starting migrations.
  # This inspects the bundled backend without launching the application or passing any secrets.
  $platformImage = $config.services.'ratflea-api'.image
  if (-not $platformImage -or $config.services.migrate.image -ne $platformImage) {
    throw "API and migrations must use the same platform image."
  }
  $platformImage = Resolve-PlatformImage -Reference $platformImage -Offline:($Offline -or $Build)
  $env:RATFLEA_LITE_IMAGE = $platformImage
  $env:RATFLEA_PLATFORM_PULL_POLICY = "missing" # pulled once above; all platform services use that same reference
  Write-Host "Light Core platform image: $platformImage"
  if ($LocalAuth) {
    Write-Host "Checking local sign-in support in the selected image..."
    $probe = "from pathlib import Path; import sys; s = Path('/opt/ratflea/backend/app/auth/service.py').read_text(); sys.exit(0 if all(p in s for p in ('/local/config','/local/login','/local/register')) else 2)"
    & docker run --rm --pull never --network none --read-only --cap-drop ALL --security-opt no-new-privileges --entrypoint python $platformImage -c $probe
    if ($LASTEXITCODE -ne 0) {
      throw "The selected prebuilt image could not be pulled or does not include local account support: $platformImage. Check registry access or use -Image with a compatible published tag. No database changes attempted."
    }
  }

  # Read the current repository helper on the host instead of binding a single file
  # into a long-lived container. Git checkout/pull can replace the host inode on
  # Windows and leave Docker Desktop with a stale file handle.
  $dbAuthPath = Join-Path $Root "deploy/compose/postgres-db-auth.sh"
  if (-not (Test-Path -LiteralPath $dbAuthPath -PathType Leaf)) {
    throw "Database authentication helper missing: $dbAuthPath. Update the repository."
  }
  $dbAuthBody = [IO.File]::ReadAllText($dbAuthPath)
  if ([string]::IsNullOrWhiteSpace($dbAuthBody)) { throw "Database authentication helper is empty: $dbAuthPath." }

  # Preserve an active worker across migrations or explicit database credential repair.
  $runningWorker = @(& docker @Compose --profile worker ps --status running --services)
  Assert-DockerExit "Could not inspect existing Light Core services."
  if ($runningWorker -contains "ratflea-worker" -and $env:COMPOSE_PROFILES -notmatch "(^|,)worker(,|$)") { $Compose += @("--profile", "worker") }

  # Start and authenticate PostgreSQL before launching migrations. Health alone does not verify credentials.
  Write-Host "Starting PostgreSQL and checking database accounts..."
  & docker @Compose up -d --wait --wait-timeout 600 postgres
  Assert-DockerExit "PostgreSQL did not become healthy. Review postgres logs; no password changes attempted."
  # Use stdin, strip Windows CRLF, and retain the helper's original exit status.
  $dbAuthBody | & docker @Compose exec -T postgres sh -c "tr -d '\r' | sh -s -- check"
  $dbStatus = $LASTEXITCODE
  if ($dbStatus -eq 10) {
    if (-not $RepairDbAuth) {
      throw "Existing database passwords do not match enterprise.env. Restore the original credentials, or for a dedicated local installation rerun with -LocalAuth -RepairDbAuth -TrustLocalCA. No database changes made."
    }
    Write-Host "Explicit database credential repair selected. Stopping Light Core API/worker before synchronizing only mismatched passwords."
    & docker @Compose --profile worker stop ratflea-api ratflea-worker
    Assert-DockerExit "Could not stop the database clients; no password changes attempted."
    $dbAuthBody | & docker @Compose exec -T postgres sh -c "tr -d '\r' | sh -s -- repair"
    Assert-DockerExit "Database credential repair did not complete. Inspect the message above; do not delete volumes. No roles or permissions were changed."
  } elseif ($dbStatus -ne 0) {
    throw "Database preflight failed for a reason other than a password mismatch. If Docker reports a stale mount, run start-lite.ps1 -Stop, then start again. Review postgres logs; no repair attempted."
  }
  & docker @Compose up -d
  Assert-DockerExit "Light Core failed to start. Review migrate and ratflea-api logs; database authentication preflight succeeded."
  # A changed mount/profile causes Compose to recreate the API; never reset data or rebuild the image.
  Write-Host "Waiting for API health on localhost:$port..."
  $ready = $false
  for ($i = 0; $i -lt 60; $i++) {
    try {
      $health = Invoke-RestMethod -Uri "http://127.0.0.1:$port/api/health" -TimeoutSec 3
      if ($health.mode -eq "enterprise") { $ready = $true; break }
    } catch { }
    Start-Sleep -Seconds 2
  }
  if (-not $ready) {
    & docker @Compose logs --no-color --tail 50 migrate ratflea-api
    throw "Light Core API did not become healthy."
  }
  if ($LocalAuth) {
    try {
      $authConfig = Invoke-RestMethod -Uri "http://127.0.0.1:$port/auth/local/config" -TimeoutSec 5
    } catch {
      throw "The API is healthy, but the local-authentication endpoint failed on image $platformImage. Check ratflea-api logs and the API port. The database and evidence volumes are preserved. Original error: $($_.Exception.Message)"
    }
    if (-not $authConfig.enabled) { throw "The running image does not enable built-in local authentication. Update to a supported published image, or use configured OIDC." }
    if (-not $authConfig.registration) { Write-Warning "Workspace registration is disabled in this deployment; use an existing account." }
    # Copy only the public Caddy CA certificate, never its private key. Trust is an explicit opt-in.
    $cert = Join-Path $env:TEMP "ratflea-lite-local-ca.crt"
    if (Test-Path -LiteralPath $cert) { Remove-Item -LiteralPath $cert }
    $caReady = $false
    for ($i = 0; $i -lt 20; $i++) {
      & docker @Compose exec -T edge-local test -f /data/caddy/pki/authorities/local/root.crt
      if ($LASTEXITCODE -eq 0) { $caReady = $true; break }
      Start-Sleep -Seconds 2
    }
    if (-not $caReady) { throw "Local HTTPS CA is not ready. Check edge-local logs and retry." }
    & docker @Compose cp "edge-local:/data/caddy/pki/authorities/local/root.crt" $cert
    Assert-DockerExit "Local HTTPS certificate is not ready; check edge-local logs and retry."
    if ($TrustLocalCA) {
      $thumb = (New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 $cert).Thumbprint
      if (-not (Get-ChildItem Cert:\CurrentUser\Root | Where-Object Thumbprint -eq $thumb)) {
        Import-Certificate -FilePath $cert -CertStoreLocation Cert:\CurrentUser\Root | Out-Null
      }
      Write-Host "Trusted the Light Core local CA for the current Windows user."
      $tlsHealth = Invoke-RestMethod -Uri "$LocalUrl/api/health" -TimeoutSec 10
      if ($tlsHealth.mode -ne "enterprise") { throw "HTTPS health check did not reach the Light Core API." }
    } else {
      Write-Host "To use HTTPS without a browser warning, rerun with -TrustLocalCA, or trust this public certificate: $cert"
    }
  }
  Write-Host "Light Core is running: $publicUrl"
  Write-Host "API health: http://127.0.0.1:$port/api/health"
} finally {
  foreach ($name in $Original.Keys) {
    [Environment]::SetEnvironmentVariable($name, $Original[$name], "Process")
  }
  Pop-Location
}
