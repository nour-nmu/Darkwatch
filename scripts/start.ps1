# Starts Dark Watch in Docker. Called by start.cmd; also works in PowerShell 7 on Linux and macOS.
# After the first start it needs no internet.
param([switch]$Rebuild, [switch]$NoBrowser)

$ErrorActionPreference = "Stop"
Set-Location (Split-Path $PSScriptRoot)

function Stop-WithMessage([string]$Message) {
    Write-Host "`n$Message" -ForegroundColor Red
    exit 1
}

function Test-Command([scriptblock]$Command) {
    # Windows PowerShell turns redirected error output into an exception under "Stop".
    $ErrorActionPreference = "Continue"
    & $Command *> $null
    return $LASTEXITCODE -eq 0
}

# 1. Tools
foreach ($tool in "docker", "git") {
    if (-not (Get-Command $tool -ErrorAction SilentlyContinue)) {
        Stop-WithMessage "$tool is not installed. See docs\web-app.md."
    }
}
if (-not (Test-Command { docker info })) {
    Stop-WithMessage "Docker is not running. Open Docker Desktop, wait until it says it is running, and try again."
}

# 2. Settings: random passwords for this computer. Values that are already there stay.
function New-Secret { [guid]::NewGuid().ToString("N") + [guid]::NewGuid().ToString("N") }
$isNew = -not (Test-Path .env)
$settings = if ($isNew) { "" } else { Get-Content .env -Raw }
$missing = @()
if ($settings -notmatch "(?m)^POSTGRES_PASSWORD=\S") { $missing += "POSTGRES_PASSWORD=$(New-Secret)" }
if ($settings -notmatch "(?m)^DARKWATCH_SCANNER_TOKEN=\S") { $missing += "DARKWATCH_SCANNER_TOKEN=$(New-Secret)" }
if ($isNew) { $missing += "POSTGRES_PORT=55432" }  # 5432 is often taken by an installed PostgreSQL
if ($missing) { Add-Content .env -Value (@("") + $missing) -Encoding ascii }

# 3. Vers, at the exact commit this version of Dark Watch was tested with
$commit = (Get-Content vers.ref -Raw).Trim()
if (-not (Test-Path .vers)) {
    git clone --quiet https://github.com/nour-nmu/vers.git .vers
    if ($LASTEXITCODE -ne 0) { Stop-WithMessage "Vers could not be downloaded. Check the internet connection and your GitHub sign-in." }
}
if ((git -C .vers rev-parse HEAD) -ne $commit) {
    if (-not (Test-Command { git -C .vers cat-file -e "$commit^{commit}" })) { git -C .vers fetch --quiet origin $commit }
    git -C .vers -c advice.detachedHead=false checkout --quiet $commit
    if ($LASTEXITCODE -ne 0) { Stop-WithMessage "Vers commit $commit could not be loaded." }
}

# 4. Build only when the code changed: a build needs internet, a start does not
$version = "$(git rev-parse HEAD) $commit"
$stamp = ".vers/.built"
$built = (Test-Path $stamp) -and (Get-Content $stamp -Raw).Trim() -eq $version
if ($Rebuild -or -not $built) {
    Write-Host "Building Dark Watch. The first time takes several minutes ..."
    docker compose build
    if ($LASTEXITCODE -ne 0) { Stop-WithMessage "The build failed. The last lines above say why; most often it is the internet connection." }
    Set-Content $stamp $version -Encoding ascii
}

# 5. Start. The database first: it may have been made earlier with another password.
docker compose up --detach --wait postgres
if ($LASTEXITCODE -eq 0) { docker compose exec -T postgres sh /set-password.sh }
if ($LASTEXITCODE -eq 0) { docker compose up --detach --wait }
if ($LASTEXITCODE -ne 0) {
    docker compose logs --tail 5 postgres init app worker scanner
    Stop-WithMessage "Dark Watch did not start. docs\web-app.md lists the usual reasons."
}
$address = "http://$(docker compose port app 8000)".Replace("127.0.0.1", "localhost")
Write-Host "`nDark Watch is running at $address" -ForegroundColor Green
Write-Host "Stop it with stop.cmd. Scan from the command line with: scan.cmd shop.lab.local"
if (-not $NoBrowser) { Start-Process $address }
