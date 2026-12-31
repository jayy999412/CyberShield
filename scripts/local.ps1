$ErrorActionPreference = 'Stop'
$root = (Resolve-Path -LiteralPath "$PSScriptRoot\..").Path
if ($root -ne 'C:\CyberShield-TS') { throw 'Unexpected project location' }
$cache = Join-Path $root '.cache'
$env:PLAYWRIGHT_BROWSERS_PATH = Join-Path $cache 'browsers'
$env:npm_config_cache = Join-Path $cache 'npm'
$env:npm_config_userconfig = Join-Path $cache 'empty.npmrc'
$env:npm_package_config_node_gyp_devdir = Join-Path $cache 'node-gyp'
$env:XDG_CACHE_HOME = $cache
$env:TEMP = Join-Path $cache 'temp'
$env:TMP = $env:TEMP
$env:PRISMA_HIDE_UPDATE_MESSAGE = '1'
$env:CHECKPOINT_DISABLE = '1'
[void][IO.Directory]::CreateDirectory($env:TEMP)
