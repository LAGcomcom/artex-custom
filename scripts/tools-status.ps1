# tools-status.ps1
# Report the local tools slot status. Offline only: no network access, no downloads.
[CmdletBinding()]
param(
    [string]$Root
)

$ErrorActionPreference = 'Stop'

if ([string]::IsNullOrWhiteSpace($Root)) {
    $scriptDir = $PSScriptRoot
    if ([string]::IsNullOrWhiteSpace($scriptDir)) {
        $scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
    }
    $Root = Split-Path -Parent $scriptDir
}

$toolsRoot = Join-Path $Root 'data\tools'
$slots = [ordered]@{
    'bin'       = Join-Path $toolsRoot 'bin'
    'data'      = Join-Path $toolsRoot 'data'
    'manifests' = Join-Path $toolsRoot 'manifests'
    'cache'     = Join-Path $toolsRoot 'cache'
}

function Format-Megabytes {
    param([long]$Bytes)
    return ('{0:N2} MB' -f ($Bytes / 1MB))
}

Write-Output '=== 插槽状态 ==='
$totalBytes = [long]0
$binCount = 0
foreach ($name in $slots.Keys) {
    $path = $slots[$name]
    if (Test-Path -LiteralPath $path -PathType Container) {
        $files = @(Get-ChildItem -LiteralPath $path -Recurse -File -Force -ErrorAction SilentlyContinue |
            Where-Object { $_.Name -ne '.gitkeep' })
        $bytes = [long]0
        foreach ($f in $files) { $bytes += $f.Length }
        $totalBytes += $bytes
        if ($name -eq 'bin') { $binCount = $files.Count }
        Write-Output ('  {0,-9} 存在    文件 {1}    占用 {2}' -f $name, $files.Count, (Format-Megabytes $bytes))
    }
    else {
        Write-Output ('  {0,-9} 缺失（空槽，未创建）' -f $name)
    }
}
Write-Output ('  bin 文件数: {0}' -f $binCount)
Write-Output ('  总占用: {0}' -f (Format-Megabytes $totalBytes))

Write-Output ''
Write-Output '=== 已发现可执行文件 ==='
$binPath = $slots['bin']
$exeExtensions = @('.exe', '.cmd', '.bat', '.com', '.ps1')
$found = @()
if (Test-Path -LiteralPath $binPath -PathType Container) {
    $found = @(Get-ChildItem -LiteralPath $binPath -File -Force -ErrorAction SilentlyContinue |
        Where-Object { $exeExtensions -contains $_.Extension.ToLowerInvariant() } |
        Sort-Object Name)
}
if ($found.Count -eq 0) {
    Write-Output '  （无：bin 目录为空或没有可执行文件）'
}
else {
    foreach ($file in $found) {
        $displayName = $file.BaseName
        $version = ''
        $manifestPath = Join-Path $slots['manifests'] ($file.BaseName + '.json')
        if (Test-Path -LiteralPath $manifestPath -PathType Leaf) {
            try {
                $manifest = Get-Content -LiteralPath $manifestPath -Raw -Encoding UTF8 | ConvertFrom-Json
                if ($manifest.name) { $displayName = [string]$manifest.name }
                if ($manifest.version) { $version = ' v' + [string]$manifest.version }
            }
            catch { }
        }
        Write-Output ('  {0}{1}  ->  {2}' -f $displayName, $version, $file.FullName)
    }
}

Write-Output ''
Write-Output '=== README 提示 ==='
Write-Output '  放置：把可执行文件直接放进 data\tools\bin\，命令名即为文件名（PATH 已前置）。'
Write-Output '  元数据：在 data\tools\manifests\ 放同名 .json（name/entrypoint/version/sha256/notes）。'
Write-Output '  详情：data\tools\README.md'
Write-Output '  状态检查：powershell -File scripts\tools-status.ps1'

exit 0
