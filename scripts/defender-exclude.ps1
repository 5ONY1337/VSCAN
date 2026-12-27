#Requires -RunAsAdministrator
<#
  为 vscan 添加 Defender 排除项（只在你自己的机器上执行）
  作用：避免实时监控把扫描器与下载的 nuclei 引擎当成可疑程序反复查杀
  用法：powershell -ExecutionPolicy Bypass -File scripts\defender-exclude.ps1 -Path "C:\Tools\vscan"
#>
param(
    [string]$Path = (Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path))
)

if (-not (Test-Path -LiteralPath $Path)) {
    Write-Host "路径不存在：$Path" -ForegroundColor Red
    exit 1
}

Add-MpPreference -ExclusionPath $Path
Add-MpPreference -ExclusionPath (Join-Path $Path "data")
Add-MpPreference -ExclusionProcess "vscan.exe"
Add-MpPreference -ExclusionProcess "nuclei.exe"

Write-Host "已为以下路径添加 Defender 排除：" -ForegroundColor Green
Write-Host "  $Path"
Write-Host "  $(Join-Path $Path 'data')"
Write-Host "进程排除：vscan.exe / nuclei.exe"
Write-Host ""
Write-Host "当前排除列表：" -ForegroundColor Cyan
(Get-MpPreference).ExclusionPath
Write-Host ""
Write-Host "撤销：Remove-MpPreference -ExclusionPath '$Path'" -ForegroundColor DarkGray
