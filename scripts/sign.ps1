<#
  用代码签名证书给三个 exe 签名（EV/OV 证书或企业内部证书均可）
  用法：
    .\scripts\sign.ps1 -Thumbprint 1A2B3C...            # 用证书存储里的证书
    .\scripts\sign.ps1 -Pfx cert.pfx -Password pass      # 用 pfx 文件
  说明：签名只降低"未知发布者"提示与部分引擎的启发式评分，不能保证 100% 不误报。
#>
param(
    [string]$Thumbprint,
    [string]$Pfx,
    [string]$Password,
    [string]$DistDir = (Join-Path (Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)) "dist")
)

$signtool = @(
    "$env:ProgramFiles(x86)\Windows Kits\10\bin\x64\signtool.exe",
    "$env:ProgramFiles(x86)\Windows Kits\10\bin\10.0.22621.0\x64\signtool.exe",
    "$env:ProgramFiles\Windows Kits\10\bin\x64\signtool.exe"
) | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1

if (-not $signtool) {
    $signtool = (Get-ChildItem "$env:ProgramFiles(x86)\Windows Kits\10\bin" -Recurse -Filter signtool.exe -ErrorAction SilentlyContinue |
        Where-Object { $_.FullName -match 'x64' } | Select-Object -First 1).FullName
}
if (-not $signtool) { Write-Host "未找到 signtool.exe，请安装 Windows SDK" -ForegroundColor Red; exit 1 }

$exes = Get-ChildItem -LiteralPath $DistDir -Filter *.exe
if (-not $exes) { Write-Host "dist 下没有 exe" -ForegroundColor Red; exit 1 }

foreach ($e in $exes) {
    if ($Pfx) {
        & $signtool sign /fd SHA256 /f $Pfx /p $Password /tr http://timestamp.digicert.com /td SHA256 $e.FullName
    } else {
        & $signtool sign /fd SHA256 /sha1 $Thumbprint /tr http://timestamp.digicert.com /td SHA256 $e.FullName
    }
    if ($LASTEXITCODE -eq 0) { Write-Host "已签名：$($e.Name)" -ForegroundColor Green }
    else { Write-Host "签名失败：$($e.Name)" -ForegroundColor Red }
}
