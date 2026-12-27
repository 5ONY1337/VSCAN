<#
  生成自签名代码签名证书并给 dist 下 exe 签名（内部测试用）
  注意：自签名证书对方不信任，SmartScreen 仍会提示；目标机需要把证书导入
        "受信任的根证书颁发机构" 与 "受信任的发布者" 才不提示。
#>
param(
    [string]$Subject = "CN=vscan internal, O=vscan, C=CN",
    [string]$OutPfx = "vscan-selfsigned.pfx",
    [string]$Password = "vscan",
    [string]$DistDir = (Join-Path (Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)) "dist")
)

$cert = New-SelfSignedCertificate -Type CodeSigningCert -Subject $Subject `
    -KeyUsage DigitalSignature -FriendlyName "vscan internal signing" `
    -CertStoreLocation "Cert:\CurrentUser\My" `
    -TextExtension @("2.5.29.37={text}1.3.6.1.5.5.7.3.3", "2.5.29.19={text}")

$pwd = ConvertTo-SecureString -String $Password -Force -AsPlainText
Export-PfxCertificate -Cert $cert -FilePath $OutPfx -Password $pwd | Out-Null
Write-Host "证书已生成并导出：$OutPfx（密码 $Password）" -ForegroundColor Green
Write-Host "指纹：$($cert.Thumbprint)"

& (Join-Path $PSScriptRoot "sign.ps1") -Thumbprint $cert.Thumbprint -DistDir $DistDir

Write-Host ""
Write-Host "目标机信任步骤（管理员）：" -ForegroundColor Cyan
Write-Host "  Import-Certificate -FilePath vscan-selfsigned.cer -CertStoreLocation Cert:\LocalMachine\Root"
Write-Host "  Import-Certificate -FilePath vscan-selfsigned.cer -CertStoreLocation Cert:\LocalMachine\TrustedPublisher"
