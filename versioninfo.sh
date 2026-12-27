#!/usr/bin/env bash
# 生成带 版本信息 + 图标 + manifest 的资源 syso（每个架构一份）
set -euo pipefail
cd "$(dirname "$0")"
GVI=${GVI:-$(go env GOPATH)/bin/goversioninfo}
# 版本信息与图标写在 versioninfo.json，图标为 assets/app.ico

arch="$1"   # amd64 | 386
case "$arch" in
  amd64) "$GVI" -64 -manifest app.manifest -o resource_windows_amd64.syso versioninfo.json ;;
  386)   "$GVI" -manifest app-win7.manifest -o resource_windows_386.syso versioninfo.json ;;
  amd64-win7) "$GVI" -64 -manifest app-win7.manifest -o resource_windows_amd64.syso versioninfo.json ;;
  *) echo "用法: $0 amd64|386|amd64-win7"; exit 2 ;;
esac
echo "资源已生成：arch=$arch"
