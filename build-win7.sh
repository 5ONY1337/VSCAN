#!/usr/bin/env bash
# Win7 / Win8 兼容构建：Go 1.20.14 是最后一个支持 Win7 的版本
# 产出 dist/vscan-win7-amd64.exe 与 dist/vscan-win7-386.exe
set -euo pipefail
cd "$(dirname "$0")"

GO120=${GO120:-/home/user/toolchains/go1.20.14/bin/go}
export PATH="$(dirname "$GO120"):$PATH"
STAMP=$(date +%Y%m%d-%H%M)
# GOPATH 优先沿用环境变量，其次 HOME/go（CI 与本地都能用），最后才回落到开发机路径
export GOPATH=${GOPATH:-${HOME:-/home/user}/go}
export GOMODCACHE="$GOPATH/pkg/mod"
mkdir -p "$GOMODCACHE"
export CGO_ENABLED=0 GOOS=windows

mkdir -p dist

echo "[1/4] 生成 amd64 资源（Win7 版 manifest：无 2016 DPI 节点）"
bash ./versioninfo.sh amd64-win7

echo "[2/4] 编译 Win7 x64"
GOARCH=amd64 "$GO120" build -trimpath \
  -ldflags "-s -w -H=windowsgui -X main.buildStamp=$STAMP" \
  -o dist/vscan-win7-amd64.exe .

echo "[3/4] 生成 386 资源并编译 Win7 x86"
bash ./versioninfo.sh 386
GOARCH=386 "$GO120" build -trimpath \
  -ldflags "-s -w -H=windowsgui -X main.buildStamp=$STAMP" \
  -o dist/vscan-win7-386.exe .

echo "[4/4] 完成"
ls -lh dist/vscan-win7-*.exe
"$GO120" version -m dist/vscan-win7-amd64.exe | head -5 || true
