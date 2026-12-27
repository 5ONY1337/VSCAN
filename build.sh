#!/usr/bin/env bash
# vscan 构建脚本（在 Linux 云主机上交叉编译出 Windows exe）
set -euo pipefail
cd "$(dirname "$0")"

mkdir -p dist

echo "[1/3] 生成资源（版本信息 + 图标 + manifest）"
bash ./versioninfo.sh amd64

echo "[2/3] 交叉编译 Win64"
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build \
  -trimpath \
  -ldflags "-s -w -H=windowsgui -X main.buildStamp=$(date +%Y%m%d-%H%M)" \
  -o dist/vscan.exe .

echo "[3/3] 完成"
ls -lh dist/vscan.exe
