#!/bin/bash

IMAGE="bkimminich/juice-shop:latest"
JUICE_OUT="juice_image_scan.json"
NGINX_IMAGE="nginx:latest"
NGINX_OUT="nginx_image_scan.json"
ROOTFS_DIR="juice_rootfs"
ROOTFS_OUT="juice_rootfs_scan.json"

echo "[*] Checking environment..."
trivy --version
docker --version
docker info | grep -i server

echo "[*] Pulling Juice Shop image..."
docker pull "$IMAGE"

echo "[*] Verifying Juice Shop image..."
docker images | grep juice

echo "[*] Static scan - Juice Shop..."
trivy image --severity CRITICAL,HIGH,MEDIUM,LOW --format json -o "$JUICE_OUT" "$IMAGE"

echo "[*] Verifying Juice Shop scan output..."
ls -lh "$JUICE_OUT"

echo "[+] Juice Shop severity summary:"
jq '[.Results[].Vulnerabilities[]? | .Severity] | group_by(.) | map({severity: .[0], count: length})' "$JUICE_OUT"

echo "[+] Juice Shop component analysis:"
jq '.Results[] | {Target: .Target, Type: .Type, VulnCount: (.Vulnerabilities | length)}' "$JUICE_OUT"

echo "[+] Juice Shop High/Critical count in Node packages:"
jq '.Results[] | select(.Type=="node-pkg") | .Vulnerabilities[] | select(.Severity=="CRITICAL" or .Severity=="HIGH") | .Severity' "$JUICE_OUT" | wc -l

echo "[*] Verifying nginx image..."
docker images | grep nginx

echo "[*] Static scan - nginx..."
trivy image --severity CRITICAL,HIGH,MEDIUM,LOW --format json -o "$NGINX_OUT" "$NGINX_IMAGE"

echo "[+] nginx severity summary:"
jq '[.Results[].Vulnerabilities[]? | .Severity] | group_by(.) | map({severity: .[0], count: length})' "$NGINX_OUT"

echo "[+] nginx component analysis:"
jq '.Results[] | {Target: .Target, Type: .Type, VulnCount: (.Vulnerabilities | length)}' "$NGINX_OUT"

echo "[+] nginx High/Critical count:"
jq '.Results[].Vulnerabilities[] | select(.Severity=="CRITICAL" or .Severity=="HIGH") | .Severity' "$NGINX_OUT" | wc -l

echo "[*] Checking running containers..."
docker ps

echo "[*] Exporting running Juice Shop container filesystem..."
docker export juice-shop -o juice-runtime.tar

echo "[*] Root filesystem scan..."
mkdir -p "$ROOTFS_DIR"
tar -xf juice-runtime.tar -C "$ROOTFS_DIR"
trivy rootfs --format json -o "$ROOTFS_OUT" "$ROOTFS_DIR"

echo "[*] Verifying rootfs outputs..."
ls -lh juice-runtime.tar "$ROOTFS_OUT"

echo "[+] Rootfs severity summary:"
jq '[.Results[].Vulnerabilities[]? | .Severity] | group_by(.) | map({severity: .[0], count: length})' "$ROOTFS_OUT"

echo "[*] Patch availability analysis..."
jq '.Results[].Vulnerabilities[]? | select(.Status=="affected" and .FixedVersion != null) | .Severity' "$JUICE_OUT" | wc -l
jq '.Results[].Vulnerabilities[]? | select(.FixedVersion != null and .FixedVersion != "") | .Severity' "$JUICE_OUT" | wc -l
jq '.Results[].Vulnerabilities[]? | select((.Severity=="CRITICAL" or .Severity=="HIGH") and .FixedVersion != null and .FixedVersion != "") | .Severity' "$JUICE_OUT" | wc -l

echo "[+] Sample High/Critical vulnerabilities:"
jq '.Results[].Vulnerabilities[]? | select(.Severity=="CRITICAL" or .Severity=="HIGH") | {PkgName, VulnerabilityID, Severity, Title, InstalledVersion, FixedVersion}' "$JUICE_OUT" | head -n 60

echo "[*] Secret scanning..."
trivy image --scanners secret "$IMAGE"

echo "[!] Script complete."
