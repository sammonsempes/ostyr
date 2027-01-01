#!/usr/bin/env bash
# Usage: lab/images/build.sh [--force|--check] <image>   (LAB_FORCE_BUILD=1 is the same as --force; --check takes no lock, builds nothing, exits 0 only when up to date)
# Builds lab/images/<image>.pkr.hcl with Packer (QEMU, checksum-verified official media) and uploads it as base volume <image>.qcow2.
# When labs still use the current volume, the new one is installed as <image>-<fingerprint prefix>.qcow2 instead; lab/up.sh resolves the newest
# version and older unused versions are deleted (here and by lab/down.sh). The build date is recorded in volume <volume>.built.
# The fingerprint of the build inputs is recorded in volume <volume>.inputs; when it matches the newest version, nothing is rebuilt.
set -euo pipefail

source "$(dirname "${BASH_SOURCE[0]}")/../lib.sh"

force="${LAB_FORCE_BUILD:-0}"
check_only=0
if [[ "${1:-}" == "--force" ]]; then
    force=1
    shift
elif [[ "${1:-}" == "--check" ]]; then
    check_only=1
    shift
fi
image="${1:?usage: build.sh [--force|--check] <image>}"
[[ "$image" =~ ^[a-z0-9-]+$ ]] || die "invalid image name '$image'"
template="$LAB_DIR/images/$image.pkr.hcl"
[[ -f "$template" ]] || die "no template $template"
LAB_BUILD_LOCK_DIR="${LAB_BUILD_LOCK_DIR:-$HOME/.cache/ostyr-lab/build-locks}"
UBUNTU_CLOUDIMAGE_KEYRING="${UBUNTU_CLOUDIMAGE_KEYRING:-/usr/share/keyrings/ubuntu-cloudimage-keyring.gpg}"

upload_volume() {
    local name="$1" file="$2" format="$3"
    local size_bytes
    size_bytes="$(stat -c %s "$file")"
    virsh_lab vol-create-as "$LAB_POOL" "$name" "$size_bytes" --format "$format" >/dev/null
    virsh_lab vol-upload --pool "$LAB_POOL" "$name" "$file"
}

inputs_fingerprint() {
    local files=("$image.pkr.hcl")
    case "$image" in
        win11-26300|ws2022-dc) files+=(windows) ;;
        rocky-*) files+=("keys/$image.asc") ;;
        waf-crowdsec) files+=(../../deploy/compose/image/caddy ../../deploy/compose/config/crowdsec/hub-tree.tar) ;;
    esac
    [[ ! -d "$LAB_DIR/images/$image" ]] || files+=("$image")
    {
        (
            cd "$LAB_DIR/images"
            find "${files[@]}" -type f -print0 | xargs -0 sha256sum
            if [[ "$image" == "win11-26300" || "$image" == "ws2022-dc" ]]; then
                printf '%s  pins.tsv\n' "$(grep -v -P '^sysmon\t' pins.tsv | sha256sum | cut -d' ' -f1)"
            fi
        ) | LC_ALL=C sort -t' ' -k3
        if [[ "$image" == "datastore" ]]; then
            grep -P '^garage(-image)?\t' "$LAB_DIR/images/pins.tsv"
        fi
        if [[ "$image" == "rustdesk-relay" ]]; then
            grep -P '^rustdesk-' "$LAB_DIR/images/pins.tsv"
        fi
        if [[ "$image" == "waf-crowdsec" ]]; then
            grep -P '^waf-' "$LAB_DIR/images/pins.tsv"
        fi
    } | sha256sum | cut -d' ' -f1
}

work_dir="$(mktemp -d)"
trap 'chmod -R u+w "$work_dir" 2>/dev/null; rm -rf "$work_dir"' EXIT

image_is_current() {
    local inputs current
    inputs="$(inputs_fingerprint)"
    current="$(newest_base "$image")"
    [[ -n "$current" ]] &&
        virsh_lab vol-download --pool "$LAB_POOL" "$current.inputs" "$work_dir/stored-inputs" >/dev/null 2>&1 &&
        [[ "$(cat "$work_dir/stored-inputs")" == "$inputs" ]]
}

ensure_pool
if ((check_only)); then
    image_is_current
    exit $?
fi

mkdir -p "$LAB_BUILD_LOCK_DIR"
exec 9>"$LAB_BUILD_LOCK_DIR/$image.lock"
if ! flock -n 9; then
    log "waiting for another build of $image"
    flock 9
fi

inputs="$(inputs_fingerprint)"
if [[ "$force" != "1" ]] && image_is_current; then
    log "$image up to date (inputs $inputs), use --force to rebuild"
    exit 0
fi

ssh-keygen -q -t ed25519 -N '' -C "ostyr-packer-$image" -f "$work_dir/id_ed25519"

source "$LAB_DIR/images/iso-cache.sh"

prepare_windows() {
    local iso_name="$1"
    local virtio_iso
    iso_path="$(fetch_pinned "$iso_name")"
    virtio_iso="$(fetch_pinned virtio-win)"
    cloudbase_msi="$(fetch_pinned cloudbase-init)"
    mkdir -p "$work_dir/drivers"
    xorriso -osirrox on -indev "$virtio_iso" -extract /viostor "$work_dir/drivers/viostor" -extract /NetKVM "$work_dir/drivers/NetKVM" >"$work_dir/xorriso.log" 2>&1 ||
        die "cannot extract the virtio drivers from $virtio_iso"
    chmod -R u+rwX "$work_dir/drivers"
    build_password="Aa1-$(openssl rand -hex 12)"
    image_sum="sha256:$(pin_field "$iso_name" 2)"
    extra_vars=(-var "iso_path=$iso_path" -var "drivers_dir=$work_dir/drivers" -var "cloudbase_msi=$cloudbase_msi" -var "build_password=$build_password")
}

prepare_linux() {
    base_url="$(sed -n '/variable "image_base_url"/,/}/ s/^ *default *= *"\(.*\)"/\1/p' "$template")"
    image_file="$(sed -n 's/^ *iso_url *= *"\${var.image_base_url}\/\(.*\)"/\1/p' "$template")"
    [[ -n "$base_url" && -n "$image_file" ]] || die "cannot read image_base_url and iso_url from $template"
    fetch() {
        curl --fail --silent --show-error --location --output "$2" "$1"
    }

    verify_rocky() {
        local key="$1" sums_name="$2" sig_name="$3"
        fetch "$base_url/$sums_name" "$work_dir/sums"
        fetch "$base_url/$sig_name" "$work_dir/sums.sig"
        gpg --dearmor <"$LAB_DIR/images/keys/$key.asc" >"$work_dir/key.gpg"
        gpgv --keyring "$work_dir/key.gpg" "$work_dir/sums.sig" "$work_dir/sums" || die "checksum signature check failed"
        image_sum="sha256:$(sed -n "s/^SHA256 ($image_file) = \([0-9a-f]\{64\}\)\$/\1/p" "$work_dir/sums")"
    }

    case "$image" in
        ubuntu-*|zitadel|k3s-node|backup-server|attacker|datastore|rustdesk-relay|waf-crowdsec)
            fetch "$base_url/SHA256SUMS" "$work_dir/SHA256SUMS"
            fetch "$base_url/SHA256SUMS.gpg" "$work_dir/SHA256SUMS.gpg"
            gpgv --keyring "$UBUNTU_CLOUDIMAGE_KEYRING" "$work_dir/SHA256SUMS.gpg" "$work_dir/SHA256SUMS" || die "SHA256SUMS signature check failed"
            image_sum="sha256:$(awk -v file="*$image_file" '$2 == file {print $1}' "$work_dir/SHA256SUMS")"
            ;;
        rocky-9) verify_rocky rocky-9 "$image_file.CHECKSUM" "$image_file.CHECKSUM.asc" ;;
        rocky-8) verify_rocky rocky-8 CHECKSUM CHECKSUM.sig ;;
        debian-*)
            fetch "$base_url/SHA512SUMS" "$work_dir/SHA512SUMS"
            image_sum="sha512:$(awk -v file="$image_file" '$2 == file {print $1}' "$work_dir/SHA512SUMS")"
            ;;
        *) die "no checksum verification known for image '$image'" ;;
    esac
    [[ "$image_sum" =~ ^(sha256:[0-9a-f]{64}|sha512:[0-9a-f]{128})$ ]] || die "no checksum for $image_file in the verified checksum file"
}

LAB_GARAGE_CACHE="${LAB_GARAGE_CACHE:-$HOME/.cache/ostyr-lab/garage}"

prepare_garage() {
    local expected url cached actual
    expected="$(pin_field garage 2)"
    url="$(pin_field garage 5)"
    cached="$LAB_GARAGE_CACHE/$(pin_field garage 3)"
    [[ -n "$url" && "$expected" =~ ^[0-9a-f]{64}$ ]] || die "no valid garage pin in $PINS_FILE"
    mkdir -p "$LAB_GARAGE_CACHE"
    if [[ ! -f "$cached" ]]; then
        curl --fail --silent --show-error --location --output "$cached.part" "$url" || die "garage: download from $url failed"
        mv "$cached.part" "$cached"
    fi
    actual="$(sha256_of "$cached")"
    if [[ "$actual" != "$expected" ]]; then
        rm -f "$cached"
        die "garage: sha256 $actual does not match the pin $expected; review the pin before changing it"
    fi
    cp "$cached" "$work_dir/garage-binary"
    extra_vars=(-var "garage_binary=$work_dir/garage-binary")
}

LAB_RUSTDESK_CACHE="${LAB_RUSTDESK_CACHE:-$HOME/.cache/ostyr-lab/rustdesk}"
RUSTDESK_REGISTRY="https://registry-1.docker.io/v2/rustdesk/rustdesk-server"
RUSTDESK_TOKEN_URL="https://auth.docker.io/token?service=registry.docker.io&scope=repository:rustdesk/rustdesk-server:pull"
RUSTDESK_INDEX_TYPE="application/vnd.oci.image.index.v1+json"
RUSTDESK_MANIFEST_TYPE="application/vnd.oci.image.manifest.v1+json"

registry_fetch() {
    local token="$1" accept="$2" url="$3" output="$4" expected="$5" actual
    curl --fail --silent --show-error --location --header "Authorization: Bearer $token" --header "Accept: $accept" --output "$output" "$url" ||
        die "rustdesk: download from $url failed"
    actual="$(sha256_of "$output")"
    [[ "$actual" == "$expected" ]] || die "rustdesk: $url has sha256 $actual, expected $expected"
}

prepare_rustdesk() {
    local index_digest token manifest_digest layer_digests layer_digest binary expected cached
    index_digest="$(pin_field rustdesk-image 2)"
    [[ "$index_digest" =~ ^[0-9a-f]{64}$ ]] || die "no valid rustdesk-image pin in $PINS_FILE"
    mkdir -p "$LAB_RUSTDESK_CACHE" "$work_dir/rustdesk"
    for binary in hbbs hbbr; do
        expected="$(pin_field "rustdesk-$binary" 2)"
        [[ "$expected" =~ ^[0-9a-f]{64}$ ]] || die "no valid rustdesk-$binary pin in $PINS_FILE"
        cached="$LAB_RUSTDESK_CACHE/$(pin_field "rustdesk-$binary" 3)"
        if [[ -f "$cached" && "$(sha256_of "$cached")" != "$expected" ]]; then
            log "rustdesk: cached $cached does not match its pin, removed"
            rm -f "$cached"
        fi
    done
    if [[ ! -f "$LAB_RUSTDESK_CACHE/$(pin_field rustdesk-hbbs 3)" || ! -f "$LAB_RUSTDESK_CACHE/$(pin_field rustdesk-hbbr 3)" ]]; then
        token="$(curl --fail --silent --show-error "$RUSTDESK_TOKEN_URL" | jq -r .token)"
        [[ -n "$token" && "$token" != null ]] || die "rustdesk: no registry token"
        registry_fetch "$token" "$RUSTDESK_INDEX_TYPE" "$RUSTDESK_REGISTRY/manifests/sha256:$index_digest" "$work_dir/rustdesk/index.json" "$index_digest"
        manifest_digest="$(jq -r '[.manifests[] | select(.platform.os == "linux" and .platform.architecture == "amd64")] | if length == 1 then .[0].digest else empty end' \
            "$work_dir/rustdesk/index.json")"
        [[ "$manifest_digest" =~ ^sha256:[0-9a-f]{64}$ ]] || die "rustdesk: the pinned index has no single linux/amd64 manifest"
        registry_fetch "$token" "$RUSTDESK_MANIFEST_TYPE" "$RUSTDESK_REGISTRY/manifests/$manifest_digest" "$work_dir/rustdesk/manifest.json" "${manifest_digest#sha256:}"
        layer_digests="$(jq -r '.layers[].digest' "$work_dir/rustdesk/manifest.json")"
        while IFS= read -r layer_digest; do
            [[ "$layer_digest" =~ ^sha256:[0-9a-f]{64}$ ]] || die "rustdesk: bad layer digest '$layer_digest'"
            registry_fetch "$token" "*/*" "$RUSTDESK_REGISTRY/blobs/$layer_digest" "$work_dir/rustdesk/layer.tgz" "${layer_digest#sha256:}"
            tar -xzf "$work_dir/rustdesk/layer.tgz" -C "$work_dir/rustdesk" --no-same-owner --no-same-permissions
        done <<<"$layer_digests"
        for binary in hbbs hbbr; do
            expected="$(pin_field "rustdesk-$binary" 2)"
            [[ -f "$work_dir/rustdesk/usr/bin/$binary" ]] || die "rustdesk: the pinned image has no $binary"
            [[ "$(sha256_of "$work_dir/rustdesk/usr/bin/$binary")" == "$expected" ]] ||
                die "rustdesk: $binary sha256 does not match the pin $expected; review the pin before changing it"
            cp "$work_dir/rustdesk/usr/bin/$binary" "$LAB_RUSTDESK_CACHE/$(pin_field "rustdesk-$binary" 3)"
        done
    fi
    for binary in hbbs hbbr; do
        cp "$LAB_RUSTDESK_CACHE/$(pin_field "rustdesk-$binary" 3)" "$work_dir/$binary-binary"
    done
    extra_vars=(-var "hbbs_binary=$work_dir/hbbs-binary" -var "hbbr_binary=$work_dir/hbbr-binary")
}

prepare_waf_crowdsec() {
    local row
    for row in waf-go waf-crowdsec-key waf-crowdsec-deb waf-hub-tree; do
        [[ "$(pin_field "$row" 2)" =~ ^[0-9a-f]{64}$ ]] || die "no valid $row pin in $PINS_FILE"
    done
    extra_vars=(-var "go_url=$(pin_field waf-go 5)" -var "go_sha256=$(pin_field waf-go 2)"
        -var "key_url=$(pin_field waf-crowdsec-key 5)" -var "key_sha256=$(pin_field waf-crowdsec-key 2)"
        -var "crowdsec_deb_sha256=$(pin_field waf-crowdsec-deb 2)" -var "hub_tree_sha256=$(pin_field waf-hub-tree 2)")
}

extra_vars=()
case "$image" in
    waf-crowdsec)
        prepare_linux
        prepare_waf_crowdsec
        ;;
    rustdesk-relay)
        prepare_linux
        prepare_rustdesk
        ;;
    win11-26300) prepare_windows win11-26300 ;;
    ws2022-dc) prepare_windows ws2022 ;;
    datastore)
        prepare_linux
        prepare_garage
        ;;
    *) prepare_linux ;;
esac

accel="$(lab_accel)"
factor="$(accel_timeout_factor)"
packer init "$template" || die "packer init of image $image failed"
packer build -color=false \
    -var "image_checksum=$image_sum" \
    -var "accelerator=$accel" \
    -var "timeout_factor=$factor" \
    -var "output_directory=$work_dir/output" \
    -var "ssh_private_key_file=$work_dir/id_ed25519" \
    -var "ssh_public_key=$(cat "$work_dir/id_ed25519.pub")" \
    "${extra_vars[@]}" \
    "$template" || die "packer build of image $image failed"
built="$work_dir/output/$image.qcow2"
[[ -f "$built" ]] || die "packer produced no $built"
qemu-img check "$built" >/dev/null
date +%s >"$work_dir/built"
printf '%s\n' "$inputs" >"$work_dir/inputs"

ensure_pool
volume="$image.qcow2"
if virsh_lab vol-info --pool "$LAB_POOL" "$volume" >/dev/null 2>&1 && [[ -n "$(overlays_of "$(volume_path "$volume")")" ]]; then
    volume="$image-${inputs:0:12}.qcow2"
    log "base volume $image.qcow2 is in use by running labs: installing the new image as $volume"
fi
stamp_volume="$volume.built"
inputs_volume="$volume.inputs"
if virsh_lab vol-info --pool "$LAB_POOL" "$volume" >/dev/null 2>&1; then
    dependants="$(overlays_of "$(volume_path "$volume")")"
    [[ -z "$dependants" ]] || die "base volume $volume is in use by: $(tr '\n' ' ' <<<"$dependants"); the previous image is kept, run lab/down.sh for those labs and rebuild"
    virsh_lab vol-delete --pool "$LAB_POOL" "$volume" >/dev/null
fi
for sibling in "$stamp_volume" "$inputs_volume"; do
    if virsh_lab vol-info --pool "$LAB_POOL" "$sibling" >/dev/null 2>&1; then
        virsh_lab vol-delete --pool "$LAB_POOL" "$sibling" >/dev/null
    fi
done
upload_volume "$volume" "$built" qcow2
upload_volume "$inputs_volume" "$work_dir/inputs" raw
upload_volume "$stamp_volume" "$work_dir/built" raw
log "base volume $volume uploaded, built $(date -d "@$(cat "$work_dir/built")" --iso-8601=seconds)"
gc_bases "$image"
