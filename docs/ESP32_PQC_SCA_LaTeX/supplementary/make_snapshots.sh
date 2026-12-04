#!/bin/sh
# Recreates the source trees audited in the paper.
#
# Usage: sh make_snapshots.sh REPOS_DIR AUDIT_DIR
#
# REPOS_DIR receives clones of the four repositories (existing clones are
# reused). AUDIT_DIR/snap receives the Kyber reference snapshots, the kybesp32
# snapshot and the positive control. mlkem-native and the Dilithium reference
# code are used in place, checked out at the audited commits.
set -eu

REPOS=${1:?usage: make_snapshots.sh REPOS_DIR AUDIT_DIR}
AUDIT=${2:?usage: make_snapshots.sh REPOS_DIR AUDIT_DIR}
SUPP=$(cd "$(dirname "$0")" && pwd)

KYBER=$REPOS/pq-crystals/kyber
DILITHIUM=$REPOS/pq-crystals/dilithium
MLKEM=$REPOS/pq-code-package/mlkem-native
KYBESP32=$REPOS/fsegatz/kybesp32

clone() {  # clone URL DIR, unless DIR already exists
    if [ ! -d "$2/.git" ]; then
        mkdir -p "$(dirname "$2")"
        git clone -q "$1" "$2"
    fi
}

clone https://github.com/pq-crystals/kyber "$KYBER"
clone https://github.com/pq-crystals/dilithium "$DILITHIUM"
clone https://github.com/pq-code-package/mlkem-native "$MLKEM"
clone https://github.com/fsegatz/kybesp32 "$KYBESP32"

git -C "$DILITHIUM" checkout -q d35ba3fe5449bee3e6d43e1f296c3ca818bd36be
git -C "$MLKEM" checkout -q 4455f8d4f6a128afd1d19e2e9e66993f450bde03

mkdir -p "$AUDIT/snap"

# Kyber reference code, ref/ directory only:
#   4ecce06  July 2023, before the KyberSlash patches
#   b628ba7  December 2023, after both KyberSlash patches, before the Clangover fix
#   4768bd3  February 2025, after the Clangover fix
#   3edd5af  August 2026, current
for c in 4ecce06d584a4e7cecc42f141aadae39b8431b06 \
         b628ba78711bc28327dc7d2d5c074a00f061884e \
         4768bd37c02f9c40a46cb49d4d1f4d5e612bb882 \
         3edd5af5991927164edd4aacebfcbee00b8064e7; do
    d=$AUDIT/snap/kyber-$(printf '%s' "$c" | cut -c1-7)
    rm -rf "$d"; mkdir -p "$d"
    git -C "$KYBER" archive "$c" ref | tar -x -C "$d"
done

# kybesp32, whole tree without git metadata.
rm -rf "$AUDIT/snap/kybesp32"; mkdir -p "$AUDIT/snap/kybesp32"
git -C "$KYBESP32" archive e638fd9254caff885c439161a67a65644b1529df | tar -x -C "$AUDIT/snap/kybesp32"

# Positive control: the December 2023 snapshot with a branching poly_frommsg.
rm -rf "$AUDIT/snap/kyber-posctrl"; mkdir -p "$AUDIT/snap/kyber-posctrl"
cp -R "$AUDIT/snap/kyber-b628ba7/ref" "$AUDIT/snap/kyber-posctrl/ref"
patch -s "$AUDIT/snap/kyber-posctrl/ref/poly.c" "$SUPP/positive_control.diff"

echo "Snapshots written to $AUDIT/snap"
