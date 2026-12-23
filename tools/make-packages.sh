#!/bin/bash
# make-packages.sh -- build cppdecnet and package it for this machine's
# processor:
#
#   dist/cppdecnet-VERSION-linux-ARCH.tar.gz     unpack and run anywhere
#   dist/cppdecnet-VERSION-linux-ARCH.deb        Debian, Ubuntu and the like
#   dist/SHA256SUMS                              of everything in dist
#
#     tools/make-packages.sh [--any-tree] [--out DIR]
#
# Run it on each kind of machine released for (amd64 and arm64): it does
# not cross-compile.  The packages need at least this machine's glibc, so
# build on the oldest system they are meant for.
#
# The version comes from the Makefile.  In the .deb a -dev version is
# written ~dev, so the release itself counts as newer.  The tree must have
# no uncommitted changes, unless --any-tree is given, so a package can be
# traced to its commit.
#
# Needs dpkg-dev (dpkg-deb, dpkg-shlibdeps), libpcap-dev, libssl-dev.

set -euo pipefail

die () { echo "make-packages.sh: $*" >&2; exit 1; }

cd "$(dirname "$0")/.."
out=dist anytree=
while [ $# -gt 0 ]; do
    case "$1" in
    --any-tree) anytree=1 ;;
    --out)      [ $# -ge 2 ] || die "--out needs a directory"; out=$2; shift ;;
    -h|--help)  sed -n '2,/^$/s/^# \{0,1\}//p' "$0"; exit 0 ;;
    *)          die "unknown option $1 (see --help)" ;;
    esac
    shift
done

for t in make strip tar dpkg-deb dpkg-shlibdeps; do
    command -v "$t" >/dev/null || die "$t is needed (apt install build-essential dpkg-dev)"
done
[ -n "$anytree" ] || [ -z "$(git status --porcelain)" ] \
    || die "there are uncommitted changes: commit them, or give --any-tree"

version=$(sed -n 's/^VERSION := *//p' Makefile)
arch=$(dpkg --print-architecture)
[ -n "$version" ] || die "no VERSION in the Makefile"
name=cppdecnet-$version-linux-$arch
flags=(MOPAUTO=yes TESTS=)

# A package without these would look right and lack half of it.
features=$(make -s "${flags[@]}" features)
for f in libpcap openssl; do
    grep -qE "^$f += +yes" <<<"$features" || die "$f was not found: install its -dev package"
done

echo "== building $name"
make -j"$(nproc)" "${flags[@]}" all
bin=build/release/bin
built=$("$bin/decnetd" --version 2>&1 | head -1)
[[ $built == *"V$version"* ]] || die "decnetd says it is \"$built\", not V$version"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
umask 022
mkdir -p "$out"
out=$(cd "$out" && pwd)

# What is in git only, so nothing left lying in the tree is shipped.
copy () { git ls-files -z -- "$@" | xargs -0 cp --parents -t "$dest"; }

# ----------------------------------------------------------------- tar.gz
echo "== $name.tar.gz"
dest=$work/$name
mkdir -p "$dest/bin"
install -s -m 755 "$bin"/{decnetd,dnfal,dnping} "$dest/bin"
copy README.md LICENSE samples VMS RSX doc tools/install-decnetd.sh
tar -C "$work" --owner=0 --group=0 --numeric-owner -czf "$out/$name.tar.gz" "$name"

# ------------------------------------------------------------------- .deb
echo "== $name.deb"
root=$work/deb
doc=$root/usr/share/doc/cppdecnet
mkdir -p "$root/DEBIAN" "$root/usr/bin" "$root/usr/lib/systemd/system" "$root/etc/decnet" "$doc"
cp -p "$dest"/bin/* "$root/usr/bin"
dest=$doc
copy README.md samples VMS RSX doc
cp LICENSE "$doc/copyright"
chmod -R u=rwX,go=rX "$root"

cp packaging/deb/decnetd.service "$root/usr/lib/systemd/system"

# The libraries it needs, as this system's packages name them.
mkdir -p "$work/shlib/debian"
printf 'Source: cppdecnet\n\nPackage: cppdecnet\nArchitecture: any\n' > "$work/shlib/debian/control"
depends=$(cd "$work/shlib" && dpkg-shlibdeps -O "$root"/usr/bin/* | sed -n 's/^shlibs:Depends=//p')
[ -n "$depends" ] || die "dpkg-shlibdeps found no dependencies"

cat > "$root/DEBIAN/control" <<C
Package: cppdecnet
Version: ${version/-/\~}
Architecture: $arch
Maintainer: RichardPar <RichardPar@users.noreply.github.com>
Installed-Size: $(du -sk --exclude=DEBIAN "$root" | cut -f1)
Depends: $depends, debconf (>= 0.5) | debconf-2.0, passwd, iproute2
Section: net
Priority: optional
Homepage: https://github.com/RichardPar/cppdecnet
Description: DECnet Phase IV node
 An endnode, router or Ethernet gateway for DECnet Phase IV, with file
 access, remote terminals, MOP, and web pages to watch and configure it.
 A C++ port of PyDECnet.
C

# postinst writes a configuration with only the web pages, whose setup
# wizard does the rest; templates is the note that says where they are.
cp packaging/deb/{templates,postinst,prerm,postrm} "$root/DEBIAN"
chmod 755 "$root"/DEBIAN/{postinst,prerm,postrm}
chmod 644 "$root/DEBIAN/templates"
dpkg-deb --root-owner-group -Zxz --build "$root" "$out/$name.deb" >/dev/null

(cd "$out" && find . -maxdepth 1 -name 'cppdecnet-*' -printf '%f\n' | sort | xargs sha256sum > SHA256SUMS)
echo "== done"
ls -l "$out"
