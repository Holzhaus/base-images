#!/usr/bin/env bash
# Assemble a minimal root filesystem for the distroless prod image.
#
# Usage: assemble-rootfs.sh <outdir> <base-status.d> <deny-file> <root-package>...
#
# Starting from the given root packages, walks the dpkg dependency graph of the
# *installed* packages and copies the files of every package that is not already
# provided by the distroless base image (<base-status.d>) or listed in the deny
# file (shells, package managers, coreutils, ...) into <outdir>. A dpkg status
# stanza is written to <outdir>/var/lib/dpkg/status.d/ for each copied package
# so vulnerability scanners can see them.
set -euo pipefail

if (($# < 4)); then
  echo "usage: $0 outdir base-status.d deny-file root..." >&2
  exit 1
fi

out=$1
base_dir=$2
deny_file=$3
shift 3

declare -A installed=() depends=() provides=() skip=() seen=() real_dirs=() files=()
packages=()

# Strips version constraints and the :any qualifier: "perl:any (>= 5)" -> "perl"
strip_constraints() {
  name=${1%%[(\[<]*}
  name=${name//[[:space:]]/}
  name=${name%:any}
}

# Sets $resolved to the installed package that satisfies a dependency, if any
resolve() {
  local name
  strip_constraints "$1"
  resolved=
  if [[ -z $name ]]; then
    return
  elif [[ -n ${installed[$name]:-} ]]; then
    resolved=$name
  else
    resolved=${provides[$name]:-}
  fi
}

# --- installed packages ------------------------------------------------------
# shellcheck disable=SC2016 # these are dpkg-query fields, not shell variables
dpkg_packages=$(dpkg-query -W -f '${Package}\t${Pre-Depends}, ${Depends}\t${Provides}\n')
while IFS=$'\t' read -r package dependencies virtual_packages; do
  installed[$package]=1
  depends[$package]=$dependencies
  IFS=, read -ra virtual_packages <<<"$virtual_packages"
  for virtual_package in "${virtual_packages[@]}"; do
    strip_constraints "$virtual_package"
    if [[ -n $name ]]; then
      : "${provides[$name]:=$package}"
    fi
  done
done <<<"$dpkg_packages"

# --- skip sets ---------------------------------------------------------------
for path in "$base_dir"/*; do
  if [[ $path != *.md5sums ]]; then
    skip[${path##*/}]=1
  fi
done
while read -r line || [[ -n $line ]]; do
  line=${line%%#*}
  line=${line//[[:space:]]/}
  if [[ -n $line ]]; then
    skip[$line]=1
  fi
done <"$deny_file"

# --- dependency closure ------------------------------------------------------
queue=()
for root in "$@"; do
  resolve "$root"
  if [[ -z $resolved ]]; then
    echo "root package '$root' is not installed" >&2
    exit 1
  fi
  queue+=("$resolved")
done
for ((i = 0; i < ${#queue[@]}; i++)); do
  package=${queue[i]}
  if [[ -n ${seen[$package]:-} || -n ${skip[$package]:-} ]]; then
    continue
  fi
  seen[$package]=1
  packages+=("$package")
  IFS=, read -ra groups <<<"${depends[$package]}"
  for group in "${groups[@]}"; do
    IFS='|' read -ra alternatives <<<"$group"
    for alternative in "${alternatives[@]}"; do
      resolve "$alternative"
      if [[ -n $resolved ]]; then
        queue+=("$resolved")
        break
      fi
    done
  done
done

# --- files -------------------------------------------------------------------
excluded='^/usr/share/(doc|man|info|lintian|locale|bash-completion|menu|help|gtk-doc|doc-base|common-licenses)(/|$)'
for package in "${packages[@]}"; do
  package_files=$(dpkg -L "$package")
  while read -r path; do
    if [[ $path =~ $excluded || (-d $path && ! -L $path) || (! -e $path && ! -L $path) ]]; then
      continue
    fi
    # Canonicalise the directory so usr-merge symlinks (/lib, /bin) do not
    # become real directories in the output.
    dir=${path%/*}/
    if [[ -z ${real_dirs[$dir]:-} ]]; then
      real_dirs[$dir]=$(realpath "$dir")
    fi
    files[${real_dirs[$dir]}/${path##*/}]=1
  done <<<"$package_files"
done

mkdir -p "$out/var/lib/dpkg/status.d"
if ((${#files[@]})); then
  printf '%s\0' "${!files[@]}" |
    LC_ALL=C sort -z |
    tar --create --no-recursion --null --files-from=- --file=- |
    tar --extract --directory="$out" --file=-
fi

# --- dpkg metadata for scanners ----------------------------------------------
for package in "${packages[@]}"; do
  dpkg-query -s "$package" |
    awk '/^Conffiles:$/ { skip = 1; next } skip && /^ / { next } { skip = 0; print }' \
      >"$out/var/lib/dpkg/status.d/$package"
done

echo "assembled ${#packages[@]} packages, ${#files[@]} files" >&2
printf '  %s\n' "${packages[@]}" >&2
