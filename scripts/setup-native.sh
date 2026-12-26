#!/usr/bin/env bash
# Native Linux toolchain installer for byt3-lab (apt / pacman / dnf / zypper).
# Safe by default: use --dry-run to preview commands before installing.
set -euo pipefail

STAGE="core"
DRY_RUN=0

usage() {
  cat <<'EOF'
Usage: ./scripts/setup-native.sh [--stage core|cpp|rust|pascal|all] [--dry-run]

Stages:
  core    Python, GCC, NASM, GDB, binutils (readelf/objdump/strings), strace
  cpp     G++, CMake, MinGW-w64 (cross-compile Windows PE on Linux)
  rust    rustc & cargo
  pascal  Free Pascal compiler (fpc)
  all     All of the above
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --stage)
      STAGE="${2:-core}"
      shift 2
      ;;
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

detect_pm() {
  for pm in apt-get pacman dnf zypper; do
    if command -v "$pm" >/dev/null 2>&1; then
      echo "$pm"
      return 0
    fi
  done
  return 1
}

PM="$(detect_pm || true)"
if [[ -z "$PM" ]]; then
  echo "لم يتم التعرف على مدير حزم مدعوم (apt/pacman/dnf/zypper)." >&2
  echo "يمكنك استخدام نسخة الكونتينر الاختيارية بدلاً من ذلك: ./scripts/container.sh build" >&2
  exit 1
fi

PKGS=()
add_stage() {
  case "$PM:$1" in
    apt-get:core)   PKGS+=(python3 build-essential nasm gdb binutils strace file xxd manpages-dev) ;;
    apt-get:cpp)    PKGS+=(g++ cmake mingw-w64) ;;
    apt-get:rust)   PKGS+=(rustc cargo) ;;
    apt-get:pascal) PKGS+=(fp-compiler) ;;

    pacman:core)    PKGS+=(python base-devel nasm gdb binutils strace file man-pages) ;;
    pacman:cpp)     PKGS+=(cmake mingw-w64-gcc) ;;
    pacman:rust)    PKGS+=(rust) ;;
    pacman:pascal)  PKGS+=(fpc) ;;

    dnf:core)       PKGS+=(python3 gcc make nasm gdb binutils strace file man-pages) ;;
    dnf:cpp)        PKGS+=(gcc-c++ cmake mingw64-gcc) ;;
    dnf:rust)       PKGS+=(rust cargo) ;;
    dnf:pascal)     PKGS+=(fpc) ;;

    zypper:core)    PKGS+=(python3 gcc make nasm gdb binutils strace file) ;;
    zypper:cpp)     PKGS+=(gcc-c++ cmake mingw64-cross-gcc) ;;
    zypper:rust)    PKGS+=(rust cargo) ;;
    zypper:pascal)  PKGS+=(fpc) ;;
  esac
}

case "$STAGE" in
  core|cpp|rust|pascal)
    add_stage "$STAGE"
    ;;
  all)
    add_stage core
    add_stage cpp
    add_stage rust
    add_stage pascal
    ;;
  *)
    echo "مرحلة غير معروفة: $STAGE" >&2
    usage >&2
    exit 2
    ;;
esac

case "$PM" in
  apt-get) CMD=(sudo apt-get update "&&" sudo apt-get install -y "${PKGS[@]}") ;;
  pacman)  CMD=(sudo pacman -S --needed "${PKGS[@]}") ;;
  dnf)     CMD=(sudo dnf install -y "${PKGS[@]}") ;;
  zypper)  CMD=(sudo zypper install -y "${PKGS[@]}") ;;
esac

echo "مدير الحزم المكتشف: $PM | المرحلة: $STAGE"
echo "الحزم: ${PKGS[*]}"

if [[ "$DRY_RUN" -eq 1 ]]; then
  echo "[dry-run] الأمر الذي سيُنفّذ:"
  printf '  %s\n' "${CMD[*]}"
  exit 0
fi

if [[ "$PM" == "apt-get" ]]; then
  sudo apt-get update
  sudo apt-get install -y "${PKGS[@]}"
else
  "${CMD[@]}"
fi
