#!/usr/bin/env bash
# Optional container runner for byt3-lab (auto-detects podman or docker).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LAB_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
IMAGE_NAME="byt3-lab:local"

detect_runtime() {
  if command -v podman >/dev/null 2>&1; then
    echo "podman"
  elif command -v docker >/dev/null 2>&1; then
    echo "docker"
  else
    return 1
  fi
}

usage() {
  cat <<'EOF'
Usage: ./scripts/container.sh <build|shell|run> [command...]

Commands:
  build          Build the optional byt3-lab container image from Containerfile
  shell          Open an interactive bash shell inside the container with byt3-lab mounted
  run <cmd...>   Run a single command inside the container (e.g., ./byt3lab doctor)

Note: For Stages 1-7 safe training only. Never run live malware inside containers.
EOF
}

if [[ $# -lt 1 ]]; then
  usage
  exit 2
fi

ACTION="$1"
shift

RUNTIME="$(detect_runtime || true)"
if [[ -z "$RUNTIME" ]]; then
  echo "خطأ: لم يُعثر على podman أو docker. يمكنك العمل بالنسخة الأصلية مباشرة عبر ./byt3lab" >&2
  exit 1
fi

MOUNT_ARGS=(-v "$LAB_DIR:/workspace/byt3-lab:Z")
if [[ -n "${BYT3LAB_VAULT:-}" && -d "$BYT3LAB_VAULT" ]]; then
  MOUNT_ARGS+=(-v "$BYT3LAB_VAULT:/vault:ro,Z" -e "BYT3LAB_VAULT=/vault")
fi

SEC_ARGS=(--security-opt=no-new-privileges)

case "$ACTION" in
  build)
    exec "$RUNTIME" build -t "$IMAGE_NAME" -f "$LAB_DIR/Containerfile" "$LAB_DIR"
    ;;
  shell)
    exec "$RUNTIME" run --rm -it "${SEC_ARGS[@]}" "${MOUNT_ARGS[@]}" -w /workspace/byt3-lab "$IMAGE_NAME"
    ;;
  run)
    if [[ $# -lt 1 ]]; then
      echo "خطأ: حدد الأمر المراد تشغيله بعد run" >&2
      exit 2
    fi
    exec "$RUNTIME" run --rm -i "${SEC_ARGS[@]}" "${MOUNT_ARGS[@]}" -w /workspace/byt3-lab --entrypoint "" "$IMAGE_NAME" "$@"
    ;;
  *)
    usage >&2
    exit 2
    ;;
esac
