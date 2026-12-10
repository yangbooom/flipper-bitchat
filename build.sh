#!/usr/bin/env bash
# builds the app inside flipper-ble-scanner's patched Momentum tree (one 2GB checkout, not two).
# the device must already run that firmware with the full radio stack.
# usage: ./build.sh [app|launch]
set -euo pipefail
cd "$(dirname "$0")"

FW=../flipper-ble-scanner/vendor/momentum
[ -x "$FW/fbt" ] || { echo "run ../flipper-ble-scanner/build.sh first" >&2; exit 1; }
ln -sfn "$PWD/app" "$FW/applications_user/bitchat"

cd "$FW"
# same options the scanner built with, so fbt does not reconfigure the firmware
fbt() {
  ./fbt COPRO_STACK_TYPE=ble_full COPRO_STACK_BIN=stm32wb5x_BLE_Stack_full_fw.bin \
    COPRO_OB_DATA=../../ob_full.data "$@"
}

case "${1:-app}" in
  app) fbt fap_bitchat ;;
  launch) fbt launch APPSRC=applications_user/bitchat ;;
  *) echo "usage: $0 [app|launch]" >&2; exit 1 ;;
esac
