#!/system/bin/sh
# AI Root Bridge - start at boot/unlock.
MODDIR=${0%/*}
BR=/data/adb/rootbridge
D=/sdcard/Download/.rb
mkdir -p "$BR" "$D/in" "$D/out"
i=0
while [ ! -w "$BR" ] && [ $i -lt 10 ]; do sleep 1; i=$((i+1)); done
[ -w "$BR" ] || exit 0
cp -f "$MODDIR/rootbridge" "$BR/rootbridge"
chmod 755 "$BR/rootbridge"
if [ ! -s "$BR/token" ]; then
  head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n' > "$BR/token"
fi
chmod 600 "$BR/token"
if [ -f "$BR/pid" ] && kill -0 "$(cat "$BR/pid" 2>/dev/null)" 2>/dev/null; then
  exit 0
fi
rm -f "$BR/pid"
setsid "$BR/rootbridge" >/dev/null 2>&1 &
