#!/system/bin/sh
# AI Root Bridge - KSU action: (re)start daemon, rotate token with --reset-token.
MODDIR=${0%/*}
BR=/data/adb/rootbridge
D=/sdcard/Download/.rb
mkdir -p "$BR" "$D/in" "$D/out"
[ -w "$BR" ] || { echo "root bridge: need root, abort"; exit 1; }
cp -f "$MODDIR/rootbridge" "$BR/rootbridge"
chmod 755 "$BR/rootbridge"
if [ "$1" = "--reset-token" ] || [ ! -s "$BR/token" ]; then
  head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n' > "$BR/token"
fi
chmod 600 "$BR/token"
if [ -f "$BR/pid" ]; then
  old=$(cat "$BR/pid" 2>/dev/null)
  [ -n "$old" ] && kill -9 "$old" 2>/dev/null
  rm -f "$BR/pid"
fi
setsid "$BR/rootbridge" >/dev/null 2>&1 &
sleep 1
if [ -f "$BR/pid" ] && kill -0 "$(cat "$BR/pid")" 2>/dev/null; then
  echo "AI Root Bridge: started (pid $(cat "$BR/pid")) token=$(cat "$BR/token" | cut -c1-8)..."
else
  echo "AI Root Bridge: FAILED to start"
fi
