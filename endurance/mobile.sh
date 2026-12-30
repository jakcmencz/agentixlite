#!/usr/bin/env bash
set -euo pipefail
mkdir -p reports
python -u endurance/observe.py --mobile >reports/host.log 2>&1 &
host=$!
for i in $(seq 1 90); do
  if test -f reports/ready; then break; fi
  if ! kill -0 "$host"; then cat reports/host.log; exit 1; fi
  sleep 1
done
test -f reports/ready
if [ "$1" = android ]; then
  adb reverse tcp:8765 tcp:8765
  adb push reader.jar /data/local/tmp/reader.jar
  adb shell 'CLASSPATH=/data/local/tmp/reader.jar app_process /system/bin Reader' | tee reports/android.txt
  grep -Eq '^Finished requests=[0-9]+ errors=0' reports/android.txt
else
  xcrun simctl launch "$DEVICE" org.agentix.Reader
  data=$(xcrun simctl get_app_container "$DEVICE" org.agentix.Reader data)
  for i in $(seq 1 490); do
    sleep 30
    if test -f "$data/Documents/log"; then
      cp "$data/Documents/log" reports/apple.txt
      tail -1 reports/apple.txt
      if grep -q '^Finished' reports/apple.txt; then break; fi
    elif [ "$i" -gt 3 ]; then echo "Missing iOS heartbeat"; exit 1; fi
    kill -0 "$host"
  done
  grep -Eq '^Finished requests=[0-9]+ errors=0' reports/apple.txt
fi
wait "$host"
