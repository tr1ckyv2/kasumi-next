#!/bin/busybox sh
echo 'KSN-SMOKE BEGIN'
result=$(/bin/busybox cat /fixtures/sample.json) || result=
if [ "$result" = '{"fixture":"kasumi-next-smoke"}' ]; then
    echo 'KSN-SMOKE PASS fixture-read'
else
    echo 'KSN-SMOKE FAIL fixture-read'
fi
echo 'KSN-SMOKE END'
/bin/busybox poweroff -f
echo 'KSN-SMOKE FAIL poweroff'
while :; do /bin/busybox sleep 60; done
