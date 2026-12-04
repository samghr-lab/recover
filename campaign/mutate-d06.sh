#!/usr/bin/env bash
# Harness sensitivity for D-06 (محاكاة تنفيذ): mutate COPIES (site repo copy for the Agent; SD copy via VELODESK_SD_ROOT)
set -u; ROOT=/home/claude/velodesk-site; SD=/home/claude/velodesk-servicedesk-backend
rm -rf /tmp/vs-d6 /tmp/sd-d6; mkdir /tmp/vs-d6 /tmp/sd-d6; (cd $ROOT && tar cf - --exclude=node_modules --exclude=.git --exclude=campaign/logs .) | tar xf - -C /tmp/vs-d6; cp -r $SD/. /tmp/sd-d6/
sed -i "157,158s/return 'error'/return 'completed'/" /tmp/vs-d6/agent/endpoint/VeloDesk-EndpointAgent.ps1
sed -i '224s/return False,/return True,/' /tmp/sd-d6/backend/executors.py
sed -i 's/Interrupted: the server stopped/Interrupted: the server stopped/' /tmp/sd-d6/backend/services.py
(cd /tmp/vs-d6 && VELODESK_SD_ROOT=/tmp/sd-d6 node campaign/run.mjs D-06 2>&1 | grep -E "^D6|^    -")
