#!/usr/bin/env bash
# Run the playbook twice; fail if the second run changes anything.
set -euo pipefail
cd "$(dirname "$0")/../../ansible"

# Containers have no systemd, so service tasks are switched off
run() { ansible-playbook -i ../tests/ansible/inventory.ini -e lab_manage_services=false site.yml; }

run
second=$(run | tee /dev/stderr | grep -E '^localhost')
changed=$(sed -E 's/.*changed=([0-9]+).*/\1/' <<<"$second")
if [[ "$changed" != "0" ]]; then
  echo "second run changed $changed task(s): the roles are not idempotent" >&2
  exit 1
fi
echo "idempotent: second run changed 0 tasks"
