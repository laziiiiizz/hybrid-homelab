#!/usr/bin/env bash
# Turn email on and send one alert to a fake mailbox.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'kill $(jobs -p) 2>/dev/null || true' EXIT
fail() { echo "FAIL: $*" >&2; exit 1; }

config=/etc/prometheus/alertmanager.yml
password_file=/etc/prometheus/smtp_password
password=$(openssl rand -hex 12)
cat > "$work/email.yml" <<YAML
alertmanager_email_to: oncall@example.com
alertmanager_email_from: lab@example.com
alertmanager_smtp_host: localhost:2525
alertmanager_smtp_user: lab@example.com
YAML

cd "$here/../../ansible"
play() { ansible-playbook -i ../tests/ansible/inventory.ini -e lab_manage_services=false "$@" site.yml; }

if play -e alertmanager_email_to=oncall@example.com > "$work/partial.log" 2>&1; then
  fail "email without a mail server was accepted"
fi
refused="Email needs alertmanager_smtp_host and HL_SMTP_PASSWORD"
grep -qF "$refused" "$work/partial.log" || fail "refused for another reason"

if play -e "@$work/email.yml" > "$work/nopass.log" 2>&1; then fail "email without a password was accepted"; fi
grep -qF "$refused" "$work/nopass.log" || fail "refused for another reason"

export HL_SMTP_PASSWORD=$password
before=$(sha256sum "$config")
if play -e "@$work/email.yml" -e alertmanager_smtp_host=localhost > "$work/noport.log" 2>&1; then
  fail "a mail server without a port was accepted"
fi
[[ $(sha256sum "$config") == "$before" ]] || fail "a bad mail server replaced the working config"

play -e "@$work/email.yml" > "$work/play.log" 2>&1 || { cat "$work/play.log"; fail "playbook"; }
play -e "@$work/email.yml" > "$work/again.log" 2>&1
grep -Eq '^localhost.*changed=0 ' "$work/again.log" || fail "second run changed something"
if grep -qF "$password" "$work"/*.log "$config"; then fail "password shown in the log or config"; fi
[[ $(stat -c '%a %U %G' "$password_file") == "640 root prometheus" ]] || fail "password file mode"

route() { amtool config routes test --config.file="$config" "$@"; }
[[ $(route alertname=UnauthorizedAccessChange) == "email,lab-webhook-detections" ]] || fail "detection route"
[[ $(route category=collection) == "email,lab-webhook-collection" ]] || fail "collection route"
[[ $(route alertname=HostDown) == "email,lab-webhook-other" ]] || fail "default route"

openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=localhost -addext subjectAltName=DNS:localhost \
  -keyout "$work/key.pem" -out "$work/cert.pem" 2>/dev/null
mkdir "$work/mail"
/opt/ansible/bin/python "$here/mailbox.py" "$work/mail" "$work/cert.pem" "$work/key.pem" lab@example.com "$password" &
SSL_CERT_FILE="$work/cert.pem" prometheus-alertmanager --config.file="$config" --storage.path="$work/am" \
  --cluster.listen-address= --web.listen-address=127.0.0.1:9093 > "$work/am.log" 2>&1 &
for _ in $(seq 20); do amtool --alertmanager.url=http://127.0.0.1:9093 alert query >/dev/null 2>&1 && break; sleep 0.5; done
amtool --alertmanager.url=http://127.0.0.1:9093 alert add alertname=UnauthorizedAccessChange verdict=UNAUTHORIZED_ACTOR

for _ in $(seq 40); do [[ -e "$work/mail/1.eml" ]] && break; sleep 0.5; done
[[ -e "$work/mail/1.eml" ]] || { cat "$work/am.log"; fail "no mail arrived"; }
head -2 "$work/mail/1.eml"
grep -qx "RCPT oncall@example.com" "$work/mail/1.eml" || fail "wrong recipient"
grep -qx "TLS True" "$work/mail/1.eml" || fail "sent without TLS"
grep -q "UnauthorizedAccessChange" "$work/mail/1.eml" || fail "alert name missing"
if grep -qF "$password" "$work/am.log"; then fail "password shown in the Alertmanager log"; fi

unset HL_SMTP_PASSWORD
play > "$work/off.log" 2>&1
cmp "$config" ../monitoring/alertmanager/alertmanager.yml || fail "email off must install the repo's file unchanged"
[[ ! -e "$password_file" ]] || fail "password left behind after email is turned off"
echo "email: delivered over TLS, and off again cleanly"
