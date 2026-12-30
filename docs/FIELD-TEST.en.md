# Field-test kit

These scripts install, collect from, and remove Charter Shield on a Linux host you already control. They do not rent a server or sign up for a service.

The default is monitor mode: record only, do not ban.

## Steps

1. `sudo ./scripts/field-deploy.sh --allow <admin-ip>`
2. Leave the host running, or generate test traffic yourself.
3. `sudo ./scripts/field-collect.sh /tmp/charter-shield-field`
4. `python3 scripts/field-report.py /tmp/charter-shield-field/collect.txt -o field-report.md`
5. `sudo ./scripts/field-teardown.sh`

Add `--enforce` to deploy in enforce mode. First confirm the administrator can log in with a key.

## Limits

- Tested only on Debian 13.
- A rehearsal on the lab VM is not real Internet traffic and is not a false-positive measurement.
- Collection does not include keys or `/etc/shadow`.

- `field-teardown.sh` calls `install.sh uninstall`. If the PAM snippet is still in `/etc/pam.d/`, uninstall refuses, so login is not locked out. Remove that snippet first.
- If a config file already exists, deploy updates only its `mode` and keeps the other settings.
