# vps-egress-guard

Stops a VPS from going over its monthly outbound traffic allowance.

Many providers cap outbound data per month (Oracle Cloud's free tier, for one, at 10 TB).
This is a small Python script, run every minute by a systemd timer, that counts what your server
has sent this month and acts before you reach the cap:

| used | what happens |
|---|---|
| 70% | status says `warn` |
| 85% | status says `alert` |
| 93% | **soft stop:** new inbound connections on your service ports are rejected; open ones carry on |
| 97% | **hard stop:** as above, and your `hard_cmd` runs (for example, stop the service) |

Everything is released when the UTC month rolls over. All thresholds are configurable.

## How it counts

- It reads the network interface's transmit counter and keeps its own monthly total on disk, so
  restarts and reboots do not lose the tally.
- If [vnStat](https://humdi.net/vnstat/) is installed, its figure is read as a cross-check and the
  **larger** of the two is used.
- If the counter cannot be read, the guard changes nothing and reports `unknown`.

## Requirements

A Linux server with Python 3, systemd and `iptables`. No Python packages. vnStat is optional.
The installer needs an ssh login with passwordless `sudo`.

## Install

```sh
git clone https://github.com/otc-fund/vps-egress-guard && cd vps-egress-guard
cp egress-guard.conf.example egress-guard.conf    # set iface, cap, ports, hard_cmd
bash install.sh ssh user@your-server
```

Set `iface` correctly (`ip -br addr` shows it). The installer prints the first status, and
`"level": "unknown"` there usually means the interface name is wrong.

The installer never overwrites an existing `/etc/egress-guard.conf`, so later runs update the
script and units only. Edit that file on the server to change settings.

## Check your servers

On the server:

```sh
sudo cat /var/lib/egress-guard/status.json
```

From your own machine, for any number of servers:

```sh
cp hosts.example.json hosts.json    # edit
python egress_check.py
```

It exits 0 when all is well, 1 on a warning, and 2 on a stop, a status older than five minutes,
or a server it could not read, so it works in a cron job.

## Operating it

```sh
sudo egress-guard.py --dry-run --fake-used 9800000000000   # show what 9.8 TB would do
sudo egress-guard.py --reset                               # lift the block, zero this month's tally
```

- `--fake-used` **without** `--dry-run` really changes the firewall and runs `hard_cmd`, and saves
  no state, so the block stays until `--reset`.
- `--reset` does not run `restore_cmd`. If vnStat is installed, its figure still counts, so to
  run past a threshold on purpose, raise the threshold instead.
- While usage is at the hard level, `hard_cmd` runs on every pass, so a service you start by hand
  is stopped again within a minute.

## Uninstall

```sh
sudo systemctl disable --now egress-guard.timer
sudo egress-guard.py --reset
sudo rm -r /usr/local/sbin/egress-guard.py /etc/egress-guard.conf /var/lib/egress-guard \
  /etc/systemd/system/egress-guard.service /etc/systemd/system/egress-guard.timer
sudo systemctl daemon-reload
```

## Limits, read before relying on it

- **It is not your provider's meter.** It counts everything the interface sends, including SSH and
  updates, and the two will differ a little. Keep the margin.
- **The block is IPv4 `iptables` on the `INPUT` chain.** It does not reject IPv6 connections, or
  traffic forwarded to containers (Docker-published ports). Rely on `hard_cmd` for those.
- **The soft stop only refuses new connections.** Open sessions, and anything your server sends on
  connections it opens itself, continue.
- **Each server is counted alone.** If your provider shares one allowance across several servers,
  lower `cap_bytes` on each.
- **A lost or damaged state file restarts the month's tally at zero** and lifts the block. vnStat,
  if installed, still holds the month's figure.
- The interface counter is read once a minute, so bytes sent between the last reading and a reboot
  are not counted by the guard itself.

## Tests

```sh
python -m unittest discover -s tests
```

They fake the counter and the firewall, so they need neither root nor Linux.

## Licence

MIT. See [LICENSE](LICENSE).
