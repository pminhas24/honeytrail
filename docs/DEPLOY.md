# Going live

This puts a real honeypot on the internet. Read the whole page once before starting. Plan an hour.

Commands marked **PC** run in PowerShell on your computer, inside the `honeytrail` folder with the
virtual environment active. Commands marked **SERVER** run on the server. Replace words in
`CAPITALS`.

## Before you start

**Permission.** A honeypot attracts attacks on your provider's network. Ask support in writing first
and keep the answer. A message you can adapt:

> I would like to run a low-interaction SSH/Telnet honeypot (Cowrie) on one server for security
> research. It only emulates a shell, and all outbound connections from it are blocked. Is this
> allowed under your terms?

- **Hetzner:** I found no rule against honeypots in its
  [terms](https://www.hetzner.com/legal/terms-and-conditions/) in December 2026. Section 5.2 makes you
  responsible for keeping the server from harming others.
- **DigitalOcean:** its [acceptable use policy](https://www.digitalocean.com/legal/acceptable-use-policy)
  requires **prior written consent** for security or malware research.
- Never use your home connection, or a school or work network.

**Cost.** Hetzner's CPX02 (1 vCPU, 1 GB memory, 20 GB disk) was **€5.49 a month before VAT** in
December 2026, billed by the hour up to that cap. Small plans are often sold out; any plan with at
least 1 GB of memory and 20 GB of disk works. A server that is switched off **still costs money**.
Only deleting it stops the bill. Set a billing alert.

**Law and privacy.** Attackers' addresses can count as personal data. This project keeps them for 14
days on the server and never publishes them. Do not "hack back", scan, or visit addresses and links
you find in the logs.

## 1. Make two SSH keys (PC)

```powershell
ssh-keygen -t ed25519 -f $HOME\.ssh\honeytrail_admin -C admin
ssh-keygen -t ed25519 -f $HOME\.ssh\honeytrail_pull -C logpull
```

Give the **admin** key a passphrase. Leave the **pull** key's passphrase empty, because it runs
unattended; it can only read logs.

Show the public halves. You need both later:

```powershell
Get-Content $HOME\.ssh\honeytrail_admin.pub
Get-Content $HOME\.ssh\honeytrail_pull.pub
```

## 2. Create the server

In your provider's console:

1. Image: **Ubuntu 24.04**. The script refuses anything else.
2. Networking: public IPv4.
3. SSH key: paste the **admin** public key. Do not choose a password.
4. Create a new project for it, so nothing else you own sits beside it. Do not attach private networks.
5. Skip backups and do not store any API key or token on the server.

Write down the server's address as `SERVER_IP`.

Find out how to open the provider's **web console** (Hetzner: open the server, then the `>_` button).
It is your way in if SSH ever locks you out. Some consoles need a root password, which you can reset
on the same page. Make sure it opens now, before you need it.

## 3. Copy the files (PC)

Find your own public address:

```powershell
(Invoke-RestMethod https://api.ipify.org)
```

Write it down as `MY_IP`. Then copy the deployment folder and log in:

```powershell
scp -i $HOME\.ssh\honeytrail_admin -r deploy/server root@SERVER_IP:/root/
ssh -i $HOME\.ssh\honeytrail_admin root@SERVER_IP
```

The first time, `ssh` shows the server's fingerprint and asks you to confirm. Compare it with the one
in the provider's web console (`ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub`).

## 4. Prepare the server (SERVER)

```bash
cd /root/server
chmod +x setup
./setup prepare MY_IP "ssh-ed25519 AAAA... admin" "ssh-ed25519 AAAA... logpull"
```

Paste each public key as one line inside the quotes: admin first, pull second. This takes a few
minutes. It:

- installs updates and Docker, and turns on automatic security updates (reboot at 04:30 if needed)
- creates `trailadmin` (you) and `logpull` (can only read logs)
- opens admin SSH on a **random high port**, while port 22 keeps working for now
- sets the firewall: admin port from your address only, limited outbound traffic
- creates a 4 GB data volume where nothing can be executed

It ends by printing the new port. Write it down as `PORT`. **Keep this window open.**

## 5. Prove the new login works (PC, in a second window)

```powershell
ssh -i $HOME\.ssh\honeytrail_admin -p PORT trailadmin@SERVER_IP
```

If it fails, nothing is lost: the first window still works. Check that `MY_IP` is right, fix it in the
first window with `./setup admin-ip NEW_IP`, and try again. Do not go on until this works.

## 6. Lock it and go live (SERVER, in the second window)

```bash
sudo cp -r /root/server ~/server && cd ~/server
sudo SSH_CONNECTION="$SSH_CONNECTION" ./setup lock
```

The script refuses to run unless you are connected through the new port from the allowed address. That
is the proof that closing the old port is safe. It then removes SSH from port 22, blocks root login,
and starts Cowrie on ports 22 and 23.

Open a **third** window and repeat the login from step 5. When it works, close the others.

## 7. Add the provider's firewall

This second layer still holds if someone takes over the server. In the provider's console, create a
firewall for the server:

| Direction | Protocol | Port | Address |
|---|---|---|---|
| In | TCP | 22, 23 | Any IPv4 |
| In | TCP | `PORT` | `MY_IP` |
| Out | TCP | 53, 80, 443 | Any |
| Out | UDP | 53, 123 | Any |

Then check from your PC. The first must answer `SSH-2.0-...` (that is Cowrie) and the second must still
log you in:

```powershell
ssh -v -o BatchMode=yes -o UserKnownHostsFile=NUL -o StrictHostKeyChecking=no root@SERVER_IP 2>&1 | Select-String "remote software version"
ssh -i $HOME\.ssh\honeytrail_admin -p PORT trailadmin@SERVER_IP "sudo ~/server/setup status"
```

## 8. Pull logs to your PC (PC)

Step 5 stored the server's host key on your PC, which the pull needs. Add these lines to `.env`:

```
HONEYPOT_HOST=SERVER_IP
HONEYPOT_PORT=PORT
HONEYPOT_KEY=~/.ssh/honeytrail_pull
```

Start the lab, test one pull, then keep pulling every minute:

```powershell
python -m honeytrail start
python -m honeytrail pull
python -m honeytrail pull --every 60
```

Leave the last command running while you want live alerts. If your PC was off, the next pull catches
up, as long as that is within 14 days.

## 9. Publish real numbers (PC)

After a few days:

```powershell
python -m honeytrail export --source real
python -m honeytrail serve
```

Open <http://127.0.0.1:8900>. The "Sample data" banner is gone only when the file holds real data. Read
the page before you publish it.

## 10. Put the page on Cloudflare (PC)

You need [Node.js](https://nodejs.org/) and a free Cloudflare account. From the `honeytrail` folder:

```powershell
npx wrangler@4.177.0 login
npx wrangler@4.177.0 deploy
```

It prints a `workers.dev` address. To refresh the numbers, repeat step 9 and `deploy`.

## Looking after it

| When | Do |
|---|---|
| Your home address changed | Log in through the web console: `sudo /home/trailadmin/server/setup admin-ip NEW_IP`. Update the provider firewall too. |
| Weekly | `setup status`. Look at disk use and whether Cowrie is up. |
| Monthly | Update Cowrie: put the new version and digest in `deploy/server/docker-compose.yml`, then follow [Updating the server](#updating-the-server). |
| Provider sends an abuse report | Answer the same day. Stop Cowrie first: `sudo docker compose -f /opt/honeytrail/docker-compose.yml down`. |
| Something feels wrong | Do not investigate on the server. Delete it and build a new one. |

### Updating the server

**PC:** copy the folder under a new name:

```powershell
scp -i $HOME\.ssh\honeytrail_admin -P PORT -r deploy/server trailadmin@SERVER_IP:server-new
```

**SERVER:** replace the old copy and repeat step 4. It keeps your port and data.

```bash
sudo rm -rf ~/server && mv ~/server-new ~/server && cd ~/server && chmod +x setup
sudo ./setup prepare MY_IP "ssh-ed25519 AAAA... admin" "ssh-ed25519 AAAA... logpull"
```

Operating system updates, log clean-up (14 days), capture clean-up (7 days) and size limits run by themselves. Never
open or run files from `/srv/honeytrail/var/lib`.

## Taking it down

1. **PC:** `python -m honeytrail pull`, then stop any running pull.
2. Delete the **server** in the provider's console. Also delete its snapshots, volumes, reserved
   addresses and firewall, which can cost money alone.
3. Check the next invoice.
4. **PC:** `Remove-Item $HOME\.ssh\honeytrail_*`, and remove the `HONEYPOT_` lines from `.env`.
5. **PC:** `python -m honeytrail reset`. Delete `data/logs/pulled` when you no longer need the logs.
6. Optional: `npx wrangler@4.177.0 delete` removes the page.
