# oneq: installation and setup manual

oneq is a private network (mesh VPN, virtual Ethernet) with post-quantum key exchange. It has three components:

| Component | Program | Role |
|---|---|---|
| Relay | `oneqrelay` | keeps the registry (communities, users, nodes), relays traffic when nodes cannot reach each other directly, serves the `/admin` page |
| Client | `oneqclient` + the oneq app | a device in the network (Windows, macOS, Linux, Android) |
| Node | `oneqnode` | a Linux node on a TAP interface, for servers and gateways |

A **community** is a network: it has a subnet and its own users. A **user** has a password with which they connect their devices.

Installation order: relay → community and users → clients.

## 1. Download

All packages are at `https://apt.1q.ro/download/` and in `/admin`, under the **Downloads** button. Check them against `SHA256SUMS` from the same place:

    sha256sum -c SHA256SUMS --ignore-missing

On Debian 13 you can use the apt repository:

```bash
sudo apt-get install -y curl ca-certificates gpg
sudo curl -fsSL https://apt.1q.ro/oneq-archive-keyring.gpg -o /usr/share/keyrings/oneq-archive-keyring.gpg
gpg --show-keys /usr/share/keyrings/oneq-archive-keyring.gpg    # 6A7B DD9E 2F2D 1AF9 DD7D  A6D8 8DEB 9C42 5EBB E9A2
sudo tee /etc/apt/sources.list.d/oneq.sources >/dev/null <<'EOF'
Types: deb
URIs: https://apt.1q.ro
Suites: trixie
Components: main
Architectures: amd64
Signed-By: /usr/share/keyrings/oneq-archive-keyring.gpg
EOF
sudo apt-get update
```

The programs are not signed with Microsoft or Apple certificates.

## 2. The relay

### 2.1 What you need

- a machine the clients can reach, with a DNS name (`relay.example.org`);
- HTTPS: either the certificate given directly to the relay (`-tls-cert`, `-tls-key`), or a TLS proxy in front;
- the UDP ports for STUN (`-stun-port N` uses N, N+1, N+2) if you want direct connections between nodes.

With `-tls-cert` the relay accepts only TLS 1.3 with X25519MLKEM768.

### 2.2 Secrets

```bash
sudo install -d -m 700 /etc/oneq
sudo sh -c 'umask 077; openssl rand -base64 24 > /etc/oneq/admin.pw'        # relay administrator password (at least 12 characters)
sudo sh -c 'umask 077; openssl rand -base64 32 > /etc/oneq/federation.key'  # federation only; the same file on all relays
```

The files must have mode 600.

### 2.3 Linux (Debian 13)

```bash
sudo apt-get install oneqrelay
sudo sh -c 'umask 077; cat > /etc/oneq/relay.env' <<'EOF'
ONEQRELAY_ARGS=-addr :443 -community casa/10.10.0.0/24 -tls-cert /etc/oneq/tls.crt -tls-key /etc/oneq/tls.key -stun-port 3478 -require-pop -admin-password-file /etc/oneq/admin.pw -admin-totp-file /var/lib/oneq/relay/admin.totp
EOF
sudo systemctl enable --now oneqrelay
journalctl -u oneqrelay -f
```

The database and its key are in `/var/lib/oneq/relay`. Back them up together.

### 2.4 Windows

From PowerShell as administrator, with `oneqrelay-windows-amd64.exe` copied as `C:\Program Files\oneqrelay\oneqrelay.exe`:

```powershell
$d = "C:\ProgramData\oneqrelay"; New-Item -ItemType Directory -Force $d
icacls $d /inheritance:r /grant "SYSTEM:(OI)(CI)F" "Administrators:(OI)(CI)F"
notepad $d\admin.pw      # the password, on a single line
& "C:\Program Files\oneqrelay\oneqrelay.exe" -addr :8097 -community casa/10.10.0.0/24 `
    -db $d\registry.db -master-key-file $d\master.key -log-file $d\relay.log `
    -admin-password-file $d\admin.pw -admin-totp-file $d\admin.totp -install-windows-service
Start-Service oneqrelay
```

### 2.5 macOS

```bash
chmod +x oneqrelay-macos-arm64                      # or -amd64
xattr -d com.apple.quarantine oneqrelay-macos-arm64
./oneqrelay-macos-arm64 -addr :8097 -community casa/10.10.0.0/24 -admin-password-file admin.pw -admin-totp-file admin.totp
```

For automatic start use a LaunchDaemon with the same parameters.

### 2.6 Options

| Option | Meaning |
|---|---|
| `-addr` | listening address (default `:8088`) |
| `-community name/subnet` | community created at start; it cannot be deleted from the page |
| `-db`, `-master-key-file` | the database and the key that encrypts sensitive values |
| `-origin NAME addresses...` | federation: the relay's name, then the addresses of the other relays |
| `-secret-file` | the shared federation secret |
| `-stun-port` | STUN (0 = off) |
| `-require-pop` | refuse nodes that do not prove they hold their key |
| `-admin-password-file`, `-admin-user` | the relay administrator (default user `admin`) |
| `-admin-totp-file` | the administrator's TOTP secret; created if missing |
| `-admin-approvers community/user,...` | accounts whose devices can confirm a login, with no password or code |
| `-trusted-proxy` | proxies whose `X-Forwarded-For` is believed |
| `-download-url` | where the Downloads button points (empty = no button) |

Full list: `oneqrelay -help`.

### 2.7 Behind a proxy

Start the relay with `-addr 127.0.0.1:8081`, without `-tls-cert`, and add `-trusted-proxy` if the proxy is not on the same machine (otherwise all clients appear with the proxy's address). The proxy must pass WebSocket and the `Host`, `X-Forwarded-For`, `X-Forwarded-Proto` headers.

### 2.8 Federation

Federated relays copy their registry to each other and relay for each other. On each one:

    -origin r1 -secret-file /etc/oneq/federation.key https://r2.example.org https://r3.example.org

The same secret file everywhere and synchronised clocks (less than 5 minutes apart). The `-origin` name differs on each relay.

### 2.9 A relay behind NAT (at home, Windows or macOS)

A relay with no public address joins the federation only over links it opens itself: start it with `-origin`, `-secret-file` and the addresses of the public relays, as in 2.8. Nothing needs configuring on the public relays.

- it automatically receives communities, users, nodes (name, IP, MAC, owner, exit node), routes and administration accounts, and changes made on it spread to the others;
- it relays between the nodes connected to it and the rest of the federation;
- not replicated: who is online and what a node reports about itself (shown only on the relay it is connected to).

Its `/admin` page is not reachable from the internet through NAT. Options: make changes on a public relay (they reach it within seconds), or also run the oneq client on the same machine and open `http://ONEQ-IP:8097/admin/` from the oneq network.

## 3. Administration: `/admin`

Open `https://relay.example.org/admin/`.

### 3.1 Logging in

| Who | The "community" field | What they see |
|---|---|---|
| the relay administrator (`-admin-password-file`) | empty | everything |
| an account with no community, role `admin` | empty | everything |
| a user with role `admin` | their community | their community: users, nodes, routes |
| a user with role `user` | their community | their community, read only |

Step 1: user and password. Step 2: the code from the authenticator app. The first login shows a QR code to scan. **Log in right after installation**: until then, whoever knows the password can see the QR code.

Direct access on a private address, without HTTPS (for example `http://10.10.0.5:8097/admin/`), does not ask the relay administrator for a code.

If you gave `-admin-approvers`, the **Log in with a oneq client** button sends a request to the devices of those accounts; you confirm it in the oneq app.

### 3.2 Communities and users

- **New community**: name, IPv4 subnet between /16 and /29, MTU, maximum number of nodes. The name and subnet cannot be changed later. Deleting removes the users, nodes and routes from all federated relays.
- **New user**: name, password (at least 8 characters), role, community, maximum number of nodes. With the `admin` role you can choose "none: relay administrator": the account manages the whole relay (it appears in the **Relay administrators** list) and cannot connect devices.
- For each user: edit, reset password, **Reset 2FA** (new QR code), disable, delete (only if they no longer own nodes). Changing the password or disabling closes the user's sessions.

**Nodes:** in the Nodes tab, the icons at the right of the tab line add one node or many at once (prefix, count, the account that receives them; no settings files).

**Settings sent from /admin:** a new client with no settings announces itself to the x, y and z relays and shows a code. In `/admin` it appears in the **Devices waiting for settings** card (code, computer, system, address). Check the code, press **Send settings**, choose the community and user: the client takes them within seconds, without the password, which the user types. Anyone who starts a client with no settings appears in the list, so send only after checking the code read out by the user.

**Many users at once** (relay or community administrator): the icons at the right of the Users tab line (new user, many users). Choose the prefix, count (at most 200), role and number of nodes; the relay makes up the names (`pc-001`, `pc-002`…) and passwords and shows them only once. **Download CSV**, give each person their line, then delete the file. With **Also create a node for each user**, each user also gets a reserved node, numbered the same way (node prefix; empty = the users' prefix), with its address in the CSV. The device takes over the node if it connects with that name; **Add a device** fills it in by itself.

### 3.3 A new device with a one-time code

In the community's **Users** tab, the phone button (**Add a device**) makes a code for that user. The code works once, for 24 hours, only on the relay that issued it, and does not contain the password: the user types it.

- **Windows:** download **Windows installer with the code** and install it without renaming the file (the code is in the name). On first start the app asks whether to accept the settings from that relay. This works only on a computer that is not set up yet.
- **Android and macOS:** send the user the address of the enrollment page (`https://relay/enroll#code`) or let them scan the QR code. The page offers the client installer and the **Open in oneq** button; the app asks to confirm the relay.
- **Linux:** `oneqclient enroll oneq://…` shows the settings and the command that installs the service.

The relay needs a public certificate (for example Let's Encrypt). Accept a code only from your own administrator: the relay in the link chooses your network.

### 3.4 Nodes

- A device that announces itself without an account appears under **Pending**: choose the user and name, then approve it.
- **Add node** reserves a name and an address and downloads the settings file, encrypted with the user's password.
- When editing a node: name, owner, IP, MAC, **Exit node**, the networks routed through it, and pushing a configuration to the connected node.
- **Push config now** reaches a node connected to the relay: `oneqnode` and the `oneqclient` service (Windows, macOS, Linux), not the Android app. `oneqclient` applies the relay list (only if at least one of the new relays accepts its login) and the device name, then reconnects; the app takes the values over. Exit node and routes are applied by a push only on `oneqnode` with `-manage-nat`.
- The download button sets a new password for the user and encrypts the file with it; the client asks for it on **Import**.

## 4. Clients

You need: the relay addresses, the community, the user, the password. The app has the same settings everywhere and, on desktop, can export a settings file encrypted with the account password, which any client can import. On first start, with no settings, the app offers the import.

Never give the password on the command line: put it alone in a file readable only by you and delete it after installation.

If the relays have a certificate from your own authority, add `--cafile ca.crt`.

### 4.1 Windows

```powershell
msiexec /i oneq-client-windows-x64.msi /qn
oneqclient service install --relay https://relay.example.org --community casa --user ana `
    --password-file C:\temp\password.txt --name pc-ana
oneqclient service status
```

Or from the interface: start **oneq**, fill in the settings or import the file, press **Connect**. One click on the tray icon opens the window, right click opens the menu. The app starts in the tray at Windows sign-in (**Open in the tray at sign-in** in the settings) and opens by itself when an `/admin` login is waiting for confirmation. After **Approve** or **Refuse** the window closes.
Uninstalling: `oneqclient service uninstall`, then Settings → Apps.

### 4.2 macOS (10.15 or newer)

```bash
tar xzf oneq-client-macos-arm64.tar.gz      # or -x64
cd oneq-macos && ./install.sh               # menu bar icon; --user installs without administrator rights, without a network interface
sudo oneqclient service install --relay https://relay.example.org --community casa --user ana --password-file ~/password.txt
```

Double click **oneq** in Applications or the menu bar icon to open the window; right click (or Control-click) the icon for the menu, which shows the version.

Optionally, `./install-ui.sh` compiles the app window (needs the Command Line Tools). Uninstalling: `./uninstall.sh` (`--purge` also deletes the settings).

### 4.3 Linux (Debian 13)

```bash
sudo apt-get install oneqclient
(umask 077; read -rsp 'Password: ' p; echo "$p" > password.txt)
sudo oneqclient service install --relay https://relay.example.org --community casa --user ana --password-file password.txt
sudo systemctl enable --now oneqclient
rm password.txt
```

There is no window on Linux; `oneqclient ui` opens the settings page in the browser.

### 4.4 Android (ARM64)

Copy `oneq-client-android-arm64.apk` to the phone and open it (allow installation from unknown sources). In the app: fill in the settings or **Import**, then **Connect** and accept the VPN request. The APK is signed with a test key.

### 4.5 Browser, with no network driver

`oneqclient proxy ...` joins the network without administrator rights and offers a local SOCKS5 proxy; the extension (`oneq-browser-chromium.zip` or `oneq-browser-firefox.zip`) sends only oneq addresses through it. Installing: unzip and load the extension from the browser's extensions page. Details: [client/browser/README.md](../client/browser/README.md).

## 5. The Linux node (`oneqnode`)

```bash
sudo apt-get install oneqnode
sudo install -d -m 700 /etc/oneq
sudo sh -c 'umask 077; cat > /etc/oneq/oneq0.password'      # the user's password, then Ctrl-D
sudo sh -c 'umask 077; cat > /etc/oneq/oneq0.env' <<'EOF'
ONEQNODE_ARGS=-relay-url "https://relay.example.org" -community casa -user ana -password-file /etc/oneq/oneq0.password
EOF
sudo systemctl enable --now oneqnode@oneq0
```

## 6. Routed networks and exit node

A Linux node can give the others access to a network behind it (gateway) or to the internet (exit node).

1. On the gateway node: `-manage-nat` in `ONEQNODE_ARGS`, or the [deploy/oneq-gateway](../deploy/oneq-gateway) script (`oneq-gateway start`; for an exit node `ONEQ_GATEWAY_NET=0.0.0.0/0`).
2. In `/admin`, when editing the node: add the network (for example `192.168.1.0/24`) or tick **Exit node**.
3. On the clients: **Use routed networks** (`--accept-routes`), or choose the exit node (`--exit-node NAME`).

Up to 4 nodes can announce the same network; the client uses one that answers, in priority order.

## 7. Maintenance and troubleshooting

- **Updating:** Debian `sudo apt-get update && sudo apt-get upgrade`; elsewhere install the new package over the old one. Update federated relays one at a time.
- **Backup:** the relay's database and `master.key`, plus the secret files.
- **"too many failures":** too many wrong passwords; wait.
- **The TOTP code is refused:** check the clock of the phone and of the relay. A code opens only one login: for a second one, wait for the next code.
- **Connections go through the relay instead of directly:** check the STUN UDP ports; `oneqnode -natcheck relay.example.org:3478` shows the NAT type.
- **Logs:** `journalctl -u oneqrelay`, `journalctl -u oneqclient`; Windows: `client.log` in `C:\ProgramData\oneq`; macOS: `/Library/Application Support/oneq/client.log`.

## Limits

oneq has no independent cryptographic audit. The topology is full (every node with every node), suited to tens of nodes. See [ARCHITECTURE.md](../ARCHITECTURE.md) and [SECURITY.md](../SECURITY.md).
