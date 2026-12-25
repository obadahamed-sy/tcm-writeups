# Dev — TCM Security PEH Course (Dev Machine)

**Target:** 192.168.1.11
**Date:** December 23, 2026
**Difficulty:** Intermediate
**Final privilege:** root

---

## Attack Chain Summary

1. **Nmap** reveals SSH (22), two HTTP services (80 and 8080), and **NFS** (111/2049) exposed.
2. **Gobuster** on port 80 finds a BoltWire CMS install with its internal folders (`/app`, `/src`, `/vendor`) browsable; the BoltWire config file leaks a **username/password pair**.
3. **Gobuster** on port 8080 finds a second instance, `/dev`, hosting the same BoltWire application.
4. **NFS share enumeration** (`showmount -e`) reveals an exported directory containing a password-protected `save.zip`.
5. **fcrackzip** brute-forces the zip password offline using `rockyou.txt` → recovers it, unzips `id_rsa` (an SSH private key) and `todo.txt` (a note signed "jp").
6. BoltWire 6.03 has a known **Authenticated Local File Inclusion (LFI)** vulnerability → used to read `/etc/passwd`, confirming a real system user: **jeanpaul**.
7. The private key `id_rsa` is itself **passphrase-protected** → the password leaked from the BoltWire config doubles as the key's passphrase.
8. SSH in as `jeanpaul` using the key + passphrase.
9. `sudo -l` shows `jeanpaul` can run `/usr/bin/zip` as root with **NOPASSWD**.
10. Abuse the documented **GTFOBins** zip technique to spawn a root shell.

---

## 1. Reconnaissance

### Theory
Same principle as always: map the attack surface before touching anything. This box is more complex than a typical single-web-app target because **Nmap** surfaces not just two separate HTTP services on different ports (80 and 8080 — easy to miss if you stop scanning after the "normal" web port) but also **rpcbind** and **NFS**, services that have nothing to do with the web stack and open a completely separate attack path.

### Execution
```
nmap -A -p- 192.168.1.11 -oN result.tx
```

**Results:**
| Port | Service | Notes |
|------|---------|-------|
| 22/tcp | SSH | OpenSSH 7.9p1 Debian |
| 80/tcp | HTTP | Apache — "Bolt - Installation error" |
| 111/tcp | rpcbind | maps RPC program numbers to ports |
| 2049/tcp | NFS | **N**etwork **F**ile **S**ystem — shares folders over the network like a remote disk |
| 8080/tcp | HTTP | Apache — phpinfo() page |
| 44543+/tcp | mountd/nlockmgr | NFS support services, auto-assigned ports |

**Why this matters:** `rpcbind` + `nfs` together is a strong signal that there's an **exported share** somewhere worth enumerating separately from the web app — NFS doesn't require authentication by default the way a login page does, so it's often a softer target.

**Detection note:** NFS exported without IP/host restriction (`showmount -e` succeeding for any client) is itself a finding worth flagging in a real engagement report, independent of whatever ends up inside the share.

---

## 2. Web Enumeration — Two Separate Apps

### Theory
Same tool, same logic as the Academy write-up — brute-force hidden paths — but applied **twice**, once per web port, because each Apache instance on a different port is logically a **separate web root** with its own hidden content.

### Execution
```
gobuster dir -u http://192.168.1.11:80  -w /usr/share/wordlists/dirbuster/directory-list-2.3-medium.txt
gobuster dir -u http://192.168.1.11:8080 -w /usr/share/wordlists/dirbuster/directory-list-2.3-medium.txt
```

**Port 80 hits:** `/public`, `/src`, `/app`, `/vendor`, `/extensions` — these are **BoltWire's own internal folder names**, which is a strong fingerprint confirming the CMS before even opening a browser.

**Port 8080 hits:** `/dev` — a second BoltWire install, used for the development version of the same site.

Visiting `/app` on port 80 led to `config/config.yml`, which should never be reachable from a browser — and it wasn't blocked:

```yaml
database:
    driver: sqlite
    databasename: bolt
    username: bolt
    password: I_love_java
```

**Why this works:** the landing page itself admitted the misconfiguration — Apache's document root was pointed at `/var/www/html` (the whole BoltWire install) instead of `/var/www/html/public` (the folder actually meant to be web-exposed). That single root-folder mistake is what made `/app/config/config.yml` reachable at all — in a correctly configured install, everything outside `public/` sits outside the web server's reach entirely.

**Detection note:** this is a pure configuration-review finding — no exploit, no payload, just a browser visiting a path it should never have been able to reach. A simple automated check ("does any path outside the intended public folder return 200?") run as part of deployment CI would catch it before the server ever goes live.

---

## 3. NFS Share → Password-Protected Archive

### Theory
**NFS** lets a server "export" a directory so remote clients can mount it as if it were a local folder. `showmount -e <target>` asks the target's NFS service to list what it's currently exporting and to whom. If a share is exported with no client restriction (or a restriction an attacker's IP happens to satisfy), anyone can mount it with ordinary filesystem commands — no login, no credentials.

### Execution
```
showmount -e 192.168.1.11
# Export list shows /srv/nfs open to broad ranges

sudo mount -t nfs 192.168.1.11:/srv/nfs mnt
cd mnt
ls
# save.zip
```

Attempting to unzip it directly failed — it's password-protected:
```
unzip save.zip
[save.zip] id_rsa     password: incorrect
[save.zip] todo.txt   password: incorrect
```

**Why this works:** NFS has no concept of a login prompt the way SSH or a web app does — if the export rules permit your IP (or permit anyone), you get full read access to whatever's inside, instantly. The zip password was the *developer's* safeguard, not the server's.

**Detection note:** NFS access logging is often overlooked compared to web/SSH logs — a mount event from an unexpected client IP is a strong IOC that's easy to miss without deliberately watching for it.

---

## 4. Cracking the Zip Password

### Theory
**fcrackzip** does for ZIP archives what Hashcat does for password hashes: it tries candidate passwords (dictionary or brute-force) against the zip's own password-verification mechanism until one succeeds. The `-u`/`--use-unzip` flag tells it to actually attempt extraction with each candidate (via the system's `unzip`) rather than relying only on fcrackzip's internal check — slower, but eliminates false positives from zip's weak built-in password check.

### Execution
```
fcrackzip -v -u -D -p /usr/share/wordlists/rockyou.txt save.zip
→ PASSWORD FOUND!!!!: pw == java101
```

```
unzip save.zip
# id_rsa  todo.txt
cat todo.txt
```

**`todo.txt` content:**
```
- Figure out how to install the main website properly, the config file seems correct..
- Update development website
- Keep coding in Java because it's awesome

jp
```

Two things fall out of this one short note: the signature **"jp"** (a username lead) and the phrase **"Java because it's awesome"**, which lines up suspiciously well with the config password `I_love_java` found earlier — a strong hint the same person/pattern set both.

**Why this works:** `java101` is a weak, dictionary-guessable password — exactly the kind `rockyou.txt` (a real leaked password corpus) is built to catch instantly. The zip encryption itself wasn't broken; the human-chosen password was.

**Detection note:** nothing server-side to detect here — this is a fully offline attack against a file the attacker already has local access to. The only real control is not using a guessable password for sensitive archives (id_rsa + password protection together implies someone knew this was sensitive, and still chose `java101`).

---

## 5. BoltWire LFI → Confirming the User

### Theory
**Local File Inclusion (LFI)** happens when an application takes user-controlled input and uses it to build a filesystem path it then reads/includes, without properly sanitizing path-traversal sequences (`../`). BoltWire 6.03 has a documented LFI in its `action` parameter (publicly cataloged as Exploit-DB #48411): passing a crafted `action` value lets an authenticated low-privilege user walk out of the intended directory and read arbitrary files the web server process has permission to see — classically, `/etc/passwd`, which doesn't require root to read and is a reliable way to confirm real system usernames.

### Execution
```
http://192.168.1.11:8080/dev/index.php?p=action.search&action=../../../../../../etc/passwd
```

This returned the full contents of `/etc/passwd`, including:
```
jeanpaul:x:1000:1000:jeanpaul,,,:/home/jeanpaul:/bin/bash
```

**Why this works:** the `action` parameter was trusted to always be a legitimate internal action name; instead it was treated as a raw path fragment, and the traversal sequences walked the include logic straight out of the web root and into the OS filesystem.

**Confirmation:** this directly matches the "jp" signature from `todo.txt` — **jeanpaul** is the real account, and "jp" was just how he signed his own note.

**Detection note:** repeated `../` sequences in URL parameters are one of the most classic, high-signal WAF/IDS detection rules that exist — any modern WAF ruleset should flag or block this pattern by default. The deeper fix is architectural: user input should never reach a file-path-construction function without being validated against an allow-list of legitimate action names.

---

## 6. SSH Access — The Key Needed the Config's Password Too

### Theory
An SSH key alone isn't always enough — a private key can be protected by its own **passphrase**, encrypted independently of any server-side control. If you have the key file but not the passphrase, you still can't authenticate with it. This is a second, separate secret from "the password that gets you into a service" — it's "the password that decrypts a file you already possess."

### Execution
```
sudo ssh -i id_rsa jeanpaul@192.168.1.11
Enter passphrase for key 'id_rsa':
```

The password pulled from the BoltWire config earlier (`I_love_java`) worked as the key's passphrase:
```
jeanpaul@dev:~$ whoami
jeanpaul
```

**Why this works:** the same developer reused one memorable password (built around the "I love Java" theme, appearing as both the zip password `java101` and the config/key passphrase `I_love_java`) across multiple, unrelated protection layers. Breaking the weakest one (the config file left world-readable) gave a password that happened to unlock a much stronger-looking control (an encrypted SSH key) simply because a human picked related passwords everywhere.

**Detection note:** nothing anomalous appears in SSH logs here beyond a normal successful key-based login — which is exactly why password/passphrase reuse is so dangerous: by the time it's used, the "suspicious" part already happened silently, offline, with no log entry at all.

---

## 7. Privilege Escalation — sudo zip (GTFOBins)

### Theory
`sudo -l` lists what commands the current user is permitted to run via `sudo`, and under which conditions. A line like `(root) NOPASSWD: /usr/bin/zip` means `jeanpaul` can run the `zip` binary as root, **without even entering a password**, as an administrator-granted exception (likely intended for an innocent backup/automation task).

The catch: many common Unix utilities — `zip` very much included — have built-in features their designers never intended as privilege-escalation vectors, but which become exactly that the moment the binary is run as root while being controllable by a lower-privileged user. **GTFOBins** (gtfobins.org) is a public, crowd-sourced catalog of exactly these "unexpected sudo footguns" for standard Unix binaries. `zip` supports an **unzip-test command hook** (`-T`/`--test`, `-TT`) — a command string it runs after building an archive, meant to validate the archive integrity, but which `zip` will happily execute via a shell if told to.

### Execution
```
jeanpaul@dev:~$ sudo -l
(root) NOPASSWD: /usr/bin/zip

jeanpaul@dev:~$ sudo zip /tmp/ /etc/hosts -T -TT '/bin/sh #'
  adding: etc/hosts (deflated 31%)
# whoami
root
```

**Why this works:** `zip` itself was never the vulnerability — **unrestricted sudo access to it** was. The `-T` flag's test-command feature is a legitimate, documented feature; it just happens to accept arbitrary shell input, and when the whole `zip` process is running as root (because of the sudo rule), that shell inherits root too. The `#` at the end comments out the trailing argument `zip` appends automatically, keeping the injected shell command syntactically valid.

**Detection note:** any `sudo -l` entry granting NOPASSWD on a generic, multi-purpose utility (not a narrowly-scoped custom script) should be treated as a privilege-escalation risk by default — GTFOBins exists precisely because dozens of standard binaries (`zip`, `find`, `vim`, `less`, `awk`, and many more) can be abused this way. `auditd` rules logging `execve` calls made via `sudo` for binaries outside an explicit allow-list would catch this at execution time.

---

## Lessons Learned

- **Hidden services matter as much as the "main" one.** NFS and rpcbind had nothing to do with the web app, but delivered the SSH credentials that made the web app's LFI actually useful.
- **Two web ports means two separate attack surfaces** — enumerate each independently rather than assuming the second one just mirrors the first.
- **A web root misconfiguration (serving the app root instead of `public/`) is what turned an internal config file into a public one.** The install-error page that half the box's users would dismiss as cosmetic was, in fact, the root cause of the leak.
- **Password/passphrase reuse across unrelated systems is the recurring theme of this whole box** — one "I love Java" theme password protected a zip, a config file, *and* an SSH key, and cracking the weakest instance of it unlocked all the others.
- **A known-CVE LFI in an outdated CMS version is often the fastest path to a confirmed username** — don't underestimate `/etc/passwd` reads as "just recon," they frequently hand you the exact account to target next.
- **Overly broad `sudo` grants on common utilities are a near-guaranteed root path.** Before trusting a NOPASSWD sudo rule as "safe because it's just `zip`," check GTFOBins — if the binary is there, it isn't safe.

---

*Write-up by XENOS*
[github.com/obadahamed](https://github.com/obadahamed) · [obadahamed.github.io](https://obadahamed.github.io)
