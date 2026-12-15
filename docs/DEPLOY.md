# Deploying Concord in a Proxmox container

One unprivileged LXC per PVE host, running the static `concord` binary under
OpenRC. The container needs 128 MB of RAM, one core and about 1 GB of disk.
Everything lives in `deploy/ct/`.

## Install from a release

Each GitHub release holds `concord-X-amd64.tar.xz` (the template), its
`.sha256`, `deploy.sh`, `concord.ct.example.toml`, a static `concordctl`, the
host agent `concord-agent` with its installer `concord-agent-install.sh`, the
same agent built for the arm64 appliance boards, `concord-agent-arm64` (not for
PVE hosts; [APPLIANCE.md](APPLIANCE.md#building-and-flashing)), and
`SHA256SUMS` over all of them. Download them into one new directory that
only root can write to (for example `install -d -m 0700 /root/concord-X`), so
the files cannot change between the check and their use. Check before running
anything:

    cd /root/concord-X && sha256sum -c SHA256SUMS

Run as root only files that check passed: `deploy.sh` runs as root and so does
everything it calls. The checksums come from the same place as the files, so
they show the download is intact, not who published it. Downloads lose the
executable bit, so run `bash ./deploy.sh ...` (or `chmod +x deploy.sh` first).
Then continue with [Deploy](#deploy), using the files from that directory. OCI
updates are enabled on a host with one more command from the same directory,
see [Enable updates on a host](#enable-updates-on-a-host). Maintainers:
[RELEASING.md](RELEASING.md).

## Build the template

On any Linux machine with `rustup`, `fakeroot`, `xz` and `curl` (no root):

    rustup target add x86_64-unknown-linux-musl
    deploy/ct/build-template.sh        # -> target/ct/concord-<version>-amd64.tar.xz

The C compiler for `ring` and SQLite is `musl-gcc` when installed
(`musl-tools`, as in CI), otherwise plain `gcc`, which works for ring's C and
assembly, and for SQLite with `SQLITE_DISABLE_LFS`, which the script sets in
`LIBSQLITE3_FLAGS`. Override
with `CC_x86_64_unknown_linux_musl`. CI builds the same template and uploads it
as the `concord-ct-template` artifact.

The template is Alpine 3.24's minirootfs plus a handful of apks (OpenRC,
ifupdown-ng, libcap, busybox's OpenRC scripts). Alpine publishes no LXC image
for this release, and the minirootfs has no init system, so the template adds
the pieces PVE's Alpine support expects. All of it is pinned by SHA-256 in
`deploy/ct/alpine.lock`, and the build fails on any mismatch. Alpine's mirror
keeps only the newest revision of each package, so a 404 means the pin needs a
bump: take the new file name and hash from the mirror's `APKINDEX` and the
package, and update the lock. The build is reproducible for a given commit.

What is inside: root is locked (no password), no SSH server, no setuid or
setgid file (the build fails if one appears), user `concord` (uid/gid 900, no
login shell), `/etc/concord` root:concord 0750, `/var/lib/concord` concord
0700, and the marker `/etc/concord-ct` that `deploy.sh` checks. Concord pins
host certificates by fingerprint, so it does not use a CA bundle.

## Deploy

Copy the template and `deploy.sh` to the PVE host, then, as root there:

    bash ./deploy.sh --vmid 9100 --storage local-lvm --bridge vmbr0 \
        --ip 192.0.2.50/24 --gateway 192.0.2.1 \
        --template concord-0.3.4-amd64.tar.xz

This also creates what Concord needs to read this host, and writes the config:

- The user `concord-monitor` in the `pve` realm (no password), the role
  `PVEAuditor` on `/` with propagate, and a token without privilege separation.
  An existing user is only used if this installer created it (its comment says
  so), is in no group and has no other permission.
- The pin: the SHA-256 fingerprint of the certificate `pveproxy` serves, which
  must also be the certificate file `pveproxy` uses.
- Before the container is created, the API has to answer through that pin and
  the token has to have `VM.Audit` on `/`. A token that sees too little would
  make guests look deleted. The check is repeated from the container's network.

`--name` is the host's name in Concord (default: the short hostname).
`--api-address` is the address the container uses to reach this host (default:
the bridge's IPv4 address, if it has exactly one). It must be an IPv4 address or
a DNS name; the port is 8006. If anything fails, the container, token,
permission and user this run created are removed.

Each installation has its own token, named after `--install ID` (default
`concord`) plus a random suffix. Give a second container its own ID, with every
command that takes one. If the installation already has a token here, the script
stops; `--rotate-token` creates a new one and removes the old one once the new
container is healthy (a container still using the old one loses access).

### With your own config

    bash ./deploy.sh --vmid 9100 --storage local-lvm --bridge vmbr0 \
        --ip 192.0.2.50/24 --gateway 192.0.2.1 \
        --config concord.toml --secrets secrets.toml \
        --template concord-0.3.4-amd64.tar.xz

Here nothing is created in PVE. Use `--ip dhcp` to take an address from DHCP,
and `--dry-run` to print every mutating command without running it. Start from `deploy/ct/concord.ct.example.toml`
(listen on all interfaces, `secrets_file = "secrets.toml"`, `users_file` and
`state_dir` under `/var/lib/concord`). The secrets file must be mode 0600 on the
host.

`deploy.sh` refuses a VMID that exists anywhere in the cluster, creates the
container (unprivileged, onboot, no extra features, tag `concord`), pushes the
config (`/etc/concord/concord.toml`, root:concord 0640) and the secrets
(`/etc/concord/secrets.toml`, concord 0600), writes the IP, port and URL into
the container's Notes, starts it, and waits up to 90 s (`CONCORD_HEALTH_DEADLINE`)
for `/healthz`. If that fails, it destroys the container, but only one that
carries this run's mark. If `pct create` was cut off before it wrote the mark,
the script destroys nothing and says what to check: the container, and volumes
on the storage.

"Healthy" means the port is listening inside the container and `/healthz`
answers from the host (the template's busybox `wget` has no TLS, and the service
is HTTPS off loopback).

## Add another host

On the host with the container, as root (container 9100 here):

    ssh root@pve2 'bash -s -- --enroll --name pve2 --api-address 192.0.2.12' \
        < deploy.sh | bash ./deploy.sh --add-host 9100

`--enroll` creates the user, permission and token on pve2 in the same way and
writes one record to stdout; everything else goes to stderr. The record holds
the token's secret, so it refuses to write to a terminal without `--force`; do
not save it. If the record cannot be written, the token is taken back.
`--add-host` accepts only a record in exactly that form, checks the API,
certificate and token from inside the container's network namespace, replaces
the config and the secrets together, restarts Concord and waits for it to be
healthy. If not, both files are put back. A killed run is put back by the next
one.

### If `--add-host` fails

The new token stays on pve2 and nothing uses it. Which token Concord does use
is on this host (its files are put back on failure):

    pct exec 9100 -- grep -A4 pve2 /etc/concord/concord.toml

The part of `token_id` after `!` is the one to keep. If that shows no pve2, this
container uses no token there.

- Replacing a token or renewing a certificate: remove the new one with
  `--prune-tokens --keep OLD` on pve2, OLD being the name from the config. Never
  use `--unenroll` here: it also deletes the token Concord is using. Or try
  again with `--rotate-token`.
- Adding a host for the first time: `--unenroll` on pve2, with the same
  `--install` ID if you gave one, or try again with `--rotate-token`. Not if
  another node of pve2's cluster was enrolled under the same ID; then the first
  point applies, with that node's token.

Do not remove tokens while `/etc/concord/.prev` exists in the container: the
next run puts those older files back. Run `--add-host` until it succeeds first
(a run that stops at an error may have restored them already).

The namespace check uses the host's resolver, so prefer an IP address.

### Replace a token

    ssh root@pve2 'bash -s -- --enroll --rotate-token --name pve2 --api-address 192.0.2.12' \
        < deploy.sh | bash ./deploy.sh --add-host 9100 --replace

Only if that ended with `host pve2 is configured with token TOKEN`, use the
TOKEN of that line, not one seen earlier (with `--install ID` if you use one):

    ssh root@pve2 'bash -s -- --prune-tokens --keep TOKEN' < deploy.sh

The old token stays valid until then, so that a failed `--add-host` leaves
Concord working. `--replace` is also how to record a renewed certificate.

### One run at a time

On one host, runs that change the same container, or PVE users and tokens, refuse
to overlap (locks in `/run/concord-deploy`, gone with the run that holds them).
The locks do not reach other hosts. The nodes of a cluster share users and
permissions, so do not enroll, prune or unenroll on two nodes at the same time:
one run that fails may remove the permission or user just before the other
creates its token. That run then fails its check or, if it had already passed,
its token sees no guests; set the permission again or enroll again.

## Add an appliance

An [island appliance](APPLIANCE.md) is not added with `--enroll` and `--add-host`, which make a PVE
token on a PVE host. Its entry (`kind = "appliance"`, with no `token_id`) and its two secrets
(`"<name>"` and `"<name>/action"`) are written by hand in the config and the secrets file, then
Concord is restarted; [APPLIANCE.md](APPLIANCE.md#telling-the-controller-about-a-board) has them.

## Remove a host

    bash ./deploy.sh --remove-host 9100 pve2
    ssh root@pve2 'bash -s -- --unenroll' < deploy.sh

`--unenroll` deletes this installation's tokens, and the user when it has no
token left. It does not touch a user it did not create. The nodes of a cluster
share users, so there `--unenroll` on one is for all of them, and each node
needs its own `--install` ID. On a host also enrolled for OCI updates, plain
`--unenroll` asks which to undo: give `--install concord` (or the ID) here.

These commands edit the config line by line, and stop if it uses multi-line
strings, an inline `hosts` list or another secrets file. `--dry-run` works with
all of them; it creates nothing, and `--enroll` then writes no record.

How secrets are handled: they are in shell variables, pipes, and mode 0600 files
on a tmpfs (which the kernel may swap) that are removed on every exit but
SIGKILL; never in arguments, the environment or output other than the record.

## First run

Create the first admin; the password is read from stdin:

    pct exec 9100 -- su -s /bin/sh concord -c '/usr/local/bin/concord user add NAME --role admin'

Open `https://<ip>:8010/`. The certificate is self-signed: compare the
fingerprint in the service log (`pct exec 9100 -- logread`) with the one your
browser shows before typing the password.

Where things land: config in `/etc/concord/`; users and state in
`/var/lib/concord/` (owned by `concord`, so back it up with the container);
logs go to busybox syslog's 512 KiB in-memory ring, read with
`pct exec 9100 -- logread`, so they cannot fill the disk and do not survive a
restart.

## Upgrade

Build or download the new template, then on the host:

    bash ./deploy.sh --upgrade 9100 --template concord-0.3.4-amd64.tar.xz

It checks the `concord` tag and the marker, takes a snapshot while the
container keeps running (a warning if the storage cannot), stops only the
service, swaps the two binaries, starts the service and checks health. If it is
unhealthy, the previous binaries are restored and checked again. Only the
binaries are upgraded: not Alpine packages, the init script, or the version in
`/etc/concord-ct`, which stays stale. To get those, deploy a new container from
the new template. The config, secrets and state are not touched. Remove the
snapshot afterwards with `pct delsnapshot`.

## Updating an OCI container

An image update runs with a token made for that and nothing else, the update
token below. It runs either **through the Concord server** (its API, the web
UI, and `concordctl oci ... --host`), which keeps the image records, bind
classes, journals and history in its state directory, or from `concordctl`
straight against one PVE host (`--target`), with those in local files. The
steps underneath are the same. See [Through the Concord
server](#through-the-concord-server) for the server's side; the setup below
makes the token either way.

### Enable updates on a host

Once per host, as root, in the release directory whose files passed
`sha256sum -c SHA256SUMS` (see [Install from a release](#install-from-a-release)):

    sudo bash ./deploy.sh --enroll --dry-run
    sudo bash ./deploy.sh --enroll

That is the whole setup. The run:

1. checks every release file it finds against `SHA256SUMS`, and copies the
   ones it uses into a root-only directory, where they are checked again;
2. makes the update token (below) and its pool, `concord-update`, with the
   grants listed in [By hand](#by-hand-reference). It finds the storages
   itself: the node's one active storage for container root volumes, its one
   for backups, and its one for templates. Where there are several of a kind
   it refuses rather than guess: then name them with `--storage S` (repeat it
   for the root volumes' storage and the backups') and `--template-storage T`;
3. makes the migration token, which a Concord server moves guests to and
   from this host with: its own user, roles and grants, described in [The
   migration token](#the-migration-token). `--migrate-storage S` (repeatable)
   names the storages guests moved here may land on; without it they are
   every active storage of the node that holds VM images or container root
   volumes. Its secret stays with root, in
   `/var/lib/concord-enroll/migrate.secret`;
4. installs the host agent on `127.0.0.1:8017` from the checked copy (a
   download needs no `chmod +x`) and `concordctl` in `/usr/local/bin`;
5. reads the node's own certificate fingerprint and platform, picks free
   scratch VMIDs (99990-99999, or `--scratch-vmids FIRST-LAST`), and writes a
   complete target config for `concordctl` (its `backup_storage` is the one
   granted storage that holds backups, or `--backup-storage S` where there are
   several), with the token secret and the
   agent token in files of their own. All three are 0600 and belong to the
   user who ran `sudo` (or `--for-user USER`), in `~/.config/concord/NODE.toml`.
   The config talks to this host's API and agent on loopback, so it is for use
   on the host itself. No secret is printed;
6. prints what it did, the commands to adopt and update a guest, and the one
   command that undoes all of it.

**With a Concord server** add `--server https://ADDRESS:8010` (the server's
address as this host reaches it) to the same command, and the server runs this
host's updates from then on. Nothing else is set up by hand: see [Through the
Concord server](#through-the-concord-server).

`--dry-run` shows every step and changes nothing. A run that fails part-way
undoes what it made. Running it again is safe: on a host that is enrolled and
matches, it says `already enrolled; nothing changed`. With a newer release it
upgrades the agent (and `concordctl`, if `--enroll` installed it) and keeps
the tokens. **A host enrolled by a release from before the migration token**
gets it from the same rerun: the migration user, roles, grants and token are
added, and the update token, the agent and the user's files are left as they
are. If that host is enrolled with a Concord server, the rerun must be the one
that hands the token over (`--server` and a new code, as in [Through the
Concord server](#through-the-concord-server)); without them it stops before it
changes anything and says so. A host enrolled by hand with the steps below is recognised: if a
target config for its token is found in the user's `~/.config/concord`, all
of it is kept as it is; if none is, the run stops, because PVE cannot give the
secret back, and `--rotate` replaces the token (and the agent's) on request.
The same holds for a host agent that is installed while no config written by
`--enroll` holds its token: the agent keeps only a hash, so the run stops and
names `--rotate`. It never replaces a secret without `--rotate`.

**Rotating.** `--rotate` never breaks what works. The new update token is made
beside the old one (under the other of the names `update` and `update2`) and
the agent is given a second token beside its first; the client config (and
the Concord server, with `--server`) gets the new ones, and only then are the
old ones retired, and only if no update shows on the host: a `concordctl`
started before the rotation, or a server that has this host in its own file,
read the old ones when it started and would lose PVE and the agent mid-way,
its rollback included. What counts is what `--unenroll` checks too:

- on PVE, a guest of the pool that is locked (a backup or another task), in the
  scratch range, Concord's scratch container, or that has an `unusedN` volume
  (an update parks the old root volume there from its swap until it is
  committed, and a rollback parks the new one there until `concordctl oci
  discard-parked`);
- on the host, bind snapshots held by the agent, an update journal in the
  user's `~/.config/concord` (an update not yet committed or rolled back), or a
  running `concordctl`.

An update run from another machine or a Concord server is seen only through
PVE: from its backup on, until it is committed, and longer when a rollback
left a volume parked. Not seen are its checks before the backup and the
download of its template between the backup and the scratch container; a token
retired then stops it before it has changed the guest. An `unusedN` volume that
is no update's holds the retirement up until it is freed.

If any is there, both tokens are kept working, the run names what it found,
and once the update is committed or rolled back, `sudo bash ./deploy.sh
--retire-old` retires the old ones; it checks the same things again, for the
user the enrolment was made for (another `--for-user` is refused), and retires
nothing while any is there. If the agent no longer holds the token the
rotation gave it, its tokens were changed in the meantime (`install.sh
--rotate-token` replaces them all, the rotation's old one included):
`--retire-old` then retires nothing on the agent, says so (and how many tokens
it still accepts), retires the old update token and forgets the rest. A further `--rotate` waits for `--retire-old`.

The migration token is rotated in the same run and by the same rule, under
the other of the names `migrate` and `migrate2`. What holds its old token up
is not an update but a migration: the PVE of a migration's source keeps the
target's token until its task ends, so the old one is kept while PVE's task
list for this node shows a running `qmigrate`, `vzmigrate`, `qmtunnel` or
`vzmtunnel` task, and `--retire-old` retires it once none does.
`--unenroll` refuses while one runs, unless `--force`.

A token made before the update role carried `Pool.Audit` (by `--update-token`
of 0.2.x, or by hand) cannot read its pool's members, and `concordctl oci
adopt` then refuses and prints `sudo bash ./deploy.sh --enroll`. A rerun adds
`Pool.Audit` to the `ConcordUpdate` role, says so, and changes nothing else: no
token or secret is replaced. It refuses if anyone else holds that role, or if
the role has privileges `--update-token` does not give it.

**Adding a guest.** Only guests in the pool can be updated, and putting a guest
there takes root, once per guest:

    sudo bash ./deploy.sh --enroll --add-guest 120

(It may be given on the first run too.) It takes containers on this node that
are in no other pool. `concordctl oci adopt` reads the pool's members from PVE
(`GET /pools?poolid=P`, which needs `Pool.Audit` on the pool, and nothing
else; the update role has it. PVE 9.2.21 lists the members without
`Pool.Audit`, 9.2.28 requires it; Concord works either way) and prints that
command when the guest is not one of them. Seeing the guest is not taken as proof: the token may see a guest
through other grants. The update token cannot do it
itself: PVE's `PUT /pools` needs `Pool.Allocate` on the pool and `VM.Allocate`
(or `Permissions.Modify`) on `/vms/{vmid}` of each guest it adds, and a guest
outside the pool gives the token nothing there. Granting that would let the
token create, change and destroy every guest on the host.

**Undo.** `sudo bash ./deploy.sh --unenroll --updates` (also `--dry-run`)
takes the pool's guests back out (only the ones `--add-guest` put in, when the
pool is not Concord's), deletes the update user with its token and grants, the
`ConcordUpdate*` roles, and the pool if Concord made it, removes the agent as
`concord-agent-install.sh --remove` does, and removes `concordctl` and the
target config with its two secret files if `--enroll` installed and wrote
them. Image records and journals in `~/.config/concord` are kept.

Unless `--force`, it refuses while an update is in progress or awaits commit,
however the host was enrolled and whether or not a target config is found. It
looks at what root can see, never at values in the user's files: the agent's
bind snapshots; in PVE, a member of the pool in the scratch VMID range
`--enroll` recorded in its root-only state (for a hand enrolment, the range of
the hand config, checked as digits when `--enroll` reads it), a member that
carries the marker every update's scratch container is created with, or a
member with a lock (a backup or create running); and any `update-*.json`
journal in the user's `~/.config/concord` or one directory below it. A host
never run through `--enroll` has no recorded range; the marker and locks still
show a running update there, and a journal kept elsewhere (`--journal-dir`) is
not seen. If an update was truly abandoned (its guest is gone), delete its
journal, `~/.config/concord/update-*.json` (or one directory below), instead
of reaching for `--force`, which also skips the agent's snapshot guard. Plain
`--unenroll` does the same on
a host that has only this enrolment; on a host that a Concord container
watches as well, it asks which to undo (`--install ID` for the container's
token).

### Through the Concord server

**Enrol the host from the host.** The host must be one the server watches (a
`[[hosts]]` entry: its own host from [Deploy](#deploy), others from [Add
another host](#add-another-host)), and the server's inventory must have read
it once: a new host still needs `--add-host` first, then this. Then:

1. In Concord, as an admin, make a one-time code for the host: on the host's
   page in the console (**Make an enrolment code**), or
   `concordctl ... enrol code --host pve1`. It shows the code, the server's
   certificate fingerprint, and the command to run.
2. On the host, as root, in the release directory whose files passed
   `sha256sum -c SHA256SUMS`:

       sudo bash ./deploy.sh --enroll --server https://192.0.2.20:8010 \
           --server-fingerprint AA:BB:...

   and give the code when asked (or on stdin: `... <<<CODE`). The code is
   never an argument, where other users of the host could read it.

That is all. The run does everything `--enroll` does, and also:

- pins the server by the fingerprint given (or, without
  `--server-fingerprint`, shows the one the server presents and asks on the
  terminal), before anything changes;
- installs the host agent, or moves an installed one, onto the address of
  this host's route to the server (`ip route get`), shown before anything
  changes; `--agent-address ADDR` names another of this host's addresses. The
  agent accepts connections from the server's address and the host's own only
  (`allow` in `agent.toml`); every other connection is closed before TLS;
- sends the server the code, the node, this host's API fingerprint, the update
  token with its secret, the pool, scratch range, storages and platform, the
  migration token with its secret and storages, the
  agent's URL, fingerprint and token, and a new key the host keeps (root-only,
  in `/var/lib/concord-enroll/server.key`) to remove that record later. A
  server older than this release reads no claim that names a migration token
  and answers 400: upgrade the server first, then enrol.

The code works once, for 15 minutes, and only for the host it was made for.
The server checks that the host's API certificate is the one it pins for that
host and the node is the one the inventory reports (a host the inventory has
not read yet is refused, 503 `node_unknown`: try again once it has), then,
from its own network, that the token is the update token `--enroll` makes
(user `concord-update` in realm `pve`, token `update`, or `update2` after a
rotation), that PVE accepts
it, that it holds exactly the update roles' privileges, and that the agent
answers with its token. The privileges are read with the token itself, from
`GET /access/permissions` and its pool's members (`GET /pools?poolid=P`), and
compared path by path: the pool role on the pool, the storage role on each
storage the host names, the template role on the template storage and the
node role on the node are all required; the pool role is also allowed on the
guests PVE lists as the pool's members and on any storage (PVE reports a pool
grant on each guest and storage the pool names, and on a storage it grants
nothing, so a pool that holds a storage, or still names one PVE no longer has,
is fine); nothing else is allowed anywhere, so a token with too little, or
with any grant made by hand, through a group or through another pool, is
refused. A pool that names a guest PVE does not have is refused too, as it
looks the same as a hand grant on that guest; the refusal names both causes
and the command that drops the guest from the pool (`pveum pool modify P
--delete 1 --vms N`). It keeps nothing unless all of that holds; a
refusal leaves the code usable for a corrected run, and the host's run undoes
what it made. The migration token is checked the same way, with itself, and
kept with the enrolment or not at all: it must be the one `--enroll` makes
(user `concord-migrate` in realm `pve`, token `migrate` or `migrate2`), PVE
must accept it, and it must hold exactly what [The migration
token](#the-migration-token) lists, where it lists it: everything there is
required, the guest role may also show on single guests and the network role
on bridges and VLANs under the zone (where PVE reports a propagating grant),
and nothing else may show anywhere. In particular `Sys.Audit` on a node means
the grant on `/` propagates, and is refused. The server then moves guests to
and from the host with it, with no `[hosts.migrate]` section and no secret in
its files; where the file has that section, the file wins. While a host's enrolment changes, no job starts on it (409
`busy`), and a change is refused while one runs or an update awaits commit. It keeps the secrets in
its state store (`concord.db`, 0600), never in an answer or a log, and turns
the host's updates on at once: the Updates page and `GET /api/v1/oci` show the
host enabled, `source: "enrolled"`. A rerun of `--enroll` without `--server`
(to add a guest, or upgrade) keeps the server's record; `--rotate` needs
`--server` and a new code, so the server gets the new tokens. A rotation never
breaks what works (see **Rotating** above): the new tokens are sent, and the
old ones are retired only after the server has taken them, and only if no
update runs on the host; otherwise `--retire-old` does it later. If the server
refuses, the new ones are removed and the old ones go on working, for the
server and for an update it is running. If its answer is lost, the run asks the server, by the key it sent,
to remove what it may have kept, and says so plainly when it cannot. A host is
enrolled with one server; moving it takes `--unenroll --updates` first.

**Behind NAT.** The agent accepts only the server's address (as the host
resolves it) and its own. When the server's connections reach the host from
another address (a NAT between them), name the agent's address with
`--agent-address`, and add the address the server's connections arrive from
by hand: edit `allow = [...]` in `/etc/concord-agent/agent.toml` and run
`systemctl restart concord-agent`. A later `--enroll --server` writes the list
again, so repeat the edit after it.

**Undo**, on the host: `sudo bash ./deploy.sh --unenroll --updates`. It removes
the server's record first, with the key it kept, and stops if it cannot (the
server is unreachable, or it has an update of the host in flight), unless
`--force`. An admin can also remove a record in Concord (`concordctl enrol
remove --host pve1`), which turns the host's updates off and leaves the token
and agent on the host. `concordctl enrol status` lists every host, where its
updates come from, its enrolment (never its secrets) and the unused codes.

**By hand**, instead, the server's configuration file can name the host's
updates itself, as below. A host with `[hosts.updates]` in the file is never
enrolled: the file wins, codes for it are refused, and an enrolment kept from
before is reported in the log and not used.

**One Concord instance per host's updates.** Until one Concord instance is
active and the others dormant (leases, state sync and roles: CON-16 to CON-18,
not built yet), every instance accepts updates, and each knows only its own
jobs and journals. Put a host's `[hosts.updates]` in exactly one Concord instance's configuration (leave it
out of the copy a second container gets), and update that host's guests only
through that instance, never also with `concordctl --target` while the server
has the host. Before it starts an update the server refuses with 409
`busy_elsewhere` when PVE shows another run on the guest: the guest is locked
(a backup or volume move in progress), or a container in the scratch range
carries the marker of a scratch container made for this guest. That covers
the backup and the scratch container, not the swap, the restart or an update
awaiting commit elsewhere, so it narrows the overlap and does not replace the
rule.

The server runs updates once a host's configuration has a `[hosts.updates]`
table (right after that host's `[[hosts]]` entry) and the secrets file holds
the update token's secret:

    [[hosts]]
    name = "pve1"
    api_url = "https://192.0.2.11:8006"
    fingerprint = "..."
    token_id = "user1@pve!token-1"      # the read-only inventory token

    [hosts.updates]
    token_id = "user2@pve!token-2"      # the update token deploy.sh made
    pool = "concord-update"
    scratch_vmid_first = 99990
    scratch_vmid_last = 99999
    template_storage = "local"
    backup_storage = "backups"          # one of the update token's storages
    platform = "linux/amd64"            # the node's own
    # The host agent, for guests with configuration binds; both or neither.
    agent_url = "https://192.0.2.11:8017"
    agent_fingerprint = "..."

and in the secrets file (mode 0600):

    pve1 = "..."            # the inventory token
    "pve1/update" = "..."   # the update token's secret
    "pve1/agent" = "..."    # the host agent's token, if agent_url is set

`CONCORD_UPDATE_TOKEN_<NAME>` and `CONCORD_AGENT_TOKEN_<NAME>` override the
last two, as `CONCORD_TOKEN_<NAME>` does the first. These are the values of the
target config `deploy.sh --enroll` writes for `concordctl`
(`~/.config/concord/NODE.toml` and its two secret files). That config reaches
the API and the agent on the host's loopback; the server, in its own
container, needs the host's address for both, and an agent listening on the
address of the bridge the container reaches the host through
(`concord-agent-install.sh --listen BRIDGE_ADDR:8017 --allow
SERVER_ADDR,BRIDGE_ADDR`). Do not let it listen on every interface: the agent
runs as root and reads and writes host paths, and only the server needs to
reach it. A host without `[hosts.updates]` or an enrolment, or whose
secrets are missing, shows `updates_enabled: false` and the reason, and the
rest of Concord runs as before. `oci_check_interval_secs` (top level, default
21600, 300 to 604800) is how often every adopted guest's reference is resolved
again.

`sampler_interval_secs` (top level, default 15, 5 to 60) is how often the
server samples every host's pressure; the host agent, where one is configured
under `[hosts.updates]`, is asked for the host's PSI, ARC and boot id each time.
Each tick costs PVE three calls per host (the QEMU and LXC lists and the node
status), on top of the inventory poller's own.

The pressure history is its own file, `samples.db` (0600), in `state_dir`, so
it cannot fail OCI update records in `concord.db`. `samples_max_mb` (default
128, 16 to 8192) is the most its data may hold: over it, the oldest hourly rollups
go, then the oldest raw samples. `samples_min_free_mb` (default 100, 16 to
102400) is the free space on the state filesystem under which sampling stops
(an event on every host and a log line; it resumes at a quarter above). The
write-ahead log (`samples.db-wal`, `-shm`) is outside the budget but capped: it
stays at a few MB and is cut back to 8 MB after a checkpoint. Size it
from the figures below (measured: about 0.95 MB per running guest per day at 15
seconds, about 1.5 MB per host per day, 0.7 MB per guest and 0.5 MB per host for
30 days of rollups; all scale with 15 / interval):

| guests | hosts | interval | disk for 7 days raw + 30 days rollups |
|---|---|---|---|
| 10 | 3 | 15 s | about 110 MB |
| 30 | 3 | 15 s | about 255 MB |
| 60 | 3 | 15 s | about 475 MB |
| 30 | 3 | 30 s | about 140 MB |
| 60 | 3 | 30 s | about 260 MB |
| 60 | 3 | 60 s | about 155 MB |

With the default 128 MB budget the history of the larger rows is shorter than
7 days (about 3.5 days of raw samples at 30 guests and 15 s, no rollups), not
larger: raise `samples_max_mb`, or the interval, for more. The container
template's root disk is 1 GB by default; the budget plus `concord.db` fit
easily, and the floor stops sampling long before the disk is full.

The server keeps its state in `state_dir`: `concord.db` (SQLite, 0600: image
records, bind classes, the last registry check, every guest's update history,
and jobs with their progress) and `oci-journal/` (0700: the update journals,
parked and protected lists, exactly as `concordctl` keeps them). Back up both
together. Each long step runs as a background job: at most one per guest, two
at once (others wait), and it runs to its end whether or not the client that
started it is still there. If the server stops while a job runs, the job is
marked failed when it starts again, and a guest with a journal shows
`needs-recover`. The server never starts a recovery by itself: run `recover`.

The API (every write needs an admin; each is in the audit log):

- `GET /api/v1/oci`: the hosts, and every container that looks like an OCI
  one (an entrypoint or `lxc.init` lines, or a config PVE withholds because it
  sets an environment) or is adopted: its record, the last check, its state
  (`unmanaged`, `idle`, `job-running`, `awaiting-commit`, `needs-recover`), its
  bind mounts with their classes, its last update step and its parked volumes.
  `GET /api/v1/oci/HOST/VMID` adds the history.
- `POST .../adopt` `{"reference", "digest"}`: without a digest it records what
  the tag resolves to now; the request is the confirmation. The guest must be
  in the update pool.
- `POST .../binds` `{"mp0": "config", "mp1": "bulk"}`: asked once and
  remembered per host path. A read-only bind needs no class.
- `POST .../plan` `{"to", "reuse_backup_hours", "accept_image_defaults"}` (all
  optional): the dry run, `{"ok", "refusals", "steps"}`.
- `POST .../check`, `.../update` (same body as plan), `.../commit`,
  `.../rollback`, `.../recover`, `.../discard-parked`: each starts a job and
  answers 202 `{"job"}`; 409 while the guest has a job (`busy`), and for
  `update` also while PVE shows a run this instance is not making
  (`busy_elsewhere`).
- `GET /api/v1/jobs/ID`, `GET /api/v1/jobs?active=1`.
- `POST /api/v1/oci/import` with a `concordctl` record file as its body.
- `GET /api/v1/enrol`: each host's updates and enrolment, and (for admins)
  the unused codes. `POST /api/v1/enrol/codes` `{"host"}`: a one-time code
  (201 `{"code", "expires_at", "server_fingerprint", "command"}`).
  `DELETE /api/v1/enrol/hosts/HOST[?force=1]`. Not behind the login, each
  authorised by what it carries: `POST /api/v1/enrol/claim` (the code) and
  `POST /api/v1/enrol/release` (the host's key; `host` may be left out, and
  the key finds the record), which `deploy.sh` sends. A wrong code or key is
  logged; it never pauses either endpoint for anyone else.

With `concordctl`, name the host as the server's configuration does instead of
giving `--target`:

    concordctl --server https://192.0.2.20:8010 --fingerprint FP --token-file T \
        oci adopt --host pve1 --vmid 120 docker.io/library/nginx:1.27 --yes
    concordctl ... oci update --host pve1 --vmid 120 --config-bind /srv/app/conf --dry-run
    concordctl ... oci update --host pve1 --vmid 120     # follows the job
    concordctl ... oci commit --host pve1 --vmid 120     # or rollback, recover
    concordctl ... oci status
    concordctl ... oci job ID

`--config-bind` and `--bulk-bind` set the classes on the server before the
update (not with `--dry-run`, which uses the classes the server has).
`--detach` prints the job's id instead of following it.

**Moving from `concordctl --target` to the server.** Finish, commit or recover
any update in flight with `concordctl` first: its journal stays in your local
journal directory, which the server does not read. Then bring the records over
once:

    concordctl --server ... --token-file T oci import --record ~/.config/concord/images.json

A guest the server already has a record for keeps it (the output says
`kept`), and a record whose node no configured host reports is skipped.
Classify the binds again on the server (`POST .../binds`, or `--config-bind`
on the first update). The lists of parked volumes and protected backups
(`parked-NODE-VMID.json`, `protected-NODE-VMID.json`) live in the journal
directory: copy them into the server's `oci-journal/` (0600, owned by the
server's user), so that `discard-parked` can free what a local rollback parked
and the next update unprotects the backup the last local one took. Afterwards use
one path per guest: the server and a local `concordctl` do not see each
other's journals.

### By hand (reference)

What `--enroll` does, step by step, for a host where it cannot run or a setup
it does not cover (for example a `concordctl` on another machine).

**1. The update token.** On the host, as root:

    bash ./deploy.sh --update-token --pool concord-update \
        --storage local-lvm --storage backups --template-storage local \
        > update.secret

This creates the user `concord-update` (realm `pve`) and four roles, and grants them on
the pool (created if absent), on each `--storage` (the guests' root volumes and
their backups), on `--template-storage` (where images are pulled), and on the
node (`Sys.AccessNetwork` only, which `oci-registry-pull` needs; not
`Sys.Audit`, so the target config states the node's platform). The pool's
role carries `Pool.Audit`, so that `oci adopt` can read the pool's members. It grants
nothing on `/` or `/vms`, and it refuses if the user ends up with any
privilege on either. It refuses a `ConcordUpdate*` role that already exists,
because PVE roles carry no mark to tell whose they are. Each privilege, and the API call that needs it,
is listed at the top of the update-token section of `deploy.sh`. The secret is
printed once, alone, on stdout. Nothing of it goes into the Concord container.
`--dry-run` shows the commands, and a run that fails removes what it created.
If the secret cannot be written, the token is removed again and the run
fails. `--remove-update-token` deletes the user, its token and grants, the
roles if no one else holds them (only while that user exists, so the roles are
this script's), and the pool if this script created it and it is empty.

**The backup storage must be one of the `--storage` values.** Every update
backs the guest up first (see *Restore point* below). `vzdump` needs
`VM.Backup` on the guest, which the pool grant carries, and
`Datastore.AllocateSpace` on the backup storage, which only the `--storage`
grant carries. The same two privileges let it protect the backup and later
unprotect it. In the example above, `backups` is that storage. The token gets
nothing on a storage that you did not name, and the preflight then refuses with
"the backup storage ... is not visible to this token". Run `deploy.sh
--remove-update-token`, then rerun it with the backup storage added.

The pool and storage grants carry what an update needs and more: `VM.Allocate`
on the pool can also destroy the pool's guests, and `VM.Backup` with
`Datastore.AllocateSpace` can delete their backups on each `--storage`.

Only guests in the pool can be updated. Add them one by one:
`pveum pool modify concord-update --vms 120`.

The token is not given `Datastore.Allocate`, because that would let it delete
any volume on the storage. So an update cannot delete the template it pulled,
and it reports the template with the `pvesm free` command for it.

**2. The target file** on the machine running `concordctl`, with the secret in
its own file (yours, mode 0600):

    node = "node1"
    api = "192.0.2.10:8006"
    fingerprint = "00:01:02:03:04:05:06:07:08:09:0A:0B:0C:0D:0E:0F:10:11:12:13:14:15:16:17:18:19:1A:1B:1C:1D:1E:1F"
    token_id = "user1@pve!token-1"   # the id deploy.sh printed
    token_secret_file = "/root/.config/concord/update.secret"
    scratch_vmid_first = 9180     # free VMIDs for the scratch container
    scratch_vmid_last = 9189
    template_storage = "local"
    pool = "concord-update"
    platform = "linux/amd64"      # the node's own: linux/amd64 or linux/arm64
    backup_storage = "backups"    # where each update's own backup goes; one of the --storage values
    # Optional, all three or none: the host agent, so that no command needs
    # the --agent-* options (given options win).
    agent_url = "https://192.0.2.10:8017"
    agent_fingerprint = "00:01:...:1F"   # as the agent installer printed it
    agent_token_file = "/root/.config/concord/agent.token"

The fingerprint is the SHA-256 of the host's API certificate:
`openssl x509 -in /etc/pve/local/pve-ssl.pem -noout -fingerprint -sha256`
(`pveproxy-ssl.pem` instead, if the host has one).

**3. Adopt, then update.** PVE does not keep the digest a container was
created from, so Concord has to be told which image a guest runs:

    concordctl oci adopt --target t.toml --record r.json --journal-dir j \
        --vmid 120 docker.io/library/nginx:1.27 [--digest sha256:...]

The node comes from the target file. Every update command also takes `--node`,
as a cross-check only: it must match the target file, or be left out.

Without `--digest`, adopt records what the tag resolves to now and writes it
only with `--yes`. If the tag has moved since the guest was created, that record
is wrong. A guest whose config shows no sign of an OCI image (no entrypoint, no
`lxc.init` lines) gets a warning. `oci status --record r.json` lists every
adopted guest and whether an update is available. Then:

    concordctl oci update --target t.toml --record r.json --journal-dir j --vmid 120 [--dry-run]
    concordctl oci commit ...     # or: oci rollback ...

Keep the journal directory on a disk that survives a crash. After an
interruption, `oci recover` finishes or undoes the update.

**Restore point.** An update starts only from a point it can return to
(ARCHITECTURE section 7):

- **The update backs the guest up first.** Before anything is changed it runs
  `vzdump` of the guest to `backup_storage` (or `--backup-storage S`). It
  then waits for the task and checks that the new archive is listed on that
  storage under the guest's VMID. The output shows its progress and the
  backup's volume id. If the backup fails, the update stops with nothing
  changed. `--dry-run` prints "would back up to S".
- **It never prunes your backups.** A manual `vzdump` normally applies the
  storage's retention (`prune-backups`) and can delete older backups. The
  update's backup is sent with `remove=0`, so nothing is pruned.
- **It is protected until the next update.** With `remove=0` alone, PVE refuses
  a new backup once the guest has as many as the retention keeps ("max backup
  limit"), which a storage with a regular backup job always has. So the backup
  is also sent with `protected=1`: PVE then skips that limit, and the
  retention never prunes the backup. No further privilege is needed. When the
  next update's backup has been taken and found, Concord unprotects the
  previous one (`protected=0` on that volume), and the retention applies to it
  again. Concord keeps the list of the backups it protected in the journal
  directory (`protected-NODE-VMID.json`) and unprotects only those. A backup you
  protected yourself is never touched. The list also records each backup's
  creation time, size and notes (which name the guest); if the storage no
  longer lists the same, because you edited the notes, the guest was renamed,
  or the VMID now belongs to a guest with another hostname, the backup stays
  protected and the output says so. A new guest that reuses the VMID *and* the
  hostname looks the same as the old one (the notes name the guest by
  hostname), so its first update unprotects the old guest's backup as if it
  were its own; protect that backup again by hand if you want to keep it. A backup on such a list for another node, which this storage
  also lists (a moved guest on shared storage), is only reported. To release
  Concord's protection by hand:
  `pvesh set /nodes/NODE/storage/STORAGE/content/VOLID --protected 0`.
- **The protected cap.** PVE allows at most `max-protected-backups` protected
  backups per guest on a storage. If the storage does not set it, the limit is 5
  for a token without `Datastore.Allocate` there, which includes the update
  token. If your own protected backups of the guest already fill the cap, the
  preflight refuses and names them: unprotect one, raise
  `max-protected-backups` (`pvesm set STORAGE --max-protected-backups N`), or
  name another backup storage. If Concord's own protected backup is what fills
  it, that backup is unprotected just before the new one is taken, and the dry
  run says so. If the new backup then fails, times out without an archive, or
  the run is interrupted, undo (or `oci recover`) protects the earlier one
  again and puts it back on the list. If that cannot be done (for example you
  protected another backup meanwhile, so the cap is full), the journal is
  kept and recover says which backup to protect by hand.
- **The backup is yours.** Rollback, recover and commit never delete it. It is
  journaled and shown by `oci update`, `oci rollback` and `oci commit`. It is
  kept even when the update is undone. If an update is interrupted while its
  backup runs, `oci recover` waits for that backup: while a vzdump of the guest
  is still running it keeps the journal and says so; once the vzdump has
  ended, the backup it left is added to Concord's list.
- **Snapshot mode.** The guest keeps running while it is backed up. On a storage
  that cannot snapshot its volumes (a directory storage, for example), PVE falls
  back to suspend mode by itself: two copy passes, with the guest frozen only
  for the second, usually under a second. Stop mode would add a full shutdown
  and restart on top of the restart the update makes anyway. The parked old
  root volume remains the exact restore point. The backup protects against
  losing that volume or its storage.
- **Relying on your own backups.** `--reuse-backup-hours N` skips the new
  backup when the guest already has one newer than N hours on a storage the
  token can see. Without one that recent, the update takes a backup anyway and
  does not refuse. `--backup-max-age-hours` is a deprecated alias for it.
- Every volume mount point has `backup=1`, so that the backup covers it.
- The old root volume stays attached as an unused volume until `oci commit`.
  `oci rollback` swaps it back.

A rollback leaves the new root volume parked. `oci discard-parked --yes` frees
it, but only when the storage still reports the creation time and size recorded
when it was parked, because PVE reuses the names of deleted volumes. ZFS and RBD
report no creation time, so on those storages Concord never frees a parked
volume. It prints the command for doing it by hand.

**Bind mounts.** Host paths cannot be copied through PVE's API, so a guest with
a writable configuration bind mount is updated only with the host agent of its
node: [install it](#installing-the-host-agent) first, then name each such bind
with `--config-bind PATH` and pass the `--agent-*` options (see
[Using the agent](#using-the-agent)). Without the agent such a guest is refused.
Read-only binds, and binds named with `--bulk-bind PATH` (data the new image
keeps using as it is), are left alone. A trailing slash makes no difference:
`--config-bind /srv/app/conf` names a bind written as `/srv/app/conf/` in the
guest's config, and the other way round.

A hookscript on **any** guest of the host blocks every configuration-bind update
on that host, not only the hooked guest's: a hookscript can start a virtiofsd or
mount a path that no config names, so the agent cannot prove a bind is unshared
and refuses. The same holds for a running virtiofsd whose shared directory is
relative or cannot be resolved. Remove the hookscript (`pct set N --delete
hookscript`), or use `--bulk-bind` for that path, if you know it is not shared.

### First OCI update: checklist

1. **Backup storage.** Set `backup_storage` in the target file to one of the
   update token's `--storage` values. The update backs the guest up there
   itself, so you do not need to take a backup beforehand. The dry run tells
   you if the guest's protected backups there are at PVE's cap.
2. **Adopt** with the exact running digest if you know it (`--digest
   sha256:...`, from wherever the guest was created). Without it, check the
   printed digest is what the guest runs before you pass `--yes`.
3. **Classify binds.** `pct config N`: every writable `mpN` with a host path is
   either `--config-bind` (copied by the agent, restored on rollback) or
   `--bulk-bind` (left as is). For config binds, install the agent first and
   check `concordctl agent binds --vmid N ...` lists what you expect.
4. **Dry run.** `concordctl oci update ... --dry-run` with the same options as
   the real run. It changes nothing; read the plan, and fix anything refused.
5. **Update.** The same command without `--dry-run`. A failed verification
   rolls back on its own; an interrupted run is finished or undone by
   `oci recover`.
6. **Soak.** Use the guest for as long as you need. The old root stays attached
   as an unused volume, so `oci rollback` still returns to it. If you roll back,
   the binds are restored but the bind snapshot is kept (with what the new image
   wrote beside each bind) until `concordctl agent delete-snapshot` removes it;
   the new root stays parked until `oci discard-parked --yes`.
7. **Commit.** `concordctl oci commit ...` makes the update final: it deletes the
   old root volume (the unused volume kept since the swap) and the bind snapshot,
   so after it `oci rollback` no longer applies and only the update's backup
   (its volume id is printed) can return to the old image. That backup stays
   protected until the next update's backup has been taken; then it is
   unprotected and the storage's retention can prune it. Each guest therefore
   holds one protected backup from Concord, which counts toward the storage's
   `max-protected-backups` (5 per guest for the update token unless the storage
   sets it). Pass the same `--agent-*` options for a guest with config binds.

## Stuck leases

While a job works on a guest it holds a lease (`concordctl lease list`; the
guest's page shows it too), and an OCI update keeps it until its journal is
gone: an update awaiting commit or rollback, or one that needs recover, holds
the guest too. Leases protect within one Concord instance (each has its own
`concord.db`); two Concords managing one host do not see each other's leases.
A Concord that is stopped or killed mid-job leaves its lease behind: it runs
out by itself after at most 10 minutes, and the restarted Concord, once the
inventory has named each journal's host, keeps the leases of guests that have
an update journal (renewed, however long a host stays unreachable) and
releases the others, logging each. A guest that answers 409 `busy` with a
`lease` is therefore usually just working or waiting for its commit. Break a
lease (guest page, "Break lease", or `DELETE /api/v1/leases/{host}/{vmid}` as
an admin) only when you know its job is gone: breaking does not stop a job that
is somehow still running. A lease held by this Concord's own running job or
pending journal answers 409 and cannot be broken: wait for the job, or finish
the update with commit, rollback or recover. If the journal file was removed
by hand, breaking the lease (guest page, `DELETE`) releases the hold at once;
a restart or the next job on the guest releases it too.

## Pinning guests to hosts

Concord works out which guests cannot leave their host (a passthrough PCI or
USB device, a serial or parallel port, a virtiofs share, the host's hardware
random number generator (`/dev/hwrng`), AMD SEV or Intel TDX, a disk that is a host
path or the host's CD-ROM drive, a container device or a bind mount that is not marked `shared=1`, raw
`lxc.mount.*` / `lxc.cgroup2.devices.*` settings) and shows
each reason; those rules are Concord's and cannot be edited. You add your own
with `concordctl` against the server (`--server`, `--token-file`), as an
admin:

```
concordctl pin show HOST VMID                  # profile, rules, every host's answer
concordctl pin prefer HOST VMID H2 H1 [--reason TEXT]   # soft, first choice first
concordctl pin hard HOST VMID H1 [--reason TEXT] [--recovery-override]
concordctl pin anti HOST VMID GROUP [--reason TEXT]     # keep a group on different hosts
concordctl pin clear HOST VMID [--kind prefer|hard|anti [--group G]]
concordctl pin orphans                         # rules whose guest is gone or was replaced
concordctl pin discard HOST VMID ORPHANED      # delete one set (the time `orphans` shows)
```

`HOST` is the host the guest runs on now, as the inventory names it. Each
command prints what the guest has afterwards. A floating guest restarts on
another host as soon as its host is lost, whatever it prefers; a guest under
your `hard` pin waits for its host unless you pass `--recovery-override`;
a hardware-tied guest always waits. A guest whose ties Concord cannot see
(Proxmox hides its config, it has raw LXC network or hook settings, QEMU
`args` or a hookscript, a setting this Concord version does not know, or it is
a VM suspended to disk, whose saved state may live on its host's storage only)
is shown as unknown and is never moved automatically. HA-managed and
replicated guests cannot be migrated but are restored elsewhere like any other.
A change that someone else made first is refused (`concordctl` retries once on
the fresh rules). Read-only users can `show`. The same is
on the guest's page in the web console.

Your rules belong to the guest, not to its VMID. A VM is known by its creation
time (Proxmox's `meta: ctime`), a container by when Concord first saw it. When
the guest is gone, or a different one has taken its VMID, the rules move to
`pin orphans`, apply to nothing, and wait for you to `pin discard` them. The
limits: a container (or a VM that has no `meta`, such as one restored from an
old backup) that is deleted and recreated under the same VMID within one
inventory cycle, or while Concord is not running, is taken for the same guest
and keeps the rules; so does a VM created with the same `meta: ctime`.
Removing a VM's `meta` sends its rules to `concordctl pin orphans`, where they
can be reviewed and re-applied.

## Checking whether a guest can move

`concordctl migrate check --guest HOST/VMID --target HOST2 [--json]` (and the
**Move…** section of the guest page, and
`GET /api/v1/guests/HOST/VMID/migrate/preflight?target=HOST2`) says whether
Proxmox's remote migration could move a guest from one standalone host to
another, how it would run, and, for each thing that stops it, why and what
fixes it. It only reads: nothing on either host changes and nothing is stored.
Admins and read-only users may both run it. The command exits non-zero when
the move cannot run.

It checks, for every volume (including `unusedN`, `efidisk0`, `tpmstate0` and
cloud-init) a target storage with the right content type and 10% more free
space than the volumes' provisioned size (thin pools count what a disk may
grow to, not what it uses); that a disk on shared storage lands on a local
storage of the target (Proxmox copies those too); that every bridge exists on
the target and whether its VLAN, MTU and firewall setting differ; `cpu: host`
against the target's CPU (a difference means an offline move); the target's
QEMU against the machine version the VM runs; bind mounts and local hardware;
free memory on the target (a headroom test only: the full capacity model
belongs to balancing); the PVE version floor (9.2) and refusal across major
versions; the migration tokens' privileges; the guest's lock, HA, replication,
snapshots and VMID on the target; and your pins. A running container can only
move in restart mode, since Proxmox has no live container migration. The plan
shows the storage and bridge maps as Proxmox's parameters, the address the
stream would use, and the mode.

Limits to know:

- **A container with bind mounts moves only if every one is `shared=1`, and
  only with the host agent on both hosts.** Proxmox's target applies the
  incoming config as the migration token, which Proxmox lets only `root@pam`
  give a bind mount point, `shared=1` or not. So Concord's host agents carry
  the mounts: the container is shut down, the source's agent takes the `mpN`
  lines off, Proxmox moves the stopped container, the target's agent adds the
  same lines back, and only then is the container started there. The check
  `bind:mpN` passes when the target's agent finds the same path there as an
  existing directory (not a symlink, not under a symlinked parent) **on a
  network filesystem, or under one of its own `shared_roots`, and no part of
  a Proxmox storage** (see "the agent's migration keys" below), and warns when the path is on another kind
  of filesystem on the two hosts. `shared=1` alone is not believed: the
  agent, which is root, adds only a directory it can see is a share, and a
  local directory of the same name is refused with the key to set if it
  really is one. **The container must be unprivileged**: a privileged one
  with a shared bind is refused, because the agent adds no host directory to
  a container whose root is the host's root. Both
  migration tokens also need `VM.PowerMgmt` on the guest for this (the source
  to shut it down, the target to start it). **A bind that is not `shared=1`
  is refused**: its data is on that host only, and Concord does not copy bind
  data yet. **A device mount point (`/dev/...`) is refused for good.**
- **Keys only `root@pam` may set stop a move for good**: on a VM `args`,
  `hookscript`, `affinity`, `hugepages`, a PCI or USB device that is not a
  resource mapping and a real serial device; on a container `devN`, a
  `hookscript`, and feature flags other than `nesting` on an unprivileged one.
  Preflight fails each with its key named. A config key that Concord's own
  allowlist does not know yet is failed as `config:(unrecognised)` on a VM,
  because PVE makes every key outside its known groups root-only and Concord
  cannot tell which group the key is in: update Concord so its allowlist
  knows the key (its name is withheld from the report), or compare the
  guest's config with the PVE 9.2 schema.
- A **live** move of a `cpu: host` VM needs both hosts' agents (their CPU flags
  must match, not only the model), and the target's QEMU machine list must be
  readable; without them the plan is an offline move, and says why.
- Which target storages share one pool is read from the target's storage
  config (ZFS pool, LVM volume group and thin pool, NFS/CIFS server and export,
  RBD pool, a directory's path); a directory has no field naming what is under it, so it
  is merged with another storage that has no named backing store when their
  free space agrees (to 16 MiB), whatever their totals say. That is how
  `local` (a directory on a dataset of `rpool`) and `local-zfs` on a default
  ZFS install are one pool. Two different disks with the same free space are
  counted as one pool too, which errs towards refusing. The unsafe case runs
  the other way: a ZFS `quota`, `refquota` or `reservation` on one dataset
  makes its free figure differ from its siblings on the same zpool (for
  example `local` on `rpool/ROOT/pve-1` next to `local-zfs` on a quota'd
  `rpool/data`), so the pool is counted twice and the preflight can pass a move
  that runs out of space part way (the copy then fails on the target and the
  source keeps the guest). PVE's installer sets no such quotas. Mapping a
  directory to its dataset and zpool needs the host agent, and a pool lookup
  through the agent is the follow-up.
- It stores nothing: there is no audit table of past checks. The move engine
  (CON-12) will record what it does, and **must take the guest's lease**
  (CON-16 does not exist yet, so the preflight cannot check for one; when it
  lands, an in-flight Concord OCI job on the guest will count as busy).
- **Tags.** For a tagged guest whose target token lacks `Sys.Modify` on `/`,
  the target's `GET /cluster/options` (`Sys.Audit` on `/`) is read: a tag in
  `registered-tags` fails; `user-allow` absent or `free` passes; `list` passes
  only if every tag is in `user-allow-list`; `existing` is decided by the
  `allowed-tags` list in the same answer (PVE's own set for that token: the
  allow list plus the tags of the guests it can see) and warns only when the
  answer has none; `none` fails; an unreadable answer warns. `cicustom`
  snippets are not carried by the move, and the guest's next start on the
  target reads each file. The check needs, for each snippet, its storage on the
  target with `snippets` content and `Datastore.AllocateSpace` or
  `Datastore.Allocate` for the migration token on it. Whether the file itself is
  there cannot be proven with the documented roles: Proxmox answers a snippet
  listing (`GET /nodes/{node}/storage/{id}/content`, `content=snippets`) with
  the snippets removed unless the caller holds `Datastore.Allocate` on the
  storage, and that privilege also lets a token delete volumes, so the role does
  not get it. The check reads the listing with the inventory token, passes when
  every file is listed, and otherwise warns, naming the files, that they could
  not be checked: make sure they exist on the target, in the same storage under
  the same names, before the guest's next start. The guest's `cicustom` value is read with the
  inventory token (`VM.Audit` on `/`), because the documented migration role
  has no `VM.Audit` on the guest; the migration token is only the fallback.

### The migration token

Moving a guest, and checking that it can be moved, use a token of its own on
each host, apart from the read-only inventory token because it holds write
privileges. **`deploy.sh --enroll` makes it**, in the same single step as the
update token ([Enable updates on a host](#enable-updates-on-a-host)), on each
host that may be a source or a target; with `--server` the Concord server is
handed it and uses it at once. It is the user `concord-migrate` (realm `pve`) with one
token (`migrate`, or `migrate2` after a rotation; no privilege separation) and
four roles, each granted in one place:

| Role | Privileges | Granted on | Why there |
|---|---|---|---|
| `ConcordMigrate` | `VM.Allocate`, `VM.Audit`, `VM.Migrate`, `VM.PowerMgmt`, `VM.Config.CDROM`, `.CPU`, `.Cloudinit`, `.Disk`, `.HWType`, `.Memory`, `.Network`, `.Options` | `/vms`, propagating | a guest that arrives does not exist on the target before the move, so a grant per guest cannot be made in advance, and Proxmox checks an arrival on `/vms/{vmid}` only (a pool does not reach a guest that is not in it yet) |
| `ConcordMigrateRoot` | `Sys.Audit`, `Sys.Incoming` | `/`, **not** propagating | the two checks Proxmox makes on `/` itself; without propagation they reach no node, storage or guest |
| `ConcordMigrateStore` | `Datastore.AllocateSpace` | `/storage/S` for each migration storage | where disks of a guest moved here may land (`--migrate-storage`, or every active storage for VM images or container root volumes) |
| `ConcordMigrateNet` | `SDN.Use` | `/sdn/zones/localnetwork`, propagating | every plain bridge of the host, with or without a VLAN tag, and those added later |

What the enrolled token does **not** hold, on purpose, and so what the
preflight refuses with it, naming the privilege and the path: `Sys.Modify` on
`/` (a privileged container, a VM with `startup`), `Mapping.Use` (mapped
devices, directories and CPU models), `SDN.Use` on an SDN vnet outside the
zone of plain bridges, and any storage the host did not name. Grant one of
those by hand on a host only where a guest needs it and you accept what it
opens (`Sys.Modify` on `/` is the right to change the host's own
configuration); the Concord server then refuses the host's next enrolment
until the token again holds exactly the set above, so such a host is better
configured with `[hosts.migrate]` and a token of your own, as below.

To change the migration storages, `--unenroll --updates`, then `--enroll`
again with the new `--migrate-storage` list. `--unenroll --updates` removes
the user, its token and grants and the four roles.

**By hand (reference).** A token made by hand works too: give it a role
holding the privileges below and name it in the server's file (end of this
section). Proxmox applies the incoming config on the target as the token, so the
set is the one that *setting each of the guest's config keys by hand* needs;
the preflight derives it from the guest's own keys and names what is missing
and where. (The set below is read from the PVE source. The migration engine's
moves on the nested estate exercise the rows a guest with one disk needs:
`VM.Migrate`, `Sys.Audit`, `Sys.Incoming`, `VM.Allocate`,
`Datastore.AllocateSpace` and the `VM.Config.*` set, and, for a VM with one
untagged NIC on a plain bridge, `SDN.Use` on `/sdn/zones/localnetwork/{bridge}`
of the target. A tagged NIC, a trunk and an SDN vnet have not been exercised
by a move.)

| Privilege | ACL path | Used for (Proxmox's own code, pve-manager 9.2.21, qemu-server 9.2.11, pve-container 6.1.14) |
|---|---|---|
| `VM.Migrate` | `/vms/{vmid}` | the source: starting `remote_migrate` (`API2/Qemu.pm` 5709, `API2/LXC.pm` 1320) |
| `Sys.Audit` | `/` | the target: the source calls its `GET /cluster/status` with the token before anything starts (`API2/Qemu.pm` 5875, `API2/LXC.pm` 1459; guarded at `API2/Cluster.pm` 871-873) |
| `Sys.Incoming` | `/` | the target: accepting an incoming migration (`mtunnel`, `API2/Qemu.pm` 6679, `API2/LXC.pm` 3086) |
| `VM.Allocate` | `/vms/{vmid}` | the target: creating the guest (`mtunnel`) |
| `Datastore.AllocateSpace` | `/storage/{id}` | the target: each storage disks land on (`$check_storage_access_migrate`, `API2/Qemu.pm` 334-344); the `vmstatestorage` storage (`$check_storage_access`, `API2/Qemu.pm` 274-278) |
| `Datastore.AllocateSpace` or `Datastore.Allocate` | `/storage/{id}` | the target: each storage a `cicustom` snippet is on (`check_volume_access` for `snippets`, `Storage.pm` 619-656; `API2/Qemu.pm` 280-287) |
| `SDN.Use` | `/sdn/zones/{zone}/{bridge}/{tag}` for a tagged NIC, one path per `trunks=` VLAN, `/sdn/zones/{zone}/{bridge}` for an untagged one | the target, for every NIC, **enforced**: the `config` step runs `check_bridge_access` (`API2/Qemu.pm` 2226 via `$update_vm_api`, `PVE/LXC.pm` 1707) and `PVE::GuestHelpers::check_vnet_access` (`GuestHelpers.pm` 397-421). `{zone}` is the vnet's zone, or `localnetwork` for a plain bridge. The bridge is the target's, after the bridge map. |
| `VM.Config.CPU` | `/vms/{vmid}` | `cores`, `cpu`, `sockets`, `numa`, ... (VM: `$cpuoptions`, `API2/Qemu.pm` 798; CT: `cores`, `cpuunits`, `cpulimit`) |
| `VM.Config.Memory` | `/vms/{vmid}` | `memory`, `balloon`, `shares` (CT: `memory`, `swap`) |
| `VM.Config.Disk` | `/vms/{vmid}` | a disk, `boot`, `bootdisk`, `virtiofsN`; CT `rootfs`, `mpN`, `unusedN` |
| `VM.Config.Network` | `/vms/{vmid}` | `netN` (CT also `hostname`, `nameserver`, `searchdomain`) |
| `VM.Config.Options` | `/vms/{vmid}` | `name`, `onboot`, `ostype`, `startup`, `tags`, `description`, ...; for a CT every key not listed elsewhere |
| `VM.Config.HWType` | `/vms/{vmid}` | `machine`, `vga`, `scsihw`, `smbios1`, `serialN` as `socket`, mapped `usbN`/`hostpciN`, `rng0`, `audio0` |
| `VM.Config.Cloudinit`, `VM.Config.CDROM` | `/vms/{vmid}` | a cloud-init drive needs both; a CD drive with no image needs `CDROM`; cloud-init keys (`ciuser`, `sshkeys`, `ipconfigN`, ...) need `Cloudinit`; `nameserver`/`searchdomain` need `Cloudinit` or `Network` |
| `VM.PowerMgmt` | `/vms/{vmid}` | `freeze` |
| `Sys.Modify` | `/` | a **privileged** container (`API2/LXC.pm` 3275), or a VM with `startup` (`API2/Qemu.pm` 1033); also lets a tag through whatever the target's tag rules say |
| `Mapping.Use` | `/mapping/{pci,usb,dir,cpu}/{name}`, `/mapping/hwrng` | a mapped PCI/USB device, a virtiofs directory, a `custom-` CPU model, an RNG fed from `/dev/hwrng` (`rng0: /dev/hwrng` or `source=/dev/hwrng`) |

The migration engine (CON-12) uses the same token for three more things:

| Privilege | ACL path | Used for |
|---|---|---|
| `VM.Audit` | `/vms/{vmid}` | both sides: reading the guest's status and config before, during and after a move |
| `VM.PowerMgmt` | `/vms/{vmid}` | the target: stopping the copy that arrived when its verification fails (`API2/Qemu.pm` 3736-3743, `API2/LXC/Status.pm` 221-228). Without it a failed verification is reported and the copy is left running. For a container with shared bind mounts, on both hosts and required by the preflight: the source shuts it down before its mounts are taken off (`vm_shutdown`, `API2/LXC/Status.pm` 316-324 in pve-container 6.1.20), the target starts it once they are back (`vm_start`, 120-127) |
| `SDN.Audit` or `SDN.Use` | `/sdn/zones/{zone}/{bridge}` | the target, **only for a guest with no NIC**: Proxmox requires `target-bridge` even then, so the engine names a bridge the token can see there (`GET /nodes/{node}/network` lists a bridge only to a caller with one of the two on it, `PVE/Network/SDN.pm` `get_local_vnets`) |

Stopping a migration needs no privilege of its own: Proxmox lets the token
that started a task stop it (`API2/Tasks.pm` 292-331).

**Where to grant the `/vms/{vmid}` rows on a target.** Grant them on `/vms`
(propagating), not per VMID and not on a pool: the guest
does not exist on the target before the move, so it is in no pool when
Proxmox checks the token, and Proxmox deletes a guest's
own `/vms/{vmid}` ACL when the guest is destroyed, so a per-VMID grant is used
up by the first rollback. `Sys.Audit` and `Sys.Incoming` go on `/` with
propagation off, so they reach nothing below it. The nested test estate does
use per-VMID grants (ten scratch VMIDs), and re-grants them after each run.

`VM.Config.*` are in the `PVEVMAdmin` role. The preflight asks only for what
the guest's keys need, so a plain VM or container needs a subset (most need
CPU, Memory, Disk, Network and Options); a role with the whole row set is
always enough. Nothing in this table is a way round the root-only keys above.

A host enrolled with `--server` needs nothing more. For a token made by hand,
or a host enrolled without `--server` (its token's id is in the run's output,
its secret in `/var/lib/concord-enroll/migrate.secret` on the host), add the
token to the configuration and its secret to the secrets file; a host with
this section uses it, whatever it enrolled with:

```toml
[[hosts]]
name = "pve1"
# ...
[hosts.migrate]
token_id = "user3@pve!token-3"
```

```toml
# secrets file
"pve1/migrate" = "the token's secret"       # or CONCORD_MIGRATE_TOKEN_PVE1
```

A host with neither is still checked; its token check fails and names this
section. The target's host agent (for CPU flags) is the
one `[hosts.updates]` configures; a host without one is checked without it.

## Removal

    pct stop 9100 && pct destroy 9100 --purge

This deletes the users file and state with it. Then run `--unenroll` on every
host it tracked.

## Installing the host agent

The agent runs on the PVE host itself, never in a guest, and only when you
install it, **per host**, as root. It is needed for OCI containers whose
configuration lives in bind mounts (ARCHITECTURE section 7), and it is the
root half of a migration: on the source it retires or restores the copy
Proxmox leaves locked there, on the target it removes what a cancelled
migration left and adds a container's shared bind mounts. A host without it
can still be a source or a target; a move then reports what only root can do
instead of doing it (a failed arrival is rolled back only with the agent on
both hosts: the source's restores its copy only on the target agent's word
that no copy can run there; a cancel's leftover stays on the target with the
command that removes it), and a container with shared bind mounts is refused.
[`deploy.sh --enroll`](#enable-updates-on-a-host) installs it, with its token
stored for `concordctl`; what follows is the installer on its own.

From a release, in the root-only directory the files were checked in (see
[Install from a release](#install-from-a-release)):

    cd /root/concord-X && sha256sum -c SHA256SUMS
    bash ./concord-agent-install.sh --dry-run --binary ./concord-agent
    bash ./concord-agent-install.sh --binary ./concord-agent \
        [--listen ADDR:PORT] [--store DIR]

Under its release name the installer refuses unless `SHA256SUMS` beside it (or
`--sums FILE`) lists a `concord-agent` hash that the binary matches, and checks
the installed copy again. The binary is only hashed and copied, never run
from where it is, so a download without the executable bit is fine; the
installed copy is 0755. From a checkout, build the static binary (`cargo
build --release --locked --target x86_64-unknown-linux-musl -p concord-agent`)
and run `deploy/agent/install.sh --binary PATH` the same way.

It installs `/usr/local/sbin/concord-agent` and `concord-agent.service`, writes
`/etc/concord-agent/agent.toml` (0600; listen `0.0.0.0:8017` and store
`/var/lib/concord-agent` by default; `--allow ADDR[,ADDR]` lists the only
addresses it accepts connections from; the store needs room for a full copy of the
configuration binds plus 1 GiB), makes the certificate and token, and starts the
service. It prints the certificate fingerprint every run, and the token **once**:
store it in a 0600 file for `concordctl --agent-token-file`; it is kept on the
host only as a hash. A rerun changes only what changed; `--rotate-token` makes a
new token and replaces every old one, and is also the repair for a token hash
file the agent cannot read (it then refuses every token): it is the one
operation that does not read that file. `--remove` uninstalls it (below).

Two keys of `agent.toml` are for migrations, and neither is written by the
installer (add them by hand, then `systemctl restart concord-agent`):

- `shared_roots = ["/srv/shared", ...]` (default: none). When a container
  with shared bind mounts (`mpN: /host/path,mp=...,shared=1`) arrives, the
  agent adds a mount only if it finds the host path on a network filesystem
  itself (NFS, CIFS/SMB3, CephFS, or sshfs, GlusterFS, ceph-fuse, rclone or
  s3fs over FUSE), whatever the line says. A directory that is shared some
  other way (a replicated local filesystem, a cluster filesystem) must be
  under a root listed here. Listing a root is your statement that every
  directory under it may be handed to a container and holds the same data on
  every host. No part of a Proxmox storage is ever added on the agent's own
  finding: it reads `/etc/pve/storage.cfg` and refuses a host path that is a
  storage's directory (`path`, a ZFS `mountpoint`, anything under
  `/mnt/pve`), inside one, or above one, wherever the storage is mounted;
  if it cannot read that file it adds no mount at all. To hand out a
  directory inside a storage, list a root that is itself inside it
  (`/mnt/pve/nas/media`, not `/mnt/pve`); a root above a storage does not
  open the storage. A root is an
  absolute path without a trailing slash, not a system tree and not all of
  `/srv`, `/mnt` or `/home`. With the key set, the agent refuses to start
  unless `agent.toml` is owned by root and writable by nobody else (it is, as
  installed).
- `move_record_ttl_secs = 259200` (default: 72 h; 3600 to 2592000). How long
  after a move is announced the agent still acts for it. After that the copy
  a move left locked on its source is no longer retired or restored by the
  agent, and what a stopped move left on the target is no longer removed:
  both are then yours (`qm unlock`/`pct unlock`, then start or destroy). Keep
  it well above the 24 h the server follows one transfer for.

To upgrade the agent, rerun the new release's installer the same way (or
`deploy.sh --enroll` from the new release). It replaces the binary and restarts the service, and
keeps the rest: the token (not shown again; the token file you stored stays
valid), the certificate and so the fingerprint callers pin, `agent.toml`
(`--store` is ignored once it exists), and the store with its bind snapshots.
Given to an installed agent, `--listen` and `--allow` (`none`: any address)
change its address and allow list in place, and restart it. Upgrade the agent
together with `concordctl`: a newer
`concordctl` may need the newer agent. The server too: placement reads the
configuration of containers PVE refuses to the read-only token (every OCI
container) through the agent's `GET /v1/config/{vmid}`, which agents of 0.3.1 and
earlier do not have, so until a host's agent is upgraded those guests stay Unknown
there. Nothing else changes, and nothing needs configuring.

### Using the agent

    concordctl oci update ... --config-bind /srv/app/conf \
        --agent-url https://NODE:8017 --agent-fingerprint FP --agent-token-file FILE
    concordctl agent binds --vmid N --agent-url ... --size 0
    concordctl agent delete-snapshot --vmid N --id ID --agent-url ... --yes

Pass the same `--agent-*` options to `oci commit`, `oci rollback` and `oci
recover` of such an update. A target config that names the agent
(`agent_url`, `agent_fingerprint`, `agent_token_file`, as `--enroll` writes
it) makes them unnecessary; options given still win. A rollback keeps its bind snapshot (it holds what the
new image wrote, beside each bind); `agent delete-snapshot` removes it, and
refuses while any guest config or directory mapping still reaches a kept copy.

The agent copies a bind only when no other guest reaches the same tree (by
`mpN` in any config section, `lxc.mount.entry`, QEMU `args` `path=`, or a
virtiofs directory mapping), with symlinks resolved, and only when the guest's
own binds do not nest; a config it cannot read fully counts as sharing. While it
copies or restores, it holds the guest's PVE config lock (`backup` or
`rollback`), so PVE refuses to start the guest; a restarted agent clears a lock
it left behind.

`--store` must be a new or empty directory of its own (not a system or PVE
path); the installer marks it. Remove the agent with `concord-agent-install.sh
--remove` (or `deploy/agent/install.sh --remove`), which refuses while the store holds bind snapshots unless `--force`.
It deletes only what it made: the store's `snapshots/`, its `migrations/`
(the agent's record of each move announced to it; without a record the agent
retires or restores nothing, so a copy a move left locked is then yours:
`qm unlock`/`pct unlock`, then start or destroy it) and marker, then the
store directory if nothing else is in it. Copies that restores set aside beside
the binds are listed, never deleted.

## Footprint

Measured on a nested PVE 9.2 node, polling three hosts every 3 s: about 8 MiB
resident for `concord` (7 MiB for the whole container's cgroup), under 1% of one
core, 23 MiB of root filesystem, 5.5 MB template.
