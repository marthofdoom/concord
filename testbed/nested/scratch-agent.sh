#!/usr/bin/env bash
# Installs Concord's host agent on ONE nested node, or removes it, so that the migration engine's
# live suite (crates/concord-server/tests/migrate_live.rs) has the root half of a move: retiring and
# restoring a source copy, removing what a stopped migration left on the target, and carrying a
# container's shared bind mounts.
#
#   scratch-agent.sh [--execute] NODE_VMID BINARY TOKEN_OUT
#   scratch-agent.sh [--execute] --remove NODE_VMID
#
#   NODE_VMID  the nested node's VMID on the outer host (VMID_MIN..VMID_MAX in lib.sh)
#   BINARY     a concord-agent built from this checkout (target/release/concord-agent)
#   TOKEN_OUT  where the agent's bearer token is written, 0600; must not exist
#
# It runs the product's own installer (deploy/agent/install.sh) as root over SSH, from a directory
# of its own on the node (/root/concord-agent-it), with `--allow` set to the outer host's address on
# the nest's network: the agent then answers nobody else. The token is printed once by the installer;
# this writes it to TOKEN_OUT and shows only the certificate fingerprint. It refuses a node that
# already has an agent: remove that one first. `--remove` runs the installer's own --remove (which
# refuses while bind snapshots exist) and deletes the directory. Dry run by default.
set -euo pipefail
# Nothing here may ask for a password or a host key: the key and the known hosts are the estate's.
export SSH_ASKPASS_REQUIRE=never

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=site.sh
. "$HERE/site.sh"
# shellcheck source=lib.sh
. "$HERE/lib.sh"

STAGE=/root/concord-agent-it
PORT=8017

usage() { echo "usage: scratch-agent.sh [--execute] NODE_VMID BINARY TOKEN_OUT | [--execute] --remove NODE_VMID" >&2; exit 2; }
exe=0 remove=0
while [[ ${1:-} == --* ]]; do
    case $1 in --execute) exe=1 ;; --remove) remove=1 ;; *) usage ;; esac
    shift
done
if ((remove)); then [[ $# -eq 1 ]] || usage; else [[ $# -eq 3 ]] || usage; fi
vmid=$1 binary=${2:-} out=${3:-}
in_range "$vmid" || { echo "ABORT: $vmid is not a nested node VMID ($VMID_MIN-$VMID_MAX)" >&2; exit 1; }
site_load_estate
ip=$(vm_ip "$vmid") node=$(vm_name "$vmid")
remote() {
    timeout 300 ssh -i "$SSH_KEY" -o UserKnownHostsFile="$KNOWN_HOSTS" -o StrictHostKeyChecking=yes \
        -o BatchMode=yes "$CI_USER@$ip" "$@"
}

if ((remove)); then
    read -r -d '' REMOTE <<'EOS' || true
set -euo pipefail
exe=$1 node=$2 stage=$3
say() { echo "$*" >&2; }
[[ $(hostname) == "$node" ]] || { say "ABORT: host is $(hostname), expected $node"; exit 1; }
[[ -f $stage/install.sh ]] || { say "ABORT: no $stage/install.sh on $node: this script did not install an agent there"; exit 1; }
if ((exe)); then
    bash "$stage/install.sh" --remove >&2
    rm -rf -- "$stage"
    say "+ removed $stage"
else
    bash "$stage/install.sh" --remove --dry-run >&2
    say "would: rm -rf $stage"
fi
EOS
    remote sudo bash -s -- "$exe" "$node" "$STAGE" <<<"$REMOTE"
    ((exe)) || echo "dry run: nothing changed. Re-run with --execute." >&2
    exit 0
fi

[[ -f $binary ]] || { echo "ABORT: no such binary: $binary" >&2; exit 1; }
[[ ! -e $out ]] || { echo "ABORT: $out exists; name a file that does not" >&2; exit 1; }
installer=$HERE/../../deploy/agent/install.sh
[[ -f $installer ]] || { echo "ABORT: no $installer" >&2; exit 1; }

read -r -d '' CHECK <<'EOS' || true
set -euo pipefail
node=$1 stage=$2
[[ $(hostname) == "$node" ]] || { echo "ABORT: host is $(hostname), expected $node" >&2; exit 1; }
for p in /usr/local/sbin/concord-agent /etc/concord-agent "$stage"; do
    [[ ! -e $p ]] || { echo "ABORT: $p exists on $node: an agent is installed; remove it first" >&2; exit 1; }
done
EOS
remote sudo bash -s -- "$node" "$STAGE" <<<"$CHECK"
if ((!exe)); then
    echo "would: copy $binary and install.sh to $node:$STAGE and run install.sh --listen 0.0.0.0:$PORT --allow $GATEWAY" >&2
    echo "dry run: nothing changed. Re-run with --execute." >&2
    exit 0
fi
# The binary and the installer in one stream, unpacked by root into a directory only root reads.
tar -C "$(dirname "$binary")" -cf - "$(basename "$binary")" -C "$(cd "$(dirname "$installer")" && pwd)" install.sh |
    remote "sudo mkdir -m 0700 $STAGE && sudo tar -C $STAGE -xf - && sudo chown -R root:root $STAGE"
# The installer prints the token once. It is taken out of what is shown here.
got=$(remote "sudo bash $STAGE/install.sh --binary $STAGE/$(basename "$binary") --listen 0.0.0.0:$PORT --allow $GATEWAY")
token=$(sed -n 's/^token (shown once, store it now): //p' <<<"$got")
[[ -n $token ]] || { echo "ABORT: the installer printed no token" >&2; grep -v '^token ' <<<"$got" >&2; exit 1; }
(umask 077 && printf '%s\n' "$token" >"$out")
grep -v '^token ' <<<"$got" >&2
echo "agent: https://$ip:$PORT (token in $out)" >&2
