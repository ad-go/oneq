#!/bin/sh
# ./run_on.sh HOST PORT : bootstrap /opt/oneq-src (venv, deps) on a node, push sources, run all three suites.
H=$1; P=$2; Q=${3:-}      # third argument 'quick': skip the namespace/TUN end-to-end suites
KEY=/c/Users/user/.ssh/id_ed25519_www_run
O="-i $KEY -o IdentitiesOnly=yes -o BatchMode=yes"
S="ssh $O -p $P www_run@$H"
cd "$(dirname "$0")"
$S 'sudo mkdir -p /opt/oneq-src && sudo chown www_run:www_run /opt/oneq-src' || exit 1
$S 'rm -rf /opt/oneq-src/packaging /opt/oneq-src/deploy /opt/oneq-src/server'
scp -q -r $O -P $P *.py *.md server deploy packaging www_run@$H:/opt/oneq-src/ || exit 1
$S "Q=$Q; "'cd /opt/oneq-src && if [ ! -x venv/bin/pip ]; then rm -rf venv && python3 -m venv --without-pip venv && curl -fsS -m 60 -o /tmp/get-pip.py https://bootstrap.pypa.io/get-pip.py && venv/bin/python /tmp/get-pip.py -q 2>&1 | tail -1; rm -f /tmp/get-pip.py; fi
venv/bin/pip install -q -r server/requirements.txt 2>&1 | tail -2
venv/bin/python -c "import ssl,cryptography,aiohttp;from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey;print(ssl.OPENSSL_VERSION,cryptography.__version__,aiohttp.__version__,\"mlkem ok\")"
for t in test_oneqtunel test_oneqconf test_mesh_core test_oneqrelay test_oneqnode test_nginx_proxy; do echo "### $t"; venv/bin/python -W ignore $t.py 2>&1 | grep -E "^(Ran|OK|FAILED|FAIL:|ERROR:)"; done
[ "$Q" = quick ] || { echo "### e2e v1"; sudo -n venv/bin/python -W ignore test_e2e.py 2>&1 | grep -E "^(Ran|OK|FAILED|FAIL:|ERROR:)"; }
[ "$Q" = quick ] || { echo "### e2e mesh"; sudo -n venv/bin/python -W ignore test_e2e_mesh.py 2>&1 | grep -E "^(Ran|OK|FAILED|FAIL:|ERROR:)"; }
echo "### leftovers"; ip netns list; pgrep -fa "oneqtunel|rendezvous_server|test_e2e" | grep -v pgrep
sudo rm -rf /tmp/pqe2e* /tmp/pqngx* /tmp/oneqe2e* /tmp/aptsb* /tmp/nsvc* /tmp/npkg*; sudo rm -rf /opt/oneq-src/__pycache__'
