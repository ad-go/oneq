#!/bin/sh
# Push the sources to x and run a command there: ./sync.sh 'cd /opt/oneq-src && venv/bin/python test_oneqtunel.py'
KEY=/c/Users/user/.ssh/id_ed25519_www_run
O="-i $KEY -o IdentitiesOnly=yes -o BatchMode=yes"
cd "$(dirname "$0")" && scp -q -r $O -P 62221 *.py *.md server deploy packaging www_run@x.1q.ro:/opt/oneq-src/ && \
ssh $O -p 62221 www_run@x.1q.ro "$1"
