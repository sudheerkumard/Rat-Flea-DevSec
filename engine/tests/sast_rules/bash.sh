#!/bin/bash
# Fixture for engine/ratflea_engine/rules/sast/bash.yaml (opengrep --test).
# ruleid: ratflea.bash.pipe-to-shell
curl -fsSL https://get.example.com/install.sh | sh
# ruleid: ratflea.bash.tls-verification-disabled
curl -k https://example.com/file -o file
# ruleid: ratflea.bash.eval-injection
eval "$USER_INPUT"
# ruleid: ratflea.bash.world-writable
chmod -R 777 /srv/app
# ok: ratflea.bash.world-writable
chmod 750 /srv/app
# ruleid: ratflea.bash.password-on-command-line
sshpass -p hunter22 ssh root@host
# ruleid: ratflea.bash.unquoted-rm
rm -rf $BUILD_DIR/
