<?php
// Fixture for engine/ratflea_engine/rules/sast/php_hardening.yaml (opengrep --test).
// ruleid: ratflea.php.unsafe-deserialisation
$o = unserialize($_COOKIE['prefs']);
// ok: ratflea.php.unsafe-deserialisation
$p = json_decode($_COOKIE['prefs'], true);
// ruleid: ratflea.php.path-traversal
echo file_get_contents($_GET['file']);
// ruleid: ratflea.php.path-traversal
readfile("/var/docs/" . $_GET['name']);
// ruleid: ratflea.php.xxe
libxml_disable_entity_loader(false);
function makeResetToken() {
    // ruleid: ratflea.php.weak-random-token
    return md5(uniqid());
}
// ruleid: ratflea.php.loose-comparison-auth
if (md5($pass) == $stored) { login(); }
