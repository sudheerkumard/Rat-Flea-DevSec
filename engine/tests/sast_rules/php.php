<?php
// Fixture for engine/ratflea_engine/rules/sast/php.yaml (opengrep --test). Not executed.
$id = $_GET['id'];
// ruleid: ratflea.php.sql-injection
mysqli_query($conn, "SELECT * FROM users WHERE id = " . $id);
// ok: ratflea.php.sql-injection
mysqli_query($conn, "SELECT * FROM users WHERE id = " . intval($id));

// ruleid: ratflea.php.command-injection
system("ping -c 1 " . $_POST['host']);
// ok: ratflea.php.command-injection
system("ping -c 1 " . escapeshellarg($_POST['host']));

// ruleid: ratflea.php.code-injection
eval($_REQUEST['code']);

// ruleid: ratflea.php.file-inclusion
include $_GET['page'];

// ruleid: ratflea.php.xss
echo "<h1>Hello " . $_GET['name'] . "</h1>";
// ok: ratflea.php.xss
echo "<h1>Hello " . htmlspecialchars($_GET['name'], ENT_QUOTES, 'UTF-8') . "</h1>";

// ruleid: ratflea.php.ssrf
$ch = curl_init($_GET['url']);

// ruleid: ratflea.php.weak-crypto
$hash = md5($password);
// ok: ratflea.php.file-inclusion
$in = file_get_contents("php://input");
// ruleid: ratflea.php.file-inclusion
$d = file_get_contents("/srv/" . $_GET["f"]);
