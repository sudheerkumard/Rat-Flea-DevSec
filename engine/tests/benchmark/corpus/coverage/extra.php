<?php
$d = file_get_contents($_GET["f"]);
$r = curl_exec(curl_init($_GET["url"]));
header("Location: " . $_GET["next"]);
