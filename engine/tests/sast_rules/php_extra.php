<?php
// ruleid: ratflea.php.phpinfo-left-in-code
phpinfo();

function up($dir) {
    // ruleid: ratflea.php.upload-moved-under-client-name
    move_uploaded_file($_FILES["f"]["tmp_name"], $dir . $_FILES["f"]["name"]);
    // ok: ratflea.php.upload-moved-under-client-name
    move_uploaded_file($_FILES["f"]["tmp_name"], $dir . bin2hex(random_bytes(16)));
}

function ffi($decl, $lib) {
    // ruleid: ratflea.php.native-code-bridge
    FFI::cdef($decl, $lib);
    // ok: ratflea.php.native-code-bridge
    FFI::cdef("int add(int a, int b);", "/opt/app/libadd.so");
}

function lg($PASSWORD) {
    // ruleid: ratflea.php.secret-written-to-log
    error_log("login " . $PASSWORD);
    // ok: ratflea.php.secret-written-to-log
    error_log("login ok");
}
