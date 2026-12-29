**free
// Original test sample for the RPG rules.
// ruleid: ratflea.rpg.debug-left-on
ctl-opt dftactgrp(*no) debug(*yes);

dcl-pr runCmd extpgm('QCMDEXC');
  cmd char(200) const;
  len packed(15:5) const;
end-pr;

dcl-s userName char(10);
dcl-s cmd char(200);
dcl-s stmt varchar(300);
// ruleid: ratflea.rpg.credential-in-source
dcl-c DB_PASSWORD const('Sup3rSecret');

// ruleid: ratflea.rpg.command-built-from-text
qcmdexc('DLTF FILE(QTEMP/' + %trim(userName) + ')' : 40);
// ruleid: ratflea.rpg.command-call
qcmdexc('CLRPFM FILE(MYLIB/WORK)' : 24);

// ruleid: ratflea.rpg.dynamic-sql-from-variable
exec sql prepare s1 from :stmt;
// ok: ratflea.rpg.dynamic-sql-from-variable
exec sql select name into :userName from users where id = 1;

// ruleid: ratflea.rpg.public-authority-too-broad
cmd = 'CRTPGM PGM(MYLIB/X) AUT(*ALL)';

// ruleid: ratflea.rpg.adopted-authority
cmd = 'CRTBNDRPG PGM(MYLIB/X) USRPRF(*OWNER)';

// ruleid: ratflea.rpg.path-built-from-text
fd = open('/home/data/' + %trim(userName) : O_RDONLY);

// ruleid: ratflea.rpg.sensitive-value-displayed
dsply ('pwd is ' + password);
