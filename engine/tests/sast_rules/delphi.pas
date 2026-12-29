unit Sample;
// Original test sample for the Delphi rules.
interface
implementation

procedure Demo(const UserName, Cmd: string; Buf: PChar);
var
  token: string;
begin
  // ruleid: ratflea.delphi.sql-built-by-concatenation
  Query1.SQL.Text := 'SELECT * FROM users WHERE name = ''' + UserName + '''';
  // ok: ratflea.delphi.sql-built-by-concatenation
  Query1.SQL.Text := 'SELECT * FROM users WHERE name = :n';

  // ruleid: ratflea.delphi.process-started-from-string
  ShellExecute(0, 'open', PChar('cmd.exe'), PChar('/c ' + Cmd), nil, 1);
  // ok: ratflea.delphi.process-started-from-string
  ShellExecute(0, 'open', 'notepad.exe', nil, nil, 1);

  // ruleid: ratflea.delphi.unbounded-string-copy
  StrCopy(Buf, PChar(UserName));
  // ok: ratflea.delphi.unbounded-string-copy
  StrLCopy(Buf, PChar(UserName), 63);

  // ruleid: ratflea.delphi.weak-hash-or-cipher
  H := TIdHashMessageDigest5.Create;

  // ruleid: ratflea.delphi.credential-in-source
  DbPassword := 'Sup3rSecret';
  // ok: ratflea.delphi.credential-in-source
  DbPassword := GetSecret('db');

  // ruleid: ratflea.delphi.tls-checks-disabled
  Http.IOHandler.SSLOptions.VerifyMode := [];

  // ruleid: ratflea.delphi.file-path-built-from-text
  DeleteFile(BaseDir + UserName);
  // ok: ratflea.delphi.file-path-built-from-text
  DeleteFile(FixedName);

  try
    DoWork;
  // ruleid: ratflea.delphi.exception-swallowed
  except end;

  try
    DoWork;
  except
    on E: Exception do
      // ruleid: ratflea.delphi.exception-text-shown-to-user
      ShowMessage(E.Message);
  end;

  // ruleid: ratflea.delphi.non-cryptographic-random
  token := token + IntToStr(Random(9999));
end;

// ruleid: ratflea.delphi.checks-compiled-out
{$R-}
end.
