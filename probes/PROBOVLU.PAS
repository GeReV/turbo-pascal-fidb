{ PROBOVLU.PAS -- the overlaid unit of PROBEOVR.
  Our own code (tp-fidb). Compiles unchanged under Turbo Pascal 6.0, 7.0 and 7.01. }
{$O+,F+}
unit ProbOvlU;

interface

function OvlWork(N: Integer): LongInt;
procedure OvlText(var S: string);

implementation

function OvlWork(N: Integer): LongInt;
var
  I: Integer;
  L: LongInt;
begin
  L := 1;
  for I := 1 to N do
    L := L * I + N;
  OvlWork := L;
end;

procedure OvlText(var S: string);
begin
  S := Copy(S, 2, 5) + '!';
end;

end.
