{ PROBE7X.PAS -- probe for the System entries only 7.x syntax reaches.
  Our own code (tp-fidb). Compiles under Turbo Pascal 5.5, 6.0, 7.0 and 7.01: everything
  is under IFDEF VER70, so under 5.5 and 6.0 it is an empty program. Under 7.x it uses
  overflow checking (Q+), PChar and zero-based Char arrays with extended syntax (X+):
  LongInt multiply with overflow check, Read/Write of a PChar, and Str/Val on Char
  arrays for Integer and 6-byte Real (software Real, N-). The 8087 Str/Val on Char
  arrays live in PROBE87, under the same IFDEF.
  It is only compiled and disassembled, never meant to be run. }
{$IFDEF VER70}
{$N-,E-,Q+,X+,R+,S+,I+}
{$ENDIF}
program Probe7X;

{$IFDEF VER70}
var
  L, L2: LongInt;
  I, Code: Integer;
  R: Real;
  P: PChar;
  CA: array[0..63] of Char;
  TF: Text;
{$ENDIF}

begin
{$IFDEF VER70}
  L := 123456;
  L2 := L * I;
  L := L2 * L;

  CA[0] := #0;
  P := CA;
  Assign(TF, 'P7X.TXT');
  Rewrite(TF);
  Write(TF, P);
  WriteLn(TF, CA);
  Close(TF);
  Reset(TF);
  Read(TF, CA);
  Close(TF);
  WriteLn(P);

  Str(I, CA);
  Str(L:10, CA);
  Val(CA, I, Code);
  Val(CA, L, Code);
  Str(R:8:2, CA);
  Val(CA, R, Code);
{$ENDIF}
end.
