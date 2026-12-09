{ PROBE87.PAS -- probe for the 8087 side of the System unit.
  Our own code (tp-fidb). Compiles unchanged under Turbo Pascal 5.5, 6.0, 7.0 and 7.01;
  avoids 7.0-only syntax (Break/Continue, open arrays, const params, $Q, Assigned).
  Built twice: as is (N+ here, E+ by default: 8087 code with the emulator linked) and
  with /$E- on the TPC command line (the -87 build: 8087 code, no emulator). $E is
  deliberately NOT set in the source: a source directive overrides the command line.
  Mirrors OVERLAP's real arithmetic on Single, Double, Extended and Comp, plus Str/Val,
  Read/Write and Real <-> Extended conversions. Under 7.x only (IFDEF VER70, so the
  source still compiles under 5.5 and 6.0) it also does Str/Val of 8087 reals on a zero-based
  Char array with extended syntax (X+), which 5.5 and 6.0 do not have.
  It is only compiled and disassembled, never meant to be run. }
{$N+,R+,S+,I+,V+,B-,F-,O-}
{$IFDEF VER70}
{$X+}
{$ENDIF}
program Probe87;

var
  Sg, Sg2: Single;
  D, D2: Double;
  X, X2, X3: Extended;
  C, C2: Comp;
  R: Real;
  I, Code: Integer;
  L: LongInt;
  S: string;
  TF: Text;
  Ok: Boolean;
{$IFDEF VER70}
  CA: array[0..63] of Char;
{$ENDIF}

procedure ExtOps;
begin
  X := 1.5;
  X2 := I;
  X3 := L;
  X := X + X2;
  X := X - X3;
  X := X * X2;
  X := X / X3;
  X := -X;
  X := Abs(X);
  X := Sqr(X);
  X := Sqrt(X);
  X := Sin(X) + Cos(X2);
  X := ArcTan(X);
  X := Exp(X);
  X := Ln(X);
  X := Int(X) + Frac(X2);
  X := X * Pi;
  L := Trunc(X);
  L := Round(X);
  I := Trunc(X2);
  I := Round(X3);
  if X > X2 then
    X := X2;
  if X = X3 then
    X := 0;
  if X <= X3 then
    X3 := X;
  X := Random;
end;

procedure MixedOps;
begin
  Sg := X;
  D := Sg * 2.5;
  Sg2 := D - Sg;
  D2 := Sqrt(D) + Sin(Sg2);
  C := L;
  C2 := C * 3;
  C := C2 + C - 7;
  X := C / 3;
  L := Trunc(C2 / C);
  C := Round(D2);
  R := X;
  X := R;
  R := R + Sg;
  D := R;
  R := D * R;
  if Sg < D then
    Sg := D;
  if C > C2 then
    C2 := C;
  Ok := R = D;
end;

procedure StrValOps;
begin
  Str(Sg, S);
  Str(Sg:10:3, S);
  Str(D, S);
  Str(D:20:8, S);
  Str(X, S);
  Str(X:12, S);
  Str(C, S);
  Str(C:15:0, S);
  Str(R:8:2, S);
  Val('1.25', Sg, Code);
  Val('2.5e10', D, Code);
  Val('-3.75e-100', X, Code);
  Val('123456789012', C, Code);
  Val('3.14159', R, Code);
{$IFDEF VER70}
  Str(X:12:4, CA);
  Str(D, CA);
  Val(CA, X, Code);
  Val(CA, D, Code);
{$ENDIF}
end;

procedure TextOps;
begin
  Assign(TF, 'P87.TXT');
  Rewrite(TF);
  WriteLn(TF, Sg, ' ', D:12:4, ' ', X, ' ', C:10:0, ' ', R);
  Write(TF, X:30);
  Close(TF);
  Reset(TF);
  Read(TF, Sg, D, X, C);
  ReadLn(TF, R);
  Close(TF);
  Write(X:8:3);
  WriteLn(D);
end;

begin
  I := 7;
  L := 1234567;
  ExtOps;
  MixedOps;
  StrValOps;
  TextOps;
  if Test8087 = 0 then
    Halt(1);
end.
