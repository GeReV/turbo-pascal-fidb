{ OVERLAP.PAS -- probe that pulls in as much of the System unit as practical.
  Our own code (tp-fidb). Compiles under TP 4.0 and 5.0 (objects: IFNDEF VER50/VER40), 5.5, 6.0, 7.0;
  avoids 7.0-only syntax (Break/Continue, open arrays, const params, $Q, Assigned).
  Uses software 6-byte Real ($N-, $E-): no 8087 code. Range and stack checks on. VER40: no $E/$O, no RunError.
  It is only compiled and disassembled, never meant to be run (TPC 4.0 checks the first letter of a skipped directive). }
{$IFDEF VER40} {$N-,R+,S+,I+,V+,B-,F-} {$ELSE} {$N-,E-,R+,S+,I+,V+,B-,F-,O-} {$ENDIF}
program Overlap;

type
  TRec = record
    A: Integer;
    B: LongInt;
    C: Real;
    D: string[20];
  end;
  TCharSet = set of Char;
  TByteSet = set of Byte;
{$IFNDEF VER50} {$IFNDEF VER40}
  PBase = ^TBase;
  TBase = object
    X: Integer;
    constructor Init(AX: Integer);
    destructor Done; virtual;
    function Value: LongInt; virtual;
  end;

  PChild = ^TChild;
  TChild = object(TBase)
    Y: LongInt;
    constructor Init(AX: Integer; AY: LongInt);
    destructor Done; virtual;
    function Value: LongInt; virtual;
  end;
{$ENDIF} {$ENDIF}
var
  S, T, U: string;
  S10: string[10];
  Ch: Char;
  I, J, K, Code: Integer;
  W: Word;
  L, L2, L3: LongInt;
  R, R2, R3: Real;
  CS: TCharSet;
  BS, BS2: TByteSet;
  Lo8, Hi8: Byte;
  TF: Text;
  RF: file of TRec;
  UF: file;
  Rec: TRec;
  Buf: array[1..512] of Byte;
  Arr: array[1..10] of Integer;
  P1, P2: Pointer;
  PI1: ^Integer;
  PR: ^TRec;
  HeapMark: Pointer;
  {$IFNDEF VER50} {$IFNDEF VER40} Obj: PBase;
  Child: TChild; {$ENDIF} {$ENDIF}
  NRead: Word;
  Ok: Boolean;
{$IFNDEF VER50} {$IFNDEF VER40}
constructor TBase.Init(AX: Integer);
begin
  X := AX;
end;

destructor TBase.Done;
begin
end;

function TBase.Value: LongInt;
begin
  Value := X;
end;

constructor TChild.Init(AX: Integer; AY: LongInt);
begin
  TBase.Init(AX);
  Y := AY;
end;

destructor TChild.Done;
begin
  TBase.Done;
end;

function TChild.Value: LongInt;
begin
  Value := TBase.Value * Y;
end;
{$ENDIF} {$ENDIF}
function Recurse(N: Integer): LongInt;
var
  Local: array[1..64] of Byte;
begin
  FillChar(Local, SizeOf(Local), N);
  if N <= 1 then
    Recurse := Local[1]
  else
    Recurse := N * Recurse(N - 1);
end;

procedure StringOps;
begin
  S := 'Hello, world';
  T := Copy(S, 1, 5);
  U := Concat(S, ' ', T, '!');
  U := S + T;
  I := Pos('world', S);
  Insert('big ', S, 8);
  Delete(S, 1, 2);
  S10 := S;
  Ch := S[3];
  S := Ch;
  S := S + Ch;
  if S = T then
    S := 'eq';
  if S < T then
    S := 'lt';
  if S10 > T then
    S := 'gt';
  if Ch = S[1] then
    S := 'ch';
  I := Length(U);
  Ch := UpCase(Ch);
  Str(I, S);
  Str(I:6, S);
  Str(L, S);
  Str(L:12, S);
  Str(R, S);
  Str(R:10:4, S);
  Val('123', I, Code);
  Val('123456789', L, Code);
  Val('3.14159', R, Code);
end;

procedure RealOps;
begin
  R := 1.5;
  R2 := I;
  R3 := L;
  R := R + R2;
  R := R - R3;
  R := R * R2;
  R := R / R3;
  R := -R;
  R := Abs(R);
  R := Sqr(R);
  R := Sqrt(R);
  R := Sin(R) + Cos(R2);
  R := ArcTan(R);
  R := Exp(R);
  R := Ln(R);
  R := Int(R) + Frac(R2);
  R := R * Pi;
  L := Trunc(R);
  L := Round(R);
  I := Trunc(R2);
  if R > R2 then
    R := R2;
  if R = R3 then
    R := 0;
  if R <= R3 then
    R3 := R;
  R := Random;
  I := Random(100);
end;

procedure LongOps;
begin
  L := 123456;
  L2 := 789;
  L3 := L * L2;
  L3 := L div L2;
  L3 := L mod L2;
  L3 := L shl I;
  L3 := L shr I;
  L3 := L3 + L - L2;
  if L3 > L then
    L := L3;
  Inc(L);
  Dec(L, L2);
  I := L;
  W := L2;
  L := Abs(L);
  L := Sqr(L2);
end;

procedure SetOps;
begin
  CS := ['a'..'z', 'A'..'Z', '_'];
  if Ch in CS then
    Ch := '.';
  BS := [1, 3, 5];
  Lo8 := I;
  Hi8 := J;
  BS2 := [Lo8..Hi8];
  BS := BS + BS2;
  BS := BS - [3];
  BS := BS * BS2;
  BS := BS + [Lo8];
  if BS = BS2 then
    Ok := True;
  if BS <= BS2 then
    Ok := False;
  if BS >= BS2 then
    Ok := True;
  if Lo8 in BS then
    Ok := True;
  CS := CS + [Ch];
end;

procedure FileOps;
begin
  Assign(TF, 'OVL.TXT');
  Rewrite(TF);
  Write(TF, 'x');
  Write(TF, I, ' ', L, ' ', R, ' ', R:8:2, ' ', Ok, ' ', Ch, ' ', S:20);
  WriteLn(TF, I:5, L:12);
  WriteLn(TF);
  Close(TF);
  Append(TF);
  WriteLn(TF, S);
  Flush(TF);
  Close(TF);
  Reset(TF);
  SetTextBuf(TF, Buf);
  Read(TF, Ch);
  Read(TF, I, L, R);
  ReadLn(TF, S);
  ReadLn(TF);
  if Eof(TF) or Eoln(TF) then
    Ok := SeekEof(TF) and SeekEoln(TF);
  Close(TF);
  Erase(TF);
  ReadLn(S);
  Read(I);
  WriteLn(S);
  Write(R:6:2);

  Assign(RF, 'OVL.DAT');
  Rewrite(RF);
  Write(RF, Rec);
  Seek(RF, 0);
  Read(RF, Rec);
  L := FilePos(RF);
  L := FileSize(RF);
  Truncate(RF);
  Close(RF);
  Rename(RF, 'OVL2.DAT');
  Reset(RF);
  Close(RF);
  Erase(RF);

  Assign(UF, 'OVL.BIN');
  Rewrite(UF, 1);
  BlockWrite(UF, Buf, SizeOf(Buf));
  Reset(UF, 1);
  BlockRead(UF, Buf, SizeOf(Buf), NRead);
  Seek(UF, 10);
  L := FilePos(UF) + FileSize(UF);
  Close(UF);
  Erase(UF);

  {$I-}
  Reset(UF);
  I := IOResult;
  ChDir('\');
  MkDir('OVLDIR');
  RmDir('OVLDIR');
  GetDir(0, S);
  {$I+}
end;

procedure HeapOps;
begin
  Mark(HeapMark);
  New(PI1);
  PI1^ := 5;
  New(PR);
  PR^.A := PI1^;
  GetMem(P1, 1000);
  GetMem(P2, 200);
  FreeMem(P1, 1000);
  L := MaxAvail;
  L := MemAvail;
  Dispose(PR);
  Dispose(PI1);
  FreeMem(P2, 200);
  Release(HeapMark);
end;

procedure ObjOps;
begin {$IFNDEF VER50} {$IFNDEF VER40}
  Obj := New(PChild, Init(3, 4));
  L := Obj^.Value;
  Dispose(Obj, Done);
  New(Obj, Init(7));
  L := L + Obj^.Value;
  Dispose(Obj, Done);
  Child.Init(1, 2);
  L := Child.Value;
  Child.Done;
{$ENDIF} {$ENDIF} end;

procedure MiscOps;
begin
  I := ParamCount;
  S := ParamStr(0);
  S := ParamStr(I);
  Randomize;
  Move(Buf[1], Buf[10], 100);
  FillChar(Buf, SizeOf(Buf), 0);
  for I := 1 to 10 do
    Arr[I] := I * J;
  K := Arr[J];
  J := Hi(W) + Lo(W) + Swap(W);
  if Odd(J) then
    J := Ord(Ch) + Ord(Chr(J));
  P1 := Ptr(Seg(Buf), Ofs(Buf));
  L := Recurse(5);
end;

begin
  StringOps;
  RealOps;
  LongOps;
  SetOps;
  FileOps;
  HeapOps;
  ObjOps;
  MiscOps;
  if ExitCode <> 0 then
    {$IFNDEF VER40} RunError(201); {$ELSE} ; {$ENDIF}
  Halt(3);
end.
