{ PROBETXT.PAS -- probe for text-file I/O and typed constants.
  Our own code (tp-fidb). Compiles under Turbo Pascal 4.0, 5.0, 5.5, 6.0, 7.0 and 7.01; avoids
  7.0-only syntax. Under VER55/VER50 `far;` and the procedural typed constant go; VER50 objects; VER40 $E/$O, proc types.
  Every Read/ReadLn/Write/WriteLn of each type, with width and precision; Eof, Eoln,
  SeekEof, SeekEoln, Flush, SetTextBuf, Append; typed constants of every kind.
  Software Real ($N-). It is only compiled and disassembled, never meant to be run. }
{$IFDEF VER40} {$N-,R+,S+,I+,V+,B-,F-} {$ELSE} {$N-,E-,R+,S+,I+,V+,B-,F-,O-} {$ENDIF}
program ProbeTxt;

type
  TColor = (Red, Green, Blue);
  TPoint = record
    X, Y: Integer;
  end;
  {$IFNDEF VER40} TProc = procedure; {$ENDIF} {$IFNDEF VER50} {$IFNDEF VER40}
  TCounter = object
    N: Integer;
    procedure Bump;
  end; {$ENDIF} {$ENDIF}

procedure Nop; {$IFNDEF VER55} {$IFNDEF VER50} {$IFNDEF VER40} far; {$ENDIF} {$ENDIF} {$ENDIF}
begin
end;

const
  CInt: Integer = -5;
  CWord: Word = 65000;
  CByte: Byte = 200;
  CShort: ShortInt = -100;
  CLong: LongInt = 123456789;
  CReal: Real = 2.718;
  CChar: Char = 'Z';
  CBool: Boolean = True;
  CStr: string[12] = 'typed const';
  CColor: TColor = Green;
  CSub: 1..10 = 7;
  CSet: set of Char = ['0'..'9', 'a'];
  CArr: array[1..3] of Integer = (1, 2, 3);
  CMat: array[0..1, 0..1] of Byte = ((1, 2), (3, 4));
  CChars: array[1..5] of Char = 'abcde';
  CRec: TPoint = (X: 10; Y: 20);
  CRecs: array[1..2] of TPoint = ((X: 1; Y: 2), (X: 3; Y: 4));
  CPtr: Pointer = nil;
  {$IFNDEF VER55} {$IFNDEF VER50} {$IFNDEF VER40} CProc: TProc = Nop; {$ENDIF} {$ENDIF} {$ENDIF}
  {$IFNDEF VER50} {$IFNDEF VER40} CObj: TCounter = (N: 4); {$ENDIF} {$ENDIF}

var
  TF, TF2: Text;
  Buf: array[1..1024] of Char;
  I: Integer;
  W: Word;
  B: Byte;
  Sh: ShortInt;
  L: LongInt;
  R: Real;
  Ch: Char;
  Bo: Boolean;
  S: string;
  S8: string[8];
  Ok: Boolean;

{$IFNDEF VER50} {$IFNDEF VER40} procedure TCounter.Bump;
begin
  Inc(N);
end; {$ENDIF} {$ENDIF}

procedure WriteAll(var F: Text);
begin
  Write(F, I);
  Write(F, I:6);
  Write(F, W:I);
  Write(F, B, Sh:4);
  Write(F, L);
  Write(F, L:12);
  Write(F, R);
  Write(F, R:14);
  Write(F, R:10:3);
  Write(F, R:I:B);
  Write(F, Ch);
  Write(F, Ch:3);
  Write(F, Bo);
  Write(F, Bo:7);
  Write(F, S);
  Write(F, S:20);
  Write(F, S8:I);
  Write(F, 'literal');
  Write(F, 'lit':10);
  WriteLn(F, I, ' ', L, ' ', R:8:2, ' ', Ch, ' ', Bo, ' ', S);
  WriteLn(F, CStr:15, CReal:6:2, CLong:11);
  WriteLn(F);
end;

procedure ReadAll(var F: Text);
begin
  Read(F, Ch);
  Read(F, I);
  Read(F, W, B, Sh);
  Read(F, L);
  Read(F, R);
  Read(F, S);
  Read(F, S8);
  ReadLn(F, I, L, R);
  ReadLn(F, S);
  ReadLn(F, Ch);
  ReadLn(F);
  Ok := Eof(F);
  Ok := Eoln(F);
  Ok := SeekEof(F);
  Ok := SeekEoln(F);
end;

procedure StdIO;
begin
  Write(I:4, L:8, R:9:2, Ch, Bo:6, S:10);
  WriteLn(I, L, R, Ch, Bo, S);
  WriteLn;
  Read(Ch, I, L, R);
  ReadLn(S);
  ReadLn;
  Ok := Eof;
  Ok := Eoln;
  Ok := SeekEof;
  Ok := SeekEoln;
  Flush(Output);
  SetTextBuf(Input, Buf, 512);
end;

begin
  I := CInt + CByte + CShort + CArr[2] + CMat[1, 0] + CRec.X + CRecs[2].Y + CSub;
  W := CWord;
  L := CLong;
  R := CReal;
  Ch := CChar;
  if Ch in CSet then
    Ch := CChars[2];
  Bo := CBool and (CColor = Green) and (CPtr = nil);
  {$IFNDEF VER55} {$IFNDEF VER50} {$IFNDEF VER40} CProc; {$ENDIF} {$ENDIF} {$ENDIF}
  {$IFNDEF VER50} {$IFNDEF VER40} CObj.Bump; {$ENDIF} {$ENDIF}
  S := CStr;
  S8 := S;

  Assign(TF, 'PTXT.TXT');
  Rewrite(TF);
  SetTextBuf(TF, Buf);
  WriteAll(TF);
  Close(TF);
  Append(TF);
  WriteAll(TF);
  Flush(TF);
  Close(TF);
  Assign(TF2, 'PTXT.TXT');
  Reset(TF2);
  SetTextBuf(TF2, Buf, SizeOf(Buf));
  ReadAll(TF2);
  while not Eof(TF2) do
  begin
    while not Eoln(TF2) do
      Read(TF2, Ch);
    ReadLn(TF2);
  end;
  Close(TF2);
  StdIO;
end.
