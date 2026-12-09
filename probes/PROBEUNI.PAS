{ PROBEUNI.PAS -- probe that calls every interface routine of the standard units
  Crt, Dos, Printer, Graph, Turbo3 and Graph3 (lists from the 6.0 .INT files; the 7.0
  and 7.01 Crt, Dos and Graph .INT files declare the same routines, and 7.x ships
  Turbo3/Graph3 as .TPU only).
  Our own code (tp-fidb). Compiles unchanged under Turbo Pascal 6.0, 7.0 and 7.01;
  avoids 7.0-only syntax (Break/Continue, open arrays, const params, Assigned).
  Names that two units both declare are qualified (Crt.NormVideo vs Turbo3.NormVideo,
  Graph.Arc vs Graph3.Arc, System.MemAvail vs Turbo3.MemAvail ...).
  Graph is linked without BGI drivers; InitGraph is called but the program never runs. }
{$N-,E-,R-,S+,I-,V-,B-,F+,O-}
program ProbeUni;

uses Crt, Dos, Printer, Graph, Turbo3, Graph3;

var
  F: Text;
  UF: file;
  Ch: Char;
  Ok: Boolean;
  I, J, Gd, Gm, Lo1, Hi1: Integer;
  W, W2, W3, W4: Word;
  L: LongInt;
  R: Real;
  P: Pointer;
  S: string;
  Regs: Registers;
  SR: SearchRec;
  DT: DateTime;
  PS: PathStr;
  DS: DirStr;
  NS: NameStr;
  ES: ExtStr;
  VP: ViewPortType;
  LS: LineSettingsType;
  FS: FillSettingsType;
  FP: FillPatternType;
  AC: ArcCoordsType;
  Pal: PaletteType;
  TS: TextSettingsType;
  Poly: array[1..4] of PointType;
  Img: array[1..2048] of Byte;
  Pat: array[1..8] of Byte;

procedure CrtOps;
begin
  AssignCrt(F);
  Rewrite(F);
  Ok := KeyPressed;
  Ch := ReadKey;
  TextMode(CO80);
  Window(1, 1, 80, 25);
  GotoXY(10, 5);
  I := WhereX + WhereY;
  ClrScr;
  ClrEol;
  InsLine;
  DelLine;
  TextColor(Yellow);
  TextBackground(Blue);
  Crt.LowVideo;
  Crt.HighVideo;
  Crt.NormVideo;
  Delay(10);
  Sound(440);
  NoSound;
  Close(F);
end;

procedure DosOps;
begin
  W := DosVersion;
  Intr($10, Regs);
  MsDos(Regs);
  GetDate(W, W2, W3, W4);
  SetDate(W, W2, W3);
  GetTime(W, W2, W3, W4);
  SetTime(W, W2, W3, W4);
  GetCBreak(Ok);
  SetCBreak(Ok);
  GetVerify(Ok);
  SetVerify(Ok);
  L := DiskFree(0) + DiskSize(0);
  Assign(UF, 'PUNI.DAT');
  GetFAttr(UF, W);
  SetFAttr(UF, W);
  Reset(UF, 1);
  GetFTime(UF, L);
  SetFTime(UF, L);
  Close(UF);
  FindFirst('*.*', AnyFile, SR);
  FindNext(SR);
  UnpackTime(L, DT);
  PackTime(DT, L);
  GetIntVec($1C, P);
  SetIntVec($1C, P);
  SwapVectors;
  Exec('C:\COMMAND.COM', '/C DIR');
  SwapVectors;
  W := DosExitCode;
  PS := FSearch('TPC.EXE', GetEnv('PATH'));
  PS := FExpand(PS);
  FSplit(PS, DS, NS, ES);
  I := EnvCount;
  S := EnvStr(I);
  if W = 255 then
    Keep(0);
end;

procedure PrinterOps;
begin
  WriteLn(Lst, 'probe', I:4);
end;

procedure GraphOps;
begin
  Gd := Detect;
  DetectGraph(Gd, Gm);
  InitGraph(Gd, Gm, '');
  I := GraphResult;
  S := GraphErrorMsg(I);
  S := GetDriverName;
  I := RegisterBGIdriver(nil);
  I := RegisterBGIfont(nil);
  I := InstallUserDriver('X', nil);
  I := InstallUserFont('X');
  SetGraphBufSize(4096);
  I := GetMaxMode;
  GetModeRange(Gd, Lo1, Hi1);
  S := GetModeName(Gm);
  SetGraphMode(Gm);
  I := GetGraphMode;
  GraphDefaults;
  I := GetX + GetY + GetMaxX + GetMaxY;
  ClearDevice;
  SetViewPort(0, 0, 100, 100, ClipOn);
  GetViewSettings(VP);
  ClearViewPort;
  SetVisualPage(0);
  SetActivePage(0);
  PutPixel(1, 1, 2);
  W := GetPixel(1, 1);
  SetWriteMode(XORPut);
  LineTo(5, 5);
  LineRel(1, 1);
  MoveTo(0, 0);
  MoveRel(2, 2);
  Line(0, 0, 9, 9);
  GetLineSettings(LS);
  SetLineStyle(DottedLn, 0, NormWidth);
  Rectangle(1, 1, 8, 8);
  Bar(1, 1, 8, 8);
  Bar3D(1, 1, 8, 8, 2, TopOn);
  DrawPoly(4, Poly);
  FillPoly(4, Poly);
  GetFillSettings(FS);
  GetFillPattern(FP);
  SetFillStyle(SolidFill, 1);
  SetFillPattern(FP, 2);
  FloodFill(3, 3, 1);
  Graph.Arc(10, 10, 0, 90, 5);
  GetArcCoords(AC);
  Graph.Circle(10, 10, 5);
  Ellipse(10, 10, 0, 360, 5, 3);
  FillEllipse(10, 10, 5, 3);
  GetAspectRatio(W, W2);
  SetAspectRatio(W, W2);
  PieSlice(10, 10, 0, 45, 5);
  Sector(10, 10, 0, 45, 5, 3);
  SetBkColor(0);
  SetColor(1);
  W := GetBkColor + GetColor;
  SetAllPalette(Pal);
  SetPalette(1, 2);
  GetPalette(Pal);
  I := GetPaletteSize;
  GetDefaultPalette(Pal);
  W := GetMaxColor;
  SetRGBPalette(1, 2, 3, 4);
  W := ImageSize(0, 0, 10, 10);
  GetImage(0, 0, 10, 10, Img);
  PutImage(0, 0, Img, NormalPut);
  GetTextSettings(TS);
  OutText('x');
  OutTextXY(1, 1, 'y');
  SetTextJustify(LeftText, TopText);
  SetTextStyle(DefaultFont, HorizDir, 1);
  SetUserCharSize(1, 1, 1, 1);
  W := TextHeight('x') + TextWidth('x');
  RestoreCrtMode;
  CloseGraph;
end;

procedure Turbo3Ops;
begin
  AssignKbd(F);
  I := Turbo3.MemAvail + Turbo3.MaxAvail;
  Assign(UF, 'PUNI.DAT');
  Reset(UF, 1);
  R := LongFileSize(UF) + LongFilePos(UF);
  LongSeek(UF, R);
  Close(UF);
  Turbo3.NormVideo;
  Turbo3.HighVideo;
  Turbo3.LowVideo;
  I := Turbo3.IOresult;
  L := System.MemAvail + System.MaxAvail;
end;

procedure Graph3Ops;
begin
  GraphMode;
  GraphColorMode;
  HiRes;
  HiResColor(1);
  Palette(0);
  GraphBackground(0);
  GraphWindow(0, 0, 100, 100);
  Plot(1, 1, 1);
  Draw(0, 0, 9, 9, 1);
  ColorTable(0, 1, 2, 3);
  Graph3.Arc(10, 10, 90, 5, 1);
  Graph3.Circle(10, 10, 5, 1);
  GetPic(Img, 0, 0, 10, 10);
  PutPic(Img, 0, 0);
  I := GetDotColor(1, 1);
  FillScreen(0);
  FillShape(3, 3, 1, 2);
  FillPattern(0, 0, 8, 8, 1);
  Pattern(Pat);
  Back(1);
  ClearScreen;
  Forwd(1);
  I := Heading;
  HideTurtle;
  Home;
  NoWrap;
  PenDown;
  PenUp;
  SetHeading(North);
  SetPenColor(1);
  SetPosition(1, 1);
  ShowTurtle;
  TurnLeft(10);
  TurnRight(10);
  TurtleDelay(1);
  TurtleWindow(0, 0, 50, 50);
  Ok := TurtleThere;
  Wrap;
  I := Xcor + Ycor;
end;

begin
  CrtOps;
  DosOps;
  PrinterOps;
  GraphOps;
  Turbo3Ops;
  Graph3Ops;
end.
