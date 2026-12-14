{ PROBEUNI.PAS -- probe that calls every interface routine of the standard units
  Crt, Dos, Printer, Graph, Turbo3 and Graph3 (lists from the 6.0 .INT files; the 7.0
  and 7.01 Crt, Dos and Graph .INT files declare the same routines, and 7.x ships
  Turbo3/Graph3 as .TPU only).
  Our own code (tp-fidb). Compiles under Turbo Pascal 4.0 (VER40 guards: what 4.0 lacks), 5.0, 5.5, 6.0, 7.0 and 7.01;
  avoids 7.0-only syntax (Break/Continue, open arrays, const params, Assigned).
  Names that two units both declare are qualified (Crt.NormVideo vs Turbo3.NormVideo,
  Graph.Arc vs Graph3.Arc, System.MemAvail vs Turbo3.MemAvail ...).
  Graph is linked without BGI drivers; InitGraph is called but the program never runs. }
{$IFDEF VER40} {$N-,R-,S+,I-,V-,B-,F+} {$ELSE} {$N-,E-,R-,S+,I-,V-,B-,F+,O-} {$ENDIF}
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
  {$IFNDEF VER40} PS: PathStr; {$ENDIF}
  {$IFNDEF VER40} DS: DirStr; {$ENDIF}
  {$IFNDEF VER40} NS: NameStr; {$ENDIF}
  {$IFNDEF VER40} ES: ExtStr; {$ENDIF}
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
  {$IFNDEF VER40} W := DosVersion; {$ENDIF}
  Intr($10, Regs);
  MsDos(Regs);
  GetDate(W, W2, W3, W4);
  SetDate(W, W2, W3);
  GetTime(W, W2, W3, W4);
  SetTime(W, W2, W3, W4);
  {$IFNDEF VER40} GetCBreak(Ok); {$ENDIF}
  {$IFNDEF VER40} SetCBreak(Ok); {$ENDIF}
  {$IFNDEF VER40} GetVerify(Ok); {$ENDIF}
  {$IFNDEF VER40} SetVerify(Ok); {$ENDIF}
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
  {$IFNDEF VER40} SwapVectors; {$ENDIF}
  Exec('C:\COMMAND.COM', '/C DIR');
  {$IFNDEF VER40} SwapVectors; {$ENDIF}
  W := DosExitCode;
  {$IFNDEF VER40} PS := FSearch('TPC.EXE', GetEnv('PATH')); {$ENDIF}
  {$IFNDEF VER40} PS := FExpand(PS); {$ENDIF}
  {$IFNDEF VER40} FSplit(PS, DS, NS, ES); {$ENDIF}
  {$IFNDEF VER40} I := EnvCount; {$ENDIF}
  {$IFNDEF VER40} S := EnvStr(I); {$ENDIF}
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
  {$IFNDEF VER40} S := GetDriverName; {$ENDIF}
  I := RegisterBGIdriver(nil);
  I := RegisterBGIfont(nil);
  {$IFNDEF VER40} I := InstallUserDriver('X', nil); {$ENDIF}
  {$IFNDEF VER40} I := InstallUserFont('X'); {$ENDIF}
  SetGraphBufSize(4096);
  {$IFNDEF VER40} I := GetMaxMode; {$ENDIF}
  GetModeRange(Gd, Lo1, Hi1);
  {$IFNDEF VER40} S := GetModeName(Gm); {$ENDIF}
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
  {$IFNDEF VER40} SetWriteMode(XORPut); {$ENDIF}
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
  {$IFNDEF VER40} FillEllipse(10, 10, 5, 3); {$ENDIF}
  GetAspectRatio(W, W2);
  {$IFNDEF VER40} SetAspectRatio(W, W2); {$ENDIF}
  PieSlice(10, 10, 0, 45, 5);
  {$IFNDEF VER40} Sector(10, 10, 0, 45, 5, 3); {$ENDIF}
  SetBkColor(0);
  SetColor(1);
  W := GetBkColor + GetColor;
  SetAllPalette(Pal);
  SetPalette(1, 2);
  GetPalette(Pal);
  {$IFNDEF VER40} I := GetPaletteSize; {$ENDIF}
  {$IFNDEF VER40} GetDefaultPalette(Pal); {$ENDIF}
  W := GetMaxColor;
  {$IFNDEF VER40} SetRGBPalette(1, 2, 3, 4); {$ENDIF}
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
