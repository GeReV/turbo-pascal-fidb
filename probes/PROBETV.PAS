{ PROBETV.PAS -- a minimal Turbo Vision application.
  Our own code (tp-fidb). Compiles unchanged under Turbo Pascal 6.0, 7.0 and 7.01;
  avoids 7.0-only syntax (Break/Continue, open arrays, const params, Assigned).
  Touches the Turbo Vision units shipped as .TPU by both the 6.0 and the 7.0 installs:
  Objects, Drivers, Memory, Views, Menus, Dialogs, App, StdDlg, MsgBox, TextView,
  HistList, ColorSel. It is only compiled and disassembled, never meant to be run. }
{$F+,O-,R-,S-,X-}
program ProbeTV;

uses Objects, Drivers, Memory, Views, Menus, Dialogs, App, StdDlg, MsgBox,
  TextView, HistList, ColorSel, Dos;

const
  cmOpenIt = 100;
  cmColors = 101;
  cmTerm = 102;
  hiName = 10;

type
  PProbeApp = ^TProbeApp;
  TProbeApp = object(TApplication)
    procedure InitMenuBar; virtual;
    procedure InitStatusLine; virtual;
    procedure HandleEvent(var Event: TEvent); virtual;
    procedure OpenIt;
    procedure Colors;
    procedure Term;
  end;

  PItemColl = ^TItemColl;
  TItemColl = object(TSortedCollection)
    function Compare(Key1, Key2: Pointer): Integer; virtual;
  end;

var
  ProbeApp: TProbeApp;
  Name: string;
  FName: PathStr;

function TItemColl.Compare(Key1, Key2: Pointer): Integer;
begin
  if PString(Key1)^ < PString(Key2)^ then
    Compare := -1
  else if PString(Key1)^ > PString(Key2)^ then
    Compare := 1
  else
    Compare := 0;
end;

procedure TProbeApp.InitMenuBar;
var
  R: TRect;
begin
  GetExtent(R);
  R.B.Y := R.A.Y + 1;
  MenuBar := New(PMenuBar, Init(R, NewMenu(
    NewSubMenu('~F~ile', hcNoContext, NewMenu(
      NewItem('~O~pen', 'F3', kbF3, cmOpenIt, hcNoContext,
      NewItem('~C~olors', '', kbNoKey, cmColors, hcNoContext,
      NewItem('~T~erminal', '', kbNoKey, cmTerm, hcNoContext,
      NewLine(
      NewItem('E~x~it', 'Alt-X', kbAltX, cmQuit, hcNoContext, nil)))))),
    nil))));
end;

procedure TProbeApp.InitStatusLine;
var
  R: TRect;
begin
  GetExtent(R);
  R.A.Y := R.B.Y - 1;
  StatusLine := New(PStatusLine, Init(R,
    NewStatusDef(0, $FFFF,
      NewStatusKey('~Alt-X~ Exit', kbAltX, cmQuit,
      NewStatusKey('', kbF10, cmMenu, nil)),
    nil)));
end;

procedure TProbeApp.HandleEvent(var Event: TEvent);
begin
  TApplication.HandleEvent(Event);
  if Event.What = evCommand then
  begin
    case Event.Command of
      cmOpenIt: OpenIt;
      cmColors: Colors;
      cmTerm: Term;
    else
      Exit;
    end;
    ClearEvent(Event);
  end;
end;

procedure TProbeApp.OpenIt;
var
  D: PFileDialog;
  Dlg: PDialog;
  R: TRect;
  C: Word;
  Items: PItemColl;
  Coll: TCollection;
  S: TBufStream;
begin
  D := New(PFileDialog, Init('*.PAS', 'Open', '~N~ame', fdOpenButton, hiName));
  if ValidView(D) <> nil then
  begin
    C := Desktop^.ExecView(D);
    if C <> cmCancel then
      D^.GetFileName(FName);
    Dispose(D, Done);
  end;
  HistoryAdd(hiName, Name);
  if HistoryCount(hiName) > 0 then
    Name := HistoryStr(hiName, 0);

  R.Assign(10, 5, 50, 15);
  Dlg := New(PDialog, Init(R, 'Probe'));
  R.Assign(2, 2, 30, 3);
  Dlg^.Insert(New(PInputLine, Init(R, 40)));
  R.Assign(2, 4, 30, 5);
  Dlg^.Insert(New(PCheckBoxes, Init(R, NewSItem('~A~', NewSItem('~B~', nil)))));
  R.Assign(2, 7, 12, 9);
  Dlg^.Insert(New(PButton, Init(R, 'O~K~', cmOK, bfDefault)));
  C := Desktop^.ExecView(Dlg);
  Dispose(Dlg, Done);

  Items := New(PItemColl, Init(4, 4));
  Items^.Insert(NewStr('beta'));
  Items^.Insert(NewStr('alpha'));
  Dispose(Items, Done);
  Coll.Init(2, 2);
  Coll.Done;
  S.Init('PROBETV.STM', stCreate, 1024);
  S.Write(Name, Length(Name) + 1);
  S.Done;

  if MessageBox('Name: %s', @Name, mfInformation + mfOKButton) = cmOK then
    C := InputBox('Probe', '~N~ame', Name, 40);
end;

procedure TProbeApp.Colors;
var
  D: PColorDialog;
begin
  D := New(PColorDialog, Init('',
    ColorGroup('Desktop', ColorItem('Background', 1, nil),
    ColorGroup('Menus', ColorItem('Normal', 2, ColorItem('Selected', 4, nil)), nil))));
  D^.SetData(Application^.GetPalette^);
  if Desktop^.ExecView(D) <> cmCancel then
    D^.GetData(Application^.GetPalette^);
  Dispose(D, Done);
end;

procedure TProbeApp.Term;
var
  R: TRect;
  W: PWindow;
  T: PTerminal;
  F: Text;
begin
  R.Assign(0, 0, 40, 10);
  W := New(PWindow, Init(R, 'Terminal', wnNoNumber));
  W^.GetExtent(R);
  R.Grow(-1, -1);
  T := New(PTerminal, Init(R,
    W^.StandardScrollBar(sbHorizontal),
    W^.StandardScrollBar(sbVertical), 2048));
  W^.Insert(T);
  AssignDevice(F, T);
  Rewrite(F);
  WriteLn(F, 'terminal');
  Close(F);
  if not LowMemory then
    Desktop^.Insert(W);
end;

begin
  RegisterObjects;
  RegisterViews;
  RegisterDialogs;
  RegisterColorSel;
  ProbeApp.Init;
  ProbeApp.Run;
  ProbeApp.Done;
end.
