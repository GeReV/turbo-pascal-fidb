{ PROBEOBJ.PAS -- probe for the object runtime of the System unit.
  Our own code (tp-fidb). Compiles unchanged under Turbo Pascal 6.0, 7.0 and 7.01;
  avoids 7.0-only syntax (Break/Continue, open arrays, const params, Assigned).
  Dynamic methods are declared `virtual <index>` in 7.x only: TPC 6.0 rejects that form
  (`Error 85: ";" expected` at the index, measured 2026-12-08), so under VER60 the same
  methods compile as plain virtual methods and the 6.0 build reaches no dynamic-method code.
  Range checks on, so virtual calls go through the method check.
  It is only compiled and disassembled, never meant to be run. }
{$R+,S+,I+,F-,O-}
program ProbeObj;

const
  dmA = 100;
  dmB = 200;
  dmC = 300;

type
  PShape = ^TShape;
  TShape = object
    Id: Integer;
    Size: LongInt;
    constructor Init(AId: Integer);
    destructor Done; virtual;
    function Area: LongInt; virtual;
    procedure Grow(N: Integer); virtual {$IFNDEF VER60} 100 {$ENDIF};
    procedure Shrink(N: Integer); virtual {$IFNDEF VER60} 200 {$ENDIF};
    procedure Plain;
  end;

  PBox = ^TBox;
  TBox = object(TShape)
    W, H: Integer;
    constructor Init(AId, AW, AH: Integer);
    constructor Load(AW: Integer);
    destructor Done; virtual;
    function Area: LongInt; virtual;
    procedure Grow(N: Integer); virtual {$IFNDEF VER60} 100 {$ENDIF};
    procedure Spin; virtual {$IFNDEF VER60} 300 {$ENDIF};
  end;

  PCube = ^TCube;
  TCube = object(TBox)
    D: Integer;
    constructor Init(AId, AW, AH, AD: Integer);
    function Area: LongInt; virtual;
    procedure Shrink(N: Integer); virtual {$IFNDEF VER60} 200 {$ENDIF};
  end;

  TStatic = object
    A, B: Integer;
    procedure SetA(V: Integer);
  end;

var
  Shape: PShape;
  Box, Box2: TBox;
  BoxP: PBox;
  Cube: TCube;
  St, St2: TStatic;
  VmtP: Pointer;
  L: LongInt;
  I: Integer;
  Same: Boolean;

constructor TShape.Init(AId: Integer);
begin
  Id := AId;
  Size := 0;
end;

destructor TShape.Done;
begin
end;

function TShape.Area: LongInt;
begin
  Area := Size;
end;

procedure TShape.Grow(N: Integer);
begin
  Inc(Size, N);
end;

procedure TShape.Shrink(N: Integer);
begin
  Dec(Size, N);
end;

procedure TShape.Plain;
begin
  Grow(1);
  Shrink(1);
end;

constructor TBox.Init(AId, AW, AH: Integer);
begin
  TShape.Init(AId);
  if AW < 0 then
    Fail;
  W := AW;
  H := AH;
end;

constructor TBox.Load(AW: Integer);
begin
  if not TShape.Init(0) then
    Fail;
  W := AW;
  H := AW;
  if MaxAvail < 100 then
  begin
    TShape.Done;
    Fail;
  end;
end;

destructor TBox.Done;
begin
  TShape.Done;
end;

function TBox.Area: LongInt;
begin
  Area := LongInt(W) * H + TShape.Area;
end;

procedure TBox.Grow(N: Integer);
begin
  TShape.Grow(N);
  Inc(W, N);
end;

procedure TBox.Spin;
var
  T: Integer;
begin
  T := W;
  W := H;
  H := T;
end;

constructor TCube.Init(AId, AW, AH, AD: Integer);
begin
  TBox.Init(AId, AW, AH);
  D := AD;
end;

function TCube.Area: LongInt;
begin
  Area := TBox.Area * D;
end;

procedure TCube.Shrink(N: Integer);
begin
  TBox.Shrink(N);
  Dec(D, N);
end;

procedure TStatic.SetA(V: Integer);
begin
  A := V;
end;

begin
  Box.Init(1, 2, 3);
  Cube.Init(2, 3, 4, 5);
  Box.Grow(2);
  Box.Shrink(1);
  Box.Spin;
  Cube.Grow(1);
  Cube.Shrink(1);
  Cube.Spin;
  Cube.Plain;
  L := Box.Area + Cube.Area;

  Box2 := Cube;              { object assignment: copies the TBox part }
  Box2 := Box;
  St.SetA(3);
  St2 := St;

  Shape := New(PBox, Init(3, 4, 5));
  if Shape = nil then
    Halt(1);
  Shape^.Grow(3);
  Shape^.Shrink(1);
  L := L + Shape^.Area;
  Dispose(Shape, Done);

  New(BoxP, Load(7));
  if BoxP <> nil then
  begin
    BoxP^.Spin;
    Dispose(BoxP, Done);
  end;
  New(Shape, Init(9));
  Shape^.Plain;
  Dispose(Shape, Done);
  Shape := New(PCube, Init(4, 1, 2, 3));
  L := L + Shape^.Area;
  Dispose(Shape, Done);

  VmtP := TypeOf(Box);
  Same := TypeOf(Cube) = TypeOf(TCube);
  if Same and (VmtP <> TypeOf(TShape)) then
    I := SizeOf(TShape) + SizeOf(Box) + SizeOf(TCube) + SizeOf(TStatic);
  Box.Done;
  Cube.Done;
  WriteLn(L, I);
end.
