{ PROBETVX.PAS -- calls Drivers.PrintStr and Memory.SetMemTop.
  Our own code (tp-fidb). No other 6.0 probe links these two routines, so the 6.0
  targets would otherwise match their 7.x names. Compiles unchanged under Turbo Pascal
  6.0, 7.0 and 7.01. It is only compiled and disassembled, never meant to be run;
  the calls below are guarded so that a run would not change memory. The guards read
  typed constants (initialised variables, so the compiler keeps both calls) and call no
  System routine: a System call here would add System records to the library. }
{$F+,O-,R-,S-,X-}
program ProbeTVX;

uses Drivers, Memory;

const
  Count: Integer = 0;
  Run: Boolean = False;

var
  Top: Pointer;

procedure Show(N: Integer);
begin
  if N > 0 then
    PrintStr('probe');
end;

procedure Retop;
begin
  Top := HeapEnd;
  if Run then
    SetMemTop(Top);
end;

begin
  Show(Count);
  Retop;
end.
