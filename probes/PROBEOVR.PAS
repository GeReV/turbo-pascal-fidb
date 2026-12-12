{ PROBEOVR.PAS -- probe for the overlay manager.
  Our own code (tp-fidb). Compiles under TP 5.0 (same-line IFNDEF VER50 guards), 5.5, 6.0, 7.x;
  avoids 7.0-only syntax. Overlays unit PROBOVLU and calls every Overlay routine (5.0:
  those it has; IFNDEF VER50). TPC writes PROBEOVR.OVR beside the EXE.
  It is only compiled and disassembled, never meant to be run. }
{$O+,F+}
program ProbeOvr;

uses Overlay, ProbOvlU;

{$O ProbOvlU}

var
  L: LongInt;
  S: string;

begin
  OvrInit('PROBEOVR.OVR');
  if OvrResult <> ovrOk then
    Halt(1);
  OvrInitEMS;
  OvrSetBuf(OvrGetBuf + 4096);
  {$IFNDEF VER50} OvrSetRetry(OvrGetBuf div 3);
  L := OvrGetRetry;
  OvrFileMode := 0; {$ENDIF}
  L := L + OvlWork(5);
  S := 'overlay';
  OvlText(S);
  OvrClearBuf;
  L := L + OvlWork(3) {$IFNDEF VER50} + OvrTrapCount + OvrLoadCount {$ENDIF};
  WriteLn(L, S);
end.
