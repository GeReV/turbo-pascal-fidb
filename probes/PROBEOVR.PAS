{ PROBEOVR.PAS -- probe for the overlay manager.
  Our own code (tp-fidb). Compiles unchanged under Turbo Pascal 6.0, 7.0 and 7.01;
  avoids 7.0-only syntax. Overlays unit PROBOVLU and calls every Overlay routine.
  TPC writes PROBEOVR.OVR beside the EXE.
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
  OvrSetRetry(OvrGetBuf div 3);
  L := OvrGetRetry;
  OvrFileMode := 0;
  L := L + OvlWork(5);
  S := 'overlay';
  OvlText(S);
  OvrClearBuf;
  L := L + OvlWork(3) + OvrTrapCount + OvrLoadCount;
  WriteLn(L, S);
end.
