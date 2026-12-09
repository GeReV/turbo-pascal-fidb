// ExportFarCalls — list, per function outside a linear range (the System unit's CODE segment),
// every far call whose target lies inside that range, in address order.
//
// Why it exists: TP 6.0's System routines are named from 7.x's by entry index (tptiers,
// spec §12), and an index only keeps its 7.x name when the probe programs, compiled from the
// same source under both versions, call that index from the same source position. This
// export is the call-site evidence: the program's procedures call System only through far
// calls (CALLF ptr16:16), so the sequence of System targets each procedure calls is the
// compiled shadow of its source. tpfidb.tiers.align_calls pairs procedures between the
// versions and aligns these sequences.
//
// Args:  ExportFarCalls.java OUT.csv SYSLIN_START SYSLIN_END     (hex linear, inclusive)
//        e.g. ... FARCALLS.csv 11430 13631   (Ghidra linear = 0x10000 + map linear)
// Output header:
//   caller_entry,seq,target_linear
//   caller_entry: the calling function's entry (Ghidra seg:off); functions in address order.
//   seq: 0-based position of the call among that function's System far calls, in address
//        order of the call instruction.
//   target_linear: the call's flow target, linear, lower-case hex.
//   Only direct far calls (mnemonic CALLF with a flow target) are listed; indirect far calls
//   have no static target. Functions whose entry lies inside the range are skipped.
//   A function with NO System far call still gets one row, `caller_entry,,` (empty seq and
//   target): pairing procedures in order between two builds needs every procedure, and one
//   whose only System call was inlined by the other compiler (TP7 inlines Abs(LongInt))
//   would otherwise vanish from one side and shift every later pair.
// Prints "EXPORTFARCALLS OK functions=F calls=N" on success; throws on bad usage.
//@category TpFidb

import java.io.*;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;

public class ExportFarCalls extends GhidraScript {

	@Override
	public void run() throws Exception {
		String[] args = getScriptArgs();
		if (args.length != 3) {
			throw new IllegalArgumentException(
				"usage: ExportFarCalls.java OUT.csv SYSLIN_START SYSLIN_END");
		}
		long lo = Long.parseLong(args[1], 16);
		long hi = Long.parseLong(args[2], 16);
		if (hi < lo) {
			throw new IllegalArgumentException("SYSLIN_END is below SYSLIN_START");
		}
		FunctionManager fm = currentProgram.getFunctionManager();
		Listing listing = currentProgram.getListing();
		int nf = 0;
		int nc = 0;
		try (PrintWriter w = new PrintWriter(new FileWriter(args[0]))) {
			w.println("caller_entry,seq,target_linear");
			FunctionIterator it = fm.getFunctions(true);
			while (it.hasNext()) {
				Function f = it.next();
				long el = f.getEntryPoint().getOffset();
				if (el >= lo && el <= hi) {
					continue;
				}
				nf++;
				int seq = 0;
				InstructionIterator ii = listing.getInstructions(f.getBody(), true);
				while (ii.hasNext()) {
					Instruction in = ii.next();
					if (!in.getMnemonicString().equalsIgnoreCase("CALLF")) {
						continue;
					}
					for (Address t : in.getFlows()) {
						long tl = t.getOffset();
						if (tl < lo || tl > hi) {
							continue;
						}
						w.println(f.getEntryPoint() + "," + seq + "," + Long.toHexString(tl));
						seq++;
						nc++;
					}
				}
				if (seq == 0) {
					w.println(f.getEntryPoint() + ",,");
				}
			}
		}
		println("EXPORTFARCALLS OK functions=" + nf + " calls=" + nc);
	}
}
