// CheckSeeds — verify, AFTER auto-analysis, that every seed SeedFunctions created survived.
//
// Why it exists: SeedFunctions runs as a pre-script and its count brackets and sentinel
// close before analysis runs, so a seed that analysis leaves as a one-byte dummy, or
// removes, passes every check. That happened twice while building it: on the OW fixture
// the __GETDS seed (1000:0613) was covered by an offcut instruction decoded from a string
// after INT 21h/4Ch and stayed a dummy; on TP7 OVERLAP, seeding the `DB 0BAh` PChar entries
// left AssignFile and RenameFile as one-byte dummies. Both runs printed "OK".
//
// Input: the GhidraState variable TPFIDB_SEEDS_CREATED that SeedFunctions sets (headless
// passes one state from pre-scripts to post-scripts): "seg:off:N ..." for exactly the seeds
// whose ledger row says created=1 in this run, N = 1 if seeded no-return. Missing variable =
// SeedFunctions did not run or failed: an error. No args.
//
// For each created seed it requires: a function at the address; an instruction at its
// entry; a body larger than one byte; the no-return flag still set if seeded no-return.
// fidimport runs it as the first -postScript, before ApplyNames.
//
// On any failure it prints one "SEEDCHECK BAD <addr>: <reasons>" line per seed, then
// "SEEDCHECK FAILED n=<k> of <n>: <addr> <addr> ...", and sets ABORT_AND_DELETE (needs
// -okToDelete) without rethrowing, so fidimport's failure contract rolls the import back.
// On success it prints the sentinel "SEEDCHECK OK seeds=<n>"; callers must check for it.
//@category TpFidb

import java.util.*;

import ghidra.app.util.headless.HeadlessScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;

public class CheckSeeds extends HeadlessScript {

	private static final String CREATED_VAR = "TPFIDB_SEEDS_CREATED";

	@Override
	public void run() throws Exception {
		try {
			check();
		}
		catch (Throwable e) {
			println("SEEDCHECK FAILED: " + e);
			e.printStackTrace();
			setHeadlessContinuationOption(HeadlessContinuationOption.ABORT_AND_DELETE);
		}
	}

	private void check() throws Exception {
		Object var = state.getEnvironmentVar(CREATED_VAR);
		if (!(var instanceof String)) {
			throw new IllegalStateException(CREATED_VAR + " not set: SeedFunctions did not run");
		}
		String text = ((String) var).trim();
		List<String> bad = new ArrayList<>();
		int n = 0;
		for (String item : text.isEmpty() ? new String[0] : text.split("\\s+")) {
			int colon = item.lastIndexOf(':');
			String addrText = item.substring(0, colon);
			boolean noReturn = item.substring(colon + 1).equals("1");
			Address a = currentProgram.getAddressFactory().getAddress(addrText);
			if (a == null) {
				throw new IllegalStateException("unparsable seed address " + addrText);
			}
			n++;
			List<String> why = new ArrayList<>();
			Function f = currentProgram.getFunctionManager().getFunctionAt(a);
			if (f == null) {
				why.add("no function");
			}
			if (getInstructionAt(a) == null) {
				why.add("no instruction at entry");
			}
			if (f != null && f.getBody().getNumAddresses() <= 1) {
				why.add("body is " + f.getBody().getNumAddresses() + " byte");
			}
			if (f != null && noReturn && !f.hasNoReturn()) {
				why.add("no-return flag lost");
			}
			if (!why.isEmpty()) {
				println("SEEDCHECK BAD " + addrText + ": " + String.join(", ", why));
				bad.add(addrText);
			}
		}
		if (!bad.isEmpty()) {
			println("SEEDCHECK FAILED n=" + bad.size() + " of " + n + ": " + String.join(" ", bad));
			setHeadlessContinuationOption(HeadlessContinuationOption.ABORT_AND_DELETE);
			return;
		}
		println("SEEDCHECK OK seeds=" + n);
	}
}
