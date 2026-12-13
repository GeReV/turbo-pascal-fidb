// CheckSeeds — verify, AFTER auto-analysis, that every seed SeedFunctions created survived.
//
// Why it exists: SeedFunctions runs as a pre-script and its count brackets and sentinel
// close before analysis runs, so a seed that analysis leaves as a one-byte dummy, or
// removes, passes every check. That happened twice while building it: on an Open Watcom C
// test program the __GETDS seed (1000:0613) was covered by an offcut instruction decoded from a string
// after INT 21h/4Ch and stayed a dummy; on TP7 OVERLAP, seeding the `DB 0BAh` PChar entries
// left AssignFile and RenameFile as one-byte dummies. Both runs printed "OK".
//
// Input: GhidraState variables set by SeedFunctions (headless passes one state from
// pre-scripts to post-scripts); missing = SeedFunctions did not run or failed: an error.
//   TPFIDB_SEEDS_CHECK      "seg:off:N ..." the seeds created or already existing in this
//                           run, N = 1 if seeded no-return
//   TPFIDB_SEEDS_GIVEN      number of seed rows given
//   TPFIDB_SEEDS_BAD_SKIPS  "seg:off=reason|..." rows skipped for any reason other than
//                           the documented shadow guard (not in initialized memory,
//                           create failed)
// It FAILS if any bad skip is listed, or if seeds were given and none was checked (so a
// wrong-segment seeds file, or one wholly shadowed, cannot pass as "seeds=0"). No args.
//
// For each checked seed it requires: a function at the address; an instruction at its
// entry; a body larger than one byte; the no-return flag still set if seeded no-return.
// fidimport runs it as the first -postScript, before ApplyNames.
//
// On any failure it prints one "SEEDCHECK BAD <addr>: <reasons>" line per seed, then
// "SEEDCHECK FAILED n=<k> of <given>: <addr> <addr> ..." (or "SEEDCHECK FAILED: <given> seeds
// given, none checked ..." when every row was shadowed), and sets ABORT_AND_DELETE (needs
// -okToDelete) without rethrowing, so fidimport's failure contract rolls the import back.
// On success it prints the sentinel "SEEDCHECK OK seeds=<n>"; callers must check for it.
//@category TpFidb

import java.util.*;

import ghidra.app.util.headless.HeadlessScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;

public class CheckSeeds extends HeadlessScript {

	// The same three names as SeedFunctions.CHECK_VAR / GIVEN_VAR / BAD_SKIP_VAR, which sets
	// them: keep the two in step.
	private static final String CHECK_VAR = "TPFIDB_SEEDS_CHECK";
	private static final String GIVEN_VAR = "TPFIDB_SEEDS_GIVEN";
	private static final String BAD_SKIP_VAR = "TPFIDB_SEEDS_BAD_SKIPS";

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

	private String stateVar(String name) {
		Object v = state.getEnvironmentVar(name);
		if (!(v instanceof String)) {
			throw new IllegalStateException(name + " not set: SeedFunctions did not run");
		}
		return (String) v;
	}

	private void check() throws Exception {
		String text = stateVar(CHECK_VAR).trim();
		int given = Integer.parseInt(stateVar(GIVEN_VAR));
		String badSkips = stateVar(BAD_SKIP_VAR);
		List<String> bad = new ArrayList<>();
		if (!badSkips.isEmpty()) {
			for (String item : badSkips.split("\\|")) {
				int eq = item.indexOf('=');
				println("SEEDCHECK BAD " + item.substring(0, eq) + ": skipped, " +
					item.substring(eq + 1));
				bad.add(item.substring(0, eq));
			}
		}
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
		if (given > 0 && n == 0 && bad.isEmpty()) {
			println("SEEDCHECK FAILED: " + given + " seeds given, none checked (all shadowed?)");
			setHeadlessContinuationOption(HeadlessContinuationOption.ABORT_AND_DELETE);
			return;
		}
		if (!bad.isEmpty()) {
			println("SEEDCHECK FAILED n=" + bad.size() + " of " + given + ": " + String.join(" ", bad));
			setHeadlessContinuationOption(HeadlessContinuationOption.ABORT_AND_DELETE);
			return;
		}
		println("SEEDCHECK OK seeds=" + n);
	}
}
