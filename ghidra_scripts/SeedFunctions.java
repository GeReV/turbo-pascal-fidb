// SeedFunctions — create function starts and set no-return flags BEFORE auto-analysis.
//
// Why it exists: auto-analysis alone does not know that a routine ending in INT 21h/4Ch
// never returns, so a caller's body runs on past the CALL into whatever follows. Measured on
// the TP7 OVERLAP probe: the main program's body runs past its final CALLF to Halt and
// swallows System's whole InitTurbo, and no function is created at InitTurbo's address. The
// seeds (from `tpnames --seeds`, placed from TPU bytes, never from Ghidra) tell Ghidra where
// functions start and which ones do not return, before analysis follows any flow.
// fidimport runs this as a headless -preScript, so HeadlessAnalyzer's own
// reAnalyzeAll + startAnalysis runs AFTER it, then ApplyNames as the -postScript.
//
// Args:  SeedFunctions.java SEEDS.csv LEDGER.csv
//   SEEDS.csv   header exactly address,noreturn ; address seg:off, noreturn 0 or 1, one row
//               per address (a repeated or unparsable address, or a bad flag, is an error)
//   LEDGER.csv  appended to, same columns as ApplyNames (header written if new/empty):
//               address,old_name,new_name,created,note        one row per SEEDS row,
//               note "seed: created" / "seed: exists", plus ", carved from <entry>" when
//               the start lay inside an earlier function's body, plus ", noreturn set" /
//               ", noreturn already set"; or "seed: skipped: <reason>" (not in initialized
//               memory; first instruction covers the next seed; create failed), never silent.
//
// How: each seed becomes a DUMMY function (a one-address body, no disassembly), and the
// noreturn=1 ones are flagged. That is Ghidra's own placeholder form: auto-analysis's
// first pass (EntryPointAnalyzer, "Disassemble Entry Points", BLOCK_ANALYSIS priority)
// finds every function whose body is one address with no instruction and disassembles
// them all in one Disassembler run, before the program's entry points, then recomputes
// their bodies (fixDummyFunctionBodies). The Disassembler stops flow after a CALL to a
// function flagged no-return (Disassembler.isNoReturnCall), so the flags are in force
// before any code is followed. This script disassembles nothing itself (it only
// pseudo-decodes for the shadow check below); doing the disassembly here was tried on an
// Open Watcom C test program and was no better: unrestricted, flow ran past INT 21h/4Ch into a string;
// restricted to each seed's slot, real call targets were left undisassembled for good.
// A seed inside an existing function's body is still created: CreateFunctionCmd carves the
// one address out (the start is evidence from TPU bytes, not a guess).
//
// Limits: a no-return FLAG only stops flow after a CALL to the flagged function. Flow that
// falls past a terminating INT 21h/4Ch inside a routine still decodes what follows; if that
// is data, a later seed can be covered by an offcut instruction (measured on an Open Watcom C
// test program: seeding __GETDS 1000:0613 after __do_exit_with_msg_'s copyright string leaves it a
// one-byte dummy). A seed whose own first instruction covers the next seed is skipped
// (shadowingSeeds: TP's `DB 0BAh` PChar-variant entries). A seed that the FALL-THROUGH decode
// of an earlier seed's routine covers mid-instruction (coveredSeeds: TP 6.0's 8087-emulator
// INT 3xh code mis-decoding over FRound) is instead disassembled first, in its own slot, and
// then created with its computed body; its ledger note says so.
//
// Brackets: the function count must rise by exactly the number created, and the number of
// no-return functions by exactly the number of flags this script set, or it THROWS.
//
// On ANY exception it prints "SEEDFUNCTIONS FAILED: ..." and sets ABORT_AND_DELETE (needs
// -okToDelete) without rethrowing, like ApplyNames: a pre-script that asks for it makes
// headless skip analysis and the post-scripts and discard the import.
//
// Its brackets close BEFORE analysis, so they cannot see a seed that analysis leaves a
// one-byte dummy (or removes): the created and already-existing seeds, the number of rows
// given, and every skip other than the shadow guard are handed, through GhidraState
// variables (CHECK_VAR, GIVEN_VAR, BAD_SKIP_VAR), to the CheckSeeds post-script, which
// fails on a non-shadow skip or on zero seeds checked, and verifies each seed after
// auto-analysis (fidimport requires both sentinels).
//
// Exit contract: headless exits 0 even when a script fails, so on success this prints
// "SEEDFUNCTIONS skipped=K existing=E" then the sentinel
// "SEEDFUNCTIONS OK created=N noreturn=M covered=K" (M = flags set by this run; K = of the
// created seeds, those disassembled first as covered seeds); callers check it.
//@category TpFidb

import java.io.*;
import java.util.*;

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.util.PseudoDisassembler;
import ghidra.app.util.headless.HeadlessScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.SegmentedAddress;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.symbol.SourceType;

public class SeedFunctions extends HeadlessScript {

	// GhidraState variables read by CheckSeeds.java, which declares the same three names:
	// keep the two in step.
	/** Seeds to verify after analysis (created or already existing), "seg:off:N" ... */
	static final String CHECK_VAR = "TPFIDB_SEEDS_CHECK";
	/** Number of seed rows given. */
	static final String GIVEN_VAR = "TPFIDB_SEEDS_GIVEN";
	/** Rows skipped for any reason but the shadow guard, "seg:off=reason|..." */
	static final String BAD_SKIP_VAR = "TPFIDB_SEEDS_BAD_SKIPS";

	@Override
	public void run() throws Exception {
		try {
			seed();
		}
		catch (Throwable e) {
			println("SEEDFUNCTIONS FAILED: " + e);
			e.printStackTrace();
			setHeadlessContinuationOption(HeadlessContinuationOption.ABORT_AND_DELETE);
		}
	}

	private static final class Seed {
		final String text;
		final Address addr;
		final boolean noReturn;

		Seed(String text, Address addr, boolean noReturn) {
			this.text = text;
			this.addr = addr;
			this.noReturn = noReturn;
		}
	}

	private void seed() throws Exception {
		String[] args = getScriptArgs();
		if (args.length != 2) {
			throw new IllegalArgumentException("usage: SeedFunctions.java SEEDS.csv LEDGER.csv");
		}
		File seedsFile = new File(args[0]);
		File ledgerFile = new File(args[1]);
		List<Seed> seeds = readSeeds(seedsFile);

		FunctionManager fm = currentProgram.getFunctionManager();
		int before = countFunctions(fm, false);
		int noRetBefore = countFunctions(fm, true);
		int created = 0;
		int flagged = 0;
		int existing = 0;
		int skipped = 0;
		int coveredCreated = 0;
		StringBuilder checkSeeds = new StringBuilder();  // for CheckSeeds, after analysis
		List<String> badSkips = new ArrayList<>();

		boolean newLedger = !ledgerFile.exists() || ledgerFile.length() == 0;
		try (PrintWriter led = new PrintWriter(new FileWriter(ledgerFile, true))) {
			if (newLedger) {
				led.println("address,old_name,new_name,created,note");
			}
			Map<Address, String> shadows = shadowingSeeds(seeds);
			Map<Address, String> covered = coveredSeeds(seeds, shadows);
			// Disassemble the covered seeds first, each in its own slot, in DESCENDING address
			// order: a covered seed's own junk decode can run over the next seed's start
			// (measured: FRound's over FInt, TP 6.0 PROBE87), and a later seed already
			// disassembled stops that flow at the conflict instead.
			List<Address> pre = new ArrayList<>(covered.keySet());
			pre.sort(Comparator.reverseOrder());
			for (Address a : pre) {
				if (fm.getFunctionAt(a) == null && !shadows.containsKey(a) && currentProgram
						.getMemory().getLoadedAndInitializedAddressSet().contains(a)) {
					new DisassembleCommand(a, new AddressSet(a, slotEnd(a, seeds)), true)
							.applyTo(currentProgram, monitor);
				}
			}
			for (Seed s : seeds) {
				Function f = fm.getFunctionAt(s.addr);
				String note;
				int wasCreated = 0;
				String old = "";
				if (f != null) {
					old = f.getName();
					note = "seed: exists";
					existing++;
				}
				else {
					if (!currentProgram.getMemory().getLoadedAndInitializedAddressSet()
							.contains(s.addr)) {
						ledger(led, s.text, "", "", 0, "seed: skipped: not in initialized memory");
						badSkips.add(s.text + "=not in initialized memory");
						skipped++;
						continue;
					}
					String shadow = shadows.get(s.addr);
					if (shadow != null) {
						ledger(led, s.text, "", "", 0, "seed: skipped: " + shadow);
						skipped++;
						continue;
					}
					Function outer = fm.getFunctionContaining(s.addr);
					String cover = covered.get(s.addr);
					CreateFunctionCmd cmd;
					if (cover != null) {
						// disassembled above, before any seed was created (see header)
						if (currentProgram.getListing().getInstructionAt(s.addr) == null) {
							ledger(led, s.text, "", "", 0,
								"seed: skipped: covered seed did not disassemble (" + cover + ")");
							badSkips.add(s.text + "=covered seed did not disassemble");
							skipped++;
							continue;
						}
						cmd = new CreateFunctionCmd(s.addr);
					}
					else {
						// a dummy function: one-address body, no disassembly (see header)
						cmd = new CreateFunctionCmd(null, s.addr,
							new AddressSet(s.addr, s.addr), SourceType.DEFAULT);
					}
					if (!cmd.applyTo(currentProgram, monitor)) {
						ledger(led, s.text, "", "", 0,
							"seed: skipped: create failed: " + cmd.getStatusMsg());
						badSkips.add(s.text + "=create failed");
						skipped++;
						continue;
					}
					f = fm.getFunctionAt(s.addr);
					if (f == null) {
						throw new IllegalStateException("created function not found at " + s.addr);
					}
					wasCreated = 1;
					created++;
					note = "seed: created";
					if (cover != null) {
						note += ", disassembled first (" + cover + ")";
						coveredCreated++;
					}
					if (outer != null) {
						note += ", carved from " + outer.getEntryPoint();
					}
				}
				if (s.noReturn) {
					if (f.hasNoReturn()) {
						note += ", noreturn already set";
					}
					else {
						f.setNoReturn(true);
						if (!f.hasNoReturn()) {
							throw new IllegalStateException("noreturn flag did not stick at " + s.addr);
						}
						flagged++;
						note += ", noreturn set";
					}
				}
				ledger(led, s.text, old, f.getName(), wasCreated, note);
				checkSeeds.append(s.text).append(s.noReturn ? ":1" : ":0").append(' ');
			}
		}

		int after = countFunctions(fm, false);
		if (after - before != created) {
			throw new IllegalStateException("function count bracket broken: before=" + before +
				" after=" + after + " created=" + created);
		}
		int noRetAfter = countFunctions(fm, true);
		if (noRetAfter - noRetBefore != flagged) {
			throw new IllegalStateException("noreturn count bracket broken: before=" + noRetBefore +
				" after=" + noRetAfter + " flagged=" + flagged);
		}
		println("SEEDFUNCTIONS skipped=" + skipped + " existing=" + existing);
		// handed to the CheckSeeds post-script: headless passes one GhidraState from the
		// pre-scripts to the post-scripts (HeadlessAnalyzer.analyzeProgram)
		state.addEnvironmentVar(CHECK_VAR, checkSeeds.toString().trim());
		state.addEnvironmentVar(GIVEN_VAR, Integer.toString(seeds.size()));
		state.addEnvironmentVar(BAD_SKIP_VAR, String.join("|", badSkips));
		println("SEEDFUNCTIONS OK created=" + created + " noreturn=" + flagged + " covered=" +
			coveredCreated);
	}

	/**
	 * Seeds whose first instruction would cover another seed's address, with the reason.
	 * TP's RTL writes PChar variants as `XxxC: DB 0BAh` (MOV DX,imm16) one byte before the
	 * String variant `Xxx:` (AssignFileC/AssignFile, AssignTextC/AssignText,
	 * RenameFileC/RenameFile in 7.0): the two instructions overlap, Ghidra can hold only one,
	 * and whichever is disassembled first wins. Measured on the TP7 OVERLAP probe with both
	 * seeded: AssignFile and RenameFile were left as one-byte dummies. So the covering seed
	 * (the one-byte prefix entry) is skipped and the covered routine keeps its code.
	 */
	private Map<Address, String> shadowingSeeds(List<Seed> seeds) {
		TreeSet<Address> all = new TreeSet<>();
		for (Seed s : seeds) {
			all.add(s.addr);
		}
		PseudoDisassembler pd = new PseudoDisassembler(currentProgram);
		Map<Address, String> out = new HashMap<>();
		for (Address a : all) {
			Address b = all.higher(a);
			if (b == null || !a.getAddressSpace().equals(b.getAddressSpace())) {
				continue;
			}
			int len;
			try {
				len = pd.disassemble(a).getLength();
			}
			catch (Exception e) {
				continue;  // does not decode: left to the create path, which ledgers it
			}
			if (b.subtract(a) < len) {
				out.put(a, "first instruction (" + len + " bytes) covers seed " + b);
			}
		}
		return out;
	}

	/**
	 * Seeds covered by an instruction that the FALL-THROUGH decode of an earlier seed's
	 * routine runs into, with the reason. Measured on TP 6.0 PROBE87 and PROBE87-87: System's
	 * 8087-emulator code is INT 34h-3Dh followed by the ESC instruction's operand bytes, which
	 * Ghidra's x86 decodes as junk; FTrunc's junk decode ends in a 5-byte JMP FAR covering
	 * FRound (entry 26), which analysis then left a one-byte dummy. The seed is TPU evidence
	 * and the covering instruction is a mis-decode, so the covered seed is disassembled
	 * BEFORE analysis, restricted to its own slot (up to the next seed) so its own junk cannot
	 * spread; the earlier routine's flow then stops at the conflict. The scan follows
	 * fall-through only, from each non-shadow seed to the next seed.
	 */
	private Map<Address, String> coveredSeeds(List<Seed> seeds, Map<Address, String> shadows) {
		TreeSet<Address> all = new TreeSet<>();
		for (Seed s : seeds) {
			all.add(s.addr);
		}
		PseudoDisassembler pd = new PseudoDisassembler(currentProgram);
		Map<Address, String> out = new HashMap<>();
		for (Address a : all) {
			Address b = all.higher(a);
			if (b == null || shadows.containsKey(a) ||
				!a.getAddressSpace().equals(b.getAddressSpace())) {
				continue;
			}
			Address x = a;
			for (int step = 0; step < 100000 && x != null && x.compareTo(b) < 0; step++) {
				Instruction in;
				try {
					in = pd.disassemble(x);
				}
				catch (Exception e) {
					break;
				}
				if (in == null) {
					break;  // does not decode (or not in memory): nothing to cover
				}
				if (b.subtract(x) < in.getLength()) {
					out.put(b, "instruction at " + inSegmentOf(a, x) +
						" in the fall-through from seed " + a + " covers it");
					break;
				}
				x = in.getFallThrough();
			}
		}
		return out;
	}

	/** x spelled in a's segment (fall-through addresses come back normalized to 1000:). */
	private static String inSegmentOf(Address a, Address x) {
		if (a instanceof SegmentedAddress sa) {
			long off = x.getOffset() - sa.getSegment() * 16L;
			if (off >= 0 && off <= 0xFFFF) {
				return String.format("%04x:%04x", sa.getSegment(), off);
			}
		}
		return x.toString();
	}

	/** Last address of a seed's slot: before the next seed, or the end of its block. */
	private Address slotEnd(Address a, List<Seed> seeds) {
		Address end = currentProgram.getMemory().getBlock(a).getEnd();
		for (Seed s : seeds) {
			if (s.addr.getAddressSpace().equals(a.getAddressSpace()) && s.addr.compareTo(a) > 0 &&
				s.addr.compareTo(end) <= 0) {
				end = s.addr.previous();
			}
		}
		return end;
	}

	private List<Seed> readSeeds(File f) throws IOException {
		List<Seed> out = new ArrayList<>();
		Set<Address> seen = new HashSet<>();
		try (BufferedReader r = new BufferedReader(new FileReader(f))) {
			String header = r.readLine();
			if (header == null || !header.replace("\r", "").equals("address,noreturn")) {
				throw new IllegalArgumentException(f + ": header is not address,noreturn");
			}
			String line;
			int n = 1;
			while ((line = r.readLine()) != null) {
				n++;
				line = line.replace("\r", "");
				if (line.isEmpty()) {
					continue;
				}
				String[] cols = line.split(",", -1);
				if (cols.length != 2 || !(cols[1].equals("0") || cols[1].equals("1"))) {
					throw new IllegalArgumentException(f + ":" + n + ": bad seed row: " + line);
				}
				Address a = currentProgram.getAddressFactory().getAddress(cols[0]);
				if (a == null) {
					throw new IllegalArgumentException(f + ":" + n + ": unparsable address " + cols[0]);
				}
				if (!seen.add(a)) {
					throw new IllegalArgumentException(f + ":" + n + ": repeated address " + cols[0]);
				}
				out.add(new Seed(cols[0], a, cols[1].equals("1")));
			}
		}
		return out;
	}

	private int countFunctions(FunctionManager fm, boolean noReturnOnly) {
		int n = 0;
		FunctionIterator it = fm.getFunctions(true);
		while (it.hasNext()) {
			Function f = it.next();
			if (!noReturnOnly || f.hasNoReturn()) {
				n++;
			}
		}
		return n;
	}

	private void ledger(PrintWriter w, String addr, String oldName, String newName, int created,
			String note) {
		w.println(csv(addr) + "," + csv(oldName) + "," + csv(newName) + "," + created + "," +
			csv(note));
	}

	private static String csv(String s) {
		if (s.contains(",") || s.contains("\"") || s.contains("\n")) {
			return "\"" + s.replace("\"", "\"\"") + "\"";
		}
		return s;
	}
}
