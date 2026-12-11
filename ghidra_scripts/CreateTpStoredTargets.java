// CreateTpStoredTargets — create the functions of a Turbo Pascal program that are reached
// only through a far pointer stored in memory, keeping each one only when Function ID matches
// it, so that a later Function ID run can name it. Run it after auto-analysis and before
// Function ID.
//
// Why it exists: some TP runtime routines are never CALLed. Their offset is stored, together
// with the code segment, into a far-pointer field: a text-file record's open, in-out, flush
// and close procedures (FileOpen, FileRead, FileWrite, FileWrDev, FileClose, Crt's CrtOpen,
// CrtRead, CrtWrite, CrtReturn), or the HeapError variable (HeapFailure). Ghidra's analysis
// makes no function there, so Function ID has nothing to match. Measured on an independent
// TP 6.0 program: FileOpen, FileAppend, FileClose and HeapFailure stayed unnamed with the r8
// FidDb attached, though their records are in it.
//
// Candidates (the byte rule of tp-fidb's `tpnames --offset-src`, without the RTL source):
//   the offset half of a far pointer to the instruction's own segment, written to memory as
//   two words: the offset word, then the segment word at +2 (two MOVs to memory with the same
//   base registers in consecutive instructions, or two STOSWs with at most one instruction
//   between them that loads the segment). The segment word is CS, or a 16-bit immediate with
//   a relocation entry whose loaded value is the instruction's own segment. The offset word is
//   an unrelocated 16-bit immediate, written directly or carried in a register from a MOV of
//   that immediate. Registers are followed by a forward data-flow pass over each run of
//   contiguous instructions (a function entry starts a fresh run state), merged at the jumps
//   inside it; any instruction other than MOV, the plain arithmetic/logic/shift group, LEA and
//   a few no-write instructions (a CALL, an INT, a string or multiply instruction, ...)
//   forgets every register. The target must lie in the same initialized, executable memory
//   block, at an address that holds no function, no defined data, and no instruction other
//   than one starting there. Targets inside an existing function's body are skipped too.
//   Set-vector candidates (derived-names work; tpnames' set-vector rule, the TpFlow class at
//   the end of this file): an INT 21h where AX holds one value with AH = 25h (DOS set
//   vector), DX exactly one unrelocated 16-bit immediate (the handler offset) and DS is known
//   to be this segment (PUSH CS; POP DS, or MOV DS,reg with reg = CS). Interrupt handlers the
//   runtime hands to DOS (Int00/24/3FHandler, Crt's CtrlBreak) are found so. A DX that points
//   into data (DS loaded from anything else) is no candidate. Same runs, same block and same
//   target checks as the stored rule; a target both rules find counts as stored.
//   Note: within one run, jumps across a function entry are followed (the entry itself
//   still starts with nothing known), where tpnames cuts its decode spans at starts. The
//   effect is at most extra candidates, which the Function ID guard removes.
//   After a round's kept functions exist, the next round adds (a) stored targets in their
//   newly disassembled code (FileOpen stores FileRead's offset, for example) and (b) the
//   direct near CALL targets inside them that have no function (FileOpen calls FileAppend);
//   up to 4 rounds.
//   Far-call split candidates (kind `farcall`): the target of a direct far CALL (opcode 9Ah,
//   its segment word a relocation entry) in an initialized, executable block, where the
//   target holds no function and no defined data but lies inside another function F:
//   (a) at an instruction start inside F's body, other than F's entry; or (b) inside an
//   instruction that starts in a DIFFERENT memory block (it straddles the block boundary)
//   and starts in F's body (Ghidra leaves the target byte itself out of F's body there).
//   F must not be a function this script created (tagged TP_STORED_TARGET or tentative).
//   Case (b) is how auto-analysis loses System.InitTurbo (see
//   reports/initturbo-split.md, "Cause"): flow falls through the program's closing far call
//   to Halt into the zero padding before the System segment, and with odd padding a junk
//   instruction crosses into System and swallows InitTurbo's first instruction, so `entry`'s
//   body runs on through InitTurbo. A target inside an instruction of its own block is never
//   a candidate. For a candidate the script saves F's body, (b) also saves and clears the
//   straddling instruction with the bookmarks on its bytes, disassembles at the target,
//   creates the function (CreateFunctionCmd cuts the target's code out of F's body), and
//   (b) takes the cleared instruction's bytes out of F's body too. The padding instructions
//   before it stay in F. A split whose body would overlap a function other than F is not
//   made. One split per containing function per round: a second target in the same F waits
//   for the next round, so each split's saved body is the one the previous split left, and
//   every restore runs in reverse creation order.
//
// The guard (never leave a function at a data address or mid-routine): every candidate is
//   created as a tentative function (disassembled first if needed), then searched with
//   Function ID itself (FidService's program seeker, the analyzer's default score threshold,
//   the active FidDbs). A candidate is KEPT only when FID returns matches for it and they all
//   carry one name (up to leading underscores): the name FID's own apply step would give it.
//   Every other candidate is REMOVED: its function is deleted and the code this script
//   disassembled for it is cleared again (minus any function body). Why this guard, and not
//   "clean disassembly ending in a return": a data word or a mid-routine offset can decode as
//   code that reaches a return, but it does not hash to a library record of the right size
//   and shape; FID's match is the evidence the target starts a routine of the library. The
//   cost is that a real routine with no record (too small for FID, such as the two-instruction
//   HeapFailure, or not in the FidDb) is removed: this script only creates what FID can name.
//
// A tentative function carries the function tag TP_STORED_TENTATIVE from the moment it is
// created; a kept one has it replaced by TP_STORED_TARGET and gets an Analysis bookmark in
// category "TP stored target" (comment: how it was found, and the FID name). Kept functions
// are left unnamed (FUN_...): run Function ID next to name them. A removed candidate also
// loses the "Bad Instruction" error bookmarks its disassembly added. `--undo` removes every
// function carrying either tag, with its bookmark; the instructions disassembled for it stay.
// A farcall split that is removed (not kept, a failure or a cancel) or undone (`--undo`) is
// restored exactly: the split function and the code disassembled for it go, the straddling
// instruction is disassembled again with the bookmarks its bytes carried (the "conflicting
// instruction" error), and F's body is set back to the saved one. A kept split's record
// (F's entry, saved body, disassembled set, straddling instruction, bookmarks) is kept in the
// program, in the string property map "TP stored target split" at the split's entry, so
// that `--undo` can restore it; `--undo` restores the records newest first (a sequence number
// in each record; a record whose function was deleted by hand still restores F) and deletes
// them (and the map once empty). Not restored: references that analysis had added from the
// straddling instruction (the restore disassembles it again, which makes only its own flow
// references; the probes have none).
//
// Usage (headless, after import + analysis; or Script Manager with the same arguments):
//   CreateTpStoredTargets.java [--dry-run] [--fidb FILE.fidb] [--no-calls]
//   CreateTpStoredTargets.java --undo
//   --dry-run   list the first round's candidates and what would be tried; change nothing
//               (needs no active FidDb)
//   --fidb F    attach F for the FID check only, as the one active FidDb, and restore the
//               FidDb preferences afterwards (without it: the FidDbs active in this Ghidra)
//   --no-calls  do not add near CALL targets of kept functions (rounds still rescan stores)
//   --fail-after-create  for tests only: throw after a round's tentative functions exist
//   --cancel-after-create  for tests only: cancel the monitor at the same point
//   --keep-unmatched all|ADDR[,ADDR...]  for tests only, and refused unless the environment
//               has TPFIDB_TEST_HOOKS=1: keep a farcall candidate FID does not match (detail
//               "kept unmatched (test hook)"), so that --undo can be tested without a match
//   Example:
//     ghidra-headless DIR NAME -import T.EXE -processor "x86:LE:16:Real Mode" \
//         -scriptPath ghidra_scripts -preScript MzLastPage.java T.EXE mz.csv \
//         -postScript CreateTpStoredTargets.java --fidb turbo-pascal-real-mode.fidb \
//         -postScript ExportFidMatches.java matches.csv turbo-pascal-real-mode.fidb
//
// Idempotent: a target that already holds a function is skipped, so a second run keeps the
// same functions and creates nothing new that stays. A kept split's target holds a function,
// so it is no farcall candidate on a second run.
//
// Output: one line per candidate,
//   TPSTORED<TAB>address<TAB>kind (stored|setvec|call|farcall)<TAB>result<TAB>detail
//   (a dry run's setvec line has detail `vector NNh`)
//   result: kept, removed, existing, inside, data, conflict, deferred, would-create (dry run)
// Sentinels (headless exits 0 whatever a script does; callers must look for them):
//   CREATETPSTOREDTARGETS OK mode=<apply|dry-run> candidates=<n> created=<c> kept=<k>
//       removed=<r> skipped=<s> rounds=<i> farcall_candidates=<fc> farcall_kept=<fk>
//       farcall_removed=<fr> farcall_deferred=<fd>   (created = kept + removed; the farcall
//       counts are included in the totals; deferred: targets that waited for a later round
//       because their containing function had a split this round, and were still waiting
//       when the round limit was reached; each gets a `deferred` line and is in no other
//       count)
//   CREATETPSTOREDTARGETS OK mode=undo removed=<n> farcall_restored=<m>
//   CREATETPSTOREDTARGETS USAGE: <message>       nothing changed
//   CREATETPSTOREDTARGETS FAILED: <message>      something threw (or the run was cancelled).
//       Every function of the failing round that was not yet kept has been removed again,
//       with the code disassembled for it and its error bookmarks; functions kept in earlier
//       rounds (or earlier in the same round) stay, tagged TP_STORED_TARGET. The script's
//       changes are still committed with the script's transaction: inspect, or run --undo.
//@category TpFidb

import java.io.File;
import java.net.URLDecoder;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.*;

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.script.GhidraScript;
import ghidra.feature.fid.db.*;
import ghidra.feature.fid.service.*;
import ghidra.program.model.address.*;
import ghidra.program.model.lang.OperandType;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.scalar.Scalar;
import ghidra.program.model.symbol.FlowType;
import ghidra.program.model.util.StringPropertyMap;
import ghidra.util.task.TaskMonitor;

public class CreateTpStoredTargets extends GhidraScript {

	static final String TAG = "TP_STORED_TARGET";
	static final String TENTATIVE = "TP_STORED_TENTATIVE";
	static final String BOOKMARK = "TP stored target";
	static final String SPLITS = "TP stored target split";   // string property map
	static final int MAX_ROUNDS = 4;

	static final Set<String> REG16 = Set.of("AX", "CX", "DX", "BX", "SP", "BP", "SI", "DI");
	static final Map<String, String> REG_OF = new HashMap<>();
	static {
		for (String r : REG16) {
			REG_OF.put(r, r);
		}
		for (String p : List.of("A", "C", "D", "B")) {
			REG_OF.put(p + "L", p + "X");
			REG_OF.put(p + "H", p + "X");
		}
	}
	// mnemonics whose only register write is their first operand
	static final Set<String> KNOWN_WRITES = Set.of("MOV", "ADD", "SUB", "ADC", "SBB", "AND", "OR",
		"XOR", "INC", "DEC", "NEG", "NOT", "SHL", "SHR", "SAL", "SAR", "ROL", "ROR", "RCL", "RCR",
		"LEA");
	static final Set<String> NO_WRITES = Set.of("CMP", "TEST", "PUSH", "CLD", "STD", "CLC", "STC",
		"CMC", "CLI", "STI", "NOP");
	static final Object SEG = "SEG";   // abstract value: the instruction's own segment

	private static class Usage extends Exception {
		Usage(String m) {
			super(m);
		}
	}

	/** A store: memory key ("STOS" for STOSW) and the abstract values written. */
	private record Store(String key, int disp, Set<Object> vals) {
	}

	private boolean dryRun, noCalls, undo, failAfterCreate, cancelAfterCreate;
	private String keepUnmatched;   // test hook: "all" or comma-separated farcall targets
	private String fidbPath;

	@Override
	public void run() throws Exception {
		try {
			parse(getScriptArgs());
			if (undo) {
				undoAll();
				return;
			}
			FidFileManager mgr = FidFileManager.getInstance();
			Map<FidFile, Boolean> was = new LinkedHashMap<>();
			for (FidFile f : mgr.getFidFiles()) {
				was.put(f, f.isActive());
			}
			FidFile mine = null;
			boolean added = false;
			try {
				if (fidbPath != null) {
					File file = new File(fidbPath).getCanonicalFile();
					for (FidFile f : mgr.getFidFiles()) {
						if (new File(f.getPath()).getCanonicalFile().equals(file)) {
							mine = f;
						}
					}
					if (mine == null) {
						mine = mgr.addUserFidFile(file);
						added = true;
					}
					if (mine == null) {
						throw new Usage("not a valid fidb: " + fidbPath);
					}
					for (FidFile f : mgr.getFidFiles()) {
						f.setActive(f.equals(mine));
					}
				}
				int active = 0;
				for (FidFile f : mgr.getFidFiles()) {
					if (f.isActive()) {
						println("TPSTORED FIDDB ACTIVE " + f.getPath());
						active++;
					}
				}
				if (active == 0 && !dryRun) {
					throw new Usage("no active FidDb (attach one, or pass --fidb FILE)");
				}
				work();
			}
			finally {
				if (added) {
					mgr.removeUserFile(mine);
				}
				for (Map.Entry<FidFile, Boolean> e : was.entrySet()) {
					e.getKey().setActive(e.getValue());
				}
			}
		}
		catch (Usage e) {
			println("CREATETPSTOREDTARGETS USAGE: " + e.getMessage());
		}
		catch (Throwable t) {
			println("CREATETPSTOREDTARGETS FAILED: " + t);
			t.printStackTrace();
		}
	}

	private void parse(String[] args) throws Usage {
		for (int i = 0; i < args.length; i++) {
			switch (args[i]) {
				case "--dry-run" -> dryRun = true;
				case "--no-calls" -> noCalls = true;
				case "--undo" -> undo = true;
				case "--fail-after-create" -> failAfterCreate = true;
				case "--cancel-after-create" -> cancelAfterCreate = true;
				case "--keep-unmatched" -> {
					if (!"1".equals(System.getenv("TPFIDB_TEST_HOOKS"))) {
						throw new Usage("--keep-unmatched is a test hook: needs TPFIDB_TEST_HOOKS=1");
					}
					if (i + 1 >= args.length) {
						throw new Usage("--keep-unmatched needs all or ADDR[,ADDR...]");
					}
					keepUnmatched = args[++i];
				}
				case "--fidb" -> {
					if (i + 1 >= args.length) {
						throw new Usage("--fidb needs a file");
					}
					fidbPath = args[++i];
				}
				default -> throw new Usage("unknown argument " + args[i] +
					" (use [--dry-run] [--fidb FILE] [--no-calls] | --undo)");
			}
		}
		if (undo && (dryRun || noCalls || fidbPath != null || keepUnmatched != null)) {
			throw new Usage("--undo takes no other argument");
		}
		if (!currentProgram.getLanguageID().getIdAsString().equals("x86:LE:16:Real Mode")) {
			throw new Usage("language is not x86:LE:16:Real Mode");
		}
	}

	private void undoAll() throws Exception {
		FunctionManager fm = currentProgram.getFunctionManager();
		BookmarkManager bm = currentProgram.getBookmarkManager();
		StringPropertyMap recs = splitRecords(false);
		int removed = 0, restored = 0;
		// splits first, newest first (reverse creation order: a later split's saved body is
		// the body an earlier split left); a record whose function is gone still restores
		List<Address> order = new ArrayList<>();
		Map<Address, Split> byAt = new HashMap<>();
		if (recs != null) {
			for (Address t : recs.getPropertyIterator()) {
				Split sp = Split.decode(recs.getString(t), this);
				byAt.put(t, sp);
				order.add(t);
			}
			order.sort((a, b) -> Long.compare(byAt.get(b).seq, byAt.get(a).seq));
		}
		for (Address t : order) {
			Bookmark b = bm.getBookmark(t, BookmarkType.ANALYSIS, BOOKMARK);
			if (b != null) {
				bm.removeBookmark(b);
			}
			if (fm.getFunctionAt(t) != null) {
				fm.removeFunction(t);
				removed++;
			}
			restoreSplit(byAt.get(t));
			recs.remove(t);
			restored++;
		}
		List<Function> tagged = new ArrayList<>();
		for (Function f : fm.getFunctions(true)) {
			for (FunctionTag t : f.getTags()) {
				if (t.getName().equals(TAG) || t.getName().equals(TENTATIVE)) {
					tagged.add(f);
					break;
				}
			}
		}
		for (Function f : tagged) {
			Bookmark b = bm.getBookmark(f.getEntryPoint(), BookmarkType.ANALYSIS, BOOKMARK);
			if (b != null) {
				bm.removeBookmark(b);
			}
			fm.removeFunction(f.getEntryPoint());
			removed++;
		}
		if (recs != null && recs.getSize() == 0) {
			currentProgram.getUsrPropertyManager().removePropertyMap(SPLITS);
		}
		println("CREATETPSTOREDTARGETS OK mode=undo removed=" + removed +
			" farcall_restored=" + restored);
	}

	// --- the rounds -------------------------------------------------------------------------

	private int nCand, nCreated, nKept, nRemoved, nSkipped, nFarCand, nFarKept, nFarRemoved,
		nFarDeferred;
	private final Set<Address> pending = new TreeSet<>();   // farcall targets deferred, not yet tried
	// this run's farcall splits, in creation order (restores go in reverse)
	private final Map<Address, Split> splits = new LinkedHashMap<>();
	private final Set<Address> seen = new HashSet<>();
	private final Map<Address, String> detail = new HashMap<>();   // setvec: "vector NNh"

	private void work() throws Exception {
		FidService service = new FidService();
		FidProgramID pid = new FidProgramID(currentProgram, false);
		if (!dryRun && !service.canProcess(pid)) {
			throw new Usage("no active FidDb can process " + currentProgram.getLanguageID());
		}
		Set<Function> fresh = null;   // functions kept in the previous round
		int rounds = 0;
		for (; rounds < MAX_ROUNDS; rounds++) {
			Map<Address, String> cands = new TreeMap<>();
			for (Address t : storedTargets()) {
				cands.put(t, "stored");
			}
			for (Map.Entry<Address, String> e : setvecTargets().entrySet()) {
				if (cands.putIfAbsent(e.getKey(), "setvec") == null) {
					detail.put(e.getKey(), e.getValue());
				}
			}
			if (fresh != null && !noCalls) {
				for (Function f : fresh) {
					for (Address t : nearCallTargets(f)) {
						cands.putIfAbsent(t, "call");
					}
				}
			}
			for (Address t : farcallTargets()) {
				cands.put(t, "farcall");   // the other rules would skip it as inside a body
			}
			cands.keySet().removeAll(seen);
			if (cands.isEmpty()) {
				break;
			}
			seen.addAll(cands.keySet());
			Map<Address, String> create = new TreeMap<>();
			Set<Address> containers = new HashSet<>();
			for (Map.Entry<Address, String> e : cands.entrySet()) {
				boolean far = e.getValue().equals("farcall");
				if (far && !dryRun &&
					!containers.add(farcallContainer(e.getKey()).getEntryPoint())) {
					// one split per containing function and round: the next one is tried
					// in the next round, against the body this one left
					seen.remove(e.getKey());
					pending.add(e.getKey());
					continue;
				}
				nCand++;
				if (far) {
					nFarCand++;
					pending.remove(e.getKey());
				}
				String why = far ? null : skipReason(e.getKey());
				if (why != null) {
					nSkipped++;
					line(e.getKey(), e.getValue(), why.split(" ", 2)[0], why);
				}
				else if (dryRun) {
					line(e.getKey(), e.getValue(), "would-create",
						detail.getOrDefault(e.getKey(), ""));
				}
				else {
					create.put(e.getKey(), e.getValue());
				}
			}
			if (dryRun) {
				rounds++;
				break;
			}
			fresh = createAndCheck(create, service, pid);
		}
		// deferred targets the rounds ran out before (round limit), still candidates
		for (Address t : pending) {
			if (farcallContainer(t) != null) {
				nFarDeferred++;
				line(t, "farcall", "deferred",
					"not tried: one split per containing function and round, round limit " +
						MAX_ROUNDS + " reached");
			}
		}
		println("CREATETPSTOREDTARGETS OK mode=" + (dryRun ? "dry-run" : "apply") +
			" candidates=" + nCand + " created=" + nCreated + " kept=" + nKept + " removed=" +
			nRemoved + " skipped=" + nSkipped + " rounds=" + rounds + " farcall_candidates=" +
			nFarCand + " farcall_kept=" + nFarKept + " farcall_removed=" + nFarRemoved +
			" farcall_deferred=" + nFarDeferred);
	}

	private void line(Address a, String kind, String result, String detail) {
		println("TPSTORED\t" + a + "\t" + kind + "\t" + result + "\t" + detail);
	}

	/** Why a candidate is not tried, or null. */
	private String skipReason(Address t) {
		Listing l = currentProgram.getListing();
		if (l.getFunctionAt(t) != null) {
			return "existing function";
		}
		if (l.getFunctionContaining(t) != null) {
			return "inside the body of " + l.getFunctionContaining(t).getName(true);
		}
		if (l.getDefinedDataContaining(t) != null) {
			return "data defined there";
		}
		Instruction i = l.getInstructionContaining(t);
		if (i != null && !i.getMinAddress().equals(t)) {
			return "conflict: inside the instruction at " + i.getMinAddress();
		}
		return null;
	}

	private Set<Function> createAndCheck(Map<Address, String> create, FidService service,
			FidProgramID pid) throws Exception {
		Map<Address, AddressSet> disassembled = new LinkedHashMap<>();   // creation order
		Map<Address, Set<Address>> errors = new HashMap<>();
		Map<Address, Function> made = new LinkedHashMap<>();   // creation order
		Set<Function> kept = new LinkedHashSet<>();
		Set<Address> confirmed = new HashSet<>();   // kept and tagged TAG (cleanup leaves them)
		try {
			for (Address t : create.keySet()) {
				boolean far = create.get(t).equals("farcall");
				if (far && farcallContainer(t) == null) {
					// an earlier split of this round changed it
					nSkipped++;
					line(t, "farcall", "skipped", "no longer a farcall candidate");
					continue;
				}
				AddressSet dis = new AddressSet();
				disassembled.put(t, dis);
				if (far) {
					prepareSplit(t, dis);   // records the split first, then clears
				}
				Set<Address> before = errorBookmarks();
				if (getInstructionAt(t) == null) {
					DisassembleCommand dc = new DisassembleCommand(t, null, true);
					dc.applyTo(currentProgram, monitor);
					dis.add(dc.getDisassembledAddressSet());
				}
				Set<Address> added = errorBookmarks();
				added.removeAll(before);
				errors.put(t, added);
				Function f = null;
				String noFn = "no function could be made";
				if (far && getInstructionAt(t) != null && splitOverlapsOther(t)) {
					noFn = "split body would overlap another function";
				}
				else if (getInstructionAt(t) != null) {
					CreateFunctionCmd cf = new CreateFunctionCmd(t);
					if (cf.applyTo(currentProgram, monitor)) {
						f = cf.getFunction();
						f.addTag(TENTATIVE);
						if (far) {
							trimContaining(splits.get(t), f);
						}
					}
				}
				nCreated++;
				if (f == null) {
					nRemoved++;
					if (far) {
						nFarRemoved++;
					}
					undoCandidate(t, null, dis, added);
					line(t, create.get(t), "removed", noFn);
					continue;
				}
				made.put(t, f);
			}
			if (failAfterCreate) {
				throw new IllegalStateException("--fail-after-create (test hook)");
			}
			if (cancelAfterCreate) {
				// test hook: a headless script's monitor cannot be cancelled, so swap in one
				// that is, already cancelled; the checkCancelled below throws, and any cleanup
				// call that obeys the script monitor would return without doing its work
				monitor = new ghidra.util.task.TaskMonitorAdapter(true) {
					@Override
					public boolean isCancelled() {
						return true;
					}

					@Override
					public void checkCancelled() throws ghidra.util.exception.CancelledException {
						throw new ghidra.util.exception.CancelledException();
					}
				};
			}
			Map<Address, String> names = new HashMap<>();
			try (FidQueryService qs = service.openFidQueryService(pid, false)) {
				FidProgramSeeker seeker = service.getProgramSeeker(currentProgram, qs,
					service.getDefaultScoreThreshold());
				for (Map.Entry<Address, Function> e : made.entrySet()) {
					monitor.checkCancelled();
					FidSearchResult r = seeker.searchFunction(e.getValue(), monitor);
					Set<String> ns = new TreeSet<>();
					if (r != null && r.matches != null) {
						for (FidMatch m : r.matches) {
							ns.add(m.getFunctionRecord().getName().replaceFirst("^_+", ""));
						}
					}
					names.put(e.getKey(), ns.isEmpty() ? "no FID match" :
						ns.size() == 1 ? ns.iterator().next() : "FID names differ: " +
							String.join(" ", ns));
					if (ns.size() == 1) {
						kept.add(e.getValue());
					}
					else if (keepUnmatched != null && splits.containsKey(e.getKey()) &&
						(keepUnmatched.equals("all") || Arrays.asList(
							keepUnmatched.split(",")).contains(e.getKey().toString()))) {
						names.put(e.getKey(), "kept unmatched (test hook)");
						kept.add(e.getValue());
					}
				}
			}
			BookmarkManager bm = currentProgram.getBookmarkManager();
			for (Map.Entry<Address, Function> e : made.entrySet()) {
				Address t = e.getKey();
				Function f = e.getValue();
				String kind = create.get(t);
				if (kept.contains(f)) {
					if (splits.containsKey(t)) {
						StringPropertyMap recs = splitRecords(true);
						long seq = 0;
						for (Address a : recs.getPropertyIterator()) {
							seq = Math.max(seq, Split.decode(recs.getString(a), this).seq);
						}
						splits.get(t).seq = seq + 1;
						recs.add(t, splits.get(t).encode());
						nFarKept++;
					}
					f.removeTag(TENTATIVE);
					f.addTag(TAG);
					bm.setBookmark(t, BookmarkType.ANALYSIS, BOOKMARK,
						kind + " target; Function ID: " + names.get(t));
					confirmed.add(t);
					nKept++;
					line(t, kind, "kept", names.get(t));
				}
			}
			List<Address> newestFirst = new ArrayList<>(made.keySet());
			Collections.reverse(newestFirst);   // made is in creation order
			for (Address t : newestFirst) {
				if (!confirmed.contains(t)) {
					nRemoved++;
					if (splits.containsKey(t)) {
						nFarRemoved++;
					}
					undoCandidate(t, made.get(t), disassembled.get(t), errors.get(t));
					line(t, create.get(t), "removed", names.get(t));
				}
			}
			return kept;
		}
		catch (Throwable x) {
			// a failure or cancel part-way: take back every function of this round that is not
			// kept, with the code disassembled for it and its error bookmarks, then rethrow
			List<Address> newestFirst = new ArrayList<>(disassembled.keySet());
			Collections.reverse(newestFirst);
			for (Address t : newestFirst) {
				if (!confirmed.contains(t)) {
					try {
						undoCandidate(t, made.get(t), disassembled.get(t),
							errors.getOrDefault(t, Set.of()));
					}
					catch (Throwable y) {
						x.addSuppressed(y);
					}
				}
			}
			throw x;
		}
	}

	/** Remove a candidate's function (if any), the code disassembled for it (minus every
	 *  function's body) and the error bookmarks its disassembly added; a farcall split is
	 *  then restored exactly (restoreSplit). */
	private void undoCandidate(Address t, Function f, AddressSet dis, Set<Address> errs)
			throws Exception {
		Split sp = splits.get(t);
		if (getFunctionAt(t) != null && (f != null || sp != null)) {
			currentProgram.getFunctionManager().removeFunction(t);
		}
		clear(dis);
		BookmarkManager bm = currentProgram.getBookmarkManager();
		for (Address a : errs) {
			for (Bookmark b : bm.getBookmarks(a, BookmarkType.ERROR)) {
				bm.removeBookmark(b);
			}
		}
		if (sp != null) {
			restoreSplit(sp);
		}
	}

	// --- far-call splits --------------------------------------------------------------------

	/** One farcall split: the containing function's entry and saved body, the addresses this
	 *  script disassembled for it, and (case b) the straddling instruction's range with the
	 *  bookmarks on its bytes (address, type, category, comment). */
	static final class Split {
		long seq;                          // creation order across runs (kept splits only)
		Address fEntry;
		AddressSet body = new AddressSet();
		AddressSet dis = new AddressSet();
		Address insMin, insMax;            // null unless the target was inside an instruction
		List<String[]> marks = new ArrayList<>();

		private static String enc(String s) {
			return URLEncoder.encode(s == null ? "" : s, StandardCharsets.UTF_8);
		}

		private static String dec(String s) {
			return URLDecoder.decode(s, StandardCharsets.UTF_8);
		}

		private static String set(AddressSetView v) {
			StringJoiner j = new StringJoiner(",");
			for (AddressRange r : v) {
				j.add(r.getMinAddress() + "-" + r.getMaxAddress());
			}
			return j.toString();
		}

		String encode() {
			StringJoiner m = new StringJoiner(",");
			for (String[] b : marks) {
				m.add(enc(b[0]) + "/" + enc(b[1]) + "/" + enc(b[2]) + "/" + enc(b[3]));
			}
			return "seq=" + seq + ";f=" + fEntry + ";body=" + set(body) + ";dis=" + set(dis) + ";ins=" +
				(insMin == null ? "" : insMin + "-" + insMax) + ";marks=" + m;
		}

		static Split decode(String rec, GhidraScript s) {
			if (rec == null) {
				return null;
			}
			Map<String, String> kv = new HashMap<>();
			for (String part : rec.split(";", -1)) {
				int i = part.indexOf('=');
				kv.put(part.substring(0, i), part.substring(i + 1));
			}
			Split sp = new Split();
			sp.seq = Long.parseLong(kv.get("seq"));
			sp.fEntry = s.toAddr(kv.get("f"));
			for (String k : List.of("body", "dis")) {
				for (String r : kv.get(k).split(",")) {
					if (!r.isEmpty()) {
						String[] ab = r.split("-");
						(k.equals("body") ? sp.body : sp.dis).add(s.toAddr(ab[0]),
							s.toAddr(ab[1]));
					}
				}
			}
			if (!kv.get("ins").isEmpty()) {
				String[] ab = kv.get("ins").split("-");
				sp.insMin = s.toAddr(ab[0]);
				sp.insMax = s.toAddr(ab[1]);
			}
			for (String b : kv.get("marks").split(",")) {
				if (!b.isEmpty()) {
					String[] f = b.split("/", -1);
					sp.marks.add(new String[] { dec(f[0]), dec(f[1]), dec(f[2]), dec(f[3]) });
				}
			}
			return sp;
		}
	}

	/** The farcall candidates now: targets of direct far calls (opcode 9Ah, 5 bytes, a
	 *  relocation on the segment word) that pass farcallContainer. */
	private Set<Address> farcallTargets() throws Exception {
		Set<Address> out = new TreeSet<>();
		Listing l = currentProgram.getListing();
		for (MemoryBlock b : currentProgram.getMemory().getBlocks()) {
			if (!b.isInitialized() || !b.isExecute() ||
				!(b.getStart() instanceof SegmentedAddress)) {
				continue;
			}
			for (Instruction i : l.getInstructions(new AddressSet(b.getStart(), b.getEnd()),
				true)) {
				if (i.getLength() != 5 || (i.getByte(0) & 0xff) != 0x9a ||
					!i.getFlowType().isCall() || i.getFlowType().isComputed()) {
					continue;
				}
				Address[] fl = i.getFlows();
				if (fl.length != 1 || !currentProgram.getRelocationTable()
						.hasRelocation(i.getMinAddress().add(3))) {
					continue;
				}
				if (farcallContainer(fl[0]) != null) {
					out.add(fl[0]);
				}
			}
		}
		return out;
	}

	/** The function a farcall target lies in, or null when the target is no candidate. */
	private Function farcallContainer(Address t) {
		Memory mem = currentProgram.getMemory();
		Listing l = currentProgram.getListing();
		MemoryBlock tb = mem.getBlock(t);
		if (tb == null || !tb.isInitialized() || !tb.isExecute() || l.getFunctionAt(t) != null ||
			l.getDefinedDataContaining(t) != null) {
			return null;
		}
		Instruction ins = l.getInstructionContaining(t);
		if (ins == null) {
			return null;
		}
		Function f;
		if (ins.getMinAddress().equals(t)) {
			f = l.getFunctionContaining(t);
			if (f == null || f.getEntryPoint().equals(t)) {
				return null;
			}
		}
		else {
			if (tb.equals(mem.getBlock(ins.getMinAddress()))) {
				return null;   // inside an instruction of its own block: never a candidate
			}
			// the straddling instruction must belong to F: its first byte in F's body.
			// (Ghidra's body of F leaves the target byte itself out, measured on the probes:
			// its ranges end at the block's last byte and resume after the target.)
			f = l.getFunctionContaining(ins.getMinAddress());
			if (f == null) {
				return null;
			}
		}
		for (FunctionTag tag : f.getTags()) {
			if (tag.getName().equals(TAG) || tag.getName().equals(TENTATIVE)) {
				return null;   // a function this script created: never split it
			}
		}
		return f;
	}

	/** Record the split (before changing anything), then clear a straddling instruction. */
	private void prepareSplit(Address t, AddressSet dis) throws Exception {
		Listing l = currentProgram.getListing();
		Function f = farcallContainer(t);
		if (f == null) {
			throw new IllegalStateException("farcall target " + t + " is no longer a candidate");
		}
		Split sp = new Split();
		sp.fEntry = f.getEntryPoint();
		sp.body = new AddressSet(f.getBody());
		sp.dis = dis;   // filled by the disassembly at the target
		Instruction ins = l.getInstructionContaining(t);
		if (!ins.getMinAddress().equals(t)) {
			sp.insMin = ins.getMinAddress();
			sp.insMax = ins.getMaxAddress();
			for (Bookmark b : marksIn(sp.insMin, sp.insMax)) {
				sp.marks.add(new String[] { b.getAddress().toString(), b.getTypeString(),
					b.getCategory(), b.getComment() });
			}
		}
		splits.put(t, sp);
		if (sp.insMin != null) {
			l.clearCodeUnits(sp.insMin, sp.insMax, false, TaskMonitor.DUMMY);
		}
	}

	private List<Bookmark> marksIn(Address min, Address max) {
		List<Bookmark> out = new ArrayList<>();
		Iterator<Bookmark> it =
			currentProgram.getBookmarkManager().getBookmarksIterator(min, true);
		while (it.hasNext()) {
			Bookmark b = it.next();
			if (b.getAddress().compareTo(max) > 0) {
				break;
			}
			out.add(b);
		}
		return out;
	}

	/** True when the body the split function would get overlaps a function other than the
	 *  containing one (the split is then not made: it must change F alone). */
	private boolean splitOverlapsOther(Address t) throws Exception {
		Split sp = splits.get(t);
		AddressSetView body = CreateFunctionCmd.getFunctionBody(currentProgram, t, false,
			TaskMonitor.DUMMY);
		Iterator<Function> it =
			currentProgram.getFunctionManager().getFunctionsOverlapping(body);
		while (it.hasNext()) {
			if (!it.next().getEntryPoint().equals(sp.fEntry)) {
				return true;
			}
		}
		return false;
	}

	/** After the split function exists: F loses the split's body and (case b) the cleared
	 *  instruction's bytes; the padding instructions before them stay in F. */
	private void trimContaining(Split sp, Function split) throws Exception {
		Function f = getFunctionAt(sp.fEntry);
		AddressSet nb = new AddressSet(f.getBody());
		nb.delete(split.getBody());
		if (sp.insMin != null) {
			nb.delete(sp.insMin, sp.insMax);
		}
		if (!nb.equals(f.getBody())) {
			f.setBody(nb);
		}
	}

	/** Put a split back exactly; the split function must be gone already. Clears the code
	 *  disassembled for it, disassembles the straddling instruction again (only it), puts
	 *  back the bookmarks its bytes carried, and sets the containing body back. */
	private void restoreSplit(Split sp) throws Exception {
		Listing l = currentProgram.getListing();
		clear(sp.dis);   // minus every function's body, as for any candidate
		if (sp.insMin != null) {
			l.clearCodeUnits(sp.insMin, sp.insMax, false, TaskMonitor.DUMMY);
			AddressSet one = new AddressSet(sp.insMin, sp.insMax);
			DisassembleCommand dc = new DisassembleCommand(sp.insMin, one, false);
			dc.applyTo(currentProgram, TaskMonitor.DUMMY);
			Instruction back = l.getInstructionAt(sp.insMin);
			if (back == null || !back.getMaxAddress().equals(sp.insMax)) {
				throw new IllegalStateException("could not restore the instruction at " +
					sp.insMin);
			}
			BookmarkManager bm = currentProgram.getBookmarkManager();
			for (Bookmark b : marksIn(sp.insMin, sp.insMax)) {
				bm.removeBookmark(b);
			}
			for (String[] b : sp.marks) {
				bm.setBookmark(toAddr(b[0]), b[1], b[2], b[3]);
			}
		}
		Function f = getFunctionAt(sp.fEntry);
		if (f == null) {
			throw new IllegalStateException("containing function at " + sp.fEntry + " is gone");
		}
		if (!f.getBody().equals(sp.body)) {
			f.setBody(sp.body);
		}
	}

	private StringPropertyMap splitRecords(boolean create) throws Exception {
		var pm = currentProgram.getUsrPropertyManager();
		StringPropertyMap m = pm.getStringPropertyMap(SPLITS);
		if (m == null && create) {
			m = pm.createStringPropertyMap(SPLITS);
		}
		return m;
	}

	private Set<Address> errorBookmarks() {
		Set<Address> out = new HashSet<>();
		Iterator<Bookmark> it =
			currentProgram.getBookmarkManager().getBookmarksIterator(BookmarkType.ERROR);
		while (it.hasNext()) {
			out.add(it.next().getAddress());
		}
		return out;
	}

	private void clear(AddressSet dis) throws Exception {
		AddressSet s = new AddressSet(dis);
		for (Function f : currentProgram.getFunctionManager().getFunctions(true)) {
			if (s.isEmpty()) {
				break;
			}
			if (f.getBody().intersects(s)) {
				s.delete(f.getBody());
			}
		}
		// not FlatProgramAPI.clearListing: it returns at once when the script's monitor is
		// cancelled, and this runs in the cleanup after a cancel too
		for (AddressRange r : s) {
			currentProgram.getListing().clearCodeUnits(r.getMinAddress(), r.getMaxAddress(),
				false, TaskMonitor.DUMMY);
		}
	}

	private Set<Address> nearCallTargets(Function f) throws Exception {
		Set<Address> out = new TreeSet<>();
		MemoryBlock blk = getMemoryBlock(f.getEntryPoint());
		for (Instruction i : currentProgram.getListing().getInstructions(f.getBody(), true)) {
			FlowType ft = i.getFlowType();
			if (!ft.isCall() || ft.isComputed() || i.getLength() != 3 ||
				(i.getByte(0) & 0xff) != 0xe8) {
				continue;
			}
			for (Address t : i.getFlows()) {
				if (blk.contains(t) && getFunctionAt(t) == null) {
					out.add(t);
				}
			}
		}
		return out;
	}

	// --- stored far-pointer targets --------------------------------------------------------

	private Set<Address> storedTargets() throws Exception {
		Set<Address> out = new TreeSet<>();
		for (MemoryBlock b : currentProgram.getMemory().getBlocks()) {
			if (!b.isInitialized() || !b.isExecute() ||
				!(b.getStart() instanceof SegmentedAddress)) {
				continue;
			}
			List<Instruction> run = new ArrayList<>();
			for (Instruction i : currentProgram.getListing().getInstructions(
				new AddressSet(b.getStart(), b.getEnd()), true)) {
				if (!run.isEmpty() &&
					!run.get(run.size() - 1).getMaxAddress().next().equals(i.getMinAddress())) {
					out.addAll(runTargets(run, b));
					run = new ArrayList<>();
				}
				run.add(i);
			}
			if (!run.isEmpty()) {
				out.addAll(runTargets(run, b));
			}
		}
		return out;
	}

	/** Set-vector targets (tpnames' set-vector rule, TpFlow with segment tracking) over the
	 *  same runs as storedTargets: target address -> "vector NNh" (the vectors joined by
	 *  "," when one offset is set for several). */
	private Map<Address, String> setvecTargets() {
		Map<Address, Set<Integer>> vecs = new TreeMap<>();
		for (MemoryBlock b : currentProgram.getMemory().getBlocks()) {
			if (!b.isInitialized() || !b.isExecute() ||
				!(b.getStart() instanceof SegmentedAddress)) {
				continue;
			}
			List<Instruction> run = new ArrayList<>();
			for (Instruction i : currentProgram.getListing().getInstructions(
				new AddressSet(b.getStart(), b.getEnd()), true)) {
				if (!run.isEmpty() &&
					!run.get(run.size() - 1).getMaxAddress().next().equals(i.getMinAddress())) {
					runSetvec(run, b, vecs);
					run = new ArrayList<>();
				}
				run.add(i);
			}
			if (!run.isEmpty()) {
				runSetvec(run, b, vecs);
			}
		}
		Map<Address, String> out = new TreeMap<>();
		for (Map.Entry<Address, Set<Integer>> e : vecs.entrySet()) {
			StringJoiner j = new StringJoiner(",");
			for (int v : e.getValue()) {
				j.add(String.format("%02xh", v));
			}
			out.put(e.getKey(), "vector " + j);
		}
		return out;
	}

	private void runSetvec(List<Instruction> run, MemoryBlock blk,
			Map<Address, Set<Integer>> out) {
		Set<Integer> entries = new HashSet<>();
		for (int i = 0; i < run.size(); i++) {
			if (getFunctionAt(run.get(i).getMinAddress()) != null) {
				entries.add(i);
			}
		}
		TpFlow f = new TpFlow(currentProgram, blk, run, entries, true);
		for (TpFlow.Site s : f.setvecSites()) {
			SegmentedAddress at = (SegmentedAddress) run.get(s.index()).getMinAddress();
			SegmentedAddressSpace sp = (SegmentedAddressSpace) at.getAddressSpace();
			for (int off : s.targets()) {
				Address t = sp.getAddress(at.getSegment(), off);
				if (blk.contains(t)) {
					out.computeIfAbsent(t, k -> new TreeSet<>()).add(s.vector());
				}
			}
		}
	}

	private Set<Address> runTargets(List<Instruction> dis, MemoryBlock blk) throws Exception {
		int n = dis.size();
		Map<Address, Integer> idx = new HashMap<>();
		for (int i = 0; i < n; i++) {
			idx.put(dis.get(i).getMinAddress(), i);
		}
		Set<Integer> entries = new HashSet<>();
		for (int i = 0; i < n; i++) {
			if (getFunctionAt(dis.get(i).getMinAddress()) != null) {
				entries.add(i);
			}
		}
		List<Map<String, Set<Object>>> states = new ArrayList<>(Collections.nCopies(n, null));
		Map<Integer, Store> stores = new HashMap<>();
		Deque<Integer> work = new ArrayDeque<>();
		int guard = 0, first = 0;
		while (true) {
			if (work.isEmpty()) {
				while (first < n && states.get(first) != null) {
					first++;
				}
				if (first == n) {
					break;
				}
				states.set(first, new HashMap<>());
				work.add(first);
				continue;
			}
			if (++guard > 50 * n + 100) {
				throw new IllegalStateException("data-flow pass did not converge");
			}
			int i = work.pop();
			Map<String, Set<Object>> st = new HashMap<>(states.get(i));
			Instruction d = dis.get(i);
			String mn = d.getMnemonicString().toUpperCase();
			List<Integer> nxt = new ArrayList<>();
			boolean terminal = false;
			FlowType ft = d.getFlowType();
			if (mn.equals("MOV") && d.getNumOperands() == 2) {
				Register dreg = d.getRegister(0);
				int storeSize = storeSize(d);
				Set<Object> val;
				Register sreg = d.getRegister(1);
				boolean dst16 = storeSize == 2 || (dreg != null && REG16.contains(dreg.getName()));
				if (!dst16) {
					val = null;
				}
				else if (sreg != null && sreg.getName().equals("CS")) {
					val = Set.of(SEG);
				}
				else if (sreg != null && REG16.contains(sreg.getName())) {
					val = st.get(sreg.getName());
				}
				else if (sreg != null || !OperandType.isScalar(d.getOperandType(1)) ||
					OperandType.isDynamic(d.getOperandType(1))) {
					val = null;
				}
				else {
					Object v = immValue(d, blk);
					val = v == null ? null : Set.of(v);
				}
				if (storeSize > 0) {
					String key = memKey(d);
					if (key != null) {
						stores.put(i, new Store(key, memDisp(d), val));
					}
				}
				else if (dreg != null && REG16.contains(dreg.getName())) {
					if (val == null) {
						st.remove(dreg.getName());
					}
					else {
						st.put(dreg.getName(), val);
					}
				}
				else if (gp16(dreg) != null) {
					st.remove(gp16(dreg));   // a byte or a 32-bit (66h) write
				}
			}
			else if (mn.equals("STOSW")) {
				stores.put(i, new Store("STOS", 0, st.get("AX")));
				st.remove("DI");
			}
			else if (KNOWN_WRITES.contains(mn)) {
				String r = gp16(d.getRegister(0));
				if (r != null) {
					st.remove(r);
				}
			}
			else if (NO_WRITES.contains(mn)) {
				// nothing
			}
			else if (ft.isJump()) {
				if (!ft.isComputed()) {
					for (Address t : d.getFlows()) {
						Integer j = idx.get(t);
						if (j != null) {
							nxt.add(j);
						}
					}
				}
				if (!ft.isConditional()) {
					terminal = true;
				}
			}
			else if (ft.isTerminal()) {
				terminal = true;
			}
			else {
				st = new HashMap<>();
			}
			if (!terminal && i + 1 < n) {
				nxt.add(i + 1);
			}
			for (int j : nxt) {
				Map<String, Set<Object>> in = entries.contains(j) ? new HashMap<>() : st;
				Map<String, Set<Object>> old = states.get(j);
				if (old == null) {
					states.set(j, new HashMap<>(in));
					work.add(j);
					continue;
				}
				Map<String, Set<Object>> merged = new HashMap<>();
				for (String r : old.keySet()) {
					if (in.containsKey(r)) {
						Set<Object> u = new HashSet<>(old.get(r));
						u.addAll(in.get(r));
						merged.put(r, u);
					}
				}
				if (!merged.equals(old)) {
					states.set(j, merged);
					work.add(j);
				}
			}
		}
		Set<Address> out = new TreeSet<>();
		for (Map.Entry<Integer, Store> e : stores.entrySet()) {
			int i = e.getKey();
			Store s = e.getValue();
			if (s.vals() == null || s.vals().isEmpty() || s.vals().contains(SEG)) {
				continue;
			}
			boolean pair = false;
			if (s.key().equals("STOS")) {
				// the next STOSW, either right after or after exactly one instruction that
				// only loads AX (a MOV into AX), stores the segment
				for (int j : new int[] { i + 1, i + 2 }) {
					if (j < n && stores.containsKey(j)) {
						Store s2 = stores.get(j);
						pair = s2.key().equals("STOS") && Set.of(SEG).equals(s2.vals()) &&
							(j == i + 1 || loadsAxOnly(dis.get(i + 1)));
						break;
					}
				}
			}
			else if (stores.containsKey(i + 1)) {
				Store s2 = stores.get(i + 1);
				pair = !s2.key().equals("STOS") && Set.of(SEG).equals(s2.vals()) &&
					s2.key().equals(s.key()) && s2.disp() == ((s.disp() + 2) & 0xffff);
			}
			if (!pair) {
				continue;
			}
			SegmentedAddress at = (SegmentedAddress) dis.get(i).getMinAddress();
			SegmentedAddressSpace sp = (SegmentedAddressSpace) at.getAddressSpace();
			for (Object v : s.vals()) {
				if (v instanceof Integer off) {
					Address t = sp.getAddress(at.getSegment(), off);
					if (blk.contains(t)) {
						out.add(t);
					}
				}
			}
		}
		return out;
	}

	/** The 16-bit general register a register write touches (AL, AH, AX or EAX -> AX), or
	 *  null for no general register. */
	private static String gp16(Register r) {
		if (r == null) {
			return null;
		}
		String n = r.getName();
		if (REG_OF.containsKey(n)) {
			return REG_OF.get(n);
		}
		if (n.length() == 3 && n.startsWith("E") && REG16.contains(n.substring(1))) {
			return n.substring(1);
		}
		return null;
	}

	/** A MOV whose destination is AX (16 bits): the one instruction a STOSW pair may have
	 *  between its two stores, loading the segment. */
	private static boolean loadsAxOnly(Instruction d) {
		Register r = d.getRegister(0);
		return d.getMnemonicString().equalsIgnoreCase("MOV") && d.getNumOperands() == 2 &&
			r != null && r.getName().equals("AX");
	}

	/** Bytes a MOV stores to memory (from its STORE p-code), or 0 for no store. */
	private static int storeSize(Instruction d) {
		for (PcodeOp op : d.getPcode()) {
			if (op.getOpcode() == PcodeOp.STORE) {
				return op.getInput(2).getSize();
			}
		}
		return 0;
	}

	/** The 16-bit immediate ending the instruction: an Integer (unrelocated), SEG (relocated
	 *  to the instruction's own segment) or null (relocated elsewhere, or not 16-bit). */
	private Object immValue(Instruction d, MemoryBlock blk) throws Exception {
		Scalar s = d.getScalar(1);
		if (s == null || d.getLength() < 3) {
			return null;
		}
		byte[] b = d.getBytes();
		int v = (b[b.length - 2] & 0xff) | (b[b.length - 1] & 0xff) << 8;
		if ((s.getUnsignedValue() & 0xffff) != v) {
			return null;   // not a 16-bit immediate at the end of the instruction
		}
		Address at = d.getMinAddress().add(d.getLength() - 2);
		if (currentProgram.getRelocationTable().hasRelocation(at)) {
			int seg = ((SegmentedAddress) d.getMinAddress()).getSegment();
			return v == seg ? SEG : null;
		}
		return v;
	}

	/** The memory operand 0 as a key: its segment (the override prefix, or the default
	 *  segment of its base registers) and its base registers, e.g. "ES:BX+SI". */
	private static String memKey(Instruction d) throws Exception {
		List<String> regs = new ArrayList<>();
		for (Object o : d.getOpObjects(0)) {
			if (o instanceof Register r) {
				if (REG16.contains(r.getName())) {
					regs.add(r.getName());
				}
				else if (!List.of("CS", "DS", "ES", "SS").contains(r.getName())) {
					return null;
				}
			}
		}
		Collections.sort(regs);
		String seg = regs.contains("BP") ? "SS" : "DS";
		for (byte b : d.getBytes()) {
			int v = b & 0xff;
			if (v == 0x26 || v == 0x2e || v == 0x36 || v == 0x3e) {
				seg = v == 0x26 ? "ES" : v == 0x2e ? "CS" : v == 0x36 ? "SS" : "DS";
				break;
			}
			if (v != 0x66 && v != 0x67 && v != 0xf0 && v != 0xf2 && v != 0xf3 && v != 0x64 &&
				v != 0x65) {
				break;
			}
		}
		return seg + ":" + String.join("+", regs);
	}

	private static int memDisp(Instruction d) {
		long disp = 0;
		for (Object o : d.getOpObjects(0)) {
			if (o instanceof Scalar s) {
				disp += s.getSignedValue();
			}
			else if (o instanceof SegmentedAddress a) {
				disp += a.getSegmentOffset();
			}
			else if (o instanceof Address a) {
				disp += a.getOffset();
			}
		}
		return (int) (disp & 0xffff);
	}

	// --- TpFlow BEGIN: identical in ApplyTpPrototypes.java and CreateTpStoredTargets.java (a
	// test compares the two copies; each script stays one file, so a vendored copy works) ---

	/**
	 * The byte data-flow pass of tp-fidb's `tpnames` (`_span_flow`, `_store_sites`,
	 * `setvec_sites`), over instructions in address order. Values are abstract: an Integer
	 * (an unrelocated 16-bit immediate) or SEGV (this segment: CS, or an immediate relocated
	 * to the instruction's own segment). Each register holds a set of values (one per path);
	 * at a join a register keeps the union only where every path knows it. A register is held
	 * whole (AX) or as known byte halves (AL/AH), never both, so a join never pairs a half from
	 * one path with a whole from another. Flow follows the direct jumps inside the list and
	 * falls through to the next instruction. Where the list has a gap (bytes not
	 * disassembled, which tpnames would decode), the instruction after it gets an empty state
	 * as a predecessor: nothing is known there, as in tpnames, where the decoded gap bytes
	 * reach it with nothing known. Code no flow reaches starts with nothing known, and so does
	 * an index in `entries`. A store pair never spans a gap. Targets are kept only inside the
	 * block (`blk`), as tpnames keeps them inside the segment (0 <= t < its length). Any instruction the pass does not model
	 * (a CALL, a LOOP, a string or multiply instruction, ...) forgets every register.
	 * `segs` (the set-vector rule) adds: PUSH/POP through a value stack (a write to SP drops
	 * it), DS and ES from `POP` or `MOV seg,reg`, byte immediates into AL/AH/..., and an INT 21h
	 * of function 25h (all AX values with AH = 25h) keeps the registers; every other INT, and
	 * without `segs` every POP and INT, forgets them. Stores are MOVs to memory (key: base
	 * registers + displacement, the segment override ignored, as tpnames' `_mem_key`) and
	 * STOSW. A write to a 32-bit register (66h prefix) forgets its 16-bit register, and a
	 * 32-bit register carries no value, as in tpnames.
	 * One difference: getFlows() also follows a direct far JMP whose target is in the list, where
	 * tpnames follows near jumps only. Harmless: such a target lies outside an installer's
	 * body, or the extra edge only merges more paths, which fails closed.
	 */
	static final class TpFlow {
		static final Object SEGV = "SEG";
		static final String STK = "_STK";
		static final int DOS_SETVEC = 0x25;
		static final Set<String> R16 = Set.of("AX", "CX", "DX", "BX", "SP", "BP", "SI", "DI");
		static final Map<String, String> HALF_OF = Map.of("AL", "AX", "AH", "AX", "CL", "CX",
			"CH", "CX", "DL", "DX", "DH", "DX", "BL", "BX", "BH", "BX");
		static final Map<String, List<String>> HALVES = Map.of("AX", List.of("AL", "AH"),
			"CX", List.of("CL", "CH"), "DX", List.of("DL", "DH"), "BX", List.of("BL", "BH"));
		static final Set<String> KNOWN = Set.of("MOV", "ADD", "SUB", "ADC", "SBB", "AND", "OR",
			"XOR", "INC", "DEC", "NEG", "NOT", "SHL", "SHR", "SAL", "SAR", "ROL", "ROR", "RCL",
			"RCR", "LEA");
		static final Set<String> NOWR = Set.of("CMP", "TEST", "PUSH", "CLD", "STD", "CLC", "STC",
			"CMC", "CLI", "STI", "NOP");

		/** A store: STOS, or a memory key (base registers) with its displacement. */
		record St(String key, int disp, Set<Object> vals) {
		}

		/** A set-vector site: the INT 21h's index, the vector, the handler offsets. */
		record Site(int index, int vector, Set<Integer> targets) {
		}

		final List<Instruction> dis;
		final Program prog;
		final MemoryBlock blk;
		final boolean segs;
		final Map<Integer, St> stores = new TreeMap<>();
		final TreeMap<Integer, Map<String, Object>> ints = new TreeMap<>();

		TpFlow(Program prog, MemoryBlock blk, List<Instruction> dis, Set<Integer> entries,
				boolean segs) {
			this.prog = prog;
			this.blk = blk;
			this.dis = dis;
			this.segs = segs;
			run(entries);
		}

		@SuppressWarnings("unchecked")
		private static Set<Object> vals(Map<String, Object> st, String r) {
			return (Set<Object>) st.get(r);
		}

		@SuppressWarnings("unchecked")
		private static List<Set<Object>> stack(Map<String, Object> st) {
			return (List<Set<Object>>) st.get(STK);
		}

		private static void kill(Map<String, Object> st, String reg) {
			st.remove(reg);
			if (reg.equals("SP")) {
				st.remove(STK);
			}
			for (String h : HALVES.getOrDefault(reg, List.of())) {
				st.remove(h);
			}
		}

		/** Byte register `half` := the constant `val` (see the class comment). */
		private static void setHalf(Map<String, Object> st, String half, int val) {
			String reg = HALF_OF.get(half);
			String lo = HALVES.get(reg).get(0);
			String hi = HALVES.get(reg).get(1);
			boolean isLo = half.equals(lo);
			Set<Object> whole = vals(st, reg);
			if (whole != null && !whole.isEmpty() &&
				whole.stream().allMatch(v -> v instanceof Integer)) {
				Set<Object> u = new HashSet<>();
				for (Object o : whole) {
					int v = (Integer) o;
					u.add(isLo ? (v & 0xff00) | val : (v & 0xff) | val << 8);
				}
				st.put(reg, u);
				st.remove(lo);
				st.remove(hi);
				return;
			}
			Set<Object> other = vals(st, isLo ? hi : lo);
			kill(st, reg);
			if (other == null) {
				st.put(half, new HashSet<>(Set.of(val)));
				return;
			}
			Set<Object> u = new HashSet<>();
			for (Object o : other) {
				int ov = (Integer) o;
				u.add(isLo ? ov << 8 | val : val << 8 | ov);
			}
			st.put(reg, u);
		}

		/** The 16-bit general register a register write touches (AL, AH, AX or EAX -> AX). */
		private static String gp(Register r) {
			if (r == null) {
				return null;
			}
			String n = r.getName();
			if (R16.contains(n)) {
				return n;
			}
			if (HALF_OF.containsKey(n)) {
				return HALF_OF.get(n);
			}
			if (n.length() == 3 && n.startsWith("E") && R16.contains(n.substring(1))) {
				return n.substring(1);
			}
			return null;
		}

		private static int storeSize(Instruction d) {
			for (PcodeOp op : d.getPcode()) {
				if (op.getOpcode() == PcodeOp.STORE) {
					return op.getInput(2).getSize();
				}
			}
			return 0;
		}

		/** The 16-bit immediate ending the instruction: an Integer, SEGV, or null. */
		private Object imm(Instruction d) throws Exception {
			if (d.getLength() < 3) {
				return null;
			}
			byte[] b = d.getBytes();
			int v = (b[b.length - 2] & 0xff) | (b[b.length - 1] & 0xff) << 8;
			Address at = d.getMinAddress().add(d.getLength() - 2);
			if (prog.getRelocationTable().hasRelocation(at)) {
				int seg = ((SegmentedAddress) d.getMinAddress()).getSegment();
				return v == seg ? SEGV : null;
			}
			return v;
		}

		private static boolean isImm(Instruction d, int op) {
			int t = d.getOperandType(op);
			return d.getRegister(op) == null && OperandType.isScalar(t) &&
				!OperandType.isDynamic(t);
		}

		/** Base registers of memory operand 0 ("BX+SI"), or null for none or not memory. */
		private static String memKey(Instruction d) {
			List<String> regs = new ArrayList<>();
			for (Object o : d.getOpObjects(0)) {
				if (o instanceof Register r) {
					if (R16.contains(r.getName())) {
						regs.add(r.getName());
					}
					else if (!List.of("CS", "DS", "ES", "SS").contains(r.getName())) {
						return null;
					}
				}
			}
			Collections.sort(regs);
			return String.join("+", regs);
		}

		private static int memDisp(Instruction d) {
			long disp = 0;
			for (Object o : d.getOpObjects(0)) {
				if (o instanceof Scalar s) {
					disp += s.getSignedValue();
				}
				else if (o instanceof SegmentedAddress a) {
					disp += a.getSegmentOffset();
				}
				else if (o instanceof Address a) {
					disp += a.getOffset();
				}
			}
			return (int) (disp & 0xffff);
		}

		/** dis[i] and dis[i + 1] are adjacent in memory. */
		private boolean adjacent(int i) {
			return dis.get(i + 1).getMinAddress().equals(dis.get(i).getMaxAddress().next());
		}

		/** dis[i..j] are adjacent in memory (no gap between them). */
		private boolean contiguous(int i, int j) {
			for (int k = i; k < j; k++) {
				if (!adjacent(k)) {
					return false;
				}
			}
			return true;
		}

		/** Offset `off` in the segment of dis[i] lies in the block. */
		private boolean inBlock(int i, int off) {
			SegmentedAddress a = (SegmentedAddress) dis.get(i).getMinAddress();
			Address t = ((SegmentedAddressSpace) a.getAddressSpace()).getAddress(a.getSegment(),
				off & 0xffff);
			return blk.contains(t);
		}

		private static boolean isSeg(Register r, String... names) {
			return r != null && List.of(names).contains(r.getName());
		}

		private void run(Set<Integer> entries) {
			int n = dis.size();
			Map<Address, Integer> idx = new HashMap<>();
			for (int i = 0; i < n; i++) {
				idx.put(dis.get(i).getMinAddress(), i);
			}
			List<Map<String, Object>> states = new ArrayList<>(Collections.nCopies(n, null));
			Deque<Integer> work = new ArrayDeque<>();
			for (int j = 1; j < n; j++) {
				if (!adjacent(j - 1)) {
					states.set(j, new HashMap<>());   // a gap before j: nothing known at j
					work.push(j);
				}
			}
			int guard = 0;
			int first = 0;
			while (true) {
				if (work.isEmpty()) {
					while (first < n && states.get(first) != null) {
						first++;
					}
					if (first == n) {
						break;
					}
					states.set(first, new HashMap<>());
					work.push(first);
					continue;
				}
				if (++guard > 50 * n + 100) {
					throw new IllegalStateException("data-flow pass did not converge");
				}
				int i = work.pop();
				Map<String, Object> st = new HashMap<>(states.get(i));
				Instruction d = dis.get(i);
				String mn = d.getMnemonicString().toUpperCase();
				List<Integer> nxt = new ArrayList<>();
				boolean terminal = false;
				try {
					if (mn.equals("MOV") && d.getNumOperands() == 2) {
						Register dst = d.getRegister(0);
						Register src = d.getRegister(1);
						int size = storeSize(d);
						String key = size > 0 ? memKey(d) : null;
						boolean half = dst != null && HALF_OF.containsKey(dst.getName());
						Set<Object> val;
						if (segs && half && isImm(d, 1)) {
							byte[] b = d.getBytes();
							setHalf(st, dst.getName(), b[b.length - 1] & 0xff);
							val = null;
							key = null;
							dst = null;
						}
						else if (size == 1 || half) {
							val = null;
						}
						else if (isSeg(src, "CS")) {
							val = Set.of(SEGV);
						}
						else if (src != null && R16.contains(src.getName())) {
							val = vals(st, src.getName());
						}
						else if (src != null || !isImm(d, 1)) {
							val = null;
						}
						else {
							Object v = imm(d);
							val = v == null ? null : Set.of(v);
						}
						if (key != null) {
							stores.put(i, new St(key, memDisp(d), val));
						}
						else if (size > 0 || dst == null) {
							// a store this pass cannot key, or a half already set
						}
						else if (segs && isSeg(dst, "DS", "ES")) {
							if (val == null) {
								st.remove(dst.getName());
							}
							else {
								st.put(dst.getName(), val);
							}
						}
						else if (R16.contains(dst.getName())) {
							kill(st, dst.getName());
							if (val != null) {
								st.put(dst.getName(), val);
							}
						}
						else if (gp(dst) != null) {
							kill(st, gp(dst));
						}
					}
					else if (mn.equals("STOSW")) {
						stores.put(i, new St("STOS", 0, vals(st, "AX")));
						st.remove("DI");
					}
					else if (KNOWN.contains(mn)) {
						String r = gp(d.getRegister(0));
						if (r != null) {
							kill(st, r);
						}
					}
					else if (segs && mn.equals("PUSH")) {
						Register r = d.getRegister(0);
						Set<Object> v = null;
						if (isSeg(r, "CS")) {
							v = Set.of(SEGV);
						}
						else if (r != null && (R16.contains(r.getName()) ||
							isSeg(r, "DS", "ES", "SS"))) {
							v = vals(st, r.getName());
						}
						List<Set<Object>> stk = stack(st);
						List<Set<Object>> grown =
							stk == null ? new ArrayList<>() : new ArrayList<>(stk);
						grown.add(v);
						st.put(STK, grown);
					}
					else if (NOWR.contains(mn)) {
						// nothing
					}
					else if (segs && mn.equals("POP") && d.getRegister(0) != null &&
						(R16.contains(d.getRegister(0).getName()) ||
							isSeg(d.getRegister(0), "DS", "ES"))) {
						String r = d.getRegister(0).getName();
						List<Set<Object>> stk = stack(st);
						Set<Object> v = null;
						if (stk != null && !stk.isEmpty()) {
							v = stk.get(stk.size() - 1);
							st.put(STK, new ArrayList<>(stk.subList(0, stk.size() - 1)));
						}
						else {
							st.remove(STK);
						}
						kill(st, r);
						if (v != null) {
							st.put(r, v);
						}
					}
					else if (segs && mn.equals("INT")) {
						Scalar s = d.getScalar(0);
						boolean dos = s != null && s.getUnsignedValue() == 0x21;
						if (dos) {
							ints.put(i, new HashMap<>(st));
						}
						Set<Object> ax = vals(st, "AX");
						if (!(dos && ax != null && !ax.isEmpty() && ax.stream().allMatch(
							v -> v instanceof Integer iv && iv >> 8 == DOS_SETVEC))) {
							st = new HashMap<>();
						}
					}
					else if (mn.startsWith("J")) {
						FlowType ft = d.getFlowType();
						if (!ft.isComputed()) {
							for (Address t : d.getFlows()) {
								Integer j = idx.get(t);
								if (j != null) {
									nxt.add(j);
								}
							}
						}
						if (!ft.isConditional()) {
							terminal = true;
						}
					}
					else if (mn.equals("RET") || mn.equals("RETF") || mn.equals("IRET")) {
						terminal = true;
					}
					else {
						st = new HashMap<>();
					}
				}
				catch (Exception e) {
					throw new IllegalStateException("data-flow pass at " + d.getMinAddress() +
						": " + e, e);
				}
				if (!terminal && i + 1 < n && adjacent(i)) {
					nxt.add(i + 1);
				}
				for (int j : nxt) {
					Map<String, Object> in = entries.contains(j) ? new HashMap<>() : st;
					Map<String, Object> old = states.get(j);
					if (old == null) {
						states.set(j, new HashMap<>(in));
						work.push(j);
						continue;
					}
					Map<String, Object> merged = new HashMap<>();
					for (String r : old.keySet()) {
						if (!r.equals(STK) && in.containsKey(r)) {
							Set<Object> u = new HashSet<>(vals(old, r));
							u.addAll(vals(in, r));
							merged.put(r, u);
						}
					}
					if (old.containsKey(STK) && Objects.equals(old.get(STK), in.get(STK))) {
						merged.put(STK, old.get(STK));
					}
					if (!merged.equals(old)) {
						states.set(j, merged);
						work.push(j);
					}
				}
			}
		}

		/** (store index, target offsets) of every far-pointer store pair (`_store_sites`). */
		TreeMap<Integer, Set<Integer>> storeSites() {
			int n = dis.size();
			TreeMap<Integer, Set<Integer>> out = new TreeMap<>();
			for (Map.Entry<Integer, St> e : stores.entrySet()) {
				int i = e.getKey();
				St s = e.getValue();
				if (s.vals() == null || s.vals().isEmpty() || s.vals().contains(SEGV)) {
					continue;
				}
				boolean pair = false;
				if (s.key().equals("STOS")) {
					for (int j : new int[] { i + 1, i + 2 }) {
						if (j < n && stores.containsKey(j)) {
							St s2 = stores.get(j);
							pair = s2.key().equals("STOS") && Set.of(SEGV).equals(s2.vals()) &&
								contiguous(i, j);
							break;
						}
					}
				}
				else if (stores.containsKey(i + 1)) {
					St s2 = stores.get(i + 1);
					pair = !s2.key().equals("STOS") && Set.of(SEGV).equals(s2.vals()) &&
						s2.key().equals(s.key()) && s2.disp() == ((s.disp() + 2) & 0xffff) &&
						contiguous(i, i + 1);
				}
				if (pair) {
					Set<Integer> t = new TreeSet<>();
					for (Object v : s.vals()) {
						if (v instanceof Integer iv && inBlock(i, iv)) {
							t.add(iv);
						}
					}
					out.put(i, t);
				}
			}
			return out;
		}

		/** Distinct stored targets ordered by their first store, ties by offset
		 *  (`ordered_stored_targets`). */
		List<Integer> orderedStoredTargets() {
			Map<Integer, Integer> first = new HashMap<>();
			for (Map.Entry<Integer, Set<Integer>> e : storeSites().entrySet()) {
				for (int t : e.getValue()) {
					first.putIfAbsent(t, e.getKey());
				}
			}
			List<Integer> out = new ArrayList<>(first.keySet());
			out.sort(Comparator.comparing((Integer t) -> first.get(t)).thenComparing(t -> t));
			return out;
		}

		/** Every INT 21h where DS is this segment, AX one value with AH = 25h and DX one
		 *  unrelocated immediate (`setvec_sites`); needs `segs`. */
		List<Site> setvecSites() {
			List<Site> out = new ArrayList<>();
			for (Map.Entry<Integer, Map<String, Object>> e : ints.entrySet()) {
				Map<String, Object> st = e.getValue();
				Set<Object> ax = vals(st, "AX");
				Set<Object> dx = vals(st, "DX");
				if (!Set.of(SEGV).equals(vals(st, "DS")) || ax == null || ax.size() != 1 ||
					dx == null || dx.size() != 1) {
					continue;
				}
				Object v = ax.iterator().next();
				Object t = dx.iterator().next();
				if (!(v instanceof Integer iv) || iv >> 8 != DOS_SETVEC ||
					!(t instanceof Integer it) || !inBlock(e.getKey(), it)) {
					continue;
				}
				out.add(new Site(e.getKey(), iv & 0xff, new TreeSet<>(Set.of(it))));
			}
			return out;
		}
	}
	// --- TpFlow END
}
