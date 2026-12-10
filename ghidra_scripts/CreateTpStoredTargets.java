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
//   After a round's kept functions exist, the next round adds (a) stored targets in their
//   newly disassembled code (FileOpen stores FileRead's offset, for example) and (b) the
//   direct near CALL targets inside them that have no function (FileOpen calls FileAppend);
//   up to 4 rounds.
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
//   Example:
//     ghidra-headless DIR NAME -import T.EXE -processor "x86:LE:16:Real Mode" \
//         -scriptPath ghidra_scripts -preScript MzLastPage.java T.EXE mz.csv \
//         -postScript CreateTpStoredTargets.java --fidb turbo-pascal-real-mode.fidb \
//         -postScript ExportFidMatches.java matches.csv turbo-pascal-real-mode.fidb
//
// Idempotent: a target that already holds a function is skipped, so a second run keeps the
// same functions and creates nothing new that stays.
//
// Output: one line per candidate,
//   TPSTORED<TAB>address<TAB>kind (stored|call)<TAB>result<TAB>detail
//   result: kept, removed, existing, inside, data, conflict, would-create (dry run)
// Sentinels (headless exits 0 whatever a script does; callers must look for them):
//   CREATETPSTOREDTARGETS OK mode=<apply|dry-run> candidates=<n> created=<c> kept=<k>
//       removed=<r> skipped=<s> rounds=<i>        (created = kept + removed)
//   CREATETPSTOREDTARGETS OK mode=undo removed=<n>
//   CREATETPSTOREDTARGETS USAGE: <message>       nothing changed
//   CREATETPSTOREDTARGETS FAILED: <message>      something threw (or the run was cancelled).
//       Every function of the failing round that was not yet kept has been removed again,
//       with the code disassembled for it and its error bookmarks; functions kept in earlier
//       rounds (or earlier in the same round) stay, tagged TP_STORED_TARGET. The script's
//       changes are still committed with the script's transaction: inspect, or run --undo.
//@category TpFidb

import java.io.File;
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
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.scalar.Scalar;
import ghidra.program.model.symbol.FlowType;
import ghidra.util.task.TaskMonitor;

public class CreateTpStoredTargets extends GhidraScript {

	static final String TAG = "TP_STORED_TARGET";
	static final String TENTATIVE = "TP_STORED_TENTATIVE";
	static final String BOOKMARK = "TP stored target";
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
		if (undo && (dryRun || noCalls || fidbPath != null)) {
			throw new Usage("--undo takes no other argument");
		}
		if (!currentProgram.getLanguageID().getIdAsString().equals("x86:LE:16:Real Mode")) {
			throw new Usage("language is not x86:LE:16:Real Mode");
		}
	}

	private void undoAll() {
		FunctionManager fm = currentProgram.getFunctionManager();
		List<Function> tagged = new ArrayList<>();
		for (Function f : fm.getFunctions(true)) {
			for (FunctionTag t : f.getTags()) {
				if (t.getName().equals(TAG) || t.getName().equals(TENTATIVE)) {
					tagged.add(f);
					break;
				}
			}
		}
		BookmarkManager bm = currentProgram.getBookmarkManager();
		for (Function f : tagged) {
			Bookmark b = bm.getBookmark(f.getEntryPoint(), BookmarkType.ANALYSIS, BOOKMARK);
			if (b != null) {
				bm.removeBookmark(b);
			}
			fm.removeFunction(f.getEntryPoint());
		}
		println("CREATETPSTOREDTARGETS OK mode=undo removed=" + tagged.size());
	}

	// --- the rounds -------------------------------------------------------------------------

	private int nCand, nCreated, nKept, nRemoved, nSkipped;
	private final Set<Address> seen = new HashSet<>();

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
			if (fresh != null && !noCalls) {
				for (Function f : fresh) {
					for (Address t : nearCallTargets(f)) {
						cands.putIfAbsent(t, "call");
					}
				}
			}
			cands.keySet().removeAll(seen);
			if (cands.isEmpty()) {
				break;
			}
			seen.addAll(cands.keySet());
			Map<Address, String> create = new TreeMap<>();
			for (Map.Entry<Address, String> e : cands.entrySet()) {
				nCand++;
				String why = skipReason(e.getKey());
				if (why != null) {
					nSkipped++;
					line(e.getKey(), e.getValue(), why.split(" ", 2)[0], why);
				}
				else if (dryRun) {
					line(e.getKey(), e.getValue(), "would-create", "");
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
		println("CREATETPSTOREDTARGETS OK mode=" + (dryRun ? "dry-run" : "apply") +
			" candidates=" + nCand + " created=" + nCreated + " kept=" + nKept + " removed=" +
			nRemoved + " skipped=" + nSkipped + " rounds=" + rounds);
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
		Map<Address, AddressSet> disassembled = new HashMap<>();
		Map<Address, Set<Address>> errors = new HashMap<>();
		Map<Address, Function> made = new TreeMap<>();
		Set<Function> kept = new LinkedHashSet<>();
		Set<Address> confirmed = new HashSet<>();   // kept and tagged TAG (cleanup leaves them)
		try {
			for (Address t : create.keySet()) {
				AddressSet dis = new AddressSet();
				disassembled.put(t, dis);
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
				if (getInstructionAt(t) != null) {
					CreateFunctionCmd cf = new CreateFunctionCmd(t);
					if (cf.applyTo(currentProgram, monitor)) {
						f = cf.getFunction();
						f.addTag(TENTATIVE);
					}
				}
				nCreated++;
				if (f == null) {
					nRemoved++;
					undoCandidate(t, null, dis, added);
					line(t, create.get(t), "removed", "no function could be made");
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
				}
			}
			BookmarkManager bm = currentProgram.getBookmarkManager();
			for (Map.Entry<Address, Function> e : made.entrySet()) {
				Address t = e.getKey();
				Function f = e.getValue();
				String kind = create.get(t);
				if (kept.contains(f)) {
					f.removeTag(TENTATIVE);
					f.addTag(TAG);
					bm.setBookmark(t, BookmarkType.ANALYSIS, BOOKMARK,
						kind + " target; Function ID: " + names.get(t));
					confirmed.add(t);
					nKept++;
					line(t, kind, "kept", names.get(t));
				}
			}
			for (Map.Entry<Address, Function> e : made.entrySet()) {
				Address t = e.getKey();
				if (!confirmed.contains(t)) {
					nRemoved++;
					undoCandidate(t, e.getValue(), disassembled.get(t), errors.get(t));
					line(t, create.get(t), "removed", names.get(t));
				}
			}
			return kept;
		}
		catch (Throwable x) {
			// a failure or cancel part-way: take back every function of this round that is not
			// kept, with the code disassembled for it and its error bookmarks, then rethrow
			for (Address t : disassembled.keySet()) {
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
	 *  function's body) and the error bookmarks its disassembly added. */
	private void undoCandidate(Address t, Function f, AddressSet dis, Set<Address> errs)
			throws Exception {
		if (f != null && getFunctionAt(t) != null) {
			currentProgram.getFunctionManager().removeFunction(t);
		}
		clear(dis);
		BookmarkManager bm = currentProgram.getBookmarkManager();
		for (Address a : errs) {
			for (Bookmark b : bm.getBookmarks(a, BookmarkType.ERROR)) {
				bm.removeBookmark(b);
			}
		}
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
}
