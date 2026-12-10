// ValidateTpPrototypes — check reviewed Turbo Pascal RTL prototype rows against the compiled
// code of a probe program: stack bytes popped, return distance, register liveness and
// must-write. Read-only.
//
// Why it exists: every prototype row is evidence read from source text (interface texts, ARG
// lists, In/Out comments) or from TP's documented conventions. A row that disagrees with the
// code it names would give a consumer a wrong signature with exact-looking storage. Only rows
// that pass on every probe program holding them go into the .gdt and the sidecar
// (`scripts/tpprotos validate` runs this script and applies the pass rule).
//
// Args:
//   ValidateTpPrototypes.java SPEC.json OUT.csv
//     SPEC: written by `scripts/tpprotos validate` (format `tp-fidb validation spec 1`):
//       slug, library, `callees` {name: {in: [reg..], out: [reg..]}} (the register rows
//       counted as validated at CALL sites), `rows` [{name, kind, distance, bytes, in, out}].
//     OUT: one line per (row, check) is APPENDED (header `name,program,check,result,detail`
//       written when OUT is absent), so one OUT collects every program of a -process run.
//
// Run read-only over the probe programs of one library folder:
//   ghidra-headless DIR "NAME/Turbo Pascal/<library>/real-mode" -process -readOnly -noanalysis \
//       -scriptPath ghidra_scripts -postScript ValidateTpPrototypes.java SPEC.json OUT.csv
// The program's folder must be `/Turbo Pascal/<library>/real-mode` (else REFUSED).
//
// The model (decided before any real run; rows are never tuned to it):
//   * A function holds a row when exactly one function's getName(true) equals the row name
//     (check `present` passes, detail `at <entry>`). No function and no label: `present`
//     is `absent`. Two or more functions, or a label with no function: `present` fails.
//   * Flow: from the entry, every instruction reachable inside the function's body (Ghidra's
//     body). A CALL falls through (a callee that never returns has no fall-through); a jump
//     follows its targets (and the fall-through if conditional); a computed jump with no
//     resolved target is "unresolved". A target outside the body is an EXIT (a tail jump).
//   * Returns: RET / RETF / IRET reachable in the body. IRET is never a valid return.
//   * pascal_* rows:
//       ret_bytes: every reachable return pops exactly `bytes` (protos.param_bytes; a string
//         result pointer is not counted); RET/RETF with no operand pops 0. Any unresolved
//         computed jump or flow into undisassembled bytes in the walked graph fails it
//         (`unresolved flow at X`); so do jumps still leaving the region after 3 hops. A
//         path ending at a CALL with no fall-through (a no-return callee) is fine, and the
//         detail counts such paths.
//       ret_distance: RETF for far, RET for near.
//       Exits (ruling 1, widened by ruling I2): while the walked graph has jumps leaving it
//         (whether or not the body has returns of its own), the region grows by the
//         containing function's body at each target, or the code reachable from a target
//         no function holds, up to 3 hops. Every return found is checked for bytes and
//         distance; outside the body a near return is accepted for a far row (`via thunk`).
//         The detail says how many returns lie in the body and how many were reached by hops.
//       Prologue thunk (ruling A): a far row whose wrong returns are all near returns inside
//         its body, with the right byte count, passes ret_distance (`far via prologue
//         thunk`) when the entry's first instruction is a near CALL to T and T is the
//         first-call target of at least one row of the same program whose body has no return
//         of its own and that passed both return checks by hops.
//       result_written (rows with a register result): every byte of every result register
//         is written on every path to every return (forward must-write, below).
//   * register rows:
//       in_live: each `in` register is live at the entry (backward liveness over the raw
//         p-code; a register is live when any of its bytes is). Liveness is conservative
//         (ruling I3): a CALL to a callee with no validated row (or with no known target),
//         and any INT, DEFINES every register but SP, BP, SS, DS and CS, so no read after it
//         reaches the entry; `xor r,r` and `sub r,r` write r and do not read it. A PUSH still
//         reads what it pushes (so saving a register counts as a use).
//       out_written: every byte of every `out` register is written on every path to every
//         return (forward must-write).
//       ret_distance (distance non-empty): every reachable return is RETF (far) / RET (near).
//   * Pass-through (ruling B, narrowed by ruling I1): a register in both a row's `in` and
//     `out` may be left unwritten only on a path that reaches a return INSIDE the body
//     (that path returns the input). An out-only register always needs a write.
//   * Must-write return points: every reachable return, and every EXIT. An EXIT into code
//     no function holds is followed (ruling I1): must-write continues through the code no
//     function holds that is reachable from the target, its own writes counting, with no
//     pass-through credit there, up to 3 nested hops. An EXIT into code a function holds
//     is a return point credited only through a validated callee (callee rule). An
//     unresolved computed jump fails must-write. No return point reached fails it
//     (`no return reached`).
//   * Raw p-code per instruction: a register byte is READ when an op input covers it and no
//     earlier op of the instruction has written it unconditionally; it is WRITTEN
//     (unconditionally) when an op output covers it before the instruction's first
//     branch-type op (BRANCH, CBRANCH, BRANCHIND, CALL, CALLIND, RETURN): writes after an
//     internal branch (REP, LOOP forms) may not happen. A memory access (LOAD/STORE) under a
//     2Eh segment-override prefix also READS CS (ruling D: the p-code takes the segment from
//     the instruction's address, not from the register). INT is a computed call: for
//     must-write it writes nothing beyond its own p-code, so a result an INT alone delivers
//     fails (the detail notes `body has INT`); for liveness it clobbers (ruling I3).
//   * DOS handle calls (ruling C1, the one exception to the line above): an `INT 21h` WRITES
//     AX for must-write when AH holds a constant DOS file-handle function number, set in the
//     same basic block before the INT (Ghidra's SimpleBlockModel block; no CALL or INT in
//     between). The constant must come from a copy of an immediate into AH, AX or EAX; AH
//     set from a register, or changed by anything else after the copy, does not qualify.
//     The functions: 3Ch create, 3Dh open, 3Eh close, 3Fh read, 40h write, 41h delete,
//     42h seek, 44h IOCTL, 45h dup, 46h force-dup, 56h rename, 57h file date/time, 5Ah
//     create temporary, 5Bh create new, 68h commit (DOS_HANDLE_FUNCTIONS). Why: the DOS
//     interface for these handle functions (MS-DOS Programmer's Reference, the INT 21h
//     function entries; also Ralf Brown's Interrupt List) reports failure by returning with
//     the carry flag set and an error code in AX, so on the error path AX is DOS's write.
//     On success several of them document no value in AX: 3Eh, 41h, 56h and 68h, and
//     (from memory of the references, not re-checked here) 44h for some subfunctions, 46h,
//     and 57h may leave AX undefined too. The rule says AX is overwritten by DOS, which is
//     what a TP routine returning the DOS result relies on, not that AX is meaningful on
//     every path. Liveness is unchanged: the INT
//     still clobbers (ruling I3). A credited INT does not add `body has INT` to a detail.
//   * Callee rule (ruling 3): a CALL, or an EXIT, whose target is a function named in
//     `callees` reads that callee's `in` registers and writes its `out` registers.
//
// Addresses in details are spelled in the segment of the memory block holding them, so one
// byte always has one spelling.
//
// Sentinels (headless exits 0 whatever a script does):
//   VALIDATETPPROTOTYPES OK program=<name> rows=<n> pass=<p> fail=<f> absent=<a>
//   VALIDATETPPROTOTYPES REFUSED: <message>    (nothing written)
//   VALIDATETPPROTOTYPES FAILED: <message>     (nothing written for this program)
//@category TpFidb

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;

import com.google.gson.*;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.*;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.*;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.Varnode;
import ghidra.program.model.scalar.Scalar;
import ghidra.program.model.symbol.FlowType;
import ghidra.program.model.symbol.Symbol;

public class ValidateTpPrototypes extends GhidraScript {

	private static final String FORMAT = "tp-fidb validation spec 1";
	private static final String LANGUAGE = "x86:LE:16:Real Mode";
	private static final int MAX_HOPS = 3;
	private static final int MAX_INSNS = 20000;

	private static class Refusal extends Exception {
		Refusal(String m) {
			super(m);
		}
	}

	private static class Row {
		String name, kind, distance;
		int bytes;
		List<String> in = new ArrayList<>(), out = new ArrayList<>();
	}

	private static class Callee {
		BitSet in = new BitSet(), out = new BitSet();
	}

	/** One instruction's summary. */
	private static class Insn {
		Address addr;
		BitSet use = new BitSet(), def = new BitSet();
		BitSet liveDef = new BitSet();   // def for liveness only (I3: clobbering calls)
		boolean noReturnCall;            // a CALL with no fall-through (the path ends)
		String ret;         // null, "RET", "RETF" or "IRET"
		long pops;          // the return's operand
		boolean unresolved, isInt, uncondJump;
		boolean dosAx;                   // ruling C1: an INT 21h credited with writing AX
		boolean callExits;               // its exits are a CALL's fall-through, not a jump
		List<Address> succ = new ArrayList<>();
		List<Address> exits = new ArrayList<>();
	}

	/** What ruling A needs of one held row in this program. */
	private static class Info {
		Address firstCall;          // target of the entry's first instruction, a near CALL
		boolean thunkPassed;        // both return checks passed through the thunk path
		boolean prologueCandidate;  // far row, own body, bytes pass, only near returns wrong
		int distanceIndex = -1;     // index of its ret_distance check
	}

	private Info info;
	private final Map<String, Callee> callees = new HashMap<>();
	private final Map<Address, Insn> cache = new HashMap<>();

	@Override
	public void run() throws Exception {
		String[] args = getScriptArgs();
		try {
			if (args.length != 2) {
				throw new Refusal("usage: SPEC.json OUT.csv");
			}
			if (!currentProgram.getLanguageID().getIdAsString().equals(LANGUAGE)) {
				throw new Refusal("language is not " + LANGUAGE);
			}
			JsonObject spec;
			try (Reader r = Files.newBufferedReader(Path.of(args[0]), StandardCharsets.UTF_8)) {
				spec = JsonParser.parseReader(r).getAsJsonObject();
			}
			if (!FORMAT.equals(str(spec, "format"))) {
				throw new Refusal("spec format is not " + FORMAT);
			}
			String folder = currentProgram.getDomainFile().getParent().getPathname();
			String want = "/Turbo Pascal/" + str(spec, "library") + "/real-mode";
			if (!folder.equals(want)) {
				throw new Refusal("program folder " + folder + " is not " + want);
			}
			for (Map.Entry<String, JsonElement> e : spec.getAsJsonObject("callees").entrySet()) {
				JsonObject o = e.getValue().getAsJsonObject();
				Callee c = new Callee();
				for (String reg : strs(o.getAsJsonArray("in"))) {
					c.in.or(bytesOf(reg));
				}
				for (String reg : strs(o.getAsJsonArray("out"))) {
					c.out.or(bytesOf(reg));
				}
				callees.put(e.getKey(), c);
			}
			List<Row> rows = new ArrayList<>();
			for (JsonElement el : spec.getAsJsonArray("rows")) {
				JsonObject o = el.getAsJsonObject();
				Row row = new Row();
				row.name = str(o, "name");
				row.kind = str(o, "kind");
				row.distance = str(o, "distance");
				row.bytes = o.get("bytes").getAsInt();
				row.in = strs(o.getAsJsonArray("in"));
				row.out = strs(o.getAsJsonArray("out"));
				for (String reg : row.in) {
					bytesOf(reg);
				}
				for (String reg : row.out) {
					bytesOf(reg);
				}
				if (!List.of("pascal_far", "pascal_near", "register").contains(row.kind)) {
					throw new Refusal(row.name + ": kind " + row.kind);
				}
				rows.add(row);
			}
			validate(rows, Path.of(args[1]));
		}
		catch (Refusal e) {
			println("VALIDATETPPROTOTYPES REFUSED: " + e.getMessage());
		}
		catch (Exception e) {
			println("VALIDATETPPROTOTYPES FAILED: " + e);
		}
	}

	private void validate(List<Row> rows, Path out) throws Exception {
		Map<String, List<Function>> byName = new HashMap<>();
		for (Function f : currentProgram.getFunctionManager().getFunctions(true)) {
			byName.computeIfAbsent(f.getName(true), k -> new ArrayList<>()).add(f);
		}
		String prog = currentProgram.getName();
		List<String> lines = new ArrayList<>();
		int pass = 0, fail = 0, absent = 0;
		List<List<String[]>> all = new ArrayList<>();
		List<Info> infos = new ArrayList<>();
		for (Row row : rows) {
			List<String[]> checks = new ArrayList<>();
			all.add(checks);
			info = new Info();
			infos.add(info);
			List<Function> fs = byName.getOrDefault(row.name, List.of());
			if (fs.isEmpty()) {
				List<Symbol> syms =
					currentProgram.getSymbolTable().getLabelOrFunctionSymbols(row.name, null);
				if (syms.isEmpty()) {
					checks.add(new String[] { "present", "absent", "" });
					continue;
				}
				checks.add(new String[] { "present", "fail",
					"label without function at " + fmt(syms.get(0).getAddress()) });
			}
			else if (fs.size() > 1) {
				StringBuilder sb = new StringBuilder(fs.size() + " functions carry this name:");
				for (Function f : fs) {
					sb.append(' ').append(fmt(f.getEntryPoint()));
				}
				checks.add(new String[] { "present", "fail", sb.toString() });
			}
			else {
				checks.add(new String[] { "present", "pass", "at " + fmt(fs.get(0).getEntryPoint()) });
				int base = checks.size();
				checks.addAll(check(row, fs.get(0)));
				if (info.distanceIndex >= 0) {
					info.distanceIndex += base;
				}
			}
		}
		// ruling A: a near `ret n` in the body satisfies a far row when the entry's first
		// instruction is a near CALL to T and T is the first-call target of a row that passed
		// through the thunk path in this program
		Set<Address> witnesses = new HashSet<>();
		for (Info i : infos) {
			if (i.thunkPassed && i.firstCall != null) {
				witnesses.add(i.firstCall);
			}
		}
		for (int k = 0; k < rows.size(); k++) {
			Info i = infos.get(k);
			if (i.prologueCandidate && i.firstCall != null && witnesses.contains(i.firstCall)) {
				all.get(k).set(i.distanceIndex, new String[] { "ret_distance", "pass",
					"far via prologue thunk (first call to " + fmt(i.firstCall) + ")" });
			}
		}
		for (int k = 0; k < rows.size(); k++) {
			Row row = rows.get(k);
			List<String[]> checks = all.get(k);
			if (checks.size() == 1 && checks.get(0)[1].equals("absent")) {
				lines.add(line(row.name, prog, "present", "absent", ""));
				absent++;
				continue;
			}
			boolean ok = true;
			for (String[] c : checks) {
				lines.add(line(row.name, prog, c[0], c[1], c[2]));
				ok &= c[1].equals("pass");
			}
			if (ok) {
				pass++;
			}
			else {
				fail++;
			}
		}
		boolean fresh = !Files.exists(out);
		StringBuilder sb = new StringBuilder();
		if (fresh) {
			sb.append("name,program,check,result,detail\n");
		}
		for (String l : lines) {
			sb.append(l).append('\n');
		}
		Files.writeString(out, sb.toString(), StandardCharsets.UTF_8, StandardOpenOption.CREATE,
			StandardOpenOption.APPEND);
		println("VALIDATETPPROTOTYPES OK program=" + prog + " rows=" + rows.size() + " pass=" +
			pass + " fail=" + fail + " absent=" + absent);
	}

	private List<String[]> check(Row row, Function f) throws Exception {
		List<String[]> out = new ArrayList<>();
		Address entry = f.getEntryPoint();
		AddressSet region = new AddressSet(f.getBody());
		Map<Address, Insn> g = walk(entry, region);
		int hops = 0;
		boolean pascal = row.kind.startsWith("pascal_");
		AddressSetView body = f.getBody();
		boolean ownReturns = !returns(g).isEmpty();
		if (pascal) {
			// the thunk case (no return of its own) and, ruling I2, a body that has its own
			// returns and also EXITs: grow the region along the jumps that leave it, up to
			// MAX_HOPS, and check every return found
			while (hops < MAX_HOPS && hasJumpExits(g)) {
				AddressSet grown = new AddressSet(region);
				for (Insn n : g.values()) {
					if (n.noReturnCall || n.callExits) {
						continue;
					}
					for (Address t : n.exits) {
						Function tf = getFunctionContaining(t);
						grown.add(tf != null ? tf.getBody() : reach(t, false));
					}
				}
				if (grown.equals(region)) {
					break;
				}
				region = grown;
				hops++;
				g = walk(entry, region);
			}
		}
		List<Insn> rets = returns(g);
		boolean far = row.distance.equals("far");
		Instruction first = getInstructionAt(entry);
		if (first != null && first.getMnemonicString().equalsIgnoreCase("CALL") &&
			first.getFlows().length == 1) {
			info.firstCall = first.getFlows()[0];
		}
		if (pascal) {
			List<String> bad = new ArrayList<>();
			for (Insn r : rets) {
				if (r.ret.equals("IRET") || r.pops != row.bytes) {
					bad.add("pops " + r.pops + (r.ret.equals("IRET") ? " (interrupt return)" : "") +
						" at " + fmt(r.addr));
				}
			}
			for (Insn n : g.values()) {
				if (n.unresolved) {
					bad.add("unresolved flow at " + fmt(n.addr));
				}
			}
			int left = 0, noRet = 0;
			for (Insn n : g.values()) {
				noRet += n.noReturnCall ? 1 : 0;
				left += (n.noReturnCall || n.callExits) ? 0 : n.exits.size();
			}
			if (left > 0) {
				bad.add(left + " exit" + (left > 1 ? "s" : "") + " beyond " + MAX_HOPS + " hops");
			}
			long own = rets.stream().filter(r -> body.contains(r.addr)).count();
			String thunk = hops > 0 ? " (" + own + " in the body, " + (rets.size() - own) +
				" via " + hops + " hop" + (hops > 1 ? "s" : "") + ")" : "";
			String nr = noRet > 0 ? "; " + noRet + " path" + (noRet > 1 ? "s end" : " ends") +
				" at a no-return call" : "";
			if (rets.isEmpty() && bad.isEmpty()) {
				out.add(new String[] { "ret_bytes", "fail", "no return reached" + thunk + nr });
			}
			else if (!bad.isEmpty()) {
				out.add(new String[] { "ret_bytes", "fail",
					"row " + row.bytes + "; " + String.join("; ", bad) + thunk + nr });
			}
			else {
				out.add(new String[] { "ret_bytes", "pass", "pops " + row.bytes + " at " +
					rets.size() + " return" + (rets.size() > 1 ? "s" : "") + thunk + nr });
			}
			Dist d = distance(rets, far, body);
			info.distanceIndex = out.size();
			out.add(d.check);
			boolean bytesOk = out.get(0)[1].equals("pass");
			// a witness for ruling A: the original thunk case (no return of its own) passed
			info.thunkPassed = !ownReturns && hops > 0 && bytesOk && d.check[1].equals("pass");
			info.prologueCandidate = far && bytesOk && d.check[1].equals("fail") &&
				d.badAreNearInBody;
		}
		else {
			if (!row.distance.isEmpty()) {
				out.add(distance(rets, far, body).check);
			}
			BitSet live = liveAtEntry(entry, g);
			List<String> dead = new ArrayList<>();
			for (String reg : row.in) {
				if (!bytesOf(reg).intersects(live)) {
					dead.add(reg);
				}
			}
			if (dead.isEmpty()) {
				out.add(new String[] { "in_live", "pass", String.join(" ", row.in) });
			}
			else {
				out.add(new String[] { "in_live", "fail",
					"not live at entry: " + String.join(" ", dead) });
			}
		}
		if (!row.out.isEmpty()) {
			List<String> through = new ArrayList<>(row.out);
			through.retainAll(row.in);
			out.add(mustWrite(pascal ? "result_written" : "out_written", row.out, through, entry,
				g, body));
		}
		return out;
	}

	private static class Dist {
		String[] check;
		boolean badAreNearInBody;   // every wrong return is a near return inside the body
	}

	/** RETF (far) / RET (near) at every return; outside the body (reached by following an
	 *  exit) a near return is accepted for a far row. */
	private Dist distance(List<Insn> rets, boolean far, AddressSetView body) {
		Dist out = new Dist();
		String want = far ? "RETF" : "RET";
		List<String> bad = new ArrayList<>();
		boolean nearViaThunk = false, outside = false;
		out.badAreNearInBody = true;
		for (Insn r : rets) {
			boolean in = body.contains(r.addr);
			outside |= !in;
			if (r.ret.equals(want)) {
				continue;
			}
			if (!in && far && r.ret.equals("RET")) {
				nearViaThunk = true;
				continue;
			}
			out.badAreNearInBody &= in && r.ret.equals("RET");
			bad.add((r.ret.equals("RETF") ? "far" : r.ret.equals("RET") ? "near" : "interrupt") +
				" return at " + fmt(r.addr));
		}
		if (rets.isEmpty()) {
			out.badAreNearInBody = false;
			out.check = new String[] { "ret_distance", "fail", "no return reached" };
		}
		else if (!bad.isEmpty()) {
			out.check = new String[] { "ret_distance", "fail", (far ? "far" : "near") + " row; " +
				String.join("; ", bad) };
		}
		else {
			out.check = new String[] { "ret_distance", "pass", nearViaThunk
					? "near return reached via thunk, accepted for a far row"
					: (far ? "far" : "near") + (outside ? " via thunk" : "") };
		}
		return out;
	}

	private static boolean hasJumpExits(Map<Address, Insn> g) {
		for (Insn n : g.values()) {
			if (!n.noReturnCall && !n.callExits && !n.exits.isEmpty()) {
				return true;
			}
		}
		return false;
	}

	private static List<Insn> returns(Map<Address, Insn> g) {
		List<Insn> out = new ArrayList<>();
		for (Insn n : g.values()) {
			if (n.ret != null) {
				out.add(n);
			}
		}
		out.sort(Comparator.comparing(n -> n.addr));
		return out;
	}

	/** The instructions reachable from `start` inside `region`. */
	private Map<Address, Insn> walk(Address start, AddressSetView region) throws Exception {
		Map<Address, Insn> g = new LinkedHashMap<>();
		Deque<Address> work = new ArrayDeque<>();
		work.push(start);
		while (!work.isEmpty()) {
			Address a = work.pop();
			if (g.containsKey(a)) {
				continue;
			}
			if (g.size() > MAX_INSNS) {
				throw new IllegalStateException("walk from " + start + " exceeds " + MAX_INSNS);
			}
			Insn n = summary(a, region);
			g.put(a, n);
			for (Address s : n.succ) {
				work.push(s);
			}
		}
		return g;
	}

	/** Code reachable from `t` (no region): for a hop target no function holds. With
	 *  `unheldOnly`, the walk stops at code a function holds. */
	private AddressSet reach(Address t, boolean unheldOnly) throws Exception {
		AddressSet all = new AddressSet();
		Deque<Address> work = new ArrayDeque<>();
		work.push(t);
		while (!work.isEmpty()) {
			Address a = work.pop();
			if (all.contains(a)) {
				continue;
			}
			Instruction ins = getInstructionAt(a);
			if (ins == null || (unheldOnly && getFunctionContaining(a) != null)) {
				continue;
			}
			all.add(ins.getMinAddress(), ins.getMaxAddress());
			if (all.getNumAddresses() > MAX_INSNS) {
				throw new IllegalStateException("reach from " + t + " exceeds " + MAX_INSNS);
			}
			for (Address s : successors(ins, new ArrayList<>())) {
				work.push(s);
			}
		}
		return all;
	}

	private Insn summary(Address a, AddressSetView region) throws Exception {
		Insn n = new Insn();
		n.addr = a;
		Instruction ins = getInstructionAt(a);
		if (ins == null) {
			n.unresolved = true;   // flow into undisassembled bytes
			return n;
		}
		Insn base = cache.get(a);
		if (base == null) {
			base = pcode(ins);
			if (base.isInt && dosHandleCall(ins)) {
				base.def.or(bytesOf("AX"));
				base.dosAx = true;
			}
			cache.put(a, base);
		}
		n.use = base.use;
		n.def = base.def;
		n.ret = base.ret;
		n.pops = base.pops;
		n.isInt = base.isInt;
		n.dosAx = base.dosAx;
		List<Address> calls = new ArrayList<>();
		List<Address> succ = successors(ins, calls);
		FlowType ft = ins.getFlowType();
		n.noReturnCall = ft.isCall() && ins.getFallThrough() == null;
		n.callExits = ft.isCall();
		n.uncondJump = ft.isJump() && !ft.isConditional();
		n.unresolved = ft.isJump() && ft.isComputed() && ins.getFlows().length == 0;
		for (Address s : succ) {
			if (region.contains(s)) {
				n.succ.add(s);
			}
			else {
				n.exits.add(s);
			}
		}
		// the callee rule, at CALLs: the callee reads its in and writes its out
		boolean clobber = n.isInt || (ft.isCall() && calls.isEmpty());
		for (Address t : calls) {
			Callee c = calleeAt(t);
			if (c != null) {
				BitSet use = (BitSet) c.in.clone();
				use.andNot(n.def);
				n.use = or(n.use, use);
				n.def = or(n.def, c.out);
			}
			else {
				clobber = true;
			}
		}
		// ruling I3, liveness only: a call to a callee with no validated row, or an INT,
		// may define every register but SP, BP, SS, DS and CS, so no read after it reaches
		// the entry
		n.liveDef = clobber ? or(n.def, clobbered()) : n.def;
		return n;
	}

	/** Ruling C1: DOS file-handle functions (INT 21h, AH), which return an error code in AX
	 *  with the carry flag set. */
	static final Set<Integer> DOS_HANDLE_FUNCTIONS = Set.of(0x3c, 0x3d, 0x3e, 0x3f, 0x40,
		0x41, 0x42, 0x44, 0x45, 0x46, 0x56, 0x57, 0x5a, 0x5b, 0x68);

	private ghidra.program.model.block.SimpleBlockModel blockModel;

	/** Ruling C1: `ins` is INT 21h, and AH holds a constant DOS handle function number set in
	 *  the same basic block before it, by a copy of an immediate into AH, AX or EAX. */
	private boolean dosHandleCall(Instruction ins) throws Exception {
		byte[] b = ins.getBytes();
		if (b.length != 2 || (b[0] & 0xff) != 0xcd || (b[1] & 0xff) != 0x21) {
			return false;
		}
		if (blockModel == null) {
			blockModel = new ghidra.program.model.block.SimpleBlockModel(currentProgram);
		}
		ghidra.program.model.block.CodeBlock blk =
			blockModel.getFirstCodeBlockContaining(ins.getAddress(), monitor);
		if (blk == null || blk.getMinAddress().equals(ins.getAddress())) {
			return false;
		}
		Register ah = currentProgram.getRegister("AH");
		long ahOff = ah.getAddress().getOffset();
		Integer val = null;
		Instruction p = getInstructionAt(blk.getMinAddress());
		while (p != null && p.getAddress().compareTo(ins.getAddress()) < 0) {
			FlowType ft = p.getFlowType();
			if (ft.isCall() || p.getMnemonicString().toUpperCase().startsWith("INT")) {
				val = null;
			}
			for (PcodeOp op : p.getPcode()) {
				Varnode o = op.getOutput();
				if (o == null || !o.isRegister() || ahOff < o.getOffset() ||
					ahOff >= o.getOffset() + o.getSize()) {
					continue;
				}
				Varnode in = op.getInput(0);
				if (op.getOpcode() == PcodeOp.COPY && in != null && in.isConstant()) {
					val = (int) ((in.getOffset() >> (8 * (ahOff - o.getOffset()))) & 0xff);
				}
				else {
					val = null;
				}
			}
			p = p.getNext();
		}
		return p != null && p.getAddress().equals(ins.getAddress()) && val != null &&
			DOS_HANDLE_FUNCTIONS.contains(val);
	}

	private BitSet clobberSet;

	private BitSet clobbered() throws Refusal {
		if (clobberSet == null) {
			clobberSet = new BitSet();
			for (String r : List.of("EAX", "EBX", "ECX", "EDX", "ESI", "EDI", "ES", "FS", "GS")) {
				if (currentProgram.getRegister(r) != null) {
					clobberSet.or(bytesOf(r));
				}
			}
		}
		return clobberSet;
	}

	private Callee calleeAt(Address t) {
		Function f = getFunctionAt(t);
		return f == null ? null : callees.get(f.getName(true));
	}

	private static BitSet or(BitSet a, BitSet b) {
		BitSet r = (BitSet) a.clone();
		r.or(b);
		return r;
	}

	/** Successor addresses; the targets of a call go into `calls`. */
	private static List<Address> successors(Instruction ins, List<Address> calls) {
		List<Address> out = new ArrayList<>();
		String m = ins.getMnemonicString().toUpperCase();
		if (m.equals("RET") || m.equals("RETF") || m.equals("IRET")) {
			return out;
		}
		FlowType ft = ins.getFlowType();
		Address fall = ins.getFallThrough();
		if (ft.isCall()) {
			calls.addAll(Arrays.asList(ins.getFlows()));
			if (fall != null) {
				out.add(fall);
			}
		}
		else if (ft.isJump()) {
			out.addAll(Arrays.asList(ins.getFlows()));
			if (fall != null) {
				out.add(fall);
			}
		}
		else if (fall != null) {
			out.add(fall);
		}
		return out;
	}

	/** use/def of one instruction from its raw p-code, and what kind of return it is. */
	private Insn pcode(Instruction ins) {
		Insn n = new Insn();
		String m = ins.getMnemonicString().toUpperCase();
		if (m.equals("RET") || m.equals("RETF") || m.equals("IRET")) {
			n.ret = m;
			Scalar s = ins.getNumOperands() > 0 ? ins.getScalar(0) : null;
			n.pops = s == null ? 0 : s.getUnsignedValue();
		}
		n.isInt = m.startsWith("INT");
		boolean branched = false;
		boolean memory = false;
		for (PcodeOp op : ins.getPcode()) {
			memory |= op.getOpcode() == PcodeOp.LOAD || op.getOpcode() == PcodeOp.STORE;
		}
		if (memory && csOverride(ins)) {
			// ruling D: the segment of a cs: access is CS (the p-code takes it from the
			// instruction's address, so the register read is not in the raw p-code)
			Register cs = currentProgram.getRegister("CS");
			int off = (int) cs.getAddress().getOffset();
			n.use.set(off, off + cs.getMinimumByteSize());
		}
		for (PcodeOp op : ins.getPcode()) {
			for (Varnode in : op.getInputs()) {
				if (in != null && in.isRegister()) {
					BitSet b = bytes(in);
					b.andNot(n.def);
					n.use.or(b);
				}
			}
			switch (op.getOpcode()) {
				case PcodeOp.BRANCH, PcodeOp.CBRANCH, PcodeOp.BRANCHIND, PcodeOp.CALL,
						PcodeOp.CALLIND, PcodeOp.RETURN -> branched = true;
				default -> {
				}
			}
			Varnode o = op.getOutput();
			if (o != null && o.isRegister() && !branched) {
				n.def.or(bytes(o));
			}
		}
		// ruling I3: `xor r,r` / `sub r,r` zero r; they do not read it
		if ((m.equals("XOR") || m.equals("SUB")) && ins.getNumOperands() == 2) {
			Register a = ins.getRegister(0), b = ins.getRegister(1);
			if (a != null && a.equals(b)) {
				int off = (int) a.getAddress().getOffset();
				n.use.clear(off, off + a.getMinimumByteSize());
			}
		}
		return n;
	}

	/** A 2Eh (CS) segment-override prefix among the instruction's leading prefix bytes. */
	private static boolean csOverride(Instruction ins) {
		byte[] b;
		try {
			b = ins.getBytes();
		}
		catch (Exception e) {
			return false;
		}
		for (byte x : b) {
			int v = x & 0xff;
			if (v == 0x2e) {
				return true;
			}
			if (v != 0x26 && v != 0x36 && v != 0x3e && v != 0x64 && v != 0x65 && v != 0x66 &&
				v != 0x67 && v != 0xf0 && v != 0xf2 && v != 0xf3) {
				return false;
			}
		}
		return false;
	}

	/** An address in the segment of the memory block holding it (one spelling per byte). */
	private String fmt(Address a) {
		if (a instanceof SegmentedAddress sa) {
			ghidra.program.model.mem.MemoryBlock blk = currentProgram.getMemory().getBlock(a);
			if (blk != null && blk.getStart() instanceof SegmentedAddress bs) {
				return sa.normalize(bs.getSegment()).toString();
			}
		}
		return a.toString();
	}

	private static BitSet bytes(Varnode v) {
		BitSet b = new BitSet();
		int off = (int) v.getOffset();
		b.set(off, off + v.getSize());
		return b;
	}

	private BitSet bytesOf(String reg) throws Refusal {
		Register r = currentProgram.getRegister(reg);
		if (r == null) {
			throw new Refusal("no register " + reg);
		}
		BitSet b = new BitSet();
		int off = (int) r.getAddress().getOffset();
		b.set(off, off + r.getMinimumByteSize());
		return b;
	}

	/** Backward liveness; EXITs read the target callee's `in` (if it is a callee). */
	private BitSet liveAtEntry(Address entry, Map<Address, Insn> g) {
		Map<Address, BitSet> liveIn = new HashMap<>();
		for (Address a : g.keySet()) {
			liveIn.put(a, new BitSet());
		}
		boolean changed = true;
		while (changed) {
			changed = false;
			for (Insn n : g.values()) {
				BitSet out = new BitSet();
				for (Address s : n.succ) {
					out.or(liveIn.get(s));
				}
				for (Address t : n.exits) {
					Callee c = calleeAt(t);
					if (c != null) {
						out.or(c.in);
					}
				}
				out.andNot(n.liveDef);
				out.or(n.use);
				if (!out.equals(liveIn.get(n.addr))) {
					liveIn.put(n.addr, out);
					changed = true;
				}
			}
		}
		return liveIn.get(entry);
	}

	/** Forward must-write of `regs` to every return point. Ruling I1: a register both In
	 *  and Out (`through`) may be left unwritten only on a path that reaches a return
	 *  inside the body (it then returns the input). An EXIT into code no function holds is
	 *  followed (that code's own writes count), up to MAX_HOPS; an EXIT into a function is
	 *  credited only through a validated callee. */
	private String[] mustWrite(String check, List<String> regs, List<String> through,
			Address entry, Map<Address, Insn> g, AddressSetView body) throws Exception {
		BitSet want = new BitSet();
		for (String r : regs) {
			want.or(bytesOf(r));
		}
		BitSet credit = new BitSet();
		for (String r : through) {
			credit.or(bytesOf(r));
		}
		credit.and(want);
		MW mw = new MW();
		mw.want = want;
		mw.regs = regs;
		forward(entry, new BitSet(), g, credit, body, 0, mw);
		if (mw.points == 0) {
			mw.bad.add("no return reached");
		}
		if (mw.bad.isEmpty()) {
			return new String[] { check, "pass", String.join(" ", regs) + " at " + mw.points +
				" return point" + (mw.points > 1 ? "s" : "") +
				(mw.credited > 0 ? " (" + mw.credited + " pass-through return" +
					(mw.credited > 1 ? "s" : "") + ": " + String.join(" ", through) + ")" : "") +
				(mw.followed > 0 ? " (" + mw.followed + " exit" + (mw.followed > 1 ? "s" : "") +
					" followed into code no function holds)" : "") };
		}
		return new String[] { check, "fail", String.join("; ", mw.bad) +
			(mw.hasInt ? " (body has INT)" : "") };
	}

	private static class MW {
		BitSet want;
		List<String> regs;
		List<String> bad = new ArrayList<>();
		int points, credited, followed;
		boolean hasInt;
	}

	private void forward(Address start, BitSet startState, Map<Address, Insn> g, BitSet credit,
			AddressSetView body, int hop, MW mw) throws Exception {
		// in-state per instruction; null = not yet reached (top)
		Map<Address, BitSet> in = new HashMap<>();
		in.put(start, startState);
		Deque<Address> work = new ArrayDeque<>();
		work.add(start);
		while (!work.isEmpty()) {
			Address a = work.poll();
			Insn n = g.get(a);
			BitSet out = or(in.get(a), n.def);
			out.and(mw.want);
			for (Address s : n.succ) {
				BitSet old = in.get(s);
				BitSet nu = old == null ? (BitSet) out.clone() : (BitSet) old.clone();
				if (old != null) {
					nu.and(out);
				}
				if (old == null || !nu.equals(old)) {
					in.put(s, nu);
					work.add(s);
				}
			}
		}
		for (Insn n : g.values()) {
			mw.hasInt |= n.isInt && !n.dosAx;
			BitSet here = in.get(n.addr);
			if (here == null) {
				continue;
			}
			BitSet out = or(here, n.def);
			out.and(mw.want);
			if (n.unresolved) {
				mw.bad.add("unresolved jump at " + fmt(n.addr));
			}
			if (n.ret != null) {
				mw.points++;
				boolean inBody = body.contains(n.addr);
				if (covers(out, mw.want)) {
					continue;
				}
				if (inBody && covers(or(out, credit), mw.want)) {
					mw.credited++;
					continue;
				}
				mw.bad.add(missing(mw.regs, inBody ? or(out, credit) : out) + " at " + fmt(n.addr));
			}
			for (Address t : n.exits) {
				if (!n.callExits && getFunctionContaining(t) == null && getInstructionAt(t) != null) {
					if (hop >= MAX_HOPS) {
						mw.bad.add("exit beyond " + MAX_HOPS + " hops at " + fmt(n.addr));
						continue;
					}
					mw.followed++;
					forward(t, out, walk(t, reach(t, true)), new BitSet(), body, hop + 1, mw);
					continue;
				}
				mw.points++;
				BitSet o = (BitSet) out.clone();
				Callee c = calleeAt(t);
				if (c != null) {
					o.or(c.out);
				}
				if (!covers(o, mw.want)) {
					mw.bad.add(missing(mw.regs, o) + " at the jump " + fmt(n.addr) + " to " + fmt(t));
				}
			}
		}
	}

	private static boolean covers(BitSet have, BitSet want) {
		BitSet w = (BitSet) want.clone();
		w.andNot(have);
		return w.isEmpty();
	}

	private String missing(List<String> regs, BitSet have) throws Refusal {
		List<String> m = new ArrayList<>();
		for (String r : regs) {
			if (!covers(have, bytesOf(r))) {
				m.add(r);
			}
		}
		return "not written: " + String.join(" ", m);
	}

	private static String line(String... cells) {
		StringBuilder sb = new StringBuilder();
		for (int i = 0; i < cells.length; i++) {
			if (i > 0) {
				sb.append(',');
			}
			String c = cells[i];
			if (c.contains(",") || c.contains("\"") || c.contains("\n")) {
				c = "\"" + c.replace("\"", "\"\"") + "\"";
			}
			sb.append(c);
		}
		return sb.toString();
	}

	private static String str(JsonObject o, String k) throws Refusal {
		JsonElement e = o.get(k);
		if (e == null || !e.isJsonPrimitive()) {
			throw new Refusal("missing string " + k);
		}
		return e.getAsString();
	}

	private static List<String> strs(JsonArray a) {
		List<String> out = new ArrayList<>();
		for (JsonElement e : a) {
			out.add(e.getAsString());
		}
		return out;
	}
}
