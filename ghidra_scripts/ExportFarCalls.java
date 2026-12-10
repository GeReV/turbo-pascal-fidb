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
// Calls Ghidra did not decode ({$N+} code). TP's 8087 emulator code is `INT 34h`-`3Dh`
// followed by the ESC instruction's ModRM and operand bytes. Ghidra's x86 language decodes
// those operand bytes as ordinary instructions, so the disassembly loses sync and a CALLF
// that follows can be swallowed into a junk instruction (or cut off from the function's body
// by a junk jump). Round 2 measured three 6.0 entries (27, 89, 94) whose only probe calls were
// lost this way. Such a call is recovered from the MZ relocation table, not from the
// listing: every direct far call's segment word is an MZ relocation, so a relocation at R
// with the CALLF opcode byte (9Ah) at R-3 and a target (word at R : word at R-2, read from
// memory after relocation) inside the range is a far call at R-3. The anchor needs no
// emulator length table and cannot be fooled by junk decoding (junk has no relocations).
// A recovered call is added only when no decoded CALLF instruction starts at R-3; it belongs
// to the function whose body contains R-3, else to the nearest function entry before R-3 in
// the same memory block (a junk jump can cut the body short; TP lays a procedure's code after
// its entry). It is listed only when Ghidra decoded an emulator escape (INT 34h-3Dh) between
// that owner's entry and R-3, i.e. when the emulator code is what hid it. Other undecoded
// calls (measured: TP 6.0 PROBETV, methods reached only through a VMT, which Ghidra never
// made functions of) are counted `skipped` and left out, as before: giving them to the
// preceding function would be a wrong attribution. The export is read-only.
// Cross-check: every decoded CALLF into the range must also be found by the relocation
// anchor; a decoded call without one (`unanchored`) makes the script throw, since then the
// anchor would not be a complete view of the far calls.
//
// Args:  ExportFarCalls.java OUT.csv SYSLIN_START SYSLIN_END     (hex linear, inclusive)
//        e.g. ... FARCALLS.csv 11430 13631   (Ghidra linear = 0x10000 + map linear)
// Output header:
//   caller_entry,seq,target_linear
//   caller_entry: the calling function's entry (Ghidra seg:off); functions in address order.
//   seq: 0-based position of the call among that function's System far calls, in address
//        order of the call instruction (decoded and recovered calls merged).
//   target_linear: the call's flow target, linear, lower-case hex.
//   Only direct far calls (mnemonic CALLF with a flow target) are listed; indirect far calls
//   have no static target. Functions whose entry lies inside the range are skipped.
//   A function with NO System far call still gets one row, `caller_entry,,` (empty seq and
//   target): pairing procedures in order between two builds needs every procedure, and one
//   whose only System call was inlined by the other compiler (TP7 inlines Abs(LongInt))
//   would otherwise vanish from one side and shift every later pair.
// Prints "EXPORTFARCALLS OK functions=F calls=N recovered=R skipped=S unowned=U" on success
// (R: calls recovered after an emulator escape and listed; S: undecoded calls with no
// emulator escape before them; U: undecoded calls with no function before them in their
// block; S and U are not listed); throws on bad usage or an unanchored decoded call.
//@category TpFidb

import java.io.*;
import java.util.*;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.*;
import ghidra.program.model.reloc.Relocation;
import ghidra.program.model.scalar.Scalar;

public class ExportFarCalls extends GhidraScript {

	private long lo;
	private long hi;

	private boolean inRange(long linear) {
		return linear >= lo && linear <= hi;
	}

	@Override
	public void run() throws Exception {
		String[] args = getScriptArgs();
		if (args.length != 3) {
			throw new IllegalArgumentException(
				"usage: ExportFarCalls.java OUT.csv SYSLIN_START SYSLIN_END");
		}
		lo = Long.parseLong(args[1], 16);
		hi = Long.parseLong(args[2], 16);
		if (hi < lo) {
			throw new IllegalArgumentException("SYSLIN_END is below SYSLIN_START");
		}
		FunctionManager fm = currentProgram.getFunctionManager();
		Listing listing = currentProgram.getListing();
		Memory mem = currentProgram.getMemory();

		// 1. Decoded calls, per caller (as before): caller entry -> (call linear -> target).
		Map<Address, TreeMap<Long, Long>> calls = new TreeMap<>();
		Set<Long> decodedAt = new HashSet<>();
		List<Function> callers = new ArrayList<>();
		FunctionIterator it = fm.getFunctions(true);
		while (it.hasNext()) {
			Function f = it.next();
			if (inRange(f.getEntryPoint().getOffset())) {
				continue;
			}
			callers.add(f);
			TreeMap<Long, Long> mine = new TreeMap<>();
			calls.put(f.getEntryPoint(), mine);
			InstructionIterator ii = listing.getInstructions(f.getBody(), true);
			while (ii.hasNext()) {
				Instruction in = ii.next();
				if (!in.getMnemonicString().equalsIgnoreCase("CALLF")) {
					continue;
				}
				for (Address t : in.getFlows()) {
					long tl = t.getOffset();
					if (!inRange(tl)) {
						continue;
					}
					mine.put(in.getAddress().getOffset(), tl);
					decodedAt.add(in.getAddress().getOffset());
				}
			}
		}

		// 2. Relocation-anchored far calls into the range: call linear -> (call address, target).
		TreeMap<Long, Address> anchoredAt = new TreeMap<>();
		TreeMap<Long, Long> anchoredTarget = new TreeMap<>();
		Iterator<Relocation> ri = currentProgram.getRelocationTable().getRelocations();
		while (ri.hasNext()) {
			Address r = ri.next().getAddress();
			Address c;
			try {
				c = r.subtractNoWrap(3);
			}
			catch (AddressOverflowException e) {
				continue;
			}
			MemoryBlock b = mem.getBlock(c);
			if (b == null || !b.isInitialized() || !b.contains(r.add(1))) {
				continue;
			}
			if ((mem.getByte(c) & 0xff) != 0x9a) {
				continue;
			}
			long off = mem.getShort(c.add(1)) & 0xffffL;
			long seg = mem.getShort(r) & 0xffffL;
			long tl = seg * 16 + off;
			if (!inRange(tl) || inRange(c.getOffset())) {
				continue;
			}
			anchoredAt.put(c.getOffset(), c);
			anchoredTarget.put(c.getOffset(), tl);
		}

		// Cross-check: every decoded call is anchored, with the same target.
		int unanchored = 0;
		for (TreeMap<Long, Long> mine : calls.values()) {
			for (Map.Entry<Long, Long> e : mine.entrySet()) {
				Long at = anchoredTarget.get(e.getKey());
				if (at == null || !at.equals(e.getValue())) {
					unanchored++;
					printerr("unanchored decoded far call at linear " +
						Long.toHexString(e.getKey()));
				}
			}
		}
		if (unanchored > 0) {
			throw new IllegalStateException(unanchored + " decoded far call(s) have no " +
				"matching MZ relocation; the relocation anchor is incomplete here");
		}

		// 3. Recovered calls: anchored, with no decoded CALLF starting there.
		int recovered = 0;
		int unowned = 0;
		int skipped = 0;
		for (Map.Entry<Long, Address> e : anchoredAt.entrySet()) {
			if (decodedAt.contains(e.getKey())) {
				continue;
			}
			Function owner = owner(fm, mem, e.getValue());
			if (owner == null) {
				unowned++;
				println("unowned undecoded far call at " + e.getValue());
				continue;
			}
			if (!emulatorBefore(listing, owner, e.getValue())) {
				skipped++;
				println("skipped undecoded far call at " + e.getValue() +
					" (no emulator escape since " + owner.getEntryPoint() + ")");
				continue;
			}
			calls.get(owner.getEntryPoint()).put(e.getKey(), anchoredTarget.get(e.getKey()));
			recovered++;
			println("recovered far call at " + e.getValue() + " -> " +
				Long.toHexString(anchoredTarget.get(e.getKey())) + " in " +
				owner.getEntryPoint());
		}

		int nc = 0;
		try (PrintWriter w = new PrintWriter(new FileWriter(args[0]))) {
			w.println("caller_entry,seq,target_linear");
			for (Function f : callers) {
				TreeMap<Long, Long> mine = calls.get(f.getEntryPoint());
				int seq = 0;
				for (long tl : mine.values()) {
					w.println(f.getEntryPoint() + "," + seq + "," + Long.toHexString(tl));
					seq++;
					nc++;
				}
				if (seq == 0) {
					w.println(f.getEntryPoint() + ",,");
				}
			}
		}
		println("EXPORTFARCALLS OK functions=" + callers.size() + " calls=" + nc +
			" recovered=" + recovered + " skipped=" + skipped + " unowned=" + unowned);
	}

	// True when Ghidra decoded an 8087-emulator escape (INT 34h-3Dh) in [owner entry, c).
	private boolean emulatorBefore(Listing listing, Function owner, Address c) {
		Address start = owner.getEntryPoint();
		if (start.getOffset() >= c.getOffset()) {
			return false;
		}
		AddressSet span = new AddressSet(start, start.add(c.getOffset() - start.getOffset() - 1));
		InstructionIterator ii = listing.getInstructions(span, true);
		while (ii.hasNext()) {
			Instruction in = ii.next();
			if (!in.getMnemonicString().equalsIgnoreCase("INT")) {
				continue;
			}
			Scalar v = in.getScalar(0);
			if (v != null && v.getUnsignedValue() >= 0x34 && v.getUnsignedValue() <= 0x3d) {
				return true;
			}
		}
		return false;
	}

	// The function whose body contains c, else the nearest function entry before c in c's
	// memory block; null if that function's entry is in the range or there is none.
	private Function owner(FunctionManager fm, Memory mem, Address c) {
		Function f = fm.getFunctionContaining(c);
		if (f == null) {
			MemoryBlock b = mem.getBlock(c);
			FunctionIterator back = fm.getFunctions(c, false);
			while (back.hasNext()) {
				Function g = back.next();
				if (g.getEntryPoint().getOffset() > c.getOffset()) {
					continue;
				}
				if (b.contains(g.getEntryPoint())) {
					f = g;
				}
				break;
			}
		}
		if (f == null || inRange(f.getEntryPoint().getOffset())) {
			return null;
		}
		return f;
	}
}
