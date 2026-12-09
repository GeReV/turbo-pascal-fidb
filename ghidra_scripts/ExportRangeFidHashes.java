// ExportRangeFidHashes — dump FID hashes, sizes and boundary flags for every function whose
// entry lies in a linear address range (e.g. one unit's CODE segment from a TPC /GD map).
//
// Why it exists: measuring how much of one runtime version matches another (round1 overlap
// study, reports/overlap-tp6-tp7.md) needs per-function FID full/specific hashes, the raw
// body bytes for a strict byte-identity baseline, and flags for Ghidra's boundary errors
// (bodies that run into the next routine because a no-return call such as Halt/RunError is
// not known to be no-return). Hashes come from FidService.hashFunction, the same code path
// FID ingest and matching use; it returns null for functions under 4 code units.
//
// Args:  ExportRangeFidHashes.java OUT.csv START_LINEAR END_LINEAR      (hex, inclusive)
//        e.g. ... sys60.csv 11430 13631   (Ghidra linear = 0x10000 + map linear)
// Output header:
//   entry,entry_linear,body_bytes,body_min_linear,body_max_linear,ranges,instructions,
//   fid_code_units,full_hash,specific_hash,specific_extra,contains_other_entry,
//   falls_into_next,next_entry_gap,bytes_hex
//   contains_other_entry: the body includes another function's entry point.
//   falls_into_next: the body's last instruction falls through to another function's entry
//                    (the body was cut at that entry, i.e. the flow merged into it).
//   next_entry_gap: bytes between body_max+1 and the next function entry (negative = overlap).
//   bytes_hex: body bytes in address order (all ranges concatenated).
//   A body that is not wholly in initialized memory gets empty hash columns and bytes_hex.
// Prints "EXPORTRANGEFIDHASHES OK n=N" on success; throws on bad usage.
//@category TpFidb

import java.io.*;

import ghidra.app.script.GhidraScript;
import ghidra.feature.fid.hash.FidHashQuad;
import ghidra.feature.fid.service.FidService;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.Memory;

public class ExportRangeFidHashes extends GhidraScript {

	@Override
	public void run() throws Exception {
		String[] args = getScriptArgs();
		if (args.length != 3) {
			throw new IllegalArgumentException(
				"usage: ExportRangeFidHashes.java OUT.csv START_LINEAR END_LINEAR");
		}
		long lo = Long.parseLong(args[1], 16);
		long hi = Long.parseLong(args[2], 16);
		FidService service = new FidService();
		FunctionManager fm = currentProgram.getFunctionManager();
		Listing listing = currentProgram.getListing();
		Memory mem = currentProgram.getMemory();
		AddressSetView initialized = mem.getAllInitializedAddressSet();
		int n = 0;
		try (PrintWriter w = new PrintWriter(new FileWriter(args[0]))) {
			w.println("entry,entry_linear,body_bytes,body_min_linear,body_max_linear,ranges," +
				"instructions,fid_code_units,full_hash,specific_hash,specific_extra," +
				"contains_other_entry,falls_into_next,next_entry_gap,bytes_hex");
			FunctionIterator it = fm.getFunctions(true);
			while (it.hasNext()) {
				Function f = it.next();
				long el = f.getEntryPoint().getOffset();
				if (el < lo || el > hi) {
					continue;
				}
				AddressSetView body = f.getBody();
				int insns = 0;
				boolean fallsIntoNext = false;
				InstructionIterator ii = listing.getInstructions(body, true);
				while (ii.hasNext()) {
					Instruction in = ii.next();
					insns++;
					Address ft = in.getFallThrough();
					if (ft != null && !body.contains(ft)) {
						Function g = fm.getFunctionAt(ft);
						if (g != null && !g.equals(f)) {
							fallsIntoNext = true;
						}
					}
				}
				boolean containsOther = false;
				FunctionIterator inner = fm.getFunctions(body, true);
				while (inner.hasNext()) {
					if (!inner.next().equals(f)) {
						containsOther = true;
					}
				}
				// next function entry by linear address
				long maxl = body.getMaxAddress().getOffset();
				long gap = Long.MIN_VALUE;
				FunctionIterator after = fm.getFunctions(f.getEntryPoint().add(1), true);
				if (after.hasNext()) {
					gap = after.next().getEntryPoint().getOffset() - (maxl + 1);
				}
				StringBuilder hex = new StringBuilder();
				// A body reaching uninitialized memory (Ghidra's MZ loader can leave an EXE's
				// last 512-byte page uninitialized) has no bytes to read or hash: its row keeps
				// the entry and flags, with empty hashes and bytes.
				boolean readable = initialized.contains(body);
				for (AddressRange r : readable ? body : new AddressSet()) {
					byte[] b = new byte[(int) r.getLength()];
					mem.getBytes(r.getMinAddress(), b);
					for (byte x : b) {
						hex.append(String.format("%02x", x & 0xff));
					}
				}
				FidHashQuad q = readable ? service.hashFunction(f) : null;
				w.println(f.getEntryPoint() + "," + Long.toHexString(el) + "," +
					body.getNumAddresses() + "," +
					Long.toHexString(body.getMinAddress().getOffset()) + "," +
					Long.toHexString(maxl) + "," + body.getNumAddressRanges() + "," + insns + "," +
					(q == null ? "" : Short.toString(q.getCodeUnitSize())) + "," +
					(q == null ? "" : String.format("%016x", q.getFullHash())) + "," +
					(q == null ? "" : String.format("%016x", q.getSpecificHash())) + "," +
					(q == null ? "" : Byte.toString(q.getSpecificHashAdditionalSize())) + "," +
					containsOther + "," + fallsIntoNext + "," +
					(gap == Long.MIN_VALUE ? "" : Long.toString(gap)) + "," + hex);
				n++;
			}
		}
		println("EXPORTRANGEFIDHASHES OK n=" + n);
	}
}
