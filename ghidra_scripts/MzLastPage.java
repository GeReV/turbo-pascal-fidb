// MzLastPage — load the last 512-byte page of an MZ image that Ghidra's MzLoader drops.
//
// Why it exists: in the MZ header, e_cp counts 512-byte pages and e_cblp is the number of
// bytes used in the last one, with 0 meaning the WHOLE page (DOS loads it). Ghidra's MzLoader
// (ghidra/app/util/opinion/MzLoader.java, Base-src.zip of the pinned Ghidra) computes the
// image end as pagesToBytes(e_cp - 1) + e_cblp, so when e_cblp == 0 the last page's 512 real
// bytes are left out: they become an uninitialized block ("CODE_<n>u"), or part of the
// minimum-allocation "DATA" block, or no block at all. Measured 2026-12-08 on the probe set:
// TP 6.0 PROBE87 (e_cp 34, e_cblp 0: 107e:3870.. uninitialized, three System seeds there),
// TP 7.0 PROBEOVR and TP 7.01 PROBEUNI. Any real target whose size is a multiple of 512 loses
// code the same way. This does not patch Ghidra: it runs as the first headless -preScript of
// fidimport, before seeding and analysis, and writes the file's bytes into those addresses.
//
// Args:  MzLastPage.java EXE LEDGER.csv
//   EXE         the imported file (its header and last page are re-read from disk)
//   LEDGER.csv  appended to (address,old_name,new_name,created,note; header written if new):
//               one row "mz: initialized N bytes A..B from file offset 0xO (e_cblp=0: the
//               last page is full)" when it changes memory, none otherwise.
// Permissions: restored bytes take the read/write/execute of the image block ending where
//   MzLoader stopped (CODE_<n>u is made without execute; a new block would have none).
// Range: file [(e_cp-1)*512, min(e_cp*512, file length)), at load-module linear address
//   0x10000 + (file offset - e_cparhdr*16) (Ghidra's MZ load segment 1000). Uninitialized
//   blocks there are split to the range and converted; addresses in no block get a new block
//   named "<previous block>_lastpage"; an already initialized byte must equal the file's.
// Relocations: every MZ relocation whose word lies (even partly) in the restored range is then
//   re-applied as MzLoader does (its own write failed on uninitialized memory), one ledger row
//   each ("mz: relocation applied at A: segment word 0xW + 1000 = 0xV"). Measured: 7.0 PROBEOVR
//   has two (008b:0abe and 008b:0add, map segment:offset, in System entry 169).
//   Ghidra's relocation table keeps MzLoader's FAILURE rows for them.
// Brackets: the initialized address count must rise by exactly N, and every in-range
//   relocation must be applied and read back, or it THROWS.
// On ANY exception: prints "MZLASTPAGE FAILED: ..." and sets ABORT_AND_DELETE (needs
// -okToDelete), like SeedFunctions. On success prints
// "MZLASTPAGE OK initialized=N relocated=R".
//@category TpFidb

import java.io.*;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.List;

import ghidra.app.util.headless.HeadlessScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.address.SegmentedAddressSpace;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;

public class MzLastPage extends HeadlessScript {

	private static final long LOAD_LINEAR = 0x10000;
	private static final int LOAD_SEG = 0x1000;  // MzLoader.INITIAL_SEGMENT_VAL

	@Override
	public void run() throws Exception {
		try {
			fix();
		}
		catch (Throwable e) {
			println("MZLASTPAGE FAILED: " + e);
			e.printStackTrace();
			setHeadlessContinuationOption(HeadlessContinuationOption.ABORT_AND_DELETE);
		}
	}

	private static int u16(byte[] b, int o) {
		return (b[o] & 0xff) | ((b[o + 1] & 0xff) << 8);
	}

	private void fix() throws Exception {
		String[] args = getScriptArgs();
		if (args.length != 2) {
			throw new IllegalArgumentException("usage: MzLastPage.java EXE LEDGER.csv");
		}
		byte[] file = Files.readAllBytes(new File(args[0]).toPath());
		File ledgerFile = new File(args[1]);
		if (file.length < 0x1C || !((file[0] == 'M' && file[1] == 'Z') ||
			(file[0] == 'Z' && file[1] == 'M'))) {
			throw new IllegalArgumentException(args[0] + ": not an MZ executable");
		}
		int cblp = u16(file, 2);
		int cp = u16(file, 4);
		long hdr = u16(file, 8) * 16L;
		long ghidraEnd = (cp - 1) * 512L + cblp;    // MzLoader's endOffset
		long trueEnd = Math.min(cp * 512L, file.length);
		if (cblp != 0 || cp == 0 || trueEnd <= ghidraEnd || ghidraEnd < hdr) {
			println("MZLASTPAGE OK initialized=0 relocated=0");
			return;
		}
		long lo = LOAD_LINEAR + ghidraEnd - hdr;    // linear, inclusive
		long hi = LOAD_LINEAR + trueEnd - hdr;      // linear, exclusive
		Memory mem = currentProgram.getMemory();
		// the restored bytes are image bytes: they take the permissions of the image block
		// that ends where MzLoader stopped (its CODE blocks are read/write/execute), not
		// those of an uninitialized CODE_<n>u (no execute) or DATA block
		MemoryBlock image = blockAtLinear(mem, lo - 1);
		if (image == null || !image.isInitialized()) {
			throw new IllegalStateException("no initialized image block ends before linear " +
				Long.toHexString(lo));
		}
		long initBefore = mem.getAllInitializedAddressSet().getNumAddresses();
		long newly = 0;
		Address first = null;
		Address last = null;
		long pos = lo;
		while (pos < hi) {
			MemoryBlock b = blockAtLinear(mem, pos);
			Address at;
			long end;
			if (b == null) {
				MemoryBlock prev = blockAtLinear(mem, pos - 1);
				if (prev == null) {
					throw new IllegalStateException("no block at or before linear " +
						Long.toHexString(pos));
				}
				end = hi;
				MemoryBlock next = nextBlockAfter(mem, pos);
				if (next != null) {
					end = Math.min(end, next.getStart().getOffset());
				}
				at = prev.getStart().add(pos - prev.getStart().getOffset());
				MemoryBlock nb = mem.createInitializedBlock(prev.getName() + "_lastpage", at,
					end - pos, (byte) 0, monitor, false);
				likeImage(nb, image);
				newly += end - pos;
			}
			else {
				long bs = b.getStart().getOffset();
				long be = b.getEnd().getOffset() + 1;
				end = Math.min(be, hi);
				at = b.getStart().add(pos - bs);
				if (!b.isInitialized()) {
					if (bs < pos) {
						mem.split(b, at);
						b = mem.getBlock(at);
					}
					if (end < be) {
						mem.split(b, b.getStart().add(end - pos));
						b = mem.getBlock(at);
					}
					likeImage(mem.convertToInitialized(b, (byte) 0), image);
					newly += end - pos;
				}
				else {
					byte[] have = new byte[(int) (end - pos)];
					mem.getBytes(at, have);
					for (int i = 0; i < have.length; i++) {
						if (have[i] != file[(int) (pos - lo + ghidraEnd) + i]) {
							throw new IllegalStateException("initialized byte at " + at.add(i) +
								" differs from the file");
						}
					}
				}
			}
			int from = (int) (pos - lo + ghidraEnd);
			mem.setBytes(at, file, from, (int) (end - pos));
			if (first == null) {
				first = at;
			}
			last = at.add(end - pos - 1);
			pos = end;
		}
		long initAfter = mem.getAllInitializedAddressSet().getNumAddresses();
		if (initAfter - initBefore != newly) {
			throw new IllegalStateException("initialized count bracket broken: before=" +
				initBefore + " after=" + initAfter + " expected +" + newly);
		}

		// Re-apply the MZ relocations whose 16-bit word lies (even partly) in the restored
		// bytes, exactly as MzLoader.getRelocationFixups/processRelocations do: entry (off, seg)
		// at e_lfarlc, e_crlc entries; address (1000 + seg):off; file word at
		// seg*16 + off + e_cparhdr*16; written value (1000 + word) & 0xFFFF. MzLoader's own
		// setShort failed there (uninitialized memory), so the page holds the raw file word.
		int crlc = u16(file, 6);
		int lfarlc = u16(file, 0x18);
		SegmentedAddressSpace sp =
			(SegmentedAddressSpace) currentProgram.getAddressFactory().getDefaultAddressSpace();
		List<String> applied = new ArrayList<>();
		int inRange = 0;
		for (int i = 0; i < crlc; i++) {
			int at = lfarlc + 4 * i;
			if (at + 4 > file.length) {
				throw new IllegalStateException("relocation " + i + " at file offset 0x" +
					Integer.toHexString(at) + " is past the end of the file");
			}
			int off = u16(file, at);
			int seg = u16(file, at + 2);
			long fo = seg * 16L + off + hdr;
			if (fo + 2 <= ghidraEnd || fo >= trueEnd) {
				continue;
			}
			inRange++;
			if (fo + 2 > file.length) {
				throw new IllegalStateException("relocation word at file offset 0x" +
					Long.toHexString(fo) + " is past the end of the file");
			}
			int value = (LOAD_SEG + u16(file, (int) fo)) & 0xffff;
			Address ra = sp.getAddress((LOAD_SEG + seg) & 0xffff, off);
			mem.setShort(ra, (short) value);
			if ((mem.getShort(ra) & 0xffff) != value) {
				throw new IllegalStateException("relocated word at " + ra + " did not stick");
			}
			applied.add(ra + ",,,0,mz: relocation applied at " + ra + ": segment word 0x" +
				String.format("%04x", u16(file, (int) fo)) + " + 1000 = 0x" +
				String.format("%04x", value));
		}
		if (applied.size() != inRange) {
			throw new IllegalStateException("relocation bracket broken: in range=" + inRange +
				" applied=" + applied.size());
		}

		if (newly > 0 || !applied.isEmpty()) {
			boolean newLedger = !ledgerFile.exists() || ledgerFile.length() == 0;
			try (PrintWriter led = new PrintWriter(new FileWriter(ledgerFile, true))) {
				if (newLedger) {
					led.println("address,old_name,new_name,created,note");
				}
				if (newly > 0) {
					led.println(first + ",,,0,mz: initialized " + newly + " bytes " + first +
						".." + last + " from file offset 0x" + Long.toHexString(ghidraEnd) +
						" (e_cblp=0: the last page is full)");
				}
				for (String row : applied) {
					led.println(row);
				}
			}
		}
		println("MZLASTPAGE OK initialized=" + newly + " relocated=" + applied.size());
	}

	private static void likeImage(MemoryBlock b, MemoryBlock image) {
		b.setPermissions(image.isRead(), image.isWrite(), image.isExecute());
	}

	private MemoryBlock blockAtLinear(Memory mem, long linear) {
		AddressSpace space = currentProgram.getAddressFactory().getDefaultAddressSpace();
		for (MemoryBlock b : mem.getBlocks()) {
			if (b.getStart().getAddressSpace().equals(space) &&
				b.getStart().getOffset() <= linear && linear <= b.getEnd().getOffset()) {
				return b;
			}
		}
		return null;
	}

	private MemoryBlock nextBlockAfter(Memory mem, long linear) {
		AddressSpace space = currentProgram.getAddressFactory().getDefaultAddressSpace();
		MemoryBlock best = null;
		for (MemoryBlock b : mem.getBlocks()) {
			long s = b.getStart().getOffset();
			if (b.getStart().getAddressSpace().equals(space) && s > linear &&
				(best == null || s < best.getStart().getOffset())) {
				best = b;
			}
		}
		return best;
	}
}
