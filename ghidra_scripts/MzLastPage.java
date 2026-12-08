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
// Range: file [(e_cp-1)*512, min(e_cp*512, file length)), at load-module linear address
//   0x10000 + (file offset - e_cparhdr*16) (Ghidra's MZ load segment 1000). Uninitialized
//   blocks there are split to the range and converted; addresses in no block get a new block
//   named "<previous block>_lastpage"; an already initialized byte must equal the file's.
// Bracket: the initialized address count must rise by exactly N, or it THROWS.
// On ANY exception: prints "MZLASTPAGE FAILED: ..." and sets ABORT_AND_DELETE (needs
// -okToDelete), like SeedFunctions. On success prints "MZLASTPAGE OK initialized=N".
//@category TpFidb

import java.io.*;
import java.nio.file.Files;

import ghidra.app.util.headless.HeadlessScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;

public class MzLastPage extends HeadlessScript {

	private static final long LOAD_LINEAR = 0x10000;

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
			println("MZLASTPAGE OK initialized=0");
			return;
		}
		long lo = LOAD_LINEAR + ghidraEnd - hdr;    // linear, inclusive
		long hi = LOAD_LINEAR + trueEnd - hdr;      // linear, exclusive
		Memory mem = currentProgram.getMemory();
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
				mem.createInitializedBlock(prev.getName() + "_lastpage", at, end - pos,
					(byte) 0, monitor, false);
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
					mem.convertToInitialized(b, (byte) 0);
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
		if (newly > 0) {
			boolean newLedger = !ledgerFile.exists() || ledgerFile.length() == 0;
			try (PrintWriter led = new PrintWriter(new FileWriter(ledgerFile, true))) {
				if (newLedger) {
					led.println("address,old_name,new_name,created,note");
				}
				led.println(first + ",,,0,mz: initialized " + newly + " bytes " + first + ".." +
					last + " from file offset 0x" + Long.toHexString(ghidraEnd) +
					" (e_cblp=0: the last page is full)");
			}
		}
		println("MZLASTPAGE OK initialized=" + newly);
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
