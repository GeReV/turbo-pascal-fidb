// ExportFidMatches — attach ONE fidb, run Function ID on the current program, export matches.
//
// Why it exists: validating a FidDb means asking "which functions of a held-out program did
// FID name, and with what library?". The stock analyzer only leaves that behind as labels,
// bookmarks and plate comments, and it also consults every FidDb Ghidra ships or the user
// ever attached, so a stray library could contribute matches and flatter the result. This
// script (1) deactivates every known FidFile except the one given, logging the active set,
// (2) runs the analyzer's own code path (FidService.processProgram with the analyzer's
// default thresholds, then ApplyFidEntriesCommand — exactly what FidAnalyzer.added does once
// canProcess and isFullExecutable pass), (3) writes one row per function FID had a candidate
// for, and (4) restores the FidFile preferences it changed (they persist in the user's
// Ghidra settings), even on failure.
//
// What the analyzer does with several candidates (read from ApplyFidEntriesCommand):
//  - all candidate names equal (up to a leading '_'): one name is applied, as an ANALYSIS label
//    plus a "Function ID Analyzer" bookmark. Several libraries may be behind it.
//  - several distinct names but one is "most optimistic": that one is applied.
//  - several distinct names and the overall score is below the multi-match threshold (30):
//    NOTHING is applied, no bookmark.
//  - several distinct names above the threshold: ALL names are added as labels, a
//    "Function ID Conflict" bookmark is set and the primary label becomes "FID_conflict:...".
//    We treat that as "applied none": matched_name stays empty and the names are candidates.
//  - nothing is applied at a function that already has an IMPORTED/USER_DEFINED symbol.
//
// Args:  ExportFidMatches.java OUT.csv FILE.fidb
// Output header: address,matched_name,libraries,candidates
//   matched_name  the applied name, or empty when FID had candidates but applied none
//   libraries     ';'-joined family/version/variant of the candidates named matched_name
//   candidates    ';'-joined distinct candidate names (FID's raw match list)
// Prints "FIDFILE ..." lines (the active set) and "EXPORTFIDMATCHES OK ..." on success; on
// failure prints "EXPORTFIDMATCHES FAILED: ..." (headless exits 0 either way).
//@category TpFidb

import java.io.*;
import java.util.*;

import ghidra.app.script.GhidraScript;
import ghidra.feature.fid.cmd.ApplyFidEntriesCommand;
import ghidra.feature.fid.db.*;
import ghidra.feature.fid.service.*;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.*;

public class ExportFidMatches extends GhidraScript {

	@Override
	public void run() throws Exception {
		try {
			export();
		}
		catch (Throwable t) {
			println("EXPORTFIDMATCHES FAILED: " + t);
			t.printStackTrace();
		}
	}

	private void export() throws Exception {
		String[] args = getScriptArgs();
		if (args.length != 2) {
			throw new IllegalArgumentException("usage: ExportFidMatches.java OUT.csv FILE.fidb");
		}
		FidFileManager mgr = FidFileManager.getInstance();
		Map<FidFile, Boolean> was = new LinkedHashMap<>();
		for (FidFile f : mgr.getFidFiles()) {
			was.put(f, f.isActive());
		}
		FidFile mine = mgr.addUserFidFile(new File(args[1]).getAbsoluteFile());
		if (mine == null) {
			throw new IllegalStateException("not a valid fidb: " + args[1]);
		}
		try {
			for (FidFile f : mgr.getFidFiles()) {
				f.setActive(f.equals(mine));
			}
			int active = 0;
			for (FidFile f : mgr.getFidFiles()) {
				println("FIDFILE " + (f.isActive() ? "ACTIVE" : "inactive") + " " + f.getPath());
				if (f.isActive()) {
					active++;
				}
			}
			if (active != 1 || !mine.isActive()) {
				throw new IllegalStateException("expected exactly the given fidb active, got " + active);
			}
			run(args[0]);
		}
		finally {
			mgr.removeUserFile(mine);
			for (Map.Entry<FidFile, Boolean> e : was.entrySet()) {
				e.getKey().setActive(e.getValue());
			}
		}
	}

	private void run(String outPath) throws Exception {
		Program program = currentProgram;
		FidService service = new FidService();
		FidProgramID pid = new FidProgramID(program, false);
		if (!service.canProcess(pid)) {
			throw new IllegalStateException("no active FidDb can process " + program.getLanguageID());
		}
		float score = service.getDefaultScoreThreshold();
		float multi = service.getDefaultMultiNameThreshold();
		println("FID thresholds: score=" + score + " multi=" + multi);

		// raw candidates per function, straight from the seeker
		Map<Address, List<String[]>> raw = new TreeMap<>();   // addr -> [name, library]
		try (FidQueryService qs = service.openFidQueryService(pid, false)) {
			List<FidSearchResult> results = service.processProgram(program, qs, score, monitor);
			for (FidSearchResult r : results) {
				if (r.function.isThunk() || r.matches.isEmpty()) {
					continue;
				}
				Address a = r.function.getEntryPoint();
				List<String[]> l = new ArrayList<>();
				for (FidMatch m : r.matches) {
					LibraryRecord lib = m.getLibraryRecord();
					l.add(new String[] { m.getFunctionRecord().getName(),
						lib.getLibraryFamilyName() + "/" + lib.getLibraryVersion() + "/" +
							lib.getLibraryVariant() });
				}
				raw.put(a, l);
			}
		}

		// let the analyzer's command decide what to apply
		int tx = program.startTransaction("Function ID");
		boolean ok = false;
		try {
			ApplyFidEntriesCommand cmd =
				new ApplyFidEntriesCommand(program.getMemory().getExecuteSet(), score, multi,
					false, true, false);
			if (!cmd.applyTo(program, monitor)) {
				throw new IllegalStateException("ApplyFidEntriesCommand failed");
			}
			ok = true;
		}
		finally {
			program.endTransaction(tx, ok);
		}

		BookmarkManager bm = program.getBookmarkManager();
		SymbolTable st = program.getSymbolTable();
		int applied = 0;
		try (PrintWriter w = new PrintWriter(new FileWriter(outPath))) {
			w.println("address,matched_name,libraries,candidates");
			for (Map.Entry<Address, List<String[]>> e : raw.entrySet()) {
				Address a = e.getKey();
				Set<String> names = new TreeSet<>();
				for (String[] nl : e.getValue()) {
					names.add(nl[0]);
				}
				boolean hasFid = bm.getBookmark(a, BookmarkType.ANALYSIS,
					ApplyFidEntriesCommand.FID_BOOKMARK_CATEGORY) != null;
				boolean conflict = bm.getBookmark(a, BookmarkType.ANALYSIS,
					ApplyFidEntriesCommand.FIDCONFLICT_BOOKMARK_CATEGORY) != null;
				String matched = "";
				if (hasFid && !conflict) {
					// the applied label is the one analysis-sourced symbol among the candidates
					for (Symbol s : st.getSymbols(a)) {
						if (s.getSource() == SourceType.ANALYSIS && names.contains(s.getName())) {
							matched = s.getName();
							break;
						}
					}
					if (matched.isEmpty()) {
						// '_'-prefix variants are folded by the analyzer; accept the bare form
						for (Symbol s : st.getSymbols(a)) {
							if (s.getSource() == SourceType.ANALYSIS) {
								String n = s.getName();
								if (names.contains(n) || names.contains("_" + n) ||
									names.contains("__" + n)) {
									matched = n;
									break;
								}
							}
						}
					}
				}
				Set<String> libs = new TreeSet<>();
				if (!matched.isEmpty()) {
					applied++;
					for (String[] nl : e.getValue()) {
						if (nl[0].equals(matched) || nl[0].equals("_" + matched) ||
							nl[0].equals("__" + matched)) {
							libs.add(nl[1]);
						}
					}
				}
				w.println(csv(a.toString()) + "," + csv(matched) + "," +
					csv(String.join(";", libs)) + "," + csv(String.join(";", names)));
			}
		}
		println("EXPORTFIDMATCHES OK candidates=" + raw.size() + " applied=" + applied);
	}

	private static String csv(String s) {
		if (s.contains(",") || s.contains("\"") || s.contains("\n")) {
			return "\"" + s.replace("\"", "\"\"") + "\"";
		}
		return s;
	}
}
