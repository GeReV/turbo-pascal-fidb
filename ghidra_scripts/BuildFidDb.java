// BuildFidDb — build a Function ID database (.fidb) from the programs of a Ghidra project.
//
// Why it exists: CreateMultipleLibraries.java does this job but through ask* dialogs and
// the user's FID preferences; neither works headless. This is the same ingest
// (FidService.createNewLibraryFromPrograms) driven by arguments, plus three things the stock
// script lacks: a function filter (only IMPORTED names from chosen units may enter), a
// compaction to a fresh file (the RepackFid.java table copy), and a sentinel so a caller can
// tell success from a swallowed exception (headless exits 0 even when a script throws).
//
// Args:  BuildFidDb.java ROOT WORKFILE REPACKED UNITS COMMON EXCLUDE [LIBRARIES]
//   ROOT      project folder holding the libraries, e.g. "/" or "/Borland"
//   WORKFILE  scratch .fidb to create (must not exist) and ingest into
//   REPACKED  final compacted .fidb to write (must not exist); the caller renames it into place
//   UNITS     comma list of allowed units (the part of "Unit.Name" before the first '.'),
//             (entries trimmed; a list with no unit is an error), or "ALL" for every IMPORTED
//             function
//   COMMON    common-symbols file (one symbol per line), or "NONE"
//   EXCLUDE   collision-exclusion file, or "NONE": lines "family/version/variant<TAB>name<TAB>
//             full hash (16 hex digits)" (scripts/fidcollisions). A function of that library
//             with that name AND that FID full hash does not enter (counted "collision").
//   LIBRARIES optional comma list of "family/version/variant" library folders to build; the
//             others under ROOT are left out. A listed library with no folder is an ERROR
//             (a typo must not silently build a smaller database). Omitted or "ALL" = every one.
//
// Library identity comes from the folder path below ROOT, exactly three levels:
//   ROOT/<family>/<version>/<variant>/<programs...>   (programs may sit in deeper subfolders)
// CreateMultipleLibraries uses four path elements (compiler/project/version/options); this
// plan's layout has three, so family=level 1, version=level 2, variant=level 3. A program
// at any other depth under ROOT is an ERROR (it would otherwise be silently left out).
// The language is the programs' own: every program of a library must share one language,
// which becomes the library's language (FidFilter built from it).
//
// What may enter (the function filter, a Predicate<Pair<Function,FidHashQuad>>):
//   * the function's symbol source must be SourceType.IMPORTED, and
//   * when UNITS is given, its unit must be in the set;
//   * its (library, name, full hash) must not be listed in EXCLUDE.
// FID itself already drops (before the filter runs) functions whose symbol is DEFAULT
// (FUN_xxx), thunks, and bodies shorter than 4 code units (FAILS_MINIMUM_SHORTHASH_LENGTH);
// those are reported from the FidPopulateResult dispositions.
//
// Emptiness is an error: the finished file having 0 functions, or any unit in UNITS
// contributing 0 functions to it, fails with "BUILDFIDDB FAILED: ..." (no OK line).
// Child-call relations to callees that did not enter (excluded by the filter) are dropped
// by FID itself (FidServiceLibraryIngest.addChildRelations: no FunctionRow, no ChildRow).
//
// Exit contract: headless exits 0 even when a script throws, so on success this prints the
// last line "BUILDFIDDB OK libraries=N functions=N nonimported=N otherunit=N tooshort=N
// duplicate=N thunk=N collision=N"; the counts of libraries/functions are re-read from the REPACKED file.
// On any exception it prints "BUILDFIDDB FAILED: ..." and does not print the OK line.
//@category TpFidb

import java.io.*;
import java.util.*;
import java.util.function.Predicate;

import db.*;
import generic.stl.Pair;
import ghidra.app.script.GhidraScript;
import ghidra.feature.fid.db.*;
import ghidra.feature.fid.hash.FidHashQuad;
import ghidra.feature.fid.service.*;
import ghidra.feature.fid.service.FidPopulateResult.Disposition;
import ghidra.framework.model.*;
import ghidra.framework.store.db.PackedDBHandle;
import ghidra.framework.store.db.PackedDatabase;
import ghidra.program.database.ProgramContentHandler;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

public class BuildFidDb extends GhidraScript {

	private static final int DEPTH = 3;

	private Set<String> units = null; // null: any unit
	private int nonImported = 0;
	private int otherUnit = 0;

	@Override
	public void run() throws Exception {
		try {
			build();
		}
		catch (Throwable t) {
			println("BUILDFIDDB FAILED: " + t);
			t.printStackTrace();
		}
	}

	private void build() throws Exception {
		String[] args = getScriptArgs();
		if (args.length != 6 && args.length != 7) {
			throw new IllegalArgumentException(
				"usage: BuildFidDb.java ROOT WORKFILE REPACKED UNITS COMMON EXCLUDE [LIBRARIES]");
		}
		Set<String> only = null;
		if (args.length == 7 && !args[6].equals("ALL")) {
			only = new LinkedHashSet<>();
			for (String l : args[6].split(",")) {
				if (!l.trim().isEmpty()) {
					if (l.trim().split("/").length != DEPTH) {
						throw new IllegalArgumentException("bad LIBRARIES entry: '" + l + "'");
					}
					only.add(l.trim());
				}
			}
			if (only.isEmpty()) {
				throw new IllegalArgumentException("LIBRARIES lists no library: '" + args[6] + "'");
			}
		}
		if (!args[5].equals("NONE")) {
			exclude = new HashSet<>();
			for (String line : readLines(new File(args[5]))) {
				if (line.trim().isEmpty()) {
					continue;
				}
				String[] f = line.split("\t");
				if (f.length != 3 || f[0].split("/").length != 3 || !f[2].matches("[0-9a-f]{16}")) {
					throw new IllegalArgumentException("bad EXCLUDE line: '" + line + "'");
				}
				exclude.add(line);
			}
		}
		String rootPath = args[0];
		File work = new File(args[1]);
		File repacked = new File(args[2]);
		if (!args[3].equals("ALL")) {
			units = new LinkedHashSet<>();
			for (String u : args[3].split(",")) {
				if (!u.trim().isEmpty()) {
					units.add(u.trim());
				}
			}
			if (units.isEmpty()) {
				throw new IllegalArgumentException("UNITS lists no unit: '" + args[3] + "'");
			}
		}
		List<String> commonSymbols = args[4].equals("NONE") ? null : readLines(new File(args[4]));
		if (work.exists() || repacked.exists()) {
			throw new IllegalStateException("scratch/output file already exists: " + work +
				" / " + repacked);
		}

		ProjectData data = state.getProject().getProjectData();
		DomainFolder root = rootPath.equals("/") ? data.getRootFolder() : data.getFolder(rootPath);
		if (root == null) {
			throw new IllegalArgumentException("no such project folder: " + rootPath);
		}

		// Collect library folders (exactly DEPTH below root) and refuse stray programs.
		List<String[]> libNames = new ArrayList<>();
		List<DomainFolder> libFolders = new ArrayList<>();
		List<String> stray = new ArrayList<>();
		walk(root, new ArrayList<>(), libNames, libFolders, stray);
		if (!stray.isEmpty()) {
			throw new IllegalStateException(
				"programs not at depth " + DEPTH + " (family/version/variant) under " + rootPath +
					": " + stray);
		}
		if (only != null) {
			Set<String> found = new LinkedHashSet<>();
			for (int i = libNames.size() - 1; i >= 0; i--) {
				String key = String.join("/", libNames.get(i));
				if (only.contains(key)) {
					found.add(key);
				}
				else {
					libNames.remove(i);
					libFolders.remove(i);
				}
			}
			Set<String> missing = new LinkedHashSet<>(only);
			missing.removeAll(found);
			if (!missing.isEmpty()) {
				throw new IllegalArgumentException(
					"LIBRARIES names no library folder under " + rootPath + ": " + missing);
			}
		}
		if (libFolders.isEmpty()) {
			throw new IllegalStateException("no library folders with programs under " + rootPath);
		}

		FidFileManager mgr = FidFileManager.getInstance();
		FidService service = new FidService();
		int libraries = 0;
		int tooShort = 0;
		int duplicate = 0;
		int thunk = 0;
		int noSymbol = 0;
		FidFile fidFile = null;
		try {
			mgr.createNewFidDatabase(work);
			for (FidFile f : mgr.getUserAddedFiles()) {
				if (f.getPath().equals(work.getAbsolutePath())) {
					fidFile = f;
				}
			}
			if (fidFile == null) {
				throw new IllegalStateException("new fidb not registered: " + work);
			}
			FidDB fidDb = fidFile.getFidDB(true);
			try {
				for (int i = 0; i < libFolders.size(); i++) {
					String[] n = libNames.get(i);
					List<DomainFile> programs = new ArrayList<>();
					findPrograms(programs, libFolders.get(i));
					String langId = commonLanguage(programs, n);
					nonImported = 0;
					otherUnit = 0;
					currentLib = String.join("/", n);
					Predicate<Pair<Function, FidHashQuad>> filter = this::accept;
					FidPopulateResult res = service.createNewLibraryFromPrograms(fidDb, n[0], n[1],
						n[2], programs, filter, new FidFilter(langId, "", ""), null, commonSymbols,
						TaskMonitor.DUMMY);
					if (res == null) {
						throw new IllegalStateException(
							"no program of library " + String.join(":", n) + " passed the " +
								langId + " filter");
					}
					Map<Disposition, Integer> d = res.getFailures();
					println("BUILDFIDDB LIB " + String.join(":", n) + " lang=" + langId +
						" visited=" + res.getTotalAttempted() + " added=" + res.getTotalAdded() +
						" " + d);
					libraries++;
					tooShort += d.get(Disposition.FAILS_MINIMUM_SHORTHASH_LENGTH);
					duplicate += d.get(Disposition.DUPLICATE_INFO);
					thunk += d.get(Disposition.IS_THUNK);
					// DEFAULT-named (FUN_xxx) functions are rejected by FID before the filter
					noSymbol += d.get(Disposition.NO_DEFINED_SYMBOL);
					// the filter's own rejections are counted in nonImported/otherUnit; carry
					// them into the totals below
					totalNonImported += nonImported;
					totalOtherUnit += otherUnit;
				}
				fidDb.saveDatabase("Saving", TaskMonitor.DUMMY);
			}
			finally {
				fidDb.close();
			}
			repack(work, repacked);
		}
		finally {
			if (fidFile != null) {
				mgr.removeUserFile(fidFile);
			}
			work.delete();
		}

		// Re-read the compacted file: the counts we report are the file's, not our tallies.
		Map<String, Integer> perUnit = new TreeMap<>();
		int[] counts = countFile(mgr, repacked, perUnit);
		if (units != null) {
			List<String> empty = new ArrayList<>();
			for (String u : units) {
				if (!perUnit.containsKey(u) && !collidedUnits.contains(u)) {
					empty.add(u);
				}
			}
			if (!empty.isEmpty()) {
				throw new IllegalStateException("unit(s) listed in --units contributed 0 " +
					"functions to the database: " + String.join(",", empty) + " (contributed: " +
					perUnit + ")");
			}
		}
		if (counts[1] == 0) {
			throw new IllegalStateException("the finished database has 0 functions (nothing " +
				"IMPORTED-named passed the filters; were names stamped by fidimport, and do " +
				"--units match the 'Unit' part of 'Unit.Name'?)");
		}
		println("BUILDFIDDB OK libraries=" + counts[0] + " functions=" + counts[1] +
			" nonimported=" + (totalNonImported + noSymbol) + " otherunit=" + totalOtherUnit +
			" tooshort=" + tooShort + " duplicate=" + duplicate + " thunk=" + thunk +
			" collision=" + collision);
	}

	private int totalNonImported = 0;
	private int totalOtherUnit = 0;
	private Set<String> exclude = null; // "library\tname\thash" lines
	private String currentLib = "";
	private int collision = 0;
	// units with a collision-excluded function: not "empty" for the --units typo check
	private Set<String> collidedUnits = new HashSet<>();

	/** The function filter: IMPORTED names only, and only from the allowed units. */
	private boolean accept(Pair<Function, FidHashQuad> p) {
		Function f = p.first;
		if (f.getSymbol().getSource() != SourceType.IMPORTED) {
			nonImported++;
			return false;
		}
		if (units != null) {
			String name = f.getName();
			int dot = name.indexOf('.');
			String unit = (dot < 0) ? "" : name.substring(0, dot);
			if (!units.contains(unit)) {
				otherUnit++;
				return false;
			}
		}
		if (exclude != null && p.second != null && exclude.contains(currentLib + "\t" +
			f.getName() + "\t" + String.format("%016x", p.second.getFullHash()))) {
			collision++;
			int d = f.getName().indexOf('.');
			collidedUnits.add(d < 0 ? "" : f.getName().substring(0, d));
			return false;
		}
		return true;
	}

	private void walk(DomainFolder folder, List<String> path, List<String[]> libNames,
			List<DomainFolder> libFolders, List<String> stray) throws CancelledException {
		monitor.checkCancelled();
		List<DomainFile> here = new ArrayList<>();
		for (DomainFile f : folder.getFiles()) {
			if (f.getContentType().equals(ProgramContentHandler.PROGRAM_CONTENT_TYPE)) {
				here.add(f);
			}
		}
		if (path.size() > DEPTH) {
			return; // handled by the library folder's own findPrograms
		}
		if (path.size() == DEPTH) {
			// a library folder: its programs (and any below it) are the library
			List<DomainFile> all = new ArrayList<>();
			findPrograms(all, folder);
			if (!all.isEmpty()) {
				libNames.add(path.toArray(new String[0]));
				libFolders.add(folder);
			}
			return;
		}
		for (DomainFile f : here) {
			stray.add(f.getPathname());
		}
		for (DomainFolder sub : folder.getFolders()) {
			List<String> p = new ArrayList<>(path);
			p.add(sub.getName());
			walk(sub, p, libNames, libFolders, stray);
		}
	}

	private void findPrograms(List<DomainFile> out, DomainFolder folder) throws CancelledException {
		for (DomainFile f : folder.getFiles()) {
			monitor.checkCancelled();
			if (f.getContentType().equals(ProgramContentHandler.PROGRAM_CONTENT_TYPE)) {
				out.add(f);
			}
		}
		for (DomainFolder sub : folder.getFolders()) {
			findPrograms(out, sub);
		}
	}

	/** The one language ID all programs of a library share (throws if they differ). */
	private String commonLanguage(List<DomainFile> programs, String[] lib) throws Exception {
		String lang = null;
		for (DomainFile df : programs) {
			DomainObject obj = df.getDomainObject(this, false, false, TaskMonitor.DUMMY);
			try {
				String id = ((Program) obj).getLanguageID().getIdAsString();
				if (lang == null) {
					lang = id;
				}
				else if (!lang.equals(id)) {
					throw new IllegalStateException("library " + String.join(":", lib) +
						" mixes languages " + lang + " and " + id);
				}
			}
			finally {
				obj.release(this);
			}
		}
		return lang;
	}

	/** RepackFid.java's table-by-table copy, into a fresh packed file. */
	private void repack(File in, File out) throws Exception {
		PackedDatabase pdb = PackedDatabase.getPackedDatabase(in, false, TaskMonitor.DUMMY);
		DBHandle handle = null;
		PackedDBHandle newHandle = null;
		try {
			handle = pdb.open(TaskMonitor.DUMMY);
			newHandle = new PackedDBHandle(pdb.getContentType());
			for (Table t : handle.getTables()) {
				long tx = newHandle.startTransaction();
				Table nt = newHandle.createTable(t.getName(), t.getSchema(), t.getIndexedColumns());
				RecordIterator it = t.iterator();
				while (it.hasNext()) {
					nt.putRecord(it.next());
				}
				newHandle.endTransaction(tx, true);
			}
			newHandle.saveAs(pdb.getContentType(), out.getParentFile(), out.getName(),
				TaskMonitor.DUMMY);
		}
		finally {
			if (newHandle != null) {
				newHandle.close();
			}
			if (handle != null) {
				handle.close();
			}
			pdb.dispose();
		}
	}

	/** {libraries, functions} of a finished fidb. */
	private int[] countFile(FidFileManager mgr, File file, Map<String, Integer> perUnit)
			throws Exception {
		FidFile ff = mgr.addUserFidFile(file);
		if (ff == null) {
			throw new IllegalStateException("repacked file is not a valid fidb: " + file);
		}
		try (FidDB db = ff.getFidDB(false)) {
			int libs = db.getAllLibraries().size();
			List<FunctionRecord> all = db.findFunctionsByNameRegex(".*");
			for (FunctionRecord fr : all) {
				String n = fr.getName();
				int dot = n.indexOf('.');
				perUnit.merge(dot < 0 ? "" : n.substring(0, dot), 1, Integer::sum);
			}
			return new int[] { libs, all.size() };
		}
		finally {
			mgr.removeUserFile(ff);
		}
	}

	private static List<String> readLines(File f) throws IOException {
		List<String> out = new ArrayList<>();
		try (BufferedReader r = new BufferedReader(new FileReader(f))) {
			String line;
			while ((line = r.readLine()) != null) {
				if (!line.isEmpty()) {
					out.add(line);
				}
			}
		}
		return out;
	}
}
