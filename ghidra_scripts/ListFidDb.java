// ListFidDb — dump every library and function of a .fidb, one line each.
//
// Why it exists: the only way to know what a built FidDb actually learned is to read it
// back. FID silently skips short, duplicate and thunk functions, so the test and the
// operator both need the real list rather than the intended one.
//
// Args:  ListFidDb.java FILE.fidb
// Output (stdout, tab-separated, sorted; one FIDLIB line per library, one FIDFUNC per function):
//   FIDLIB<TAB>family<TAB>version<TAB>variant<TAB>languageID
//   FIDFUNC<TAB>family:version:variant<TAB>name<TAB>entry-offset-hex<TAB>codeUnitSize
// Last line on success: "LISTFIDDB OK libraries=N functions=N". Headless exits 0 even when
// a script throws, so callers must look for that sentinel.
//@category TpFidb

import java.io.File;
import java.util.*;

import ghidra.app.script.GhidraScript;
import ghidra.feature.fid.db.*;

public class ListFidDb extends GhidraScript {

	@Override
	public void run() throws Exception {
		try {
			list();
		}
		catch (Throwable t) {
			println("LISTFIDDB FAILED: " + t);
			t.printStackTrace();
		}
	}

	private void list() throws Exception {
		String[] args = getScriptArgs();
		if (args.length != 1) {
			throw new IllegalArgumentException("usage: ListFidDb.java FILE.fidb");
		}
		FidFileManager mgr = FidFileManager.getInstance();
		FidFile ff = mgr.addUserFidFile(new File(args[0]).getAbsoluteFile());
		if (ff == null) {
			throw new IllegalStateException("not a valid fidb: " + args[0]);
		}
		List<String> libLines = new ArrayList<>();
		List<String> funcLines = new ArrayList<>();
		try (FidDB db = ff.getFidDB(false)) {
			for (LibraryRecord lib : db.getAllLibraries()) {
				libLines.add("FIDLIB\t" + lib.getLibraryFamilyName() + "\t" +
					lib.getLibraryVersion() + "\t" + lib.getLibraryVariant() + "\t" +
					lib.getGhidraLanguageID());
			}
			for (FunctionRecord fr : db.findFunctionsByNameRegex(".*")) {
				LibraryRecord lib = db.getLibraryForFunction(fr);
				funcLines.add("FIDFUNC\t" + lib.getLibraryFamilyName() + ":" +
					lib.getLibraryVersion() + ":" + lib.getLibraryVariant() + "\t" + fr.getName() +
					"\t" + Long.toHexString(fr.getEntryPoint()) + "\t" + fr.getCodeUnitSize());
			}
		}
		finally {
			mgr.removeUserFile(ff);
		}
		Collections.sort(libLines);
		Collections.sort(funcLines);
		for (String l : libLines) {
			println(l);
		}
		for (String l : funcLines) {
			println(l);
		}
		println("LISTFIDDB OK libraries=" + libLines.size() + " functions=" + funcLines.size());
	}
}
