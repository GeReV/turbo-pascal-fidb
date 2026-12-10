// MeasureGdtApply — run Ghidra's "Apply Function Data Types" with one .gdt archive on the
// current program, and record what it did to every function whose base name the archive
// defines.
//
// Why it exists: round 3 left out of each .gdt every definition whose base name (the part of
// the FID name after the last `.`) another FID name of the library shares, on a reading of
// ApplyFunctionDataTypesCmd: it keys a program symbol by its name after the last
// non-identifier character, and a definition by its bare name, so the unit is ignored and
// Graph.Circle's definition could land on Graph3.Circle. This script measures that instead of
// reading it: it runs the command the GUI action runs (ApplyFunctionDataTypesAction:
// root category of the archive, address set null, SourceType.USER_DEFINED, alwaysReplace
// true, bookmarks true) and reads each affected function back.
//
// It MUTATES the program: run it only on a scratch import, where the mutation is the
// measurement (e.g. as the last -postScript of a -deleteProject run).
//
// Args:
//   MeasureGdtApply.java ARCHIVE.gdt OUT.csv     OUT must not exist (refused, untouched)
//
// OUT.csv: function,entry,name,signature_before,signature_after,definition_applied
//   one row per function, before or after the command, whose base name is the name of a
//   FunctionDefinition in the archive (a function the command created would make the count
//   bracket fail, so with OK every row is `existing`; the `created` form is kept defensive);
//   function   `existing` or `created` (no function at the entry before the command)
//   name       Function.getName(true) before the command (after, for a created one)
//   signature_* getPrototypeString(true, true); `(no function)` before a created one
//   definition_applied
//              the archive path(s) of the definition(s) named like the function's base name
//              (the only ones the command can apply to it) whose signature (convention,
//              return, parameter names and types by size) now equals the function's,
//              `;`-joined when several are equal; `none` when the signature did not change;
//              `none (multiple definitions)` when the command left its "Multiple Function
//              Signatures" bookmark there; `unidentified` when it changed but equals no
//              definition.
//
// Sentinels (headless exits 0 whatever a script does; callers must look for them):
//   MEASUREGDTAPPLY DEFS base=<n> definitions=<m> shared=<k>   (k: base names held by 2+
//                                                                definitions in the archive)
//   MEASUREGDTAPPLY functions before=<a> after=<b>               the program's function count
//                                                                around the command (bracket;
//                                                                unequal: FAILED, no OUT)
//   MEASUREGDTAPPLY OK functions=<N> changed=<M>                 N rows, M signature changed
//   MEASUREGDTAPPLY FAILED: <reason>                             nothing written
//   A renamed function is reported as MEASUREGDTAPPLY RENAMED <entry> <before> <after>.
//@category TpFidb

import java.io.File;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;
import java.util.*;

import ghidra.app.cmd.function.ApplyFunctionDataTypesCmd;
import ghidra.app.script.GhidraScript;
import ghidra.program.database.dtarchive.DataTypeArchiveFactory;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.*;
import ghidra.program.model.dtarchive.FileDataTypeArchive;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.SourceType;

public class MeasureGdtApply extends GhidraScript {

	private static final String BOOKMARK_CATEGORY = "Multiple Function Signatures";

	@Override
	public void run() throws Exception {
		try {
			String[] args = getScriptArgs();
			if (args.length != 2) {
				throw new IllegalArgumentException("usage: MeasureGdtApply.java ARCHIVE.gdt OUT.csv");
			}
			File gdt = new File(args[0]);
			File out = new File(args[1]);
			if (!gdt.isFile()) {
				throw new IllegalArgumentException("no such archive: " + gdt);
			}
			if (out.exists()) {
				throw new IllegalArgumentException(out + " exists; refusing to overwrite");
			}
			measure(gdt, out);
		}
		catch (Throwable t) {
			println("MEASUREGDTAPPLY FAILED: " + t);
		}
	}

	/** ApplyFunctionDataTypesCmd.getValidName: the name after the last non-identifier char. */
	private static String baseName(String name) {
		int pos = name.length() - 1;
		while (pos >= 0 && Character.isJavaIdentifierPart(name.charAt(pos))) {
			pos--;
		}
		return name.substring(pos + 1);
	}

	private static String typeKey(DataType dt) {
		if (dt instanceof Pointer p) {
			DataType t = p.getDataType();
			return "ptr" + p.getLength() + "(" + (t == null ? "void" : typeKey(t)) + ")";
		}
		if (dt instanceof TypeDef td) {
			return td.getName() + ":" + td.getLength();
		}
		return dt.getName() + ":" + Math.max(dt.getLength(), 0);
	}

	private static String sigKey(FunctionSignature s) {
		StringJoiner ps = new StringJoiner(",");
		for (ParameterDefinition p : s.getArguments()) {
			ps.add(p.getName() + "=" + typeKey(p.getDataType()));
		}
		return s.getCallingConventionName() + "|" + typeKey(s.getReturnType()) + "|" + ps;
	}

	private static String csv(String s) {
		if (s.contains(",") || s.contains("\"") || s.contains("\n")) {
			return "\"" + s.replace("\"", "\"\"") + "\"";
		}
		return s;
	}

	private boolean hasMultipleBookmark(Address a) {
		for (Bookmark b : currentProgram.getBookmarkManager().getBookmarks(a)) {
			if (BOOKMARK_CATEGORY.equals(b.getCategory())) {
				return true;
			}
		}
		return false;
	}

	private void measure(File gdt, File out) throws Exception {
		FileDataTypeArchive archive = DataTypeArchiveFactory.openReadOnly(gdt, this, monitor);
		try {
			DataTypeManager dtm = archive.getDataTypeManager();
			// base name -> definitions (path name, signature key)
			Map<String, List<FunctionDefinition>> defs = new TreeMap<>();
			Iterator<DataType> it = dtm.getAllDataTypes();
			int ndefs = 0;
			while (it.hasNext()) {
				DataType d = it.next();
				if (d instanceof FunctionDefinition fd) {
					defs.computeIfAbsent(fd.getName(), k -> new ArrayList<>()).add(fd);
					ndefs++;
				}
			}
			int shared = 0;
			for (List<FunctionDefinition> l : defs.values()) {
				if (l.size() > 1) {
					shared++;
				}
			}
			println("MEASUREGDTAPPLY DEFS base=" + defs.size() + " definitions=" + ndefs +
				" shared=" + shared);

			FunctionManager fm = currentProgram.getFunctionManager();
			Map<Address, String[]> before = new TreeMap<>(); // entry -> {name, signature}
			for (Function f : fm.getFunctions(true)) {
				String n = f.getName(true);
				if (defs.containsKey(baseName(n))) {
					before.put(f.getEntryPoint(), new String[] { n, f.getPrototypeString(true, true) });
				}
			}
			int nfuncBefore = fm.getFunctionCount();

			int tx = currentProgram.startTransaction("MeasureGdtApply");
			boolean ok = false;
			try {
				ApplyFunctionDataTypesCmd cmd = new ApplyFunctionDataTypesCmd(
					dtm.getRootCategory(), null, SourceType.USER_DEFINED, true, true);
				if (!cmd.applyTo(currentProgram, monitor)) {
					throw new IllegalStateException("command failed: " + cmd.getStatusMsg());
				}
				ok = true;
			}
			finally {
				currentProgram.endTransaction(tx, ok);
			}

			// count bracket: the command may create functions; a measurement that lost or
			// gained one is refused, so OK always means the count held
			int nfuncAfter = fm.getFunctionCount();
			println("MEASUREGDTAPPLY functions before=" + nfuncBefore + " after=" + nfuncAfter);
			if (nfuncAfter != nfuncBefore) {
				throw new IllegalStateException("function count changed: before=" +
					nfuncBefore + " after=" + nfuncAfter);
			}

			// the rows: every function with a defined base name, before or after
			Map<Address, Function> rows = new TreeMap<>();
			for (Address a : before.keySet()) {
				Function f = fm.getFunctionAt(a);
				if (f == null) {
					throw new IllegalStateException("function at " + a + " vanished");
				}
				rows.put(a, f);
			}
			for (Function f : fm.getFunctions(true)) {
				if (defs.containsKey(baseName(f.getName(true)))) {
					rows.put(f.getEntryPoint(), f);
				}
			}

			File tmp = new File(out.getPath() + ".tmp");
			int n = 0;
			int changed = 0;
			try (PrintWriter w = new PrintWriter(tmp, StandardCharsets.UTF_8)) {
				w.println("function,entry,name,signature_before,signature_after,definition_applied");
				for (Map.Entry<Address, Function> e : rows.entrySet()) {
					Address a = e.getKey();
					Function f = e.getValue();
					String[] b = before.get(a);
					String nameNow = f.getName(true);
					String name = b != null ? b[0] : nameNow;
					String sigBefore = b != null ? b[1] : "(no function)";
					String sigAfter = f.getPrototypeString(true, true);
					if (b != null && !b[0].equals(nameNow)) {
						println("MEASUREGDTAPPLY RENAMED " + a + " " + b[0] + " " + nameNow);
					}
					String applied;
					if (hasMultipleBookmark(a)) {
						applied = "none (multiple definitions)";
					}
					else if (sigBefore.equals(sigAfter)) {
						applied = "none";
					}
					else {
						String k = sigKey(f.getSignature(true));
						// the command can only apply a definition named like the base name
						StringJoiner hits = new StringJoiner(";");
						for (FunctionDefinition fd : defs.getOrDefault(baseName(name), List.of())) {
							if (sigKey(fd).equals(k)) {
								hits.add(fd.getPathName());
							}
						}
						applied = hits.length() == 0 ? "unidentified" : hits.toString();
					}
					if (!sigBefore.equals(sigAfter)) {
						changed++;
					}
					w.println(String.join(",", b != null ? "existing" : "created", a.toString(),
						csv(name), csv(sigBefore), csv(sigAfter), csv(applied)));
					n++;
				}
			}
			if (!tmp.renameTo(out)) {
				tmp.delete();
				throw new IllegalStateException("could not move " + tmp + " to " + out);
			}
			println("MEASUREGDTAPPLY OK functions=" + n + " changed=" + changed);
		}
		finally {
			archive.release(this);
		}
	}
}
