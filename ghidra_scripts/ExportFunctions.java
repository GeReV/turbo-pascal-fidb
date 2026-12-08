// ExportFunctions — dump every function of the program to CSV.
//
// Why it exists: tests and later steps need to see what names (and which provenance) the
// program ended up with, without opening Ghidra. `source` is the SourceType of the function's
// symbol (IMPORTED for names stamped by ApplyNames, DEFAULT for FUN_xxxx, ANALYSIS, ...).
//
// Args:  ExportFunctions.java OUT.csv      (overwritten)
// Output header: address,name,source,body_size     (body_size = bytes in the function body)
// Prints "EXPORTFUNCTIONS OK n=N" on success; throws on bad usage.
//@category TpFidb

import java.io.*;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;

public class ExportFunctions extends GhidraScript {

	@Override
	public void run() throws Exception {
		String[] args = getScriptArgs();
		if (args.length != 1) {
			throw new IllegalArgumentException("usage: ExportFunctions.java OUT.csv");
		}
		int n = 0;
		try (PrintWriter w = new PrintWriter(new FileWriter(args[0]))) {
			w.println("address,name,source,body_size");
			FunctionIterator it = currentProgram.getFunctionManager().getFunctions(true);
			while (it.hasNext()) {
				Function f = it.next();
				w.println(csv(f.getEntryPoint().toString()) + "," + csv(f.getName()) + "," +
					f.getSymbol().getSource() + "," + f.getBody().getNumAddresses());
				n++;
			}
		}
		println("EXPORTFUNCTIONS OK n=" + n);
	}

	private static String csv(String s) {
		if (s.contains(",") || s.contains("\"") || s.contains("\n")) {
			return "\"" + s.replace("\"", "\"\"") + "\"";
		}
		return s;
	}
}
