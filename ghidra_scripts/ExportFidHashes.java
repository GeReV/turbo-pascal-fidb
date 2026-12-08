// ExportFidHashes — dump every function's name, provenance and FID full hash to CSV.
//
// Why it exists: the cross-version collision exclusion (src/tpfidb/collisions.py) keeps a
// name out of the FidDb when its FID full hash also occurs in another version's probe under
// another name or under none. That needs the full hash of EVERY function of every library
// program, named or not, computed by the same FidService.hashFunction the ingest uses.
//
// Args:  ExportFidHashes.java OUT.csv      (overwritten)
// Output header: address,name,source,code_units,full_hash
//   source     SourceType of the function's symbol (IMPORTED = a stamped name)
//   code_units FID's code-unit count; code_units and full_hash (16 hex digits) are empty when
//              FID gives no hash (bodies under 4 code units) or the body is not all initialized.
// Prints "EXPORTFIDHASHES OK n=N hashed=H" on success; throws on bad usage.
//@category TpFidb

import java.io.*;

import ghidra.app.script.GhidraScript;
import ghidra.feature.fid.hash.FidHashQuad;
import ghidra.feature.fid.service.FidService;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;

public class ExportFidHashes extends GhidraScript {

	@Override
	public void run() throws Exception {
		String[] args = getScriptArgs();
		if (args.length != 1) {
			throw new IllegalArgumentException("usage: ExportFidHashes.java OUT.csv");
		}
		FidService service = new FidService();
		AddressSetView initialized = currentProgram.getMemory().getAllInitializedAddressSet();
		int n = 0;
		int hashed = 0;
		try (PrintWriter w = new PrintWriter(new FileWriter(args[0]))) {
			w.println("address,name,source,code_units,full_hash");
			FunctionIterator it = currentProgram.getFunctionManager().getFunctions(true);
			while (it.hasNext()) {
				Function f = it.next();
				FidHashQuad q = initialized.contains(f.getBody()) ? service.hashFunction(f) : null;
				if (q != null) {
					hashed++;
				}
				w.println(csv(f.getEntryPoint().toString()) + "," + csv(f.getName()) + "," +
					f.getSymbol().getSource() + "," +
					(q == null ? "" : Short.toString(q.getCodeUnitSize())) + "," +
					(q == null ? "" : String.format("%016x", q.getFullHash())));
				n++;
			}
		}
		println("EXPORTFIDHASHES OK n=" + n + " hashed=" + hashed);
	}

	private static String csv(String s) {
		if (s.contains(",") || s.contains("\"") || s.contains("\n")) {
			return "\"" + s.replace("\"", "\"\"") + "\"";
		}
		return s;
	}
}
