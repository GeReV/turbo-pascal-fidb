// BSimOverlap — build a local H2 BSim database from one program, and query another
// program's chosen functions against it.
//
// Why it exists: the round1 TP6-vs-TP7 overlap study (reports/overlap-tp6-tp7.md) needs a
// "similar" tier for runtime routines whose FID hashes differ. Ghidra's stock BSim scripts
// refuse to run headless (they pop up dialogs), so this drives the same API calls
// (CreateDatabase, GenSignatures + InsertRequest, QueryNearest) from analyzeHeadless.
//
// Args:
//   BSimOverlap.java create DB_PATH            (DB_PATH without .mv.db; must not exist)
//       creates the H2 database (template medium_nosize, call graph tracked) and inserts
//       every function of the current program.
//   BSimOverlap.java query DB_PATH ENTRIES.txt OUT.csv [THRESH]
//       ENTRIES.txt: one linear entry address (hex) per line, functions of the current program.
//       Writes OUT.csv: query_entry,query_linear,query_body,rank,similarity,significance,
//       match_linear,match_name  (one row per returned match, max 5, similarity >= THRESH,
//       default 0.5; a query with no match gets one row with empty match columns;
//       a query that failed to decompile gets rank "error").
// Prints "BSIMOVERLAP OK ..." on success; throws on bad usage or a database error.
//@category TpFidb

import java.io.*;
import java.net.URL;
import java.nio.file.*;
import java.util.*;

import ghidra.app.script.GhidraScript;
import ghidra.features.bsim.query.*;
import ghidra.features.bsim.query.description.*;
import ghidra.features.bsim.query.protocol.*;
import ghidra.framework.model.DomainFile;
import ghidra.framework.protocol.ghidra.GhidraURL;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.*;

public class BSimOverlap extends GhidraScript {

	@Override
	public void run() throws Exception {
		String[] args = getScriptArgs();
		if (args.length >= 2 && args[0].equals("create")) {
			create(args[1]);
		}
		else if ((args.length == 4 || args.length == 5) && args[0].equals("query")) {
			query(args[1], args[2], args[3], args.length == 5 ? Double.parseDouble(args[4]) : 0.5);
		}
		else {
			throw new IllegalArgumentException(
				"usage: BSimOverlap.java create DB | query DB ENTRIES.txt OUT.csv [THRESH]");
		}
	}

	private void create(String dbPath) throws Exception {
		BSimServerInfo info = new BSimServerInfo(new File(dbPath).getAbsolutePath());
		try (FunctionDatabase db = BSimClientFactory.buildClient(info, false)) {
			CreateDatabase cmd = new CreateDatabase();
			cmd.info = new DatabaseInformation();
			cmd.info.databasename = new File(dbPath).getName();
			cmd.config_template = "medium_nosize";
			cmd.info.trackcallgraph = true;
			if (cmd.execute(db) == null) {
				throw new IOException("create: " + db.getLastError().message);
			}
		}
		try (FunctionDatabase db = BSimClientFactory.buildClient(info, false)) {
			if (!db.initialize()) {
				throw new IOException("initialize: " + db.getLastError().message);
			}
			DatabaseInformation dbInfo = db.getInfo();
			GenSignatures gensig = new GenSignatures(dbInfo.trackcallgraph);
			try {
				gensig.setVectorFactory(db.getLSHVectorFactory());
				gensig.addExecutableCategories(dbInfo.execats);
				gensig.addFunctionTags(dbInfo.functionTags);
				gensig.addDateColumnName(dbInfo.dateColumnName);
				DomainFile df = currentProgram.getDomainFile();
				URL fileURL = df.getLocalProjectURL(null);
				String path = GhidraURL.getProjectPathname(fileURL);
				int slash = path.lastIndexOf('/');
				path = slash == 0 ? "/" : path.substring(0, slash);
				String repo = GhidraURL.getProjectURL(fileURL).toExternalForm();
				gensig.openProgram(currentProgram, null, null, null, repo, path);
				FunctionManager fm = currentProgram.getFunctionManager();
				gensig.scanFunctions(fm.getFunctions(true), fm.getFunctionCount(), monitor);
				DescriptionManager mgr = gensig.getDescriptionManager();
				mgr.listAllFunctions().forEachRemaining(fd -> fd.sortCallgraph());
				InsertRequest ins = new InsertRequest();
				ins.manage = mgr;
				if (ins.execute(db) == null) {
					throw new IOException("insert: " + db.getLastError().message);
				}
				println("BSIMOVERLAP OK create functions=" + mgr.numFunctions());
			}
			finally {
				gensig.dispose();
			}
		}
	}

	private void query(String dbPath, String entries, String out, double thresh)
			throws Exception {
		BSimServerInfo info = new BSimServerInfo(new File(dbPath).getAbsolutePath());
		FunctionManager fm = currentProgram.getFunctionManager();
		Map<Long, Function> byLinear = new HashMap<>();
		for (Function f : fm.getFunctions(true)) {
			byLinear.put(f.getEntryPoint().getOffset(), f);
		}
		int nq = 0, nerr = 0;
		try (FunctionDatabase db = BSimClientFactory.buildClient(info, false);
				PrintWriter w = new PrintWriter(new FileWriter(out))) {
			if (!db.initialize()) {
				throw new IOException("initialize: " + db.getLastError().message);
			}
			w.println("query_entry,query_linear,query_body,rank,similarity,significance," +
				"match_linear,match_name");
			for (String line : Files.readAllLines(Paths.get(entries))) {
				line = line.trim();
				if (line.isEmpty()) {
					continue;
				}
				long lin = Long.parseLong(line, 16);
				Function f = byLinear.get(lin);
				if (f == null) {
					throw new IllegalArgumentException("no function at linear " + line);
				}
				String head = f.getEntryPoint() + "," + line + "," + f.getBody().getNumAddresses();
				nq++;
				GenSignatures gensig = new GenSignatures(false);
				try {
					gensig.setVectorFactory(db.getLSHVectorFactory());
					gensig.openProgram(currentProgram, null, null, null, null, null);
					try {
						gensig.scanFunction(f);
					}
					catch (Exception e) {
						w.println(head + ",error,,,," + e.getClass().getSimpleName());
						nerr++;
						continue;
					}
					QueryNearest q = new QueryNearest();
					q.manage = gensig.getDescriptionManager();
					q.max = 5;
					q.thresh = thresh;
					q.signifthresh = 0.0;
					ResponseNearest resp = q.execute(db);
					if (resp == null) {
						throw new IOException("query: " + db.getLastError().message);
					}
					int rank = 0;
					for (SimilarityResult sr : resp.result) {
						for (SimilarityNote note : sr) {
							FunctionDescription fd = note.getFunctionDescription();
							rank++;
							w.println(head + "," + rank + "," + note.getSimilarity() + "," +
								note.getSignificance() + "," + Long.toHexString(fd.getAddress()) +
								"," + fd.getFunctionName());
						}
					}
					if (rank == 0) {
						w.println(head + ",0,,,,");
					}
				}
				finally {
					gensig.dispose();
				}
			}
		}
		println("BSIMOVERLAP OK query n=" + nq + " errors=" + nerr);
	}
}
