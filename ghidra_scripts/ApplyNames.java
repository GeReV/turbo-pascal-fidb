// ApplyNames — stamp known function names (names CSV) onto an imported program.
//
// Why it exists: a Function ID database is built from a program whose functions carry the
// names we want the database to learn. Names come from a trusted source (a linker map), so
// they are applied as SourceType.IMPORTED. Ghidra mutations can have silent collateral
// damage, so function creation is bracketed: the function count before/after must differ by
// exactly the number of functions this script created, or it THROWS.
//
// Args:  ApplyNames.java NAMES.csv LEDGER.csv
//   NAMES.csv   header address,name,unit,source ; address is seg:off (e.g. 1000:00df)
//   LEDGER.csv  appended to (header written if the file is new/empty):
//               address,old_name,new_name,created,note        one row per NAMES row
//
// Policies for the two conflict cases (each gets a ledger row, never an exception):
//   * address lies INSIDE an existing function's body (not at its entry): SKIPPED
//     (created=0, note "skipped: inside body of <entry>"). Creating a function there would
//     carve a second function out of the first (or overlap it), so the FidDb would learn a
//     body hash for bytes that are not a function of the original program.
//   * qualified name (unit.name) already used: SKIPPED (note "skipped: duplicate name ..."),
//     whether the earlier holder is a previous CSV row or a pre-existing symbol. The first
//     claim wins; renaming the second to something invented would make the name lie.
//   * address already stamped by an earlier row of this CSV: SKIPPED (note "skipped: address
//     already named <unit.name>"). The first claim wins, same as duplicate names; the second
//     would otherwise silently overwrite the first name.
//   Other skips: unparsable address; no code at the address and it will not disassemble.
//
// On ANY exception (e.g. a bad CSV header, or a broken count bracket) the script prints
// "APPLYNAMES FAILED: ..." and sets HeadlessContinuationOption.ABORT_AND_DELETE so headless
// discards the half-named import (needs -okToDelete). It does NOT rethrow: headless would
// ignore the option of a script that threw and save the program anyway.
//
// Exit contract: headless Ghidra exits 0 even when a script fails, so on success this
// prints the sentinel line "APPLYNAMES OK applied=N created=N skipped=N"; callers must
// check for it (scripts/fidimport does).
//@category TpFidb

import java.io.*;
import java.util.*;

import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.util.headless.HeadlessScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;

public class ApplyNames extends HeadlessScript {

	@Override
	public void run() throws Exception {
		try {
			apply();
		}
		catch (Throwable e) {
			// Headless saves the program even when a script throws, and ignores the
			// continuation option of a script that threw. So do NOT rethrow: report the
			// failure, ask headless to discard the import (needs -okToDelete, which
			// fidimport passes), and finish normally. fidimport treats the missing
			// "APPLYNAMES OK" sentinel as failure.
			println("APPLYNAMES FAILED: " + e);
			e.printStackTrace();
			setHeadlessContinuationOption(HeadlessContinuationOption.ABORT_AND_DELETE);
		}
	}

	private void apply() throws Exception {
		String[] args = getScriptArgs();
		if (args.length != 2) {
			throw new IllegalArgumentException("usage: ApplyNames.java NAMES.csv LEDGER.csv");
		}
		File namesFile = new File(args[0]);
		File ledgerFile = new File(args[1]);
		boolean newLedger = !ledgerFile.exists() || ledgerFile.length() == 0;

		FunctionManager fm = currentProgram.getFunctionManager();
		int before = countFunctions(fm);
		int created = 0;
		int applied = 0;
		int skipped = 0;
		Set<String> claimed = new HashSet<>();
		Map<Address, String> addrClaims = new HashMap<>();   // address -> first name stamped here

		List<String[]> rows = readCsv(namesFile);
		if (rows.isEmpty() || !String.join(",", rows.get(0)).equals("address,name,unit,source")) {
			throw new IllegalArgumentException(namesFile + ": header is not address,name,unit,source");
		}

		try (PrintWriter led = new PrintWriter(new FileWriter(ledgerFile, true))) {
			if (newLedger) {
				led.println("address,old_name,new_name,created,note");
			}
			for (String[] row : rows.subList(1, rows.size())) {
				String addrText = row[0];
				String qname = row[2] + "." + row[1];
				Address addr = currentProgram.getAddressFactory().getAddress(addrText);
				if (addr == null) {
					ledger(led, addrText, "", "", 0, "skipped: unparsable address");
					skipped++;
					continue;
				}

				String first = addrClaims.get(addr);
				if (first != null) {
					Function at = fm.getFunctionAt(addr);
					ledger(led, addrText, at != null ? at.getName() : "", "", 0,
						"skipped: address already named " + first);
					skipped++;
					continue;
				}

				Function f = fm.getFunctionAt(addr);
				if (f == null) {
					Function outer = fm.getFunctionContaining(addr);
					if (outer != null) {
						ledger(led, addrText, outer.getName(), "", 0,
							"skipped: inside body of " + outer.getEntryPoint());
						skipped++;
						continue;
					}
				}

				String dupe = findDuplicate(qname, addr, claimed);
				if (dupe != null) {
					String old = (f != null) ? f.getName() : "";
					ledger(led, addrText, old, "", 0, "skipped: duplicate name " + dupe);
					skipped++;
					continue;
				}

				int wasCreated = 0;
				String old = "";
				if (f == null) {
					if (getInstructionAt(addr) == null) {
						disassemble(addr);
					}
					if (getInstructionAt(addr) == null) {
						ledger(led, addrText, "", "", 0, "skipped: no code at address");
						skipped++;
						continue;
					}
					CreateFunctionCmd cmd =
						new CreateFunctionCmd(qname, addr, null, SourceType.IMPORTED);
					if (!cmd.applyTo(currentProgram, monitor)) {
						ledger(led, addrText, "", "", 0,
							"skipped: create failed: " + cmd.getStatusMsg());
						skipped++;
						continue;
					}
					f = fm.getFunctionAt(addr);
					if (f == null) {
						throw new IllegalStateException("created function not found at " + addr);
					}
					wasCreated = 1;
				}
				else {
					old = f.getName();
				}
				f.setName(qname, SourceType.IMPORTED);
				claimed.add(qname);
				addrClaims.put(addr, qname);
				created += wasCreated;
				applied++;
				ledger(led, addrText, old, qname, wasCreated, wasCreated == 1 ? "created" : "renamed");
			}
		}

		int after = countFunctions(fm);
		if (after - before != created) {
			throw new IllegalStateException("function count bracket broken: before=" + before +
				" after=" + after + " created=" + created);
		}
		println("APPLYNAMES OK applied=" + applied + " created=" + created + " skipped=" + skipped);
	}

	/** Describes why qname may not be given to addr, or null if it may. */
	private String findDuplicate(String qname, Address addr, Set<String> claimed) {
		if (claimed.contains(qname)) {
			return qname + " (earlier row)";
		}
		for (Symbol s : currentProgram.getSymbolTable().getSymbols(qname)) {
			if (!s.getAddress().equals(addr)) {
				return qname + " (symbol at " + s.getAddress() + ")";
			}
		}
		return null;
	}

	private int countFunctions(FunctionManager fm) {
		int n = 0;
		FunctionIterator it = fm.getFunctions(true);
		while (it.hasNext()) {
			it.next();
			n++;
		}
		return n;
	}

	private void ledger(PrintWriter w, String addr, String oldName, String newName, int created,
			String note) {
		w.println(csv(addr) + "," + csv(oldName) + "," + csv(newName) + "," + created + "," +
			csv(note));
	}

	private static String csv(String s) {
		if (s.contains(",") || s.contains("\"") || s.contains("\n")) {
			return "\"" + s.replace("\"", "\"\"") + "\"";
		}
		return s;
	}

	/** Minimal RFC-4180 reader (quoted fields, doubled quotes, embedded newlines). */
	private static List<String[]> readCsv(File f) throws IOException {
		List<String[]> out = new ArrayList<>();
		try (Reader r = new BufferedReader(new FileReader(f))) {
			List<String> cur = new ArrayList<>();
			StringBuilder sb = new StringBuilder();
			boolean quoted = false;
			boolean any = false;
			int c;
			while ((c = r.read()) != -1) {
				any = true;
				if (quoted) {
					if (c == '"') {
						r.mark(1);
						int n = r.read();
						if (n == '"') {
							sb.append('"');
						}
						else {
							quoted = false;
							if (n != -1) {
								r.reset();
							}
						}
					}
					else {
						sb.append((char) c);
					}
				}
				else if (c == '"') {
					quoted = true;
				}
				else if (c == ',') {
					cur.add(sb.toString());
					sb.setLength(0);
				}
				else if (c == '\n') {
					cur.add(sb.toString());
					sb.setLength(0);
					out.add(cur.toArray(new String[0]));
					cur = new ArrayList<>();
					any = false;
				}
				else if (c != '\r') {
					sb.append((char) c);
				}
			}
			if (any) {
				cur.add(sb.toString());
				out.add(cur.toArray(new String[0]));
			}
		}
		return out;
	}
}
