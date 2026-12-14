// ApplyTpPrototypes — apply a Turbo Pascal RTL prototype sidecar (<stem>.prototypes.json) to
// the functions of a program that carry its FID names, with exact parameter storage.
//
// Why it exists: a FidDb names a matched runtime routine but gives it no signature, and the
// .gdt (BuildTpGdt.java) can only hold what Ghidra's stock 16-bit conventions express. Many
// runtime routines take Real48 or other values in registers, return Real48 in DX:BX:AX, or
// have a 4-byte stack parameter at an offset Ghidra's stock convention would move. The
// sidecar (`scripts/tpprotos sidecar`) carries every validated, reviewed prototype with its
// exact storage; this script writes it into the target program as custom variable storage.
//
// Args:
//   ApplyTpPrototypes.java SIDECAR.json LEDGER.csv [SOURCETYPE]   apply
//       SOURCETYPE: AI (default), IMPORTED, USER_DEFINED or ANALYSIS; anything else is a
//       usage error. AI by default so a consumer's evidence filters never mistake a library
//       prototype for something the target's own file declared.
//   ApplyTpPrototypes.java --list SIDECAR.json                    read-only listing
//
// What apply does, in one transaction (any failure rolls ALL of it back):
//   1. types: /TP-RTL/<library>/Types/PString<N> (typedef of byte[N]) and the sidecar's
//      structures (Real48 opaque, FileRec, TextRec), as BuildTpGdt.java builds them; an
//      existing identical type is reused, a conflicting one fails the run. Pointers are
//      always explicit 4-byte (far) pointers.
//   2. conventions: each sidecar `conventions[].xml` (a cspec <prototype>: the register
//      patterns, and tp_reg_far / tp_reg_near with no pentries) is installed with
//      SpecExtension.addReplaceCompilerSpecExtension. If Ghidra rejects one, the ledger
//      says `convention <name> rejected: <message>` and its functions get the row's
//      `fallback` (tp_reg_far/near), or, if that was rejected too, keep their own
//      convention; they keep their custom storage either way. A row with no convention
//      (no distance) keeps the function's own. `unknown` is never set: its default model is
//      __stdcall16near, whose stackshift 2 would make every caller of a RETF routine
//      miscount its stack by 2. No exclusive access (LockException) is a failure.
//   2b. derived names (the sidecar's optional `relations`, tp-fidb relations.py): routines no
//      CALL reaches, which Function ID rarely names (interrupt handlers the runtime hands to
//      DOS, the HeapError default, text-file procedures stored into a record), named from
//      the FID-named routine that installs them. Per relation: the installer is the one
//      function whose getName(true) is the relation's installer (none: skipped; two or more:
//      skipped, `installer not unique`), and its name must be Function ID's: source ANALYSIS
//      with a `Function ID Analyzer` bookmark at its entry (else `installer not FID-named`;
//      a name the user or an import gave is no evidence of the library's bytes). Its span is its Ghidra function body (in tp-fidb's
//      held-out scoring the span runs to the next truth address instead; a body that ends
//      early or runs on can change what is found, and only then). Over the body the byte
//      data-flow pass (the TpFlow class at the end of this file, tpnames' rules): `setvec NN`
//      needs exactly one INT 21h with DS = CS, AX one value with AH = 25h and AL = NN, and DX
//      one unrelocated immediate, which is the target offset; `store k/n` needs exactly n
//      distinct far-pointer store targets in the body, ordered by first store, and takes the
//      k-th (else skipped, `store count found!=n`). Targets outside the installer's memory
//      block are dropped before counting, as tpnames drops those outside the segment; bytes
//      inside the body that are not disassembled make the code after them start with
//      nothing known, and no store pair spans them. The target, in the installer's segment,
//      must lie in the installer's own initialized, executable memory block (else `target
//      outside block`). A function already at the target with a non-default name is left
//      as it is (`target has name X`); a target inside another function's body, on defined
//      data or inside an instruction, or the name already on any other symbol, is skipped.
//      Otherwise the target is disassembled if needed and gets a function (or keeps its
//      unnamed one), named with SOURCETYPE, tagged TP_DERIVED, and given an Analysis bookmark
//      in category `TP derived name`: `derived: <installer> <setvec NNh|store k/n> ->
//      <target>; <mechanism>; source <where>`. The pass runs before the function rows, so a
//      derived target with a sidecar row gets its prototype in the same run. A sidecar with
//      no `relations` key applies exactly as before (relations=0).
//   3. functions: a function matches a row when Function.getName(true) equals the row's
//      name exactly (FID and the probe imports both name a routine with ONE global symbol
//      `Unit.Name`; a name in a namespace would read `Ns::Name` and never match). No
//      function, or two or more functions with the name: the row is skipped, ledgered with
//      the reason. Otherwise updateFunction(<convention>, return, params,
//      CUSTOM_STORAGE, force, SOURCETYPE) with every parameter at its exact storage in
//      Pascal order: {stack: N} is Ghidra stack storage at offset N (the entry offset, the
//      return address at 0: measured equal on probe functions, whose stack references at
//      [BP+N+2] are Ghidra stack offset N), {registers: [...]} a register or a join of
//      registers, most significant first. A pascal row with a distance also gets its stack
//      purge (the sidecar's `purge`, the parameter bytes; a string result pointer is not
//      popped). Register rows keep their purge. flags_out and clobbers are not applied.
//      Every applied function is read back (convention, storage, types' sizes, signature
//      source, purge) and must equal what was asked.
//   Count bracket: functions applied + skipped = sidecar rows; conventions installed +
//   rejected = sidecar conventions; derived + derived-skipped = relations; the program's
//   function count after = before + the derived functions created.
//
// Refusals (nothing is changed, no ledger is written): an existing LEDGER; a sidecar whose
// format is not `tp-fidb prototypes sidecar 1`, whose slug is unknown, with a malformed
// fidbs entry, a malformed `relations` entry, whose library or
// category is not the slug's, whose fidbs are not exactly the combined FidDb and the slug's
// family FidDb with sha256 digests, or whose table_sha256 is not a sha256 digest; a program
// whose language is not x86:LE:16:Real Mode.
//
// Ledger (written only on success): action,name,address,convention,convention_before,
// convention_after,purge,purge_before,purge_after,detail; action is type | convention |
// derived | derived-skipped | applied | skipped; `convention` and `purge` are what the
// sidecar asks (empty: none). A derived row's name is the target and its detail the
// bookmark comment; a derived-skipped row's detail is the reason.
//
// Sentinels (headless exits 0 whatever a script does; callers must look for them):
//   APPLYTPPROTOTYPES OK applied=<n> skipped=<m> conventions=<c>/<t> relations=<r>
//       derived=<d> derived_skipped=<s>
//   APPLYTPPROTOTYPES USAGE: <message>      bad arguments; nothing changed
//   APPLYTPPROTOTYPES REFUSED: <message>    a refusal above; nothing changed
//   APPLYTPPROTOTYPES FAILED: <message>     a failure part-way; everything rolled back
//   --list:  TPCONV<TAB>name<TAB>present|absent      (each sidecar convention)
//            TPPROTO<TAB>name<TAB>address<TAB>convention<TAB>signature source<TAB>purge
//              <TAB>custom storage<TAB>rettype:storage<TAB>name:type:storage:source;...
//              <TAB>offset=variable;... (the body's stack references at offsets >= 0 and the
//              variable Ghidra binds each to)<TAB>extrapop (as a caller's decompiler
//              sees the function: HighFunction.grabFromFunction, purge + stackshift)
//            APPLYTPPROTOTYPES LIST OK functions=<n>
//@category TpFidb

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;

import com.google.gson.*;

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.script.GhidraScript;
import ghidra.framework.store.LockException;
import ghidra.program.database.SpecExtension;
import ghidra.program.model.address.*;
import ghidra.program.model.data.*;
import ghidra.program.model.lang.OperandType;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.*;
import ghidra.program.model.listing.Function.FunctionUpdateType;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.PcodeDataTypeManager;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.scalar.Scalar;
import ghidra.program.model.symbol.FlowType;
import ghidra.program.model.symbol.IdentityNameTransformer;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.StackReference;

public class ApplyTpPrototypes extends GhidraScript {

	private static final String FORMAT = "tp-fidb prototypes sidecar 1";
	private static final String LANGUAGE = "x86:LE:16:Real Mode";
	private static final String COMBINED = "turbo-pascal-real-mode.fidb";
	private static final int FAR_POINTER = 4;
	// mirror protos.SLUG_LIBRARY and protos.SLUG_FIDB_FAMILY (a test compares them)
	private static final Map<String, String> LIBRARY = Map.of(
		"40", "4.0",
		"50", "5.0",
		"55", "5.5",
		"60-1990", "6.0 (10-23-1990)",
		"60-1991", "6.0 (6-11-1991)",
		"70", "7.0 (1992)",
		"701", "7.01");
	private static final Map<String, String> FAMILY = Map.of(
		"40", "turbo-pascal-4-real-mode.fidb",
		"50", "turbo-pascal-5-real-mode.fidb",
		"55", "turbo-pascal-5-real-mode.fidb",
		"60-1990", "turbo-pascal-6.0-real-mode.fidb",
		"60-1991", "turbo-pascal-6.0-real-mode.fidb",
		"70", "turbo-pascal-7-real-mode.fidb",
		"701", "turbo-pascal-7-real-mode.fidb");
	// mirror protos.RELEASE_STEMS (a test compares them): the file name is <stem>.prototypes.json
	private static final Map<String, String> STEMS = Map.of(
		"40", "turbo-pascal-4.0-real-mode",
		"50", "turbo-pascal-5.0-real-mode",
		"55", "turbo-pascal-5.5-real-mode",
		"60-1990", "turbo-pascal-6.0-1990-real-mode",
		"60-1991", "turbo-pascal-6.0-1991-real-mode",
		"70", "turbo-pascal-7.0-real-mode",
		"701", "turbo-pascal-7.01-real-mode");
	private static final List<String> SOURCES =
		List.of("AI", "IMPORTED", "USER_DEFINED", "ANALYSIS");

	private static class Usage extends Exception {
		Usage(String m) {
			super(m);
		}
	}

	private static class Refusal extends Exception {
		Refusal(String m) {
			super(m);
		}
	}

	private DataTypeManager dtm;
	private final Map<Integer, DataType> pstrings = new HashMap<>();
	private final Map<String, DataType> structs = new HashMap<>();
	private final List<String> ledger = new ArrayList<>();

	@Override
	public void run() throws Exception {
		try {
			String[] args = getScriptArgs();
			if (args.length == 2 && args[0].equals("--list")) {
				list(readSidecar(new File(args[1])));
				return;
			}
			if (args.length < 2 || args.length > 3 || args[0].startsWith("--")) {
				throw new Usage("ApplyTpPrototypes.java SIDECAR.json LEDGER.csv [SOURCETYPE]" +
					" | --list SIDECAR.json");
			}
			String src = args.length == 3 ? args[2] : "AI";
			if (!SOURCES.contains(src)) {
				throw new Usage("SOURCETYPE " + src + " is not one of " + SOURCES);
			}
			apply(new File(args[0]), new File(args[1]), SourceType.valueOf(src));
		}
		catch (Usage u) {
			println("APPLYTPPROTOTYPES USAGE: " + u.getMessage());
		}
		catch (Refusal r) {
			println("APPLYTPPROTOTYPES REFUSED: " + r.getMessage());
		}
		catch (Throwable t) {
			println("APPLYTPPROTOTYPES FAILED: " + t);
			t.printStackTrace();
		}
	}

	/** The sidecar, refused unless its header is consistent (see the header comment). */
	private JsonObject readSidecar(File f) throws Exception {
		JsonObject sc;
		try {
			sc = JsonParser.parseString(Files.readString(f.toPath())).getAsJsonObject();
		}
		catch (IOException | JsonParseException | IllegalStateException e) {
			throw new Refusal(f + ": not a readable sidecar: " + e.getMessage());
		}
		if (!FORMAT.equals(str(sc, "format"))) {
			throw new Refusal(f + ": format is not '" + FORMAT + "'");
		}
		String slug = str(sc, "slug");
		if (!LIBRARY.containsKey(slug)) {
			throw new Refusal(f + ": unknown slug " + slug);
		}
		String want = STEMS.get(slug) + ".prototypes.json";
		if (f.getName().equals("prototypes-" + slug + ".json")) {
			throw new Refusal("old sidecar name; use " + want);
		}
		if (!f.getName().equals(want)) {
			throw new Refusal(f + ": a slug " + slug + " sidecar is named " + want);
		}
		String lib = LIBRARY.get(slug);
		if (!lib.equals(str(sc, "library"))) {
			throw new Refusal(f + ": slug " + slug + " is library '" + lib + "', the sidecar " +
				"records '" + str(sc, "library") + "'");
		}
		if (!("/TP-RTL/" + lib).equals(str(sc, "category"))) {
			throw new Refusal(f + ": category '" + str(sc, "category") + "' is not /TP-RTL/" +
				lib);
		}
		JsonArray fidbs = sc.has("fidbs") && sc.get("fidbs").isJsonArray()
				? sc.getAsJsonArray("fidbs") : new JsonArray();
		List<String> files = new ArrayList<>();
		for (JsonElement e : fidbs) {
			if (!e.isJsonObject()) {
				throw new Refusal(f + ": a fidbs entry is not an object: " + e);
			}
			JsonObject o = e.getAsJsonObject();
			if (!isSha256(str(o, "sha256"))) {
				throw new Refusal(f + ": FidDb " + str(o, "file") + " has no sha256 digest");
			}
			files.add(str(o, "file"));
		}
		if (!files.equals(List.of(COMBINED, FAMILY.get(slug)))) {
			throw new Refusal(f + ": slug " + slug + " pairs with " + COMBINED + " and " +
				FAMILY.get(slug) + ", the sidecar records " + files);
		}
		if (!isSha256(str(sc, "table_sha256"))) {
			throw new Refusal(f + ": table_sha256 is not a sha256 digest");
		}
		for (String k : List.of("pstrings", "structures", "conventions", "functions")) {
			if (!sc.has(k) || !sc.get(k).isJsonArray()) {
				throw new Refusal(f + ": no " + k + " list");
			}
		}
		relations(sc, f);   // refuses a malformed `relations` (the key is optional)
		return sc;
	}

	/** A derived-name relation (the sidecar's optional `relations`, tp-fidb relations.py). */
	private record Rel(String installer, String kind, Integer vector, Integer ordinal,
			Integer count, String target, String where, String mechanism) {
	}

	private static Integer intOrNull(JsonObject o, String k) {
		JsonElement e = o.get(k);
		return e == null || e.isJsonNull() ? null : e.getAsInt();
	}

	/** The sidecar's relations ([] without the key); a malformed one is refused. */
	private static List<Rel> relations(JsonObject sc, File f) throws Refusal {
		List<Rel> out = new ArrayList<>();
		if (!sc.has("relations")) {
			return out;
		}
		if (!sc.get("relations").isJsonArray()) {
			throw new Refusal(f + ": relations is not a list");
		}
		for (JsonElement e : sc.getAsJsonArray("relations")) {
			Rel r;
			try {
				JsonObject o = e.getAsJsonObject();
				r = new Rel(str(o, "installer"), str(o, "kind"), intOrNull(o, "vector"),
					intOrNull(o, "ordinal"), intOrNull(o, "count"), str(o, "target"),
					str(o, "where"), str(o, "mechanism"));
			}
			catch (RuntimeException x) {
				throw new Refusal(f + ": a malformed relation: " + e);
			}
			boolean ok = r.installer() != null && r.target() != null && r.where() != null &&
				r.mechanism() != null && r.installer().contains(".") &&
				r.target().contains(".");
			if ("setvec".equals(r.kind())) {
				ok &= r.vector() != null && r.vector() >= 0 && r.vector() <= 0xff;
			}
			else if ("store".equals(r.kind())) {
				ok &= r.ordinal() != null && r.count() != null && r.ordinal() >= 1 &&
					r.ordinal() <= r.count();
			}
			else {
				ok = false;
			}
			if (!ok) {
				throw new Refusal(f + ": a malformed relation: " + e);
			}
			out.add(r);
		}
		return out;
	}

	private static String str(JsonObject o, String k) {
		JsonElement e = o.get(k);
		return e == null || e.isJsonNull() || !e.isJsonPrimitive() ? null : e.getAsString();
	}

	private static boolean isSha256(String s) {
		return s != null && s.matches("[0-9a-f]{64}");
	}

	private void apply(File sidecarFile, File ledgerFile, SourceType source) throws Exception {
		if (ledgerFile.exists()) {
			throw new Refusal(ledgerFile + " already exists; refusing to overwrite");
		}
		JsonObject sc = readSidecar(sidecarFile);
		if (currentProgram == null) {
			throw new Refusal("no program open");
		}
		String lang = currentProgram.getLanguageID().getIdAsString();
		if (!LANGUAGE.equals(lang)) {
			throw new Refusal("program language is " + lang + ", not " + LANGUAGE);
		}
		JsonArray rows = sc.getAsJsonArray("functions");
		JsonArray conventions = sc.getAsJsonArray("conventions");
		FunctionManager fm = currentProgram.getFunctionManager();
		int functionsBefore = fm.getFunctionCount();
		int applied = 0;
		int skipped = 0;
		boolean ok = false;
		int tx = currentProgram.startTransaction("ApplyTpPrototypes");
		try {
			dtm = currentProgram.getDataTypeManager();
			addTypes(sc);

			Set<String> installed = new HashSet<>();
			int rejected = 0;
			SpecExtension ext = new SpecExtension(currentProgram);
			Set<String> generated = new HashSet<>();
			for (JsonElement e : conventions) {
				generated.add(str(e.getAsJsonObject(), "name"));
			}
			for (JsonElement e : conventions) {
				JsonObject c = e.getAsJsonObject();
				String name = str(c, "name");
				try {
					ext.addReplaceCompilerSpecExtension(str(c, "xml"), monitor);
				}
				catch (LockException ex) {
					// no exclusive access to the program: a failure, not a rejection
					throw new IllegalStateException("convention " + name + ": " + ex, ex);
				}
				catch (Exception ex) {
					ledger.add(note("convention", name, "",
						"convention " + name + " rejected: " + ex.getMessage()));
					rejected++;
					continue;
				}
				if (currentProgram.getCompilerSpec().getCallingConvention(name) == null) {
					throw new IllegalStateException("convention " + name +
						" installed but not in the compiler spec");
				}
				installed.add(name);
				ledger.add(note("convention", name, "", "convention " + name + " installed"));
			}
			if (installed.size() + rejected != conventions.size()) {
				throw new IllegalStateException("convention bracket: installed " +
					installed.size() + " + rejected " + rejected + " != " + conventions.size());
			}

			// the derived pass: before the function rows, so a derived target gets its row
			List<Rel> rels = relations(sc, sidecarFile);
			int created = 0;
			for (Rel rel : rels) {
				created += derive(rel, source);
			}
			if (nDerived + nDerivedSkipped != rels.size()) {
				throw new IllegalStateException("relation bracket: derived " + nDerived +
					" + skipped " + nDerivedSkipped + " != " + rels.size());
			}

			// after the extensions: installing them invalidates the function cache
			Map<String, List<Function>> byName = new HashMap<>();
			for (Function f : fm.getFunctions(true)) {
				byName.computeIfAbsent(f.getName(true), k -> new ArrayList<>()).add(f);
			}
			for (JsonElement e : rows) {
				JsonObject r = e.getAsJsonObject();
				String name = str(r, "name");
				List<Function> hits = byName.getOrDefault(name, List.of());
				if (hits.isEmpty()) {
					ledger.add(note("skipped", name, "", "no function named " + name));
					skipped++;
					continue;
				}
				if (hits.size() > 1) {
					StringJoiner at = new StringJoiner(";");
					for (Function f : hits) {
						at.add(f.getEntryPoint().toString());
					}
					ledger.add(note("skipped", name, at.toString(),
						hits.size() + " functions carry this name"));
					skipped++;
					continue;
				}
				Function f = hits.get(0);
				// the sidecar's convention; if a generated one was rejected, its fallback
				// (tp_reg_far/near); if that was rejected too, or the sidecar names none (no
				// distance), the function keeps its own. Never `unknown`: its default model
				// is the near one, stackshift 2, wrong for a RETF routine's callers.
				String asked = str(r, "convention");
				String conv = asked;
				String why = "";
				if (conv != null && generated.contains(conv) && !installed.contains(conv)) {
					String fb = str(r, "fallback");
					why = conv + " rejected; ";
					conv = fb != null && installed.contains(fb) ? fb : null;
					why += conv != null ? "fallback " + conv : (fb == null ? "no fallback"
							: "fallback " + fb + " rejected too") + "; kept the function's own";
				}
				else if (conv == null) {
					why = "no distance; kept the function's own";
				}
				if (conv == null) {
					conv = f.getCallingConventionName();
				}
				applyOne(f, r, asked, conv, why, source);
				applied++;
			}
			if (applied + skipped != rows.size()) {
				throw new IllegalStateException("function bracket: applied " + applied +
					" + skipped " + skipped + " != " + rows.size() + " rows");
			}
			if (fm.getFunctionCount() != functionsBefore + created) {
				throw new IllegalStateException("function count: " + functionsBefore + " + " +
					created + " derived created != " + fm.getFunctionCount());
			}
			writeLedger(ledgerFile);
			ok = true;
			println("APPLYTPPROTOTYPES OK applied=" + applied + " skipped=" + skipped +
				" conventions=" + installed.size() + "/" + conventions.size() + " relations=" +
				rels.size() + " derived=" + nDerived + " derived_skipped=" + nDerivedSkipped);
		}
		finally {
			currentProgram.endTransaction(tx, ok);
		}
	}

	// --- the derived pass ------------------------------------------------------------------

	static final String DERIVED_TAG = "TP_DERIVED";
	static final String DERIVED_BOOKMARK = "TP derived name";
	// ApplyFidEntriesCommand.FID_BOOKMARK_CATEGORY: what Function ID leaves on a name it applied
	static final String FID_BOOKMARK = "Function ID Analyzer";
	private int nDerived, nDerivedSkipped;

	private void derivedSkip(Rel r, String address, String why) {
		ledger.add(note("derived-skipped", r.target(), address, why));
		nDerivedSkipped++;
	}

	/** Apply one relation (see the header); returns 1 when it created a function, else 0. */
	private int derive(Rel r, SourceType source) throws Exception {
		FunctionManager fm = currentProgram.getFunctionManager();
		List<Function> inst = new ArrayList<>();
		Function named = null;
		for (Function f : fm.getFunctions(true)) {
			if (f.getName(true).equals(r.installer())) {
				inst.add(f);
			}
			if (f.getName(true).equals(r.target())) {
				named = f;
			}
		}
		if (inst.isEmpty()) {
			derivedSkip(r, "", "no function named " + r.installer());
			return 0;
		}
		if (inst.size() > 1) {
			StringJoiner at = new StringJoiner(";");
			for (Function f : inst) {
				at.add(f.getEntryPoint().toString());
			}
			derivedSkip(r, "", "installer not unique: " + r.installer() + " on " + at);
			return 0;
		}
		Function f = inst.get(0);
		if (f.getSymbol().getSource() != SourceType.ANALYSIS ||
			currentProgram.getBookmarkManager().getBookmark(f.getEntryPoint(),
				BookmarkType.ANALYSIS, FID_BOOKMARK) == null) {
			derivedSkip(r, "", "installer not FID-named: " + r.installer() + " at " +
				f.getEntryPoint() + " (source " + f.getSymbol().getSource() + ")");
			return 0;
		}
		MemoryBlock blk = currentProgram.getMemory().getBlock(f.getEntryPoint());
		if (blk == null) {
			derivedSkip(r, "", "installer in no memory block");
			return 0;
		}
		List<Instruction> body = new ArrayList<>();
		for (Instruction i : currentProgram.getListing().getInstructions(f.getBody(), true)) {
			body.add(i);
		}
		int off;
		String how;
		if (r.kind().equals("setvec")) {
			List<Integer> hits = new ArrayList<>();
			for (TpFlow.Site s : new TpFlow(currentProgram, blk, body, Set.of(), true)
				.setvecSites()) {
				if (s.vector() == r.vector()) {
					hits.addAll(s.targets());
				}
			}
			if (hits.size() != 1) {
				derivedSkip(r, "", String.format("vector %02xh set %d times in the body of %s",
					r.vector(), hits.size(), r.installer()));
				return 0;
			}
			off = hits.get(0);
			how = String.format("setvec %02xh", r.vector());
		}
		else {
			List<Integer> got =
				new TpFlow(currentProgram, blk, body, Set.of(), false).orderedStoredTargets();
			if (got.size() != r.count()) {
				derivedSkip(r, "", "store count " + got.size() + "!=" + r.count());
				return 0;
			}
			off = got.get(r.ordinal() - 1);
			how = "store " + r.ordinal() + "/" + r.count();
		}
		if (!(f.getEntryPoint() instanceof SegmentedAddress at)) {
			derivedSkip(r, "", "installer is not at a segmented address");
			return 0;
		}
		Address t = ((SegmentedAddressSpace) at.getAddressSpace()).getAddress(at.getSegment(),
			off);
		String ta = t.toString();
		if (!blk.contains(t) || !blk.isInitialized() || !blk.isExecute()) {
			derivedSkip(r, ta, "target outside block");
			return 0;
		}
		Listing l = currentProgram.getListing();
		Function there = fm.getFunctionAt(t);
		if (there != null && there.getName(true).equals(r.target())) {
			derivedSkip(r, ta, "target already named " + r.target());
			return 0;
		}
		if (there != null && there.getSymbol().getSource() != SourceType.DEFAULT) {
			derivedSkip(r, ta, "target has name " + there.getName(true));
			return 0;
		}
		if (named != null) {
			derivedSkip(r, ta, r.target() + " already names " + named.getEntryPoint());
			return 0;
		}
		for (ghidra.program.model.symbol.Symbol sym :
				currentProgram.getSymbolTable().getSymbols(r.target())) {
			if (!sym.getAddress().equals(t) || sym.getSymbolType() !=
				ghidra.program.model.symbol.SymbolType.FUNCTION) {
				derivedSkip(r, ta, r.target() + " already names " + sym.getAddress());
				return 0;
			}
		}
		if (there == null) {
			Function in = fm.getFunctionContaining(t);
			if (in != null) {
				derivedSkip(r, ta, "inside the body of " + in.getName(true));
				return 0;
			}
			if (l.getDefinedDataContaining(t) != null) {
				derivedSkip(r, ta, "data defined there");
				return 0;
			}
			Instruction ins = l.getInstructionContaining(t);
			if (ins != null && !ins.getMinAddress().equals(t)) {
				derivedSkip(r, ta, "inside the instruction at " + ins.getMinAddress());
				return 0;
			}
			ghidra.program.model.symbol.Symbol sym =
				currentProgram.getSymbolTable().getPrimarySymbol(t);
			if (sym != null && sym.getSource() != SourceType.DEFAULT) {
				derivedSkip(r, ta, "target has name " + sym.getName(true));
				return 0;
			}
		}
		int created = 0;
		Function g = there;
		if (g == null) {
			AddressSet dis = new AddressSet();
			if (l.getInstructionAt(t) == null) {
				DisassembleCommand dc = new DisassembleCommand(t, null, true);
				dc.applyTo(currentProgram, monitor);
				dis.add(dc.getDisassembledAddressSet());
			}
			CreateFunctionCmd cf = new CreateFunctionCmd(t);
			if (l.getInstructionAt(t) == null || !cf.applyTo(currentProgram, monitor)) {
				for (AddressRange rg : dis) {
					l.clearCodeUnits(rg.getMinAddress(), rg.getMaxAddress(), false, monitor);
				}
				derivedSkip(r, ta, "no function could be made at " + ta);
				return 0;
			}
			g = cf.getFunction();
			created = 1;
		}
		g.setName(r.target(), source);
		g.addTag(DERIVED_TAG);
		String detail = "derived: " + r.installer() + " " + how + " -> " + r.target() + "; " +
			r.mechanism() + "; source " + r.where();
		currentProgram.getBookmarkManager().setBookmark(t, BookmarkType.ANALYSIS,
			DERIVED_BOOKMARK, detail);
		if (!g.getName(true).equals(r.target())) {
			throw new IllegalStateException(r.target() + " at " + ta + ": stored as " +
				g.getName(true));
		}
		ledger.add(note("derived", r.target(), ta, detail));
		nDerived++;
		return created;
	}

	private void applyOne(Function f, JsonObject r, String asked, String conv, String why,
			SourceType source) throws Exception {
		String name = str(r, "name");
		if (!conv.equals(Function.UNKNOWN_CALLING_CONVENTION_STRING) &&
			!conv.equals(Function.DEFAULT_CALLING_CONVENTION_STRING) &&
			currentProgram.getCompilerSpec().getCallingConvention(conv) == null) {
			throw new IllegalStateException(name + ": no convention " + conv);
		}
		String convBefore = f.getCallingConventionName();
		List<Parameter> params = new ArrayList<>();
		JsonArray ps = r.getAsJsonArray("params");
		for (int i = 0; i < ps.size(); i++) {
			JsonObject p = ps.get(i).getAsJsonObject();
			int size = p.get("size").getAsInt();
			DataType dt = sized(type(str(p, "type")), size, name);
			params.add(new ParameterImpl(str(p, "name"), i, dt,
				storage(p.getAsJsonObject("storage"), size, name), false, currentProgram,
				source));
		}
		ReturnParameterImpl ret;
		if (r.get("returns").isJsonNull()) {
			ret = new ReturnParameterImpl(VoidDataType.dataType, VariableStorage.VOID_STORAGE,
				currentProgram);
		}
		else {
			JsonObject rv = r.getAsJsonObject("returns");
			int size = rv.get("size").getAsInt();
			ret = new ReturnParameterImpl(sized(type(str(rv, "type")), size, name),
				storage(rv.getAsJsonObject("storage"), size, name), currentProgram);
		}
		int purgeBefore = f.getStackPurgeSize();
		f.updateFunction(conv, ret, params, FunctionUpdateType.CUSTOM_STORAGE, true, source);
		Integer purge = r.get("purge").isJsonNull() ? null : r.get("purge").getAsInt();
		if (purge != null) {
			f.setStackPurgeSize(purge);
		}

		// read back: everything asked must be what is stored
		List<String> bad = new ArrayList<>();
		if (!conv.equals(f.getCallingConventionName())) {
			bad.add("convention " + f.getCallingConventionName());
		}
		if (!f.hasCustomVariableStorage()) {
			bad.add("no custom storage");
		}
		if (f.getSignatureSource() != source) {
			bad.add("signature source " + f.getSignatureSource());
		}
		Parameter[] got = f.getParameters();
		if (got.length != params.size()) {
			bad.add(got.length + " parameters");
		}
		else {
			for (int i = 0; i < got.length; i++) {
				Parameter a = params.get(i);
				Parameter g = got[i];
				if (!g.getName().equals(a.getName()) ||
					!g.getVariableStorage().equals(a.getVariableStorage()) ||
					g.getLength() != a.getLength()) {
					bad.add("parameter " + i + " " + g.getName() + " " + g.getVariableStorage());
				}
			}
		}
		if (!f.getReturn().getVariableStorage().equals(ret.getVariableStorage())) {
			bad.add("return " + f.getReturn().getVariableStorage());
		}
		if (purge != null && f.getStackPurgeSize() != purge) {
			bad.add("purge " + f.getStackPurgeSize());
		}
		if (!bad.isEmpty()) {
			throw new IllegalStateException(name + " at " + f.getEntryPoint() +
				": stored differently: " + bad);
		}
		ledger.add(row("applied", name, f.getEntryPoint().toString(), asked, convBefore,
			f.getCallingConventionName(), purge == null ? "" : purge.toString(),
			Integer.toString(purgeBefore), Integer.toString(f.getStackPurgeSize()),
			why + f.getSignature().getPrototypeString(true)));
	}

	private DataType sized(DataType dt, int size, String what) {
		if (dt.getLength() != size) {
			throw new IllegalArgumentException(what + ": type " + dt.getName() + " is " +
				dt.getLength() + " bytes, the sidecar says " + size);
		}
		return dt;
	}

	/** {stack: N} or {registers: [...]} (most significant first) as Ghidra storage. */
	private VariableStorage storage(JsonObject s, int size, String what) throws Exception {
		VariableStorage st;
		if (s.has("stack") && s.size() == 1) {
			st = new VariableStorage(currentProgram, s.get("stack").getAsInt(), size);
		}
		else if (s.has("registers") && s.size() == 1) {
			JsonArray names = s.getAsJsonArray("registers");
			Register[] regs = new Register[names.size()];
			for (int i = 0; i < regs.length; i++) {
				String rn = names.get(i).getAsString();
				regs[i] = currentProgram.getRegister(rn);
				if (regs[i] == null) {
					throw new IllegalArgumentException(what + ": no register " + rn);
				}
			}
			st = new VariableStorage(currentProgram, regs);
		}
		else {
			throw new IllegalArgumentException(what + ": bad storage " + s);
		}
		if (st.size() != size) {
			throw new IllegalArgumentException(what + ": storage " + st + " is not " + size +
				" bytes");
		}
		return st;
	}

	private void addTypes(JsonObject sc) {
		CategoryPath typesCat = new CategoryPath(new CategoryPath(str(sc, "category")), "Types");
		for (JsonElement n : sc.getAsJsonArray("pstrings")) {
			int len = n.getAsInt();
			pstrings.put(len, addType(new TypedefDataType(typesCat, "PString" + len,
				new ArrayDataType(ByteDataType.dataType, len, 1, dtm), dtm), len));
		}
		for (JsonElement e : sc.getAsJsonArray("structures")) {
			JsonObject s = e.getAsJsonObject();
			String name = str(s, "name");
			int size = s.get("size").getAsInt();
			JsonArray fields = s.getAsJsonArray("fields");
			StructureDataType st =
				new StructureDataType(typesCat, name, fields.isEmpty() ? size : 0, dtm);
			for (JsonElement fe : fields) {
				JsonObject fo = fe.getAsJsonObject();
				int fsize = fo.get("size").getAsInt();
				st.add(fieldType(fsize), fsize, str(fo, "name"), null);
			}
			structs.put(name, addType(st, size));
		}
	}

	/** Adds dt, or reuses an identical existing type; a conflict (a rename) fails the run. */
	private DataType addType(DataType dt, int len) {
		boolean existed = dtm.getDataType(dt.getDataTypePath()) != null;
		DataType got = dtm.addDataType(dt, DataTypeConflictHandler.DEFAULT_HANDLER);
		if (!got.getPathName().equals(dt.getPathName())) {
			throw new IllegalStateException(dt.getPathName() + " conflicts with an existing " +
				"type (stored as " + got.getPathName() + ")");
		}
		if (got.getLength() != len) {
			throw new IllegalStateException(got.getPathName() + " is " + got.getLength() +
				" bytes, expected " + len);
		}
		ledger.add(note("type", got.getPathName(), "", existed ? "existing" : "added"));
		return got;
	}

	private DataType fieldType(int size) {
		switch (size) {
			case 1:
				return ByteDataType.dataType;
			case 2:
				return WordDataType.dataType;
			case 4:
				return DWordDataType.dataType;
			default:
				return new ArrayDataType(ByteDataType.dataType, size, 1, dtm);
		}
	}

	/** The Ghidra type of a table type name; the same mapping as BuildTpGdt.java. */
	private DataType type(String t) {
		if (t.equals("ptr") || t.equals("ptr(void)")) {
			return new PointerDataType(VoidDataType.dataType, FAR_POINTER, dtm);
		}
		if (t.startsWith("ptr(") && t.endsWith(")")) {
			return new PointerDataType(type(t.substring(4, t.length() - 1)), FAR_POINTER, dtm);
		}
		if (t.startsWith("pstr[") && t.endsWith("]")) {
			DataType d = pstrings.get(Integer.parseInt(t.substring(5, t.length() - 1)));
			if (d == null) {
				throw new IllegalArgumentException("string type " + t + " not in the sidecar");
			}
			return d;
		}
		int br = t.indexOf('[');
		if (br > 0 && t.endsWith("]")) {
			DataType el = type(t.substring(0, br));
			int n = Integer.parseInt(t.substring(br + 1, t.length() - 1));
			return new ArrayDataType(el, n, el.getLength(), dtm);
		}
		switch (t) {
			case "uint8":
				return ByteDataType.dataType;
			case "int8":
				return SignedByteDataType.dataType;
			case "char":
				return CharDataType.dataType;
			case "bool8":
				return BooleanDataType.dataType;
			case "uint16":
			case "bool16":
				return WordDataType.dataType;
			case "int16":
				return SignedWordDataType.dataType;
			case "uint32":
			case "bool32":
				return DWordDataType.dataType;
			case "int32":
				return SignedDWordDataType.dataType;
			case "uint48":
				return UnsignedInteger6DataType.dataType;
			case "uint64":
				return QWordDataType.dataType;
			case "comp64":
				return SignedQWordDataType.dataType;
			case "uint80":
				return new ArrayDataType(ByteDataType.dataType, 10, 1, dtm);
			case "float32":
				return Float4DataType.dataType;
			case "float64":
				return Float8DataType.dataType;
			case "float80":
				return Float10DataType.dataType;
			case "Real48":
			case "TextRec":
			case "FileRec": {
				DataType d = structs.get(t);
				if (d == null) {
					throw new IllegalArgumentException("structure " + t + " not in the sidecar");
				}
				return d;
			}
			default:
				throw new IllegalArgumentException("unknown type " + t);
		}
	}

	/** A ledger row with only action, name, address and detail. */
	private static String note(String action, String name, String address, String detail) {
		return row(action, name, address, "", "", "", "", "", "", detail);
	}

	private static String row(String... cells) {
		StringJoiner j = new StringJoiner(",");
		for (String c : cells) {
			String v = c == null ? "" : c;
			if (v.matches("(?s).*[,\"\r\n].*")) {
				v = "\"" + v.replace("\"", "\"\"") + "\"";
			}
			j.add(v);
		}
		return j.toString();
	}

	private void writeLedger(File f) throws IOException {
		try (BufferedWriter w = Files.newBufferedWriter(f.toPath(), StandardCharsets.UTF_8,
			StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE)) {
			w.write("action,name,address,convention,convention_before,convention_after,purge," +
				"purge_before,purge_after,detail\n");
			for (String l : ledger) {
				w.write(l);
				w.write("\n");
			}
		}
	}

	/**
	 * The extrapop a caller's decompiler uses for f: HighFunction.grabFromFunction (what the
	 * decompiler callback sends for a callee) gives purge + the model's stackshift, the
	 * default model's when the convention is unknown.
	 */
	private int extrapop(Function f) {
		HighFunction hf = new HighFunction(f, currentProgram.getLanguage(),
			currentProgram.getCompilerSpec(),
			new PcodeDataTypeManager(currentProgram, new IdentityNameTransformer()));
		hf.grabFromFunction(-1, false, false);
		return hf.getFunctionPrototype().getExtraPop();
	}

	private void list(JsonObject sc) {
		for (JsonElement e : sc.getAsJsonArray("conventions")) {
			String name = str(e.getAsJsonObject(), "name");
			boolean present = currentProgram.getCompilerSpec().getCallingConvention(name) != null;
			println("TPCONV\t" + name + "\t" + (present ? "present" : "absent"));
		}
		Set<String> names = new HashSet<>();
		for (JsonElement e : sc.getAsJsonArray("functions")) {
			names.add(str(e.getAsJsonObject(), "name"));
		}
		int n = 0;
		for (Function f : currentProgram.getFunctionManager().getFunctions(true)) {
			if (!names.contains(f.getName(true))) {
				continue;
			}
			StringJoiner ps = new StringJoiner(";");
			for (Parameter p : f.getParameters()) {
				ps.add(p.getName() + ":" + p.getDataType().getName() + ":" +
					p.getVariableStorage() + ":" + p.getSource());
			}
			// the body's stack references at or above the return address, with the
			// variable Ghidra binds each to: the stack-offset measurement
			TreeMap<Integer, String> refs = new TreeMap<>();
			InstructionIterator it = currentProgram.getListing().getInstructions(f.getBody(), true);
			while (it.hasNext()) {
				for (Reference ref : it.next().getReferencesFrom()) {
					if (ref instanceof StackReference sr && sr.getStackOffset() >= 0) {
						Variable v = f.getStackFrame().getVariableContaining(sr.getStackOffset());
						refs.put(sr.getStackOffset(), v == null ? "-" : v.getName());
					}
				}
			}
			StringJoiner rs = new StringJoiner(";");
			refs.forEach((off, v) -> rs.add(off + "=" + v));
			Parameter r = f.getReturn();
			println("TPPROTO\t" + f.getName(true) + "\t" + f.getEntryPoint() + "\t" +
				f.getCallingConventionName() + "\t" + f.getSignatureSource() + "\t" +
				f.getStackPurgeSize() + "\t" + f.hasCustomVariableStorage() + "\t" +
				r.getDataType().getName() + ":" + r.getVariableStorage() + "\t" + ps + "\t" +
				rs + "\t" + extrapop(f));
			n++;
		}
		println("APPLYTPPROTOTYPES LIST OK functions=" + n);
	}

	// --- TpFlow BEGIN: identical in ApplyTpPrototypes.java and CreateTpStoredTargets.java (a
	// test compares the two copies; each script stays one file, so a vendored copy works) ---

	/**
	 * The byte data-flow pass of tp-fidb's `tpnames` (`_span_flow`, `_store_sites`,
	 * `setvec_sites`), over instructions in address order. Values are abstract: an Integer
	 * (an unrelocated 16-bit immediate) or SEGV (this segment: CS, or an immediate relocated
	 * to the instruction's own segment). Each register holds a set of values (one per path);
	 * at a join a register keeps the union only where every path knows it. A register is held
	 * whole (AX) or as known byte halves (AL/AH), never both, so a join never pairs a half from
	 * one path with a whole from another. Flow follows the direct jumps inside the list and
	 * falls through to the next instruction. Where the list has a gap (bytes not
	 * disassembled, which tpnames would decode), the instruction after it gets an empty state
	 * as a predecessor: nothing is known there, as in tpnames, where the decoded gap bytes
	 * reach it with nothing known. Code no flow reaches starts with nothing known, and so does
	 * an index in `entries`. A store pair never spans a gap. Targets are kept only inside the
	 * block (`blk`), as tpnames keeps them inside the segment (0 <= t < its length). Any instruction the pass does not model
	 * (a CALL, a LOOP, a string or multiply instruction, ...) forgets every register.
	 * `segs` (the set-vector rule) adds: PUSH/POP through a value stack (a write to SP drops
	 * it), DS and ES from `POP` or `MOV seg,reg`, byte immediates into AL/AH/..., and an INT 21h
	 * of function 25h (all AX values with AH = 25h) keeps the registers; every other INT, and
	 * without `segs` every POP and INT, forgets them. Stores are MOVs to memory (key: base
	 * registers + displacement, the segment override ignored, as tpnames' `_mem_key`) and
	 * STOSW. A write to a 32-bit register (66h prefix) forgets its 16-bit register, and a
	 * 32-bit register carries no value, as in tpnames.
	 * One difference: getFlows() also follows a direct far JMP whose target is in the list, where
	 * tpnames follows near jumps only. Harmless: such a target lies outside an installer's
	 * body, or the extra edge only merges more paths, which fails closed.
	 */
	static final class TpFlow {
		static final Object SEGV = "SEG";
		static final String STK = "_STK";
		static final int DOS_SETVEC = 0x25;
		static final Set<String> R16 = Set.of("AX", "CX", "DX", "BX", "SP", "BP", "SI", "DI");
		static final Map<String, String> HALF_OF = Map.of("AL", "AX", "AH", "AX", "CL", "CX",
			"CH", "CX", "DL", "DX", "DH", "DX", "BL", "BX", "BH", "BX");
		static final Map<String, List<String>> HALVES = Map.of("AX", List.of("AL", "AH"),
			"CX", List.of("CL", "CH"), "DX", List.of("DL", "DH"), "BX", List.of("BL", "BH"));
		static final Set<String> KNOWN = Set.of("MOV", "ADD", "SUB", "ADC", "SBB", "AND", "OR",
			"XOR", "INC", "DEC", "NEG", "NOT", "SHL", "SHR", "SAL", "SAR", "ROL", "ROR", "RCL",
			"RCR", "LEA");
		static final Set<String> NOWR = Set.of("CMP", "TEST", "PUSH", "CLD", "STD", "CLC", "STC",
			"CMC", "CLI", "STI", "NOP");

		/** A store: STOS, or a memory key (base registers) with its displacement. */
		record St(String key, int disp, Set<Object> vals) {
		}

		/** A set-vector site: the INT 21h's index, the vector, the handler offsets. */
		record Site(int index, int vector, Set<Integer> targets) {
		}

		final List<Instruction> dis;
		final Program prog;
		final MemoryBlock blk;
		final boolean segs;
		final Map<Integer, St> stores = new TreeMap<>();
		final TreeMap<Integer, Map<String, Object>> ints = new TreeMap<>();

		TpFlow(Program prog, MemoryBlock blk, List<Instruction> dis, Set<Integer> entries,
				boolean segs) {
			this.prog = prog;
			this.blk = blk;
			this.dis = dis;
			this.segs = segs;
			run(entries);
		}

		@SuppressWarnings("unchecked")
		private static Set<Object> vals(Map<String, Object> st, String r) {
			return (Set<Object>) st.get(r);
		}

		@SuppressWarnings("unchecked")
		private static List<Set<Object>> stack(Map<String, Object> st) {
			return (List<Set<Object>>) st.get(STK);
		}

		private static void kill(Map<String, Object> st, String reg) {
			st.remove(reg);
			if (reg.equals("SP")) {
				st.remove(STK);
			}
			for (String h : HALVES.getOrDefault(reg, List.of())) {
				st.remove(h);
			}
		}

		/** Byte register `half` := the constant `val` (see the class comment). */
		private static void setHalf(Map<String, Object> st, String half, int val) {
			String reg = HALF_OF.get(half);
			String lo = HALVES.get(reg).get(0);
			String hi = HALVES.get(reg).get(1);
			boolean isLo = half.equals(lo);
			Set<Object> whole = vals(st, reg);
			if (whole != null && !whole.isEmpty() &&
				whole.stream().allMatch(v -> v instanceof Integer)) {
				Set<Object> u = new HashSet<>();
				for (Object o : whole) {
					int v = (Integer) o;
					u.add(isLo ? (v & 0xff00) | val : (v & 0xff) | val << 8);
				}
				st.put(reg, u);
				st.remove(lo);
				st.remove(hi);
				return;
			}
			Set<Object> other = vals(st, isLo ? hi : lo);
			kill(st, reg);
			if (other == null) {
				st.put(half, new HashSet<>(Set.of(val)));
				return;
			}
			Set<Object> u = new HashSet<>();
			for (Object o : other) {
				int ov = (Integer) o;
				u.add(isLo ? ov << 8 | val : val << 8 | ov);
			}
			st.put(reg, u);
		}

		/** The 16-bit general register a register write touches (AL, AH, AX or EAX -> AX). */
		private static String gp(Register r) {
			if (r == null) {
				return null;
			}
			String n = r.getName();
			if (R16.contains(n)) {
				return n;
			}
			if (HALF_OF.containsKey(n)) {
				return HALF_OF.get(n);
			}
			if (n.length() == 3 && n.startsWith("E") && R16.contains(n.substring(1))) {
				return n.substring(1);
			}
			return null;
		}

		private static int storeSize(Instruction d) {
			for (PcodeOp op : d.getPcode()) {
				if (op.getOpcode() == PcodeOp.STORE) {
					return op.getInput(2).getSize();
				}
			}
			return 0;
		}

		/** The 16-bit immediate ending the instruction: an Integer, SEGV, or null. */
		private Object imm(Instruction d) throws Exception {
			if (d.getLength() < 3) {
				return null;
			}
			byte[] b = d.getBytes();
			int v = (b[b.length - 2] & 0xff) | (b[b.length - 1] & 0xff) << 8;
			Address at = d.getMinAddress().add(d.getLength() - 2);
			if (prog.getRelocationTable().hasRelocation(at)) {
				int seg = ((SegmentedAddress) d.getMinAddress()).getSegment();
				return v == seg ? SEGV : null;
			}
			return v;
		}

		private static boolean isImm(Instruction d, int op) {
			int t = d.getOperandType(op);
			return d.getRegister(op) == null && OperandType.isScalar(t) &&
				!OperandType.isDynamic(t);
		}

		/** Base registers of memory operand 0 ("BX+SI"), or null for none or not memory. */
		private static String memKey(Instruction d) {
			List<String> regs = new ArrayList<>();
			for (Object o : d.getOpObjects(0)) {
				if (o instanceof Register r) {
					if (R16.contains(r.getName())) {
						regs.add(r.getName());
					}
					else if (!List.of("CS", "DS", "ES", "SS").contains(r.getName())) {
						return null;
					}
				}
			}
			Collections.sort(regs);
			return String.join("+", regs);
		}

		private static int memDisp(Instruction d) {
			long disp = 0;
			for (Object o : d.getOpObjects(0)) {
				if (o instanceof Scalar s) {
					disp += s.getSignedValue();
				}
				else if (o instanceof SegmentedAddress a) {
					disp += a.getSegmentOffset();
				}
				else if (o instanceof Address a) {
					disp += a.getOffset();
				}
			}
			return (int) (disp & 0xffff);
		}

		/** dis[i] and dis[i + 1] are adjacent in memory. */
		private boolean adjacent(int i) {
			return dis.get(i + 1).getMinAddress().equals(dis.get(i).getMaxAddress().next());
		}

		/** dis[i..j] are adjacent in memory (no gap between them). */
		private boolean contiguous(int i, int j) {
			for (int k = i; k < j; k++) {
				if (!adjacent(k)) {
					return false;
				}
			}
			return true;
		}

		/** Offset `off` in the segment of dis[i] lies in the block. */
		private boolean inBlock(int i, int off) {
			SegmentedAddress a = (SegmentedAddress) dis.get(i).getMinAddress();
			Address t = ((SegmentedAddressSpace) a.getAddressSpace()).getAddress(a.getSegment(),
				off & 0xffff);
			return blk.contains(t);
		}

		private static boolean isSeg(Register r, String... names) {
			return r != null && List.of(names).contains(r.getName());
		}

		private void run(Set<Integer> entries) {
			int n = dis.size();
			Map<Address, Integer> idx = new HashMap<>();
			for (int i = 0; i < n; i++) {
				idx.put(dis.get(i).getMinAddress(), i);
			}
			List<Map<String, Object>> states = new ArrayList<>(Collections.nCopies(n, null));
			Deque<Integer> work = new ArrayDeque<>();
			for (int j = 1; j < n; j++) {
				if (!adjacent(j - 1)) {
					states.set(j, new HashMap<>());   // a gap before j: nothing known at j
					work.push(j);
				}
			}
			int guard = 0;
			int first = 0;
			while (true) {
				if (work.isEmpty()) {
					while (first < n && states.get(first) != null) {
						first++;
					}
					if (first == n) {
						break;
					}
					states.set(first, new HashMap<>());
					work.push(first);
					continue;
				}
				if (++guard > 50 * n + 100) {
					throw new IllegalStateException("data-flow pass did not converge");
				}
				int i = work.pop();
				Map<String, Object> st = new HashMap<>(states.get(i));
				Instruction d = dis.get(i);
				String mn = d.getMnemonicString().toUpperCase();
				List<Integer> nxt = new ArrayList<>();
				boolean terminal = false;
				try {
					if (mn.equals("MOV") && d.getNumOperands() == 2) {
						Register dst = d.getRegister(0);
						Register src = d.getRegister(1);
						int size = storeSize(d);
						String key = size > 0 ? memKey(d) : null;
						boolean half = dst != null && HALF_OF.containsKey(dst.getName());
						Set<Object> val;
						if (segs && half && isImm(d, 1)) {
							byte[] b = d.getBytes();
							setHalf(st, dst.getName(), b[b.length - 1] & 0xff);
							val = null;
							key = null;
							dst = null;
						}
						else if (size == 1 || half) {
							val = null;
						}
						else if (isSeg(src, "CS")) {
							val = Set.of(SEGV);
						}
						else if (src != null && R16.contains(src.getName())) {
							val = vals(st, src.getName());
						}
						else if (src != null || !isImm(d, 1)) {
							val = null;
						}
						else {
							Object v = imm(d);
							val = v == null ? null : Set.of(v);
						}
						if (key != null) {
							stores.put(i, new St(key, memDisp(d), val));
						}
						else if (size > 0 || dst == null) {
							// a store this pass cannot key, or a half already set
						}
						else if (segs && isSeg(dst, "DS", "ES")) {
							if (val == null) {
								st.remove(dst.getName());
							}
							else {
								st.put(dst.getName(), val);
							}
						}
						else if (R16.contains(dst.getName())) {
							kill(st, dst.getName());
							if (val != null) {
								st.put(dst.getName(), val);
							}
						}
						else if (gp(dst) != null) {
							kill(st, gp(dst));
						}
					}
					else if (mn.equals("STOSW")) {
						stores.put(i, new St("STOS", 0, vals(st, "AX")));
						st.remove("DI");
					}
					else if (KNOWN.contains(mn)) {
						String r = gp(d.getRegister(0));
						if (r != null) {
							kill(st, r);
						}
					}
					else if (segs && mn.equals("PUSH")) {
						Register r = d.getRegister(0);
						Set<Object> v = null;
						if (isSeg(r, "CS")) {
							v = Set.of(SEGV);
						}
						else if (r != null && (R16.contains(r.getName()) ||
							isSeg(r, "DS", "ES", "SS"))) {
							v = vals(st, r.getName());
						}
						List<Set<Object>> stk = stack(st);
						List<Set<Object>> grown =
							stk == null ? new ArrayList<>() : new ArrayList<>(stk);
						grown.add(v);
						st.put(STK, grown);
					}
					else if (NOWR.contains(mn)) {
						// nothing
					}
					else if (segs && mn.equals("POP") && d.getRegister(0) != null &&
						(R16.contains(d.getRegister(0).getName()) ||
							isSeg(d.getRegister(0), "DS", "ES"))) {
						String r = d.getRegister(0).getName();
						List<Set<Object>> stk = stack(st);
						Set<Object> v = null;
						if (stk != null && !stk.isEmpty()) {
							v = stk.get(stk.size() - 1);
							st.put(STK, new ArrayList<>(stk.subList(0, stk.size() - 1)));
						}
						else {
							st.remove(STK);
						}
						kill(st, r);
						if (v != null) {
							st.put(r, v);
						}
					}
					else if (segs && mn.equals("INT")) {
						Scalar s = d.getScalar(0);
						boolean dos = s != null && s.getUnsignedValue() == 0x21;
						if (dos) {
							ints.put(i, new HashMap<>(st));
						}
						Set<Object> ax = vals(st, "AX");
						if (!(dos && ax != null && !ax.isEmpty() && ax.stream().allMatch(
							v -> v instanceof Integer iv && iv >> 8 == DOS_SETVEC))) {
							st = new HashMap<>();
						}
					}
					else if (mn.startsWith("J")) {
						FlowType ft = d.getFlowType();
						if (!ft.isComputed()) {
							for (Address t : d.getFlows()) {
								Integer j = idx.get(t);
								if (j != null) {
									nxt.add(j);
								}
							}
						}
						if (!ft.isConditional()) {
							terminal = true;
						}
					}
					else if (mn.equals("RET") || mn.equals("RETF") || mn.equals("IRET")) {
						terminal = true;
					}
					else {
						st = new HashMap<>();
					}
				}
				catch (Exception e) {
					throw new IllegalStateException("data-flow pass at " + d.getMinAddress() +
						": " + e, e);
				}
				if (!terminal && i + 1 < n && adjacent(i)) {
					nxt.add(i + 1);
				}
				for (int j : nxt) {
					Map<String, Object> in = entries.contains(j) ? new HashMap<>() : st;
					Map<String, Object> old = states.get(j);
					if (old == null) {
						states.set(j, new HashMap<>(in));
						work.push(j);
						continue;
					}
					Map<String, Object> merged = new HashMap<>();
					for (String r : old.keySet()) {
						if (!r.equals(STK) && in.containsKey(r)) {
							Set<Object> u = new HashSet<>(vals(old, r));
							u.addAll(vals(in, r));
							merged.put(r, u);
						}
					}
					if (old.containsKey(STK) && Objects.equals(old.get(STK), in.get(STK))) {
						merged.put(STK, old.get(STK));
					}
					if (!merged.equals(old)) {
						states.set(j, merged);
						work.push(j);
					}
				}
			}
		}

		/** (store index, target offsets) of every far-pointer store pair (`_store_sites`). */
		TreeMap<Integer, Set<Integer>> storeSites() {
			int n = dis.size();
			TreeMap<Integer, Set<Integer>> out = new TreeMap<>();
			for (Map.Entry<Integer, St> e : stores.entrySet()) {
				int i = e.getKey();
				St s = e.getValue();
				if (s.vals() == null || s.vals().isEmpty() || s.vals().contains(SEGV)) {
					continue;
				}
				boolean pair = false;
				if (s.key().equals("STOS")) {
					for (int j : new int[] { i + 1, i + 2 }) {
						if (j < n && stores.containsKey(j)) {
							St s2 = stores.get(j);
							pair = s2.key().equals("STOS") && Set.of(SEGV).equals(s2.vals()) &&
								contiguous(i, j);
							break;
						}
					}
				}
				else if (stores.containsKey(i + 1)) {
					St s2 = stores.get(i + 1);
					pair = !s2.key().equals("STOS") && Set.of(SEGV).equals(s2.vals()) &&
						s2.key().equals(s.key()) && s2.disp() == ((s.disp() + 2) & 0xffff) &&
						contiguous(i, i + 1);
				}
				if (pair) {
					Set<Integer> t = new TreeSet<>();
					for (Object v : s.vals()) {
						if (v instanceof Integer iv && inBlock(i, iv)) {
							t.add(iv);
						}
					}
					out.put(i, t);
				}
			}
			return out;
		}

		/** Distinct stored targets ordered by their first store, ties by offset
		 *  (`ordered_stored_targets`). */
		List<Integer> orderedStoredTargets() {
			Map<Integer, Integer> first = new HashMap<>();
			for (Map.Entry<Integer, Set<Integer>> e : storeSites().entrySet()) {
				for (int t : e.getValue()) {
					first.putIfAbsent(t, e.getKey());
				}
			}
			List<Integer> out = new ArrayList<>(first.keySet());
			out.sort(Comparator.comparing((Integer t) -> first.get(t)).thenComparing(t -> t));
			return out;
		}

		/** Every INT 21h where DS is this segment, AX one value with AH = 25h and DX one
		 *  unrelocated immediate (`setvec_sites`); needs `segs`. */
		List<Site> setvecSites() {
			List<Site> out = new ArrayList<>();
			for (Map.Entry<Integer, Map<String, Object>> e : ints.entrySet()) {
				Map<String, Object> st = e.getValue();
				Set<Object> ax = vals(st, "AX");
				Set<Object> dx = vals(st, "DX");
				if (!Set.of(SEGV).equals(vals(st, "DS")) || ax == null || ax.size() != 1 ||
					dx == null || dx.size() != 1) {
					continue;
				}
				Object v = ax.iterator().next();
				Object t = dx.iterator().next();
				if (!(v instanceof Integer iv) || iv >> 8 != DOS_SETVEC ||
					!(t instanceof Integer it) || !inBlock(e.getKey(), it)) {
					continue;
				}
				out.add(new Site(e.getKey(), iv & 0xff, new TreeSet<>(Set.of(it))));
			}
			return out;
		}
	}
	// --- TpFlow END
}
