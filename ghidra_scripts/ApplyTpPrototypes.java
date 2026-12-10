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
//   rejected = sidecar conventions; the program's function count is unchanged.
//
// Refusals (nothing is changed, no ledger is written): an existing LEDGER; a sidecar whose
// format is not `tp-fidb prototypes sidecar 1`, whose slug is unknown, with a malformed
// fidbs entry, whose library or
// category is not the slug's, whose fidbs are not exactly the combined FidDb and the slug's
// family FidDb with sha256 digests, or whose table_sha256 is not a sha256 digest; a program
// whose language is not x86:LE:16:Real Mode.
//
// Ledger (written only on success): action,name,address,convention,convention_before,
// convention_after,purge,purge_before,purge_after,detail; action is type | convention |
// applied | skipped; `convention` and `purge` are what the sidecar asks (empty: none).
//
// Sentinels (headless exits 0 whatever a script does; callers must look for them):
//   APPLYTPPROTOTYPES OK applied=<n> skipped=<m> conventions=<c>/<t>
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

import ghidra.app.script.GhidraScript;
import ghidra.framework.store.LockException;
import ghidra.program.database.SpecExtension;
import ghidra.program.model.data.*;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.*;
import ghidra.program.model.listing.Function.FunctionUpdateType;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.PcodeDataTypeManager;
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
		"55", "5.5",
		"60-1990", "6.0 (10-23-1990)",
		"60-1991", "6.0 (6-11-1991)",
		"70", "7.0 (1992)",
		"701", "7.01");
	private static final Map<String, String> FAMILY = Map.of(
		"55", "turbo-pascal-5-real-mode.fidb",
		"60-1990", "turbo-pascal-6.0-real-mode.fidb",
		"60-1991", "turbo-pascal-6.0-real-mode.fidb",
		"70", "turbo-pascal-7-real-mode.fidb",
		"701", "turbo-pascal-7-real-mode.fidb");
	// mirror protos.RELEASE_STEMS (a test compares them): the file name is <stem>.prototypes.json
	private static final Map<String, String> STEMS = Map.of(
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
		return sc;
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
			if (fm.getFunctionCount() != functionsBefore) {
				throw new IllegalStateException("function count changed: " + functionsBefore +
					" -> " + fm.getFunctionCount());
			}
			writeLedger(ledgerFile);
			ok = true;
			println("APPLYTPPROTOTYPES OK applied=" + applied + " skipped=" + skipped +
				" conventions=" + installed.size() + "/" + conventions.size());
		}
		finally {
			currentProgram.endTransaction(tx, ok);
		}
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
}
