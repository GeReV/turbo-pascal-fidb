// BuildTpGdt — build one Turbo Pascal RTL data-type archive (.gdt) from a gdt-spec JSON, or
// list an archive back.
//
// Why it exists: a FidDb names a matched runtime routine but gives it no signature. This
// archive carries the reviewed, validated prototypes of one version as FunctionDefinitions
// named exactly like the FID names, plus the shared structures, so a user can apply them in
// Ghidra. The JSON is written by `scripts/tpprotos gdt-spec` (all filtering, the C-order
// reversal and the description text happen there; this script only lays the types down).
//
// Args:
//   BuildTpGdt.java SPEC.json OUT.gdt    build; OUT must not exist (refused, untouched) and
//                                        be named <stem>.gdt for the spec's slug
//   BuildTpGdt.java --list FILE.gdt      list a built archive (read-only), one line per type
//
// The archive:
//   * language x86:LE:16:Real Mode, compiler spec "default" (so the 16-bit conventions
//     __stdcall16far / __stdcall16near are known to it);
//   * <category> = /TP-RTL/<version>; one FunctionDefinition per spec function in
//     <category>/<Unit>, named <Name> (FID name Unit.Name), its calling convention from the
//     spec, its comment (a FunctionDefinition's description) the spec's comment text; a
//     string result is the last C parameter `__result` with a void return (the spec's
//     empty `returns`), since no source says the pointer also comes back in DX:AX;
//   * <category>/Types: PString<N> (typedef of byte[N]: a length byte plus N-1 chars) for
//     each N the spec lists, and the structures (fields by size: 1 byte, 2 word, 4 dword,
//     else byte[n]; a struct with no fields is opaque, its size undefined bytes: Real48);
//   * <category>/FidDbPairing: an empty structure whose description lists the paired FidDb
//     sha256s.
// Pointers are always 4 bytes (far): the archive's data organization has 2-byte pointers,
// so every pointer is built as new PointerDataType(target, 4, dtm), never the default size.
// A type name the script does not know fails the build (never a silent `undefined`).
// Storage check: for every definition, the storage the convention assigns (computed with
// PrototypeModel.getStorageLocations on a scratch in-memory program of the same language,
// auto params allowed) must put each parameter on the stack at the spec's offset with the
// spec's size and the result in registers; a hidden return pointer or any shift fails the
// build. The spec's offsets are entry offsets (return address at 0), as the cspec's.
//
// Sentinels (headless exits 0 even when a script throws, so callers must look for them):
//   build:  BUILDTPGDT OK functions=<n> structures=<m>   (m counts Structure types: the
//           spec's structures plus FidDbPairing; the PString typedefs are not counted)
//   list:   GDTARCH<TAB>languageID<TAB>compilerSpecID
//           GDTFUNC<TAB>path<TAB>convention<TAB>rettype:len<TAB>name:type:len;...<TAB>comment
//           GDTSTRUCT<TAB>path<TAB>length<TAB>description
//           GDTTYPE<TAB>path<TAB>length         (typedefs)
//           BUILDTPGDT LIST OK functions=<n> structures=<m>
//   failure: BUILDTPGDT FAILED: <reason>; a partial OUT is removed.
//@category TpFidb

import java.io.File;
import java.nio.file.Files;
import java.util.*;

import com.google.gson.*;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.dtarchive.DataTypeArchive;
import ghidra.program.database.dtarchive.DataTypeArchiveFactory;
import ghidra.program.model.data.*;
import ghidra.program.model.lang.CompilerSpecID;
import ghidra.program.model.lang.LanguageID;
import ghidra.program.model.lang.Language;
import ghidra.program.model.lang.ProgramArchitecture;
import ghidra.program.model.lang.PrototypeModel;
import ghidra.program.database.ProgramDB;
import ghidra.program.model.listing.VariableStorage;
import ghidra.program.model.pcode.Varnode;
import ghidra.program.util.DefaultLanguageService;
import ghidra.program.model.dtarchive.FileDataTypeArchive;

public class BuildTpGdt extends GhidraScript {

	private static final String LANGUAGE = "x86:LE:16:Real Mode";
	private static final String COMPILER = "default";
	private static final int FAR_POINTER = 4;
	// mirror protos.RELEASE_STEMS (a test compares them): the file name is <stem>.gdt
	private static final Map<String, String> STEMS = Map.of(
		"40", "turbo-pascal-4.0-real-mode",
		"50", "turbo-pascal-5.0-real-mode",
		"55", "turbo-pascal-5.5-real-mode",
		"60-1990", "turbo-pascal-6.0-1990-real-mode",
		"60-1991", "turbo-pascal-6.0-1991-real-mode",
		"70", "turbo-pascal-7.0-real-mode",
		"701", "turbo-pascal-7.01-real-mode");

	private DataTypeManager dtm;
	private final List<String> storageErrors = new ArrayList<>();
	private ProgramDB scratch;   // in-memory program of the archive's language: storage checks
	private final Map<Integer, DataType> pstrings = new HashMap<>();
	private final Map<String, DataType> structs = new HashMap<>();

	@Override
	public void run() throws Exception {
		try {
			String[] args = getScriptArgs();
			if (args.length == 2 && args[0].equals("--list")) {
				list(new File(args[1]));
			}
			else if (args.length == 2) {
				build(new File(args[0]), new File(args[1]));
			}
			else {
				throw new IllegalArgumentException(
					"usage: BuildTpGdt.java SPEC.json OUT.gdt | --list FILE.gdt");
			}
		}
		catch (Throwable t) {
			println("BUILDTPGDT FAILED: " + t);
			t.printStackTrace();
		}
	}

	private void build(File specFile, File out) throws Exception {
		if (out.exists()) {
			throw new IllegalStateException(out + " already exists; refusing to overwrite");
		}
		if (!out.getName().endsWith(FileDataTypeArchive.SUFFIX)) {
			throw new IllegalArgumentException(out + " does not end in .gdt");
		}
		JsonObject spec = JsonParser.parseString(Files.readString(specFile.toPath()))
				.getAsJsonObject();
		String slug = spec.get("slug").getAsString();
		if (!STEMS.containsKey(slug)) {
			throw new IllegalArgumentException("unknown slug " + slug);
		}
		if (!out.getName().equals(STEMS.get(slug) + FileDataTypeArchive.SUFFIX)) {
			throw new IllegalArgumentException(out + " is not named " + STEMS.get(slug) +
				FileDataTypeArchive.SUFFIX);
		}
		CategoryPath cat = new CategoryPath(spec.get("category").getAsString());
		CategoryPath typesCat = new CategoryPath(cat, "Types");
		JsonArray functions = spec.getAsJsonArray("functions");
		JsonArray structures = spec.getAsJsonArray("structures");

		FileDataTypeArchive archive = null;
		boolean ok = false;
		int nfunc = 0;
		int nstruct = 0;
		try {
			// Not createFileArchive(out, LANGUAGE, COMPILER, ...): headless, that throws
			// "Cannot call flush() with locks!" (setProgramArchitecture ends its transaction
			// under the archive's write lock, and the event flush runs at once without Swing).
			// So: create without an architecture, open an outer transaction, then set it; the
			// inner transaction is then not the outermost and flushes nothing under the lock.
			Language lang = DefaultLanguageService.getLanguageService()
					.getLanguage(new LanguageID(LANGUAGE));
			scratch = new ProgramDB("BuildTpGdt-storage", lang,
				lang.getCompilerSpecByID(new CompilerSpecID(COMPILER)), this);
			archive = DataTypeArchiveFactory.createFileArchive(out, this);
			int tx = archive.startTransaction("BuildTpGdt");
			try {
				archive.setProgramArchitecture(new LanguageID(LANGUAGE),
					new CompilerSpecID(COMPILER), DataTypeArchive.LanguageUpdateOption.CLEAR, monitor);
				dtm = archive.getDataTypeManager();
				if (!dtm.getKnownCallingConventionNames().contains("__stdcall16far") ||
					!dtm.getKnownCallingConventionNames().contains("__stdcall16near")) {
					throw new IllegalStateException("archive architecture lacks the 16-bit " +
						"conventions: " + dtm.getKnownCallingConventionNames());
				}
				for (JsonElement n : spec.getAsJsonArray("pstrings")) {
					int len = n.getAsInt();
					DataType td = new TypedefDataType(typesCat, "PString" + len,
						new ArrayDataType(ByteDataType.dataType, len, 1, dtm), dtm);
					pstrings.put(len, add(td, len));
				}
				for (JsonElement e : structures) {
					JsonObject s = e.getAsJsonObject();
					String name = s.get("name").getAsString();
					int size = s.get("size").getAsInt();
					JsonArray fields = s.getAsJsonArray("fields");
					StructureDataType st =
						new StructureDataType(typesCat, name, fields.isEmpty() ? size : 0, dtm);
					for (JsonElement fe : fields) {
						JsonObject f = fe.getAsJsonObject();
						int fsize = f.get("size").getAsInt();
						st.add(fieldType(fsize), fsize, f.get("name").getAsString(), null);
					}
					structs.put(name, add(st, size));
					nstruct++;
				}
				StructureDataType pairing = new StructureDataType(cat, "FidDbPairing", 0, dtm);
				pairing.setDescription(spec.get("pairing").getAsString());
				DataType p = add(pairing, -1);
				if (!spec.get("pairing").getAsString().equals(p.getDescription())) {
					throw new IllegalStateException("FidDbPairing description not stored");
				}
				nstruct++;
				for (JsonElement e : functions) {
					addFunction(cat, e.getAsJsonObject());
					nfunc++;
				}
				if (!storageErrors.isEmpty()) {
					for (String err : storageErrors) {
						println("BUILDTPGDT STORAGE " + err);
					}
					throw new IllegalStateException("storage check: " + storageErrors.size() +
						" of " + functions.size() + " definitions do not get the spec's " +
						"storage; first: " + storageErrors.get(0));
				}
			}
			finally {
				archive.endTransaction(tx, true);
			}
			int[] counts = count(dtm, cat);
			if (counts[0] != nfunc || counts[1] != nstruct || nfunc != functions.size() ||
				nstruct != structures.size() + 1) {
				throw new IllegalStateException("count bracket: archive holds functions=" +
					counts[0] + " structures=" + counts[1] + ", spec has functions=" +
					functions.size() + " structures=" + (structures.size() + 1));
			}
			archive.save("BuildTpGdt", monitor);
			ok = true;
		}
		finally {
			if (archive != null) {
				archive.release(this);
			}
			if (scratch != null) {
				scratch.release(this);
			}
			if (!ok && out.exists()) {
				out.delete();
			}
		}
		println("BUILDTPGDT OK functions=" + nfunc + " structures=" + nstruct);
	}

	private void addFunction(CategoryPath cat, JsonObject f) throws Exception {
		CategoryPath fcat = new CategoryPath(cat, f.get("unit").getAsString());
		String name = f.get("name").getAsString();
		FunctionDefinitionDataType fd = new FunctionDefinitionDataType(fcat, name, dtm);
		List<ParameterDefinition> params = new ArrayList<>();
		for (JsonElement pe : f.getAsJsonArray("params")) {
			JsonObject p = pe.getAsJsonObject();
			params.add(new ParameterDefinitionImpl(p.get("name").getAsString(),
				type(p.get("type").getAsString()), null));
		}
		fd.setArguments(params.toArray(new ParameterDefinition[0]));
		String ret = f.get("returns").getAsString();
		fd.setReturnType(ret.isEmpty() ? VoidDataType.dataType : type(ret));
		fd.setCallingConvention(f.get("convention").getAsString());
		fd.setComment(f.get("comment").getAsString());
		FunctionDefinition got = (FunctionDefinition) add(fd, -1);
		ParameterDefinition[] args = got.getArguments();
		if (!f.get("convention").getAsString().equals(got.getCallingConventionName()) ||
			args.length != params.size() || !f.get("comment").getAsString().equals(got.getComment())) {
			throw new IllegalStateException(fcat + "/" + name + ": stored differently: " +
				got.getPrototypeString(true));
		}
		for (int i = 0; i < args.length; i++) {
			if (args[i].getLength() != params.get(i).getLength()) {
				throw new IllegalStateException(fcat + "/" + name + ": parameter " +
					args[i].getName() + " is " + args[i].getLength() + " bytes, asked " +
					params.get(i).getLength());
			}
		}
		checkStorage(fcat + "/" + name, got, f.getAsJsonArray("params"));
	}

	/**
	 * The storage Ghidra assigns the stored definition under its own convention (auto params
	 * allowed, so a hidden return pointer would show) must put every parameter on the stack
	 * at the spec's offset with the spec's size, and the result (if any) in registers.
	 */
	private void checkStorage(String what, FunctionDefinition fd, JsonArray spec) {
		PrototypeModel model = scratch.getCompilerSpec()
				.getCallingConvention(fd.getCallingConventionName());
		if (model == null) {
			throw new IllegalStateException(what + ": no convention " +
				fd.getCallingConventionName() + " in the compiler spec");
		}
		ParameterDefinition[] args = fd.getArguments();
		DataType[] types = new DataType[args.length + 1];
		types[0] = fd.getReturnType();
		for (int i = 0; i < args.length; i++) {
			types[i + 1] = args[i].getDataType();
		}
		VariableStorage[] st = model.getStorageLocations(scratch, types, true, false);
		if (st.length != args.length + 1) {
			storageErrors.add(what + ": Ghidra assigns " + (st.length - 1) +
				" parameter locations for " + args.length + " parameters (a hidden " +
				"return-storage parameter?)");
			return;
		}
		if (!(types[0] instanceof VoidDataType)) {
			for (Varnode v : st[0].getVarnodes()) {
				if (!v.isRegister()) {
					storageErrors.add(what + ": result storage " + st[0] +
						" is not in registers");
					return;
				}
			}
		}
		for (int i = 0; i < args.length; i++) {
			JsonObject p = spec.get(i).getAsJsonObject();
			VariableStorage s = st[i + 1];
			int off = p.get("offset").getAsInt();
			int size = p.get("size").getAsInt();
			if (s.isAutoStorage() || !s.isStackStorage() || s.getStackOffset() != off ||
				s.size() != size) {
				storageErrors.add(what + ": parameter " + args[i].getName() +
					" gets storage " + s + ", spec says stack+" + off + " size " + size);
				return;
			}
		}
	}

	/** Adds dt; refuses a rename by a conflict handler or a length other than `len`. */
	private DataType add(DataType dt, int len) {
		DataType got = dtm.addDataType(dt, DataTypeConflictHandler.DEFAULT_HANDLER);
		if (!got.getPathName().equals(dt.getPathName())) {
			throw new IllegalStateException(dt.getPathName() + " stored as " + got.getPathName());
		}
		if (len >= 0 && got.getLength() != len) {
			throw new IllegalStateException(got.getPathName() + " is " + got.getLength() +
				" bytes, expected " + len);
		}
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

	/** The Ghidra type of a table type name (protos.type_ok's vocabulary). */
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
				throw new IllegalArgumentException("string type " + t + " not in the spec");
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
					throw new IllegalArgumentException("structure " + t + " not in the spec");
				}
				return d;
			}
			default:
				throw new IllegalArgumentException("unknown type " + t);
		}
	}

	/** {functions, structures} under cat (any depth). */
	private static int[] count(DataTypeManager m, CategoryPath cat) {
		int[] c = new int[2];
		Iterator<DataType> it = m.getAllDataTypes();
		while (it.hasNext()) {
			DataType d = it.next();
			if (!d.getCategoryPath().isAncestorOrSelf(cat)) {
				continue;
			}
			if (d instanceof FunctionDefinition) {
				c[0]++;
			}
			else if (d instanceof Structure) {
				c[1]++;
			}
		}
		return c;
	}

	private void list(File gdt) throws Exception {
		FileDataTypeArchive archive = DataTypeArchiveFactory.openReadOnly(gdt, this, monitor);
		try {
			DataTypeManager m = archive.getDataTypeManager();
			ProgramArchitecture arch = m.getProgramArchitecture();
			if (arch == null) {
				throw new IllegalStateException(gdt + " has no program architecture");
			}
			println("GDTARCH\t" + arch.getLanguage().getLanguageID() + "\t" +
				arch.getCompilerSpec().getCompilerSpecID());
			List<String> lines = new ArrayList<>();
			int nf = 0;
			int ns = 0;
			Iterator<DataType> it = m.getAllDataTypes();
			while (it.hasNext()) {
				DataType d = it.next();
				if (!d.getCategoryPath().getPath().startsWith("/TP-RTL/")) {
					continue;
				}
				if (d instanceof FunctionDefinition fd) {
					StringJoiner ps = new StringJoiner(";");
					for (ParameterDefinition p : fd.getArguments()) {
						ps.add(p.getName() + ":" + p.getDataType().getName() + ":" +
							p.getLength());
					}
					DataType r = fd.getReturnType();
					lines.add("GDTFUNC\t" + d.getPathName() + "\t" +
						fd.getCallingConventionName() + "\t" + r.getName() + ":" +
						Math.max(r.getLength(), 0) + "\t" + ps + "\t" + fd.getComment());
					nf++;
				}
				else if (d instanceof Structure) {
					lines.add("GDTSTRUCT\t" + d.getPathName() + "\t" + d.getLength() + "\t" +
						d.getDescription());
					ns++;
				}
				else if (d instanceof TypeDef) {
					lines.add("GDTTYPE\t" + d.getPathName() + "\t" + d.getLength());
				}
			}
			Collections.sort(lines);
			for (String l : lines) {
				println(l);
			}
			println("BUILDTPGDT LIST OK functions=" + nf + " structures=" + ns);
		}
		finally {
			archive.release(this);
		}
	}
}
