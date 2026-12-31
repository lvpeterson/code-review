// Programs, source decoding, module resolution and symbol ids for the ts-ir helper.
//
// A Session owns one lazily-created ts.Program per "group" (one per tsconfig plus one
// synthetic group for the remaining files). Every request file lives in exactly one group.
import fs from "node:fs";
import path from "node:path";

// Looked at only after the compiler has overflowed: hand-written code stays far below this.
const MAX_AST_DEPTH = 500;
const UTF8 = new TextDecoder("utf-8", { fatal: true });
const CP1252 = new TextDecoder("windows-1252");

/** UTF-8 with the BOM stripped, falling back to windows-1252 (matches the Python side). */
export function decodeSource(buf) {
  let b = buf;
  if (b.length >= 3 && b[0] === 0xef && b[1] === 0xbb && b[2] === 0xbf) b = b.subarray(3);
  try {
    return UTF8.decode(b);
  } catch {
    return CP1252.decode(b);
  }
}

const norm = (p) => p.replace(/\\/g, "/");
const isRelativeSpec = (s) => s.startsWith("./") || s.startsWith("../") || s === "." || s === ".." || s.startsWith("/");

export function createSession(ts, request) {
  const root = norm(request.root).replace(/\/+$/, "");
  const win = process.platform === "win32";
  const key = (p) => (win ? norm(p).toLowerCase() : norm(p));
  const rootKey = key(root) + "/";
  const abs = (rel) => `${root}/${rel}`;
  const relByKey = new Map(request.files.map((r) => [key(abs(r)), r]));
  const libDir = key(path.dirname(ts.getDefaultLibFilePath({}))) + "/";
  const workspaces = Object.entries(request.workspaces || {}).sort((a, b) => b[0].length - a[0].length);

  const groupOfRel = new Map();
  const groups = [];
  const resolveCache = new Map();
  const alsoIn = new Map(); // rel -> options of the other tsconfigs that include the file
  const bindingSyms = new Map();
  const skipped = new Set(); // keys of the files left out as nested too deeply

  const relOfFile = (f) => relByKey.get(key(f)) ?? null;
  const insideRoot = (f) => (key(f) + "/").startsWith(rootKey);
  // Judged from the text alone, before any file call: on Windows, asking about //host/x (or a mapped
  // drive) logs in to that host. Packages may sit above the root, but only on the root's own drive.
  const folded = (f) => (norm(f).startsWith("//") ? "/" : "") + path.posix.normalize(norm(f));
  const drive = (f) => (/^[a-z]:(?=\/)/i.exec(f) || [""])[0].toLowerCase();
  const onRootDrive = (f) => /^([a-z]:)?\/(?![/?])/i.test(norm(f)) && drive(norm(f)) === drive(root);
  const readable = (f) => {
    const k = key(folded(f)) + "/";
    return k.startsWith(rootKey) || k.startsWith(libDir) || (k.includes("/node_modules/") && onRootDrive(f));
  };

  // What a tsconfig names (extends, include) is read through this. A base config may sit above the root.
  const configReadable = (f) => readable(f) || (/\.json$/i.test(f) && onRootDrive(f));
  const under = (dir, p) => (/^([a-z]:|[/\\])/i.test(p) ? p : `${dir}/${p}`);
  const configHost = {
    useCaseSensitiveFileNames: ts.sys.useCaseSensitiveFileNames,
    fileExists: (f) => configReadable(f) && ts.sys.fileExists(f),
    directoryExists: (d) => readable(d) && ts.sys.directoryExists(d),
    readFile: (f) => (configReadable(f) ? ts.sys.readFile(f) : undefined),
    readDirectory: (dir, exts, excludes, includes, depth) => {
      const kept = (includes || []).filter((i) => readable(under(dir, i)));
      return kept.length && readable(dir) ? ts.sys.readDirectory(dir, exts, excludes, kept, depth) : [];
    },
  };

  // Parsed files are shared between the programs whose options parse and bind them the same way, as
  // TypeScript's language service does. Without this a repo with many tsconfigs runs out of memory.
  // Imports are resolved per program, so `paths`, `baseUrl` and `types` need no place in the key.
  const parsedFiles = new Map();
  const optionsKey = (options) => JSON.stringify([...ts.sourceFileAffectingCompilerOptions.map((o) => o.name),
    "jsxImportSource", "strict"].map((name) => options[name] ?? null));

  // Options that decide which file an import stands for.
  const resolutionKey = (options) => JSON.stringify(["baseUrl", "paths", "pathsBasePath", "rootDirs", "moduleSuffixes",
    "moduleResolution", "module", "customConditions", "preserveSymlinks", "resolvePackageJsonImports",
    "resolvePackageJsonExports"].map((name) => options[name] ?? null));

  function makeHost(options, tooDeep = new Set()) {
    const shared = optionsKey(options);
    const host = ts.createCompilerHost(options, true);
    const { fileExists, directoryExists, getDirectories, realpath, getSourceFile } = host;
    // The parser recurses: a file nested too deeply is left out, so it does not fail the whole program.
    host.getSourceFile = (...args) => {
      try {
        if (!tooDeep.has(key(args[0]))) {
          const how = args[1] && typeof args[1] === "object" ? args[1] : { languageVersion: args[1] };
          const k = JSON.stringify([shared, args[0], how.languageVersion, how.impliedNodeFormat, how.jsDocParsingMode]);
          if (!parsedFiles.has(k)) {
            const sf = getSourceFile.apply(host, args);
            if (!sf) return sf;
            parsedFiles.set(k, sf);
          }
          return parsedFiles.get(k);
        }
        skipped.add(key(args[0]));
        return undefined;
      } catch (err) {
        if (err instanceof RangeError) {
          skipped.add(key(args[0]));
          return undefined;
        }
        throw err;
      }
    };
    host.readFile = (f) => {
      if (!readable(f)) return undefined;
      try {
        return decodeSource(fs.readFileSync(f));
      } catch {
        return undefined;
      }
    };
    host.fileExists = (f) => readable(f) && fileExists.call(host, f);
    host.directoryExists = directoryExists ? (d) => readable(d) && directoryExists.call(host, d) : undefined;
    host.getDirectories = getDirectories ? (d) => (readable(d) ? getDirectories.call(host, d) : []) : undefined;
    host.realpath = realpath ? (f) => (readable(f) ? realpath.call(host, f) : f) : undefined;
    return host;
  }

  function build(group, tooDeep) {
    try {
      const host = makeHost(group.options, tooDeep);
      const program = ts.createProgram({ rootNames: group.files.map(abs), options: group.options, host });
      const checker = program.getTypeChecker(); // binds every file, recursively
      Object.assign(group, { host, program, checker });
    } catch (err) {
      parsedFiles.clear(); // the binder may have stopped halfway through one of them, and would not start it again
      throw err;
    }
  }

  /** Is the syntax tree of `rel` deeper than MAX_AST_DEPTH (or too deep to parse)? */
  function isDeep(rel) {
    let sf;
    try {
      const text = decodeSource(fs.readFileSync(abs(rel)));
      sf = ts.createSourceFile(abs(rel), text, ts.ScriptTarget.ESNext, false);
    } catch (err) {
      return err instanceof RangeError;
    }
    const todo = [[sf, 0]];
    while (todo.length) {
      const [node, depth] = todo.pop();
      if (depth > MAX_AST_DEPTH) return true;
      ts.forEachChild(node, (child) => void todo.push([child, depth + 1]));
    }
    return false;
  }

  function ensure(group) {
    if (!group.program) {
      try {
        build(group);
      } catch (err) {
        if (!(err instanceof RangeError)) throw err;
        const tooDeep = new Set(group.files.filter((r) => readable(abs(r)) && isDeep(r)).map((r) => key(abs(r))));
        if (!tooDeep.size) throw err;
        build(group, tooDeep);
      }
    }
    return group;
  }

  /** {group, sf, checker} for a request file, creating its program on demand. */
  function entry(rel) {
    const group = groupOfRel.get(rel);
    if (!group) return null;
    ensure(group);
    const sf = group.program.getSourceFile(abs(rel));
    return sf ? { group, sf, checker: group.checker } : null;
  }

  function buildGroups() {
    const base = { allowJs: true, checkJs: false, noEmit: true, skipLibCheck: true, noResolve: false };
    const order = new Map(request.files.map((r, i) => [r, i]));
    const depth = (p) => p.split("/").length;
    const claimed = new Set();
    const configs = [...(request.tsconfigs || [])].sort((a, b) => depth(b) - depth(a) || a.localeCompare(b));
    for (const tc of configs) {
      const cfgPath = abs(tc);
      let parsed;
      try {
        const read = ts.readConfigFile(cfgPath, ts.sys.readFile);
        if (read.error || !read.config) continue;
        parsed = ts.parseJsonConfigFileContent(read.config, configHost, path.dirname(cfgPath), undefined, cfgPath);
      } catch {
        continue;
      }
      const options = { ...parsed.options, ...base };
      const included = parsed.fileNames.map(relOfFile).filter(Boolean);
      const files = included.filter((r) => !claimed.has(r));
      const how = { options, key: resolutionKey(options) };
      for (const r of included) {
        if (!claimed.has(r)) alsoIn.set(r, [how]);
        else if (!alsoIn.get(r).some((o) => o.key === how.key)) alsoIn.get(r).push(how);
      }
      if (!files.length) continue;
      files.sort((a, b) => order.get(a) - order.get(b));
      for (const k of ["composite", "incremental", "declaration", "declarationMap", "emitDeclarationOnly", "tsBuildInfoFile"]) delete options[k];
      files.forEach((r) => claimed.add(r));
      groups.push({ id: groups.length, options, files, program: null });
    }
    const rest = request.files.filter((r) => !claimed.has(r));
    if (rest.length) {
      const options = {
        ...base, jsx: ts.JsxEmit.Preserve, target: ts.ScriptTarget.ESNext, module: ts.ModuleKind.ESNext,
        moduleResolution: ts.ModuleResolutionKind.Bundler, esModuleInterop: true,
        allowSyntheticDefaultImports: true, resolveJsonModule: true,
      };
      groups.push({ id: groups.length, options, files: rest, program: null });
    }
    for (const g of groups) g.files.forEach((r) => groupOfRel.set(r, g));
    return groups;
  }

  function workspaceFor(spec) {
    for (const [name, entryRel] of workspaces) {
      if (spec === name) return { entry: entryRel, exact: true };
      if (spec.startsWith(name + "/")) return { entry: entryRel, exact: false };
    }
    return null;
  }

  /** {kind: first|ws|npm|none, resolved: rel|null, exact?} -- never guesses. */
  function resolveSpec(group, spec, fromRel) {
    const ck = `${group.id}|${fromRel}|${spec}`;
    if (resolveCache.has(ck)) return resolveCache.get(ck);
    let r = null;
    const ws = isRelativeSpec(spec) ? null : workspaceFor(spec);
    if (ws) {
      r = { kind: "ws", resolved: ws.entry, exact: ws.exact };
    } else {
      ensure(group);
      let res;
      try {
        res = ts.resolveModuleName(spec, abs(fromRel), group.options, group.host);
      } catch {
        res = null;
      }
      const m = res && res.resolvedModule;
      if (m && !m.isExternalLibraryImport && insideRoot(m.resolvedFileName) && !key(m.resolvedFileName).includes("/node_modules/")) {
        const rel = relOfFile(m.resolvedFileName) ?? norm(m.resolvedFileName).slice(root.length + 1);
        r = { kind: "first", resolved: rel };
      }
    }
    if (!r) r = isRelativeSpec(spec) ? { kind: "none", resolved: null } : { kind: "npm", resolved: null };
    resolveCache.set(ck, r);
    return r;
  }

  /** Every file `spec` may stand for: the one of resolveSpec first, then those that the other tsconfigs
   * including the file make of it. A tsconfig that finds no file for it says nothing. */
  function resolveAll(group, spec, fromRel) {
    const first = resolveSpec(group, spec, fromRel).resolved;
    const found = new Set([first]);
    for (const other of (alsoIn.get(fromRel) || []).slice(1)) {
      if (!other.host) other.host = makeHost(other.options);
      let m;
      try {
        m = ts.resolveModuleName(spec, abs(fromRel), other.options, other.host).resolvedModule;
      } catch {
        continue;
      }
      if (!m || m.isExternalLibraryImport || !insideRoot(m.resolvedFileName) || key(m.resolvedFileName).includes("/node_modules/")) continue;
      found.add(relOfFile(m.resolvedFileName) ?? norm(m.resolvedFileName).slice(root.length + 1));
    }
    return [...found];
  }

  const implementations = new Map(); // statement list -> {name: function declaration with a body}
  function implementationOf(d) {
    const list = d.parent && d.parent.statements;
    if (!list) return null;
    if (!implementations.has(list)) {
      const found = new Map();
      for (const x of list) if (ts.isFunctionDeclaration(x) && x.body) found.set(x.name ? x.name.text : "", x);
      implementations.set(list, found);
    }
    return implementations.get(list).get(d.name ? d.name.text : "") || null;
  }

  /** "<rel>#<name>@<line>" for a declaration node, null outside the request files. */
  function declSym(d) {
    // an overload signature stands for the implementation: that is the function that runs
    if (ts.isFunctionDeclaration(d) && !d.body) d = implementationOf(d) || d;
    const sf = d.getSourceFile();
    const rel = relOfFile(sf.fileName);
    if (!rel) return null;
    const nm = ts.getNameOfDeclaration(d);
    let name;
    let pos;
    if (nm && (ts.isIdentifier(nm) || ts.isPrivateIdentifier(nm) || ts.isStringLiteral(nm))) {
      name = nm.text;
      pos = nm.getStart(sf);
    } else if (nm) {
      return null;
    } else {
      name = "default";
      pos = d.getStart(sf);
    }
    return `${rel}#${name}@${sf.getLineAndCharacterOfPosition(pos).line + 1}`;
  }

  /** Follow aliases and `export default ident` / `module.exports = ident` to the declaration. */
  function followSym(s, checker, depth = 0) {
    if (!s || depth > 8) return null;
    if (s.flags & ts.SymbolFlags.Alias) {
      const t = checker.getAliasedSymbol(s);
      return t && t.declarations && t.declarations.length ? followSym(t, checker, depth + 1) : null;
    }
    const d = s.valueDeclaration || (s.declarations && s.declarations[0]);
    if (!d) return null;
    let target = null;
    if (ts.isExportAssignment(d)) target = d.expression;
    else if (ts.isBinaryExpression(d) && d.operatorToken.kind === ts.SyntaxKind.EqualsToken) target = d.right;
    if (target && ts.isIdentifier(target)) return followSym(checker.getSymbolAtLocation(target), checker, depth + 1);
    return declSym(d);
  }

  /** Sym of export `imported` of first-party file `rel` (null when unknown). A name that comes only
   * through `export * from` has a sym when exactly one first-party target gives one. */
  function exportSym(rel, imported, seen = new Set()) {
    if (!groupOfRel.has(rel) || imported === "*" || seen.has(rel)) return null;
    seen.add(rel);
    const e = entry(rel);
    if (!e) return null;
    const mod = e.checker.getSymbolAtLocation(e.sf);
    if (!mod) return null;
    const names = imported === "default" ? ["default", "export="] : [imported];
    const stars = e.sf.statements.filter((s) => ts.isExportDeclaration(s) && !s.exportClause && !s.isTypeOnly &&
      s.moduleSpecifier && ts.isStringLiteral(s.moduleSpecifier));
    const own = (n) => mod.exports && mod.exports.get(ts.escapeLeadingUnderscores(n));
    const explicit = names.map(own).find(Boolean);
    if (explicit && (explicit.declarations || []).some(ts.isNamespaceExport)) return null;
    if (!explicit && stars.length && imported !== "default") {
      const found = new Set();
      for (const s of stars) {
        const info = resolveSpec(e.group, s.moduleSpecifier.text, rel);
        if (info.kind === "first" || (info.kind === "ws" && info.exact)) {
          const sym = exportSym(info.resolved, imported, seen);
          if (sym) found.add(sym);
        }
      }
      return found.size === 1 ? [...found][0] : null;
    }
    const exports = e.checker.getExportsOfModule(mod);
    for (const n of names) {
      const s = exports.find((x) => x.escapedName === n);
      if (s) return followSym(s, e.checker);
    }
    return null;
  }

  /** Sym for a name bound by an import/require of `spec`. */
  function importSym(group, fromRel, spec, imported) {
    const ck = `${group.id}|${fromRel}|${spec}|${imported}`;
    if (bindingSyms.has(ck)) return bindingSyms.get(ck);
    const info = resolveSpec(group, spec, fromRel);
    let sym = null;
    if (info.kind === "npm") sym = `npm:${spec}#${imported}`;
    else if (info.kind === "first") sym = exportSym(info.resolved, imported);
    else if (info.kind === "ws" && info.exact) sym = exportSym(info.resolved, imported);
    bindingSyms.set(ck, sym);
    return sym;
  }

  buildGroups();
  const nestedTooDeep = (rel) => skipped.has(key(abs(rel)));
  return { root, abs, groups, nestedTooDeep, entry, relOfFile, resolveAll, declSym, importSym };
}
