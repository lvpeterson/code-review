// Lowers one TypeScript SourceFile into a File of IR v1 (see ../SCHEMA.md).
// Anything the schema cannot express is lowered to `unknown`; nothing is guessed.

const MAX_TYPE_LEN = 120;

export function lowerFile(ts, S, entry, rel) {
  const { sf, checker, group } = entry;
  const K = ts.SyntaxKind;
  const line = (n) => sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1;
  const endLine = (n) => sf.getLineAndCharacterOfPosition(n.getEnd()).line + 1;
  const column = (n) => sf.getLineAndCharacterOfPosition(n.getStart(sf)).character + 1;

  const functions = [];
  const classes = [];
  const imports = [];
  const fids = new Map();
  const bindings = new Map(); // declaration node -> {spec, imported}
  const classKeys = new Map();
  const doneFns = new Set();

  // ---- pre-pass: fids in source order, imports and import bindings ----------------------
  const isFnLike = (n) =>
    (n.kind === K.FunctionDeclaration || n.kind === K.FunctionExpression || n.kind === K.ArrowFunction ||
      n.kind === K.MethodDeclaration || n.kind === K.Constructor || n.kind === K.GetAccessor ||
      n.kind === K.SetAccessor || n.kind === K.ClassStaticBlockDeclaration) && !!n.body;

  const propName = (nm) =>
    nm && (ts.isIdentifier(nm) || ts.isStringLiteralLike(nm) || ts.isNumericLiteral(nm) || ts.isPrivateIdentifier(nm))
      ? nm.text : null;

  function addImport(node, spec, names) {
    // one record per file: tsconfigs that share this file may give an alias to different files
    for (const resolved of S.resolveAll(group, spec, rel)) imports.push({ spec, resolved, line: line(node), names });
  }

  // Bind a require()/import() result to declared names; returns the import `names`.
  function bindDecl(nameNode, spec, imported) {
    const names = [];
    if (!nameNode) return names;
    if (ts.isIdentifier(nameNode)) {
      bindings.set(nameNode.parent, { spec, imported });
      names.push({ imported, local: nameNode.text });
    } else if (ts.isObjectBindingPattern(nameNode) && (imported === "default" || imported === "*")) {
      for (const el of nameNode.elements) {
        if (el.dotDotDotToken || !ts.isIdentifier(el.name)) continue;
        const key = el.propertyName ? propName(el.propertyName) : el.name.text;
        if (key === null) continue;
        bindings.set(el, { spec, imported: key });
        names.push({ imported: key, local: el.name.text });
      }
    }
    return names;
  }

  function reexportNames(n) {
    if (n.isTypeOnly) return [];
    const record = (imported, exported) => ({ imported, local: null, exported });
    const c = n.exportClause;
    if (!c) return [record("*", "*")];
    if (ts.isNamespaceExport(c)) return [record("*", c.name.text)];
    return c.elements.filter((el) => !el.isTypeOnly)
      .map((el) => record((el.propertyName || el.name).text, el.name.text));
  }

  function collect(n) {
    if (ts.isImportDeclaration(n) && ts.isStringLiteral(n.moduleSpecifier)) {
      const spec = n.moduleSpecifier.text;
      const names = [];
      const c = n.importClause;
      if (c) {
        if (c.name) {
          bindings.set(c, { spec, imported: "default" });
          names.push({ imported: "default", local: c.name.text });
        }
        const nb = c.namedBindings;
        if (nb && ts.isNamespaceImport(nb)) {
          bindings.set(nb, { spec, imported: "*" });
          names.push({ imported: "*", local: nb.name.text });
        } else if (nb) {
          for (const el of nb.elements) {
            const imported = (el.propertyName || el.name).text;
            bindings.set(el, { spec, imported });
            names.push({ imported, local: el.name.text });
          }
        }
      }
      addImport(n, spec, names);
    } else if (ts.isImportEqualsDeclaration(n) && ts.isExternalModuleReference(n.moduleReference) &&
      n.moduleReference.expression && ts.isStringLiteral(n.moduleReference.expression)) {
      const spec = n.moduleReference.expression.text;
      bindings.set(n, { spec, imported: "default" });
      addImport(n, spec, [{ imported: "default", local: n.name.text }]);
    } else if (ts.isExportDeclaration(n) && n.moduleSpecifier && ts.isStringLiteral(n.moduleSpecifier)) {
      addImport(n, n.moduleSpecifier.text, reexportNames(n));
    } else if (ts.isCallExpression(n) && n.arguments.length >= 1 && ts.isStringLiteralLike(n.arguments[0])) {
      const isRequire = ts.isIdentifier(n.expression) && n.expression.text === "require";
      const isDynamic = n.expression.kind === K.ImportKeyword;
      if (!isRequire && !isDynamic) return;
      const spec = n.arguments[0].text;
      let names = [];
      const p = n.parent;
      if (isRequire && ts.isVariableDeclaration(p) && p.initializer === n) {
        names = bindDecl(p.name, spec, "default");
      } else if (isRequire && ts.isPropertyAccessExpression(p) && p.expression === n &&
        ts.isVariableDeclaration(p.parent) && p.parent.initializer === p && ts.isIdentifier(p.parent.name)) {
        names = bindDecl(p.parent.name, spec, p.name.text);
      } else if (isDynamic && ts.isAwaitExpression(p) && ts.isVariableDeclaration(p.parent) && p.parent.initializer === p) {
        names = bindDecl(p.parent.name, spec, "*");
      }
      addImport(n, spec, names);
    }
  }

  let fnCount = 0;
  (function walk(n) {
    if (isFnLike(n)) fids.set(n, `${rel}#f${++fnCount}`);
    collect(n);
    ts.forEachChild(n, walk);
  })(sf);

  // ---- symbols and types ----------------------------------------------------------------
  function symOfSymbol(s) {
    if (!s) return null;
    const decls = s.declarations || [];
    for (const d of decls) {
      const b = bindings.get(d);
      if (b) return S.importSym(group, rel, b.spec, b.imported);
    }
    // a type may share the name of a value; what runs is the value
    const d = decls.find((x) => !ts.isTypeAliasDeclaration(x) && !ts.isInterfaceDeclaration(x)) || decls[0];
    return d ? S.declSym(d) : null;
  }
  const symOfNode = (n) => symOfSymbol(checker.getSymbolAtLocation(n));

  function typeOf(n) {
    try {
      const t = checker.getApparentType(checker.getTypeAtLocation(n));
      if (t.flags & (ts.TypeFlags.Any | ts.TypeFlags.Unknown)) return null;
      const s = checker.typeToString(t, undefined, ts.TypeFormatFlags.NoTruncation);
      return s.length > MAX_TYPE_LEN ? null : s;
    } catch {
      return null;
    }
  }

  // ---- expressions ----------------------------------------------------------------------
  const unk = (n) => ({ k: "unknown", line: line(n), text: n.getText(sf).slice(0, 200) });
  const strOrNull = (n) => (n && ts.isStringLiteralLike(n) ? n.text : null);

  function calleeSym(e) {
    while (ts.isParenthesizedExpression(e) || ts.isNonNullExpression(e)) e = e.expression;
    if (ts.isIdentifier(e)) return symOfNode(e);
    if (ts.isPropertyAccessExpression(e)) return symOfNode(e.name);
    return null;
  }

  function templateParts(t) {
    if (ts.isNoSubstitutionTemplateLiteral(t)) return t.text ? [t.text] : [];
    const parts = [];
    if (t.head.text) parts.push(t.head.text);
    for (const sp of t.templateSpans) {
      parts.push(ex(sp.expression));
      if (sp.literal.text) parts.push(sp.literal.text);
    }
    return parts;
  }

  // `target = default` for a binding element or parameter that has an initializer.
  const withDefault = (el, target) =>
    el.initializer ? { k: "assignx", line: line(el), target, value: ex(el.initializer) } : target;

  function lowerBinding(b) {
    if (ts.isIdentifier(b)) return { k: "name", line: line(b), id: b.text, sym: symOfNode(b), type: typeOf(b) };
    if (ts.isObjectBindingPattern(b)) {
      return {
        k: "obj", line: line(b),
        props: b.elements.map((el) => ({
          key: el.dotDotDotToken ? null : el.propertyName ? propName(el.propertyName) : el.name.text,
          computed: el.propertyName && ts.isComputedPropertyName(el.propertyName) ? ex(el.propertyName.expression) : null,
          value: withDefault(el, lowerBinding(el.name)), spread: !!el.dotDotDotToken,
        })),
      };
    }
    return {
      k: "arr", line: line(b),
      items: b.elements.map((el) => (ts.isOmittedExpression(el) ? unk(el)
        : el.dotDotDotToken ? { k: "spread", line: line(el), e: lowerBinding(el.name) } : withDefault(el, lowerBinding(el.name)))),
    };
  }

  function lowerObject(n) {
    const props = [];
    for (const p of n.properties) {
      const computed = p.name && ts.isComputedPropertyName(p.name) ? ex(p.name.expression) : null;
      const key = p.name ? propName(p.name) : null;
      if (ts.isPropertyAssignment(p)) props.push({ key, computed, value: ex(p.initializer), spread: false });
      else if (ts.isShorthandPropertyAssignment(p)) {
        const value = { k: "name", line: line(p.name), id: p.name.text, sym: symOfSymbol(checker.getShorthandAssignmentValueSymbol(p)), type: typeOf(p.name) };
        const dflt = p.objectAssignmentInitializer; // `({a = f()} = x)`
        props.push({
          key: p.name.text, computed: null, spread: false,
          value: dflt ? { k: "assignx", line: line(p.name), target: value, value: ex(dflt) } : value,
        });
      } else if (ts.isSpreadAssignment(p)) props.push({ key: null, computed: null, value: ex(p.expression), spread: true });
      else if (ts.isMethodDeclaration(p) || ts.isGetAccessorDeclaration(p) || ts.isSetAccessorDeclaration(p)) {
        props.push({ key, computed, value: p.body ? { k: "func", line: line(p), ref: lowerFunction(p, null) } : unk(p), spread: false });
      } else props.push({ key, computed, value: unk(p), spread: false });
    }
    return { k: "obj", line: line(n), col: column(n), props };
  }

  function ex(n) {
    switch (n.kind) {
      case K.ParenthesizedExpression: case K.AsExpression: case K.SatisfiesExpression:
      case K.NonNullExpression: case K.TypeAssertionExpression:
        return ex(n.expression);
      case K.Identifier:
        return { k: "name", line: line(n), id: n.text, sym: symOfNode(n), type: typeOf(n) };
      case K.ThisKeyword: case K.SuperKeyword:
        return { k: "name", line: line(n), id: n.kind === K.ThisKeyword ? "this" : "super", sym: null, type: n.kind === K.ThisKeyword ? typeOf(n) : null };
      case K.PropertyAccessExpression:
        return { k: "member", line: line(n), obj: ex(n.expression), prop: n.name.text, computed: null, type: typeOf(n), optional: !!n.questionDotToken };
      case K.ElementAccessExpression: {
        const lit = strOrNull(n.argumentExpression);
        return {
          k: "member", line: line(n), obj: ex(n.expression), prop: lit,
          computed: lit === null ? ex(n.argumentExpression) : null, type: typeOf(n), optional: !!n.questionDotToken,
        };
      }
      case K.CallExpression:
        return {
          k: "call", line: line(n), col: column(n),
          callee: n.expression.kind === K.ImportKeyword ? { k: "name", line: line(n.expression), id: "import", sym: null, type: null } : ex(n.expression),
          args: n.arguments.map(ex), sym: calleeSym(n.expression), type: typeOf(n),
          ...(n.questionDotToken ? { optional: true } : {}), // `f?.()`
        };
      case K.NewExpression:
        return { k: "new", line: line(n), col: column(n), callee: ex(n.expression), args: (n.arguments || []).map(ex), sym: calleeSym(n.expression) };
      case K.StringLiteral: case K.NoSubstitutionTemplateLiteral:
        return { k: "str", line: line(n), v: n.text };
      case K.TemplateExpression:
        return { k: "tpl", line: line(n), parts: templateParts(n), tag: null };
      case K.TaggedTemplateExpression:
        return { k: "tpl", line: line(n), parts: templateParts(n.template), tag: ex(n.tag) };
      case K.NumericLiteral:
        return { k: "num", line: line(n), v: Number(n.text) };
      case K.BigIntLiteral:
        return { k: "num", line: line(n), v: Number(n.text.replace(/n$/, "")) };
      case K.TrueKeyword: case K.FalseKeyword:
        return { k: "bool", line: line(n), v: n.kind === K.TrueKeyword };
      case K.NullKeyword:
        return { k: "null", line: line(n), v: null };
      case K.RegularExpressionLiteral:
        return { k: "regex", line: line(n), v: n.text };
      case K.ObjectLiteralExpression:
        return lowerObject(n);
      case K.ArrayLiteralExpression:
        return { k: "arr", line: line(n), items: n.elements.map(ex) };
      case K.SpreadElement:
        return { k: "spread", line: line(n), e: ex(n.expression) };
      case K.ArrowFunction: case K.FunctionExpression:
        return n.body ? { k: "func", line: line(n), ref: lowerFunction(n, null) } : unk(n);
      case K.ClassExpression:
        return { k: "class", line: line(n), ref: lowerClass(n) };
      case K.BinaryExpression: return lowerBinary(n);
      case K.PrefixUnaryExpression: case K.PostfixUnaryExpression:
        return { k: "unary", line: line(n), op: ts.tokenToString(n.operator), e: ex(n.operand) };
      case K.TypeOfExpression: return { k: "unary", line: line(n), op: "typeof", e: ex(n.expression) };
      case K.VoidExpression: return { k: "unary", line: line(n), op: "void", e: ex(n.expression) };
      case K.DeleteExpression: return { k: "unary", line: line(n), op: "delete", e: ex(n.expression) };
      case K.YieldExpression:
        return { k: "unary", line: line(n), op: n.asteriskToken ? "yield*" : "yield", e: n.expression ? ex(n.expression) : { k: "null", line: line(n), v: null } };
      case K.ConditionalExpression:
        return { k: "cond", line: line(n), test: ex(n.condition), then: ex(n.whenTrue), else: ex(n.whenFalse) };
      case K.AwaitExpression:
        return { k: "await", line: line(n), e: ex(n.expression) };
      case K.MetaProperty: // `new.target`, `import.meta`
        return { k: "meta", line: line(n), name: `${n.keywordToken === K.NewKeyword ? "new" : "import"}.${n.name.text}` };
      case K.OmittedExpression:
        return unk(n);
      case K.JsxElement: return lowerJsx(n, n.openingElement, n.children);
      case K.JsxSelfClosingElement: return lowerJsx(n, n, []);
      case K.JsxFragment: return lowerJsx(n, null, n.children);
      default:
        return unk(n); // not lowered
    }
  }

  // JSX: {"k":"jsx","items":[tag, attrs, ...children]}; text and empty containers are skipped
  function jsxTag(t) {
    const str = (v) => ({ k: "str", line: line(t), v });
    if (ts.isJsxNamespacedName(t)) return str(`${t.namespace.text}:${t.name.text}`);
    if (ts.isIdentifier(t) && (/^[a-z]/.test(t.text) || t.text.includes("-"))) return str(t.text);
    return ex(t);
  }

  function jsxValue(a) {
    const v = a.initializer;
    if (!v) return { k: "bool", line: line(a), v: true };
    // an attribute string has no escapes: the text between the quotes
    if (ts.isStringLiteral(v)) return { k: "str", line: line(v), v: v.getText(sf).slice(1, -1) };
    if (ts.isJsxExpression(v)) return v.expression ? ex(v.expression) : unk(v);
    return ex(v);
  }

  function lowerJsx(n, opening, children) {
    const at = line(n);
    const tag = opening ? jsxTag(opening.tagName) : { k: "str", line: at, v: "" };
    const props = (opening ? [...opening.attributes.properties] : []).map((a) => (ts.isJsxSpreadAttribute(a)
      ? { key: null, computed: null, value: ex(a.expression), spread: true }
      : {
        key: ts.isJsxNamespacedName(a.name) ? `${a.name.namespace.text}:${a.name.name.text}` : a.name.text,
        computed: null, value: jsxValue(a), spread: false,
      }));
    const items = [tag, { k: "obj", line: at, props }];
    for (const c of children) {
      if (ts.isJsxText(c)) continue;
      if (!ts.isJsxExpression(c)) items.push(ex(c));
      else if (c.expression) {
        items.push(c.dotDotDotToken ? { k: "spread", line: line(c), e: ex(c.expression) } : ex(c.expression));
      }
    }
    return { k: "jsx", line: at, items };
  }

  function lowerBinary(n) {
    const op = n.operatorToken.kind;
    if (op === K.CommaToken) {
      const items = [];
      (function flat(e) {
        if (ts.isBinaryExpression(e) && e.operatorToken.kind === K.CommaToken) { flat(e.left); flat(e.right); } else items.push(ex(e));
      })(n);
      return { k: "seq", line: line(n), items };
    }
    if (op >= K.FirstAssignment && op <= K.LastAssignment) {
      return { k: "assignx", line: line(n), target: ex(n.left), value: ex(n.right) };
    }
    return { k: "bin", line: line(n), op: ts.tokenToString(op), l: ex(n.left), r: ex(n.right) };
  }

  // ---- functions and classes ------------------------------------------------------------
  const decoratorsOf = (n) =>
    (ts.canHaveDecorators(n) ? ts.getDecorators(n) || [] : []).map((d) => {
      const e = d.expression;
      return ts.isCallExpression(e)
        ? { callee: ex(e.expression), args: e.arguments.map(ex), line: line(d) }
        : { callee: ex(e), args: [], line: line(d) };
    });

  function inferredName(n) {
    if (n.kind === K.ClassStaticBlockDeclaration) return "<static>";
    if (n.name && (ts.isIdentifier(n.name) || ts.isStringLiteral(n.name))) return n.name.text;
    if (n.name && n.kind !== K.FunctionExpression && n.kind !== K.ArrowFunction) return ts.isPrivateIdentifier(n.name) ? n.name.text : n.name.getText(sf);
    return assignedName(n);
  }

  // The name a function is stored under: a variable, an assignment target, a property or a class
  // field. For display and lookup only.
  function assignedName(n) {
    let v = n;
    let p = v.parent;
    while (p && (ts.isParenthesizedExpression(p) || ts.isAsExpression(p) || ts.isSatisfiesExpression(p) ||
      ts.isNonNullExpression(p))) {
      v = p;
      p = v.parent;
    }
    if (!p) return null;
    if (ts.isVariableDeclaration(p)) return p.initializer === v && ts.isIdentifier(p.name) ? p.name.text : null;
    if (ts.isPropertyAssignment(p) || ts.isPropertyDeclaration(p)) return p.initializer === v ? propName(p.name) : null;
    if (!ts.isBinaryExpression(p) || p.right !== v || p.operatorToken.kind < K.FirstAssignment ||
      p.operatorToken.kind > K.LastAssignment) return null;
    const t = p.left;
    if (ts.isIdentifier(t)) return t.text === "exports" ? null : t.text;
    if (ts.isPropertyAccessExpression(t)) {
      const moduleExports = ts.isIdentifier(t.expression) && t.expression.text === "module" && t.name.text === "exports";
      return moduleExports ? null : t.name.text;
    }
    return ts.isElementAccessExpression(t) ? strOrNull(t.argumentExpression) : null;
  }

  function lowerFunction(n, className) {
    const id = fids.get(n);
    if (doneFns.has(id)) return id;
    doneFns.add(id);
    const fn = {
      id, name: inferredName(n), line: line(n), end_line: endLine(n),
      async: !!(ts.getCombinedModifierFlags(n) & ts.ModifierFlags.Async),
      params: [], decorators: decoratorsOf(n), body: [], class: className,
      generator: !!n.asteriskToken, arrow: n.kind === K.ArrowFunction,
      ...(className !== null && ts.isClassLike(n.parent) ? memberFacts(n) : {}),
    };
    functions.push(fn);
    for (const p of n.parameters || []) {
      if (ts.isIdentifier(p.name) && p.name.text === "this") continue;
      fn.params.push({
        name: ts.isIdentifier(p.name) ? p.name.text : null,
        pattern: ts.isIdentifier(p.name) && !p.initializer ? null : withDefault(p, lowerBinding(p.name)),
        type: typeOf(p), decorators: decoratorsOf(p),
        ...(p.dotDotDotToken ? { rest: true } : {}),
      });
    }
    fn.body = ts.isBlock(n.body) ? stmts(n.body.statements) : [{ k: "return", line: line(n.body), e: ex(n.body) }];
    return id;
  }

  // What a class member's head says. Nothing when it carries a modifier that is not known here:
  // the engine then refuses the class.
  const KNOWN_MODIFIERS = new Set([K.StaticKeyword, K.PublicKeyword, K.PrivateKeyword, K.ProtectedKeyword,
    K.ReadonlyKeyword, K.OverrideKeyword, K.DeclareKeyword, K.AbstractKeyword, K.AsyncKeyword, K.AccessorKeyword,
    K.ExportKeyword, K.Decorator]);

  function memberFacts(m) {
    const mods = m.modifiers || [];
    if (mods.some((x) => !KNOWN_MODIFIERS.has(x.kind))) return {};
    const has = (kind) => mods.some((x) => x.kind === kind);
    return {
      static: has(K.StaticKeyword) || m.kind === K.ClassStaticBlockDeclaration,
      accessor: m.kind === K.GetAccessor || m.kind === K.SetAccessor || has(K.AccessorKeyword),
      computed: !!m.name && ts.isComputedPropertyName(m.name),
    };
  }

  function lowerClass(n) {
    if (classKeys.has(n)) return classKeys.get(n);
    const name = n.name ? n.name.text : null;
    const key = name ?? `<anon>@${line(n)}`;
    classKeys.set(n, key);
    const c = {
      name, sym: name ? S.declSym(n) : null, line: line(n), end_line: endLine(n), extends: null,
      decorators: decoratorsOf(n), methods: [], fields: [],
      static_block: n.members.some((x) => x.kind === K.ClassStaticBlockDeclaration),
    };
    classes.push(c);
    const ext = (n.heritageClauses || []).find((h) => h.token === K.ExtendsKeyword);
    if (ext && ext.types[0]) c.extends = ex(ext.types[0].expression);
    for (const m of n.members) {
      // the key expression runs when the class is defined; keep it visible
      if (m.name && ts.isComputedPropertyName(m.name)) c.fields.push({ name: "<computed>", init: ex(m.name.expression), decorators: [], ...memberFacts(m) });
      if (isFnLike(m)) c.methods.push(lowerFunction(m, key));
      else if (ts.isPropertyDeclaration(m)) {
        c.fields.push({ name: propName(m.name) ?? m.name.getText(sf), init: m.initializer ? ex(m.initializer) : null, decorators: decoratorsOf(m), ...memberFacts(m) });
      }
    }
    return key;
  }

  // ---- enums ----------------------------------------------------------------------------
  const ambient = (n) => !!(ts.getCombinedModifierFlags(n) & ts.ModifierFlags.Ambient);
  let merged = null; // names that several enums or namespaces of this file declare
  function mergedNames() {
    if (merged) return merged;
    const seen = new Set();
    merged = new Set();
    const stack = [sf];
    while (stack.length) {
      const n = stack.pop();
      const declares = ts.isEnumDeclaration(n) || ts.isModuleDeclaration(n);
      if (declares && ambient(n)) continue;
      if (declares) (seen.has(n.name.text) ? merged : seen).add(n.name.text);
      ts.forEachChild(n, (c) => { stack.push(c); });
    }
    return merged;
  }

  // one object at run time, though the file may only show one of its declarations
  function isMerged(n) {
    if (mergedNames().has(n.name.text)) return true;
    const sym = checker.getSymbolAtLocation(n.name);
    return ((sym && sym.declarations) || []).filter((d) =>
      (ts.isEnumDeclaration(d) || ts.isModuleDeclaration(d)) && !ambient(d)).length > 1;
  }

  function namesAny(value, names) {
    const stack = [value];
    while (stack.length) {
      const x = stack.pop();
      if (!x || typeof x !== "object") continue;
      if (x.k === "name" && names.has(x.id)) return true;
      stack.push(...Object.values(x));
    }
    return false;
  }

  // the number a literal enum value is (`1`, `-2`), else null
  function counted(value) {
    const minus = value.k === "unary" && value.op === "-";
    const v = minus ? value.e : value;
    return v.k === "num" && Number.isFinite(v.v) ? (minus ? -v.v : v.v) : null;
  }

  // An enum is an object with one property per member. What may not be read right ends with a
  // spread of an unknown, so that no member is read from it.
  function lowerEnum(n) {
    const named = new Set(n.members.map((m) => propName(m.name)).filter((x) => x !== null));
    const lost = (x) => ({ key: null, computed: null, value: unk(x), spread: true });
    let doubt = isMerged(n) || (sf.parseDiagnostics || []).some((d) => d.start >= n.pos && d.start <= n.end);
    const seen = new Set();
    let previous = -1; // the number of the member before, when it can be counted
    const props = n.members.map((m) => {
      const computed = ts.isComputedPropertyName(m.name) ? ex(m.name.expression) : null;
      const key = computed ? null : propName(m.name);
      const effective = computed ? (computed.k === "str" ? computed.v : null) : key;
      if (effective !== null) {
        if (seen.has(effective)) doubt = true;
        seen.add(effective);
      }
      let value;
      if (!m.initializer) {
        value = previous === null ? unk(m) : { k: "num", line: line(m), v: previous + 1 };
      } else {
        value = ex(m.initializer);
        if (value.k === "name" && named.has(value.id)) value = unk(m); // a bare name is the member
        else if (namesAny(value, named)) value = { k: "seq", line: line(m), items: [value, unk(m)] };
      }
      previous = counted(value);
      return { key, computed, value, spread: false };
    });
    if (doubt) props.push(lost(n.name));
    return { k: "obj", line: line(n), col: column(n.name), props };
  }

  // ---- statements -----------------------------------------------------------------------
  const stmts = (list) => [...list].flatMap(st);
  const body = (n) => (ts.isBlock(n) ? stmts(n.statements) : st(n));

  function varStmts(list) {
    return list.declarations.map((d) => ({
      k: "var", line: line(d),
      name: ts.isIdentifier(d.name) ? d.name.text : null,
      pattern: ts.isIdentifier(d.name) ? null : lowerBinding(d.name),
      init: d.initializer ? ex(d.initializer) : null,
      sym: ts.isIdentifier(d.name) ? S.declSym(d) : null,
    }));
  }

  function st(n) {
    switch (n.kind) {
      case K.VariableStatement: return varStmts(n.declarationList);
      case K.FunctionDeclaration:
        if (!n.body) return [];
        return [{
          k: "var", line: line(n), name: n.name ? n.name.text : null, pattern: null,
          init: { k: "func", line: line(n), ref: lowerFunction(n, null) }, sym: n.name ? S.declSym(n) : null,
        }];
      case K.ClassDeclaration:
        return [{
          k: "var", line: line(n), name: n.name ? n.name.text : null, pattern: null,
          init: { k: "class", line: line(n), ref: lowerClass(n) }, sym: n.name ? S.declSym(n) : null,
        }];
      case K.ExpressionStatement: {
        const e = n.expression;
        if (ts.isBinaryExpression(e) && e.operatorToken.kind >= K.FirstAssignment && e.operatorToken.kind <= K.LastAssignment) {
          return [{ k: "assign", line: line(n), target: ex(e.left), value: ex(e.right), op: ts.tokenToString(e.operatorToken.kind) }];
        }
        return [{ k: "expr", line: line(n), e: ex(e) }];
      }
      case K.ExportAssignment: return [{ k: "expr", line: line(n), e: ex(n.expression) }];
      case K.ReturnStatement: return [{ k: "return", line: line(n), e: n.expression ? ex(n.expression) : null }];
      case K.ThrowStatement: return [{ k: "throw", line: line(n), e: ex(n.expression) }];
      case K.IfStatement:
        return [{ k: "if", line: line(n), cond: ex(n.expression), then: body(n.thenStatement), else: n.elseStatement ? body(n.elseStatement) : [] }];
      case K.WhileStatement: case K.DoStatement:
        return [{ k: "loop", line: line(n), head: [ex(n.expression)], body: body(n.statement) }];
      case K.ForStatement: {
        const pre = !n.initializer ? [] : ts.isVariableDeclarationList(n.initializer)
          ? varStmts(n.initializer) : [{ k: "expr", line: line(n.initializer), e: ex(n.initializer) }];
        const head = [n.condition, n.incrementor].filter(Boolean).map(ex);
        return [...pre, { k: "loop", line: line(n), head, body: body(n.statement) }];
      }
      case K.ForInStatement: case K.ForOfStatement: {
        const iter = ex(n.expression);
        const bound = ts.isVariableDeclarationList(n.initializer)
          ? n.initializer.declarations.map((d) => ({
            k: "var", line: line(d), name: ts.isIdentifier(d.name) ? d.name.text : null,
            pattern: ts.isIdentifier(d.name) ? null : lowerBinding(d.name), init: iter,
            sym: ts.isIdentifier(d.name) ? S.declSym(d) : null,
          }))
          : [{ k: "assign", line: line(n.initializer), target: ex(n.initializer), value: iter, op: "=" }];
        // `for await` lets the caller go on, like any `await`
        const head = n.awaitModifier ? { k: "await", line: line(n), e: iter } : iter;
        const each = n.kind === K.ForOfStatement ? { of: bound.length } : {};
        return [{ k: "loop", line: line(n), ...each, head: [head], body: [...bound, ...body(n.statement)] }];
      }
      case K.SwitchStatement:
        return [{
          k: "switch", line: line(n), e: ex(n.expression),
          cases: n.caseBlock.clauses.map((c) => ({ test: ts.isCaseClause(c) ? ex(c.expression) : null, body: stmts(c.statements) })),
        }];
      case K.TryStatement: {
        const cv = n.catchClause && n.catchClause.variableDeclaration;
        // `catch ({a = f()})` declares like a `var`, so that the default is not lost
        const bound = cv && !ts.isIdentifier(cv.name)
          ? [{ k: "var", line: line(cv), name: null, pattern: lowerBinding(cv.name), init: null, sym: null }] : [];
        return [{
          k: "try", line: line(n), body: stmts(n.tryBlock.statements),
          param: cv && ts.isIdentifier(cv.name) ? cv.name.text : null,
          catch: n.catchClause ? [...bound, ...stmts(n.catchClause.block.statements)] : null,
          finally: n.finallyBlock ? stmts(n.finallyBlock.statements) : null,
        }];
      }
      case K.Block: return [{ k: "block", line: line(n), body: stmts(n.statements) }];
      case K.LabeledStatement: return st(n.statement);
      case K.BreakStatement: case K.ContinueStatement:
        // a labelled jump can leave a block early: keep it visible (flow.py proves nothing in such a function)
        if (n.label) return [{ k: "jump", line: line(n), label: n.label.text }];
        return [];
      case K.EmptyStatement: case K.DebuggerStatement:
      case K.InterfaceDeclaration: case K.TypeAliasDeclaration: case K.ImportDeclaration:
      case K.ImportEqualsDeclaration: case K.ExportDeclaration: case K.NotEmittedStatement:
        return []; // known to carry no runtime code
      case K.ModuleDeclaration: {
        if (ts.getCombinedModifierFlags(n) & ts.ModifierFlags.Ambient) return []; // `declare ...`
        const b = n.body;
        const inner = !b ? [] : ts.isModuleBlock(b) ? stmts(b.statements) : st(b); // `namespace A.B {}` nests
        return [{ k: "block", line: line(n), body: inner }];
      }
      case K.EnumDeclaration:
        if (ts.getCombinedModifierFlags(n) & ts.ModifierFlags.Ambient) return [];
        return [{ k: "var", line: line(n), name: n.name.text, pattern: null, init: lowerEnum(n), sym: S.declSym(n) }];
      case K.WithStatement:
        return [{ k: "block", line: line(n), body: [{ k: "expr", line: line(n.expression), e: ex(n.expression) }, ...body(n.statement)] }];
      default: // namespace/enum bodies, `with`, ...: never dropped silently
        return [{ k: "expr", line: line(n), e: unk(n) }];
    }
  }

  // ---- exports --------------------------------------------------------------------------
  const exports = [];
  const isExported = (n) => !!(ts.getCombinedModifierFlags(n) & ts.ModifierFlags.Export);
  const isDefault = (n) => !!(ts.getCombinedModifierFlags(n) & ts.ModifierFlags.Default);
  const addExport = (name, sym, node, value = null, local = null, via = null) =>
    exports.push({ name, sym, line: line(node), value, local, via });
  const unwrapped = (e) => {
    while (ts.isParenthesizedExpression(e) || ts.isAsExpression(e) || ts.isSatisfiesExpression(e) ||
      ts.isNonNullExpression(e)) e = e.expression;
    return e;
  };

  function cjsTarget(l) {
    if (!ts.isPropertyAccessExpression(l)) return null;
    const o = l.expression;
    if (ts.isIdentifier(o) && o.text === "module" && l.name.text === "exports") return "default";
    if (ts.isIdentifier(o) && o.text === "exports") return l.name.text;
    if (ts.isPropertyAccessExpression(o) && ts.isIdentifier(o.expression) && o.expression.text === "module" && o.name.text === "exports") return l.name.text;
    return null;
  }
  const valueSym = (e) => {
    e = unwrapped(e);
    return ts.isIdentifier(e) ? symOfNode(e) : null;
  };
  // the local name of an import that an export hands on: `sym` is the declaration, past every file between
  const viaSymbol = (s) => (s && (s.declarations || []).some((d) => bindings.has(d)) ? s.name : null);
  const viaValue = (e) => {
    e = unwrapped(e);
    return ts.isIdentifier(e) ? viaSymbol(checker.getSymbolAtLocation(e)) : null;
  };
  // the module body is lowered first: exports only refer to it
  const moduleBody = stmts(sf.statements);
  // an anonymous `export default function () {}` / `class {}`
  const anonValue = (n) => {
    if (n.name || !isDefault(n)) return null;
    if (ts.isFunctionDeclaration(n)) return n.body ? { k: "func", line: line(n), ref: lowerFunction(n, null) } : null;
    return ts.isClassDeclaration(n) ? { k: "class", line: line(n), ref: lowerClass(n) } : null;
  };

  for (const n of sf.statements) {
    if (ts.isExportAssignment(n)) {
      const plain = ts.isIdentifier(unwrapped(n.expression));
      addExport("default", valueSym(n.expression), n, plain ? null : ex(n.expression), null, viaValue(n.expression));
    }
    else if (ts.isExportDeclaration(n)) {
      if (n.exportClause && ts.isNamedExports(n.exportClause)) {
        for (const el of n.exportClause.elements) {
          if (n.isTypeOnly || el.isTypeOnly) continue; // no runtime value
          const local = (el.propertyName || el.name).text;
          const sym = n.moduleSpecifier && ts.isStringLiteral(n.moduleSpecifier)
            ? S.importSym(group, rel, n.moduleSpecifier.text, local)
            : symOfSymbol(checker.getExportSpecifierLocalTargetSymbol(el));
          // `export { a as b }` of this file records the local name `a`
          const via = n.moduleSpecifier ? null : viaSymbol(checker.getExportSpecifierLocalTargetSymbol(el));
          addExport(el.name.text, sym, el, null, n.moduleSpecifier ? null : local, via);
        }
      } else if (n.exportClause && ts.isNamespaceExport(n.exportClause)) addExport(n.exportClause.name.text, null, n);
    } else if (ts.isVariableStatement(n) && isExported(n)) {
      for (const d of n.declarationList.declarations) {
        (function names(b) {
          if (ts.isIdentifier(b)) addExport(b.text, S.declSym(d.name === b ? d : b.parent), d);
          else for (const el of b.elements) if (!ts.isOmittedExpression(el)) names(el.name);
        })(d.name);
      }
    } else if (ts.isImportEqualsDeclaration(n) && isExported(n) && !n.isTypeOnly) {
      addExport(n.name.text, null, n, null, n.name.text); // `export import a = ..`: named here, never followed
    } else if ((ts.isFunctionDeclaration(n) || ts.isClassDeclaration(n) || ts.isEnumDeclaration(n)) && isExported(n)) {
      const exported = isDefault(n) ? "default" : n.name ? n.name.text : "default";
      // an overload signature is not a definition of its own when the implementation is here
      if (ts.isFunctionDeclaration(n) && !n.body && sf.statements.some((x) => ts.isFunctionDeclaration(x) && x.body &&
        (x.name ? x.name.text : "") === (n.name ? n.name.text : ""))) continue;
      addExport(exported, n.name ? S.declSym(n) : null, n, anonValue(n));
    } else if (ts.isExpressionStatement(n) && ts.isBinaryExpression(n.expression) && n.expression.operatorToken.kind === K.EqualsToken) {
      const name = cjsTarget(n.expression.left);
      if (name === null) continue;
      addExport(name, valueSym(n.expression.right), n, null, null, viaValue(n.expression.right));
      if (name === "default" && ts.isObjectLiteralExpression(n.expression.right)) {
        for (const p of n.expression.right.properties) {
          if (ts.isShorthandPropertyAssignment(p)) {
            const s = checker.getShorthandAssignmentValueSymbol(p);
            addExport(p.name.text, symOfSymbol(s), p, null, null, viaSymbol(s));
          }
          else if (ts.isPropertyAssignment(p) && propName(p.name) !== null) addExport(propName(p.name), valueSym(p.initializer), p, null, null, viaValue(p.initializer));
        }
      }
    }
  }

  // ---- module body ----------------------------------------------------------------------
  const top = `${rel}#f0`;
  functions.push({
    id: top, name: null, line: 1, end_line: sf.getLineAndCharacterOfPosition(sf.end).line + 1, async: false,
    params: [], decorators: [], body: moduleBody, class: null, generator: false, arrow: false,
  });
  const num = (f) => Number(f.id.slice(f.id.lastIndexOf("#f") + 2));
  functions.sort((a, b) => num(a) - num(b));

  const ext = rel.slice(rel.lastIndexOf(".") + 1).toLowerCase();
  const lang = ext === "tsx" ? "tsx" : ext === "jsx" ? "jsx" : ext === "ts" || ext === "mts" || ext === "cts" ? "ts" : "js";
  // too_deep: a file the compiler cannot walk fails instead, and is redone by the fallback
  return { path: rel, lang, approx: false, too_deep: false, imports, exports, functions, classes, top };
}
