# TS-IR schema, version 1

Both frontends (the TypeScript-compiler helper and the tree-sitter fallback) must emit exactly this.

```
Response  {"schema": 1, "files": [File], "failed": [{"file": rel, "reason": str}], "not_done": [rel], "approx": bool}
File      {"path": rel, "lang": "js"|"jsx"|"ts"|"tsx", "approx": bool, "too_deep": bool,
           "imports": [Import], "exports": [Export], "functions": [Function], "classes": [Class],
           "top": fid}                                  -- fid of the synthetic module-body function
Import    {"spec": str, "resolved": rel|null, "line": n,
           "names": [{"imported": "default"|"*"|name, "local": name}]}   -- require() is an Import too
          re-export entries: {"imported": "*"|name, "local": null, "exported": "*"|name}
Export    {"name": "default"|name, "sym": Sym|null, "line": n,            -- module.exports = x is "default"
           "value": Expr|null, "local": str|null}
Function  {"id": fid, "name": str|null, "line": n, "end_line": n, "async": bool,
           "params": [Param], "decorators": [Decorator], "body": [Stmt], "class": str|null,
           "generator": bool, "arrow": bool,
           "static": bool, "accessor": bool, "computed": bool}   -- these three on class members only
Param     {"name": str|null, "pattern": Expr|null, "type": str|null, "decorators": [Decorator], "rest": true (only on `...x`)}
Class     {"name": str|null, "sym": Sym|null, "line": n, "end_line": n, "extends": Expr|null,
           "decorators": [Decorator], "methods": [fid], "static_block": bool,
           "fields": [{"name": str, "init": Expr|null, "decorators": [Decorator],
                       "static": bool, "accessor": bool, "computed": bool}]}
Decorator {"callee": Expr, "args": [Expr], "line": n}
Stmt      var    {"k":"var","line","name":str|null,"pattern":Expr|null,"init":Expr|null,"sym":Sym|null}
          assign {"k":"assign","line","target":Expr,"value":Expr,"op":"="|"+="|...}
          expr   {"k":"expr","line","e":Expr}
          return {"k":"return","line","e":Expr|null}
          throw  {"k":"throw","line","e":Expr}
          if     {"k":"if","line","cond":Expr,"then":[Stmt],"else":[Stmt]}
          loop   {"k":"loop","line","head":[Expr],"body":[Stmt],"of"?: n}
          switch {"k":"switch","line","e":Expr,"cases":[{"test":Expr|null,"body":[Stmt]}]}
          try    {"k":"try","line","body":[Stmt],"param":str|null,"catch":[Stmt]|null,"finally":[Stmt]|null}
          block  {"k":"block","line","body":[Stmt]}
          jump   {"k":"jump","line","label":str}              -- a labelled `break` or `continue`
Expr      name   {"k":"name","line","id":str,"sym":Sym|null,"type":str|null}
          member {"k":"member","line","obj":Expr,"prop":str|null,"computed":Expr|null,"type":str|null,"optional":bool}
          call   {"k":"call","line","col","callee":Expr,"args":[Expr],"sym":Sym|null,"type":str|null}
          new    {"k":"new","line","col","callee":Expr,"args":[Expr],"sym":Sym|null}
          str    {"k":"str","line","v":str}
          tpl    {"k":"tpl","line","parts":[str|Expr],"tag":Expr|null}
          num | bool | null | regex  {"k":..., "line", "v": ...}
          obj    {"k":"obj","line","col"?,"props":[{"key":str|null,"computed":Expr|null,"value":Expr,"spread":bool}]}
          arr    {"k":"arr","line","items":[Expr]}            -- spread items are {"k":"spread","e":Expr}
          jsx    {"k":"jsx","line","items":[Expr]}            -- see below
          func   {"k":"func","line","ref":fid}                 -- arrow/function/method literal; body is in File.functions
          class  {"k":"class","line","ref":str}                -- class expression; index into File.classes by name or "<anon>@line"
          bin    {"k":"bin","line","op":str,"l":Expr,"r":Expr}  -- includes && || ?? and comparison operators
          unary  {"k":"unary","line","op":str,"e":Expr}
          cond   {"k":"cond","line","test":Expr,"then":Expr,"else":Expr}
          assignx{"k":"assignx","line","target":Expr,"value":Expr}   -- assignment used as an expression
          await  {"k":"await","line","e":Expr}
          spread {"k":"spread","line","e":Expr}
          seq    {"k":"seq","line","items":[Expr]}
          meta   {"k":"meta","line","name":"new.target"|"import.meta"}
          unknown{"k":"unknown","line","text":str}             -- anything not lowered; text capped at 200 chars
Sym       "<rel>#<name>@<line>"   first-party declaration (a variable, function, class, or parameter)
          "npm:<spec>#<export>"   import from a package, e.g. "npm:express#default", "npm:express#Router",
                                  "npm:hono/jwt#jwt"; <export> is "*" for a namespace import
          null                    unresolved
fid       "<rel>#f<n>"  numbered in source order per file; "<rel>#f0" is the module body

`too_deep` is true when something in the file was nested too deeply to lower and is `unknown` in the IR: a write there is not visible, so rules must not take anything it could change as proven. Optional, false when absent.

`of` is on a `for..of` loop: the first `n` statements of its body give the loop variables; their `init` or `value` is the whole list that is walked, not one element. Optional, absent for every other loop.

`broken` is set only by the tree-sitter frontend: the line of the first code its grammar could not read. Code around it may be missing from the file entry. Optional, 0 when absent.

A non-ambient `enum` (also `const enum`) is a `var` of its name whose `init` is an `obj` with one prop per member; `col` is that of the name. A member without an initialiser has its number when it follows from a literal number (or it is the first), else an `unknown`; a value that is the bare name of a member is an `unknown`, and one that uses such a name is a `seq` that ends in an `unknown`. When the members may not be read right (the name is declared by another enum or namespace, two members have one name, a syntax error) the last prop is a spread of an `unknown`. A `declare enum` has no statement.

A `catch` whose parameter is a pattern starts with a `var` of that pattern and no `init`.

A call written `f?.()` has `"optional": true`; other calls have no `optional`.

`col` is the 1-based column of a call or of an object literal written as an expression, in UTF-16 units; it may be absent from a call recovered around a
syntax error. `for await` puts an `await` around the iterated value in the loop's `head`.

`static`, `accessor` (a getter, a setter or an `accessor` field) and `computed` (a computed name) are
left out when the member's head has a part the frontend does not know. The engine reads a missing one as
unknown and lets the class prove nothing. A field name is given unquoted, with escapes decoded.

Rules both frontends follow: `require('x')` and dynamic `import('x')` with a literal spec produce an `Import`; a destructured require (`const {Router} = require('express')`) produces names `Router -> Router`. Member access on an npm namespace keeps the namespace sym on the object (`express.Router` is `member(obj=name(sym="npm:express#default"), prop="Router")`). Declaration ids use the line of the declaring identifier.

An alias that the tsconfigs including the file give to different files has one `Import` record per file, with the same spec, line and names. `Export.via` (helper only) is the local name of an import that the export hands on, else null.

Re-exports: `export { a as b } from './x'` is `{"imported":"a","local":null,"exported":"b"}`, `export * as ns from` is `{"imported":"*","local":null,"exported":"ns"}` and `export * from` is `{"imported":"*","local":null,"exported":"*"}`. Type-only re-exports have no entry.

`Export.value` is the expression of a default export that is not a plain identifier (`export default withAuth(h)`, an anonymous function or class), else null. `Export.local` is the name on the left of an `export {a as b}` clause without `from` (`a`), and the declared name of an `export import a = ..`, else null or absent.

JSX is `{"k":"jsx","line","items":[tag, attrs, ...children]}`, a value of its own and never a list: `tag` is always an expression, a `str` (a lowercase, dashed or namespaced tag; `""` for a fragment) or the component expression; `attrs` is an `obj` (a bare attribute has the value `bool` true, `{...x}` is a spread prop, a quoted value is the text between the quotes); `children` are the expressions of `{..}` containers and the nested elements. Text and empty containers are skipped.

`Function.name` is also taken from where the function is stored, looking through parentheses, `as`, `satisfies` and `!`: an assignment target (`exports.foo = fn`, `a.b = fn`, `x = fn`; never `exports` for `module.exports = fn`), an object property or a class field. It is for display and lookup only.
