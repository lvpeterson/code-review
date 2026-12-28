"""next_matcher.covers: may a Next.js middleware matcher be relied on for a route path?"""
import json
import random
import subprocess
import time

import pytest

from checks.jsengine import helper
from checks.jsengine.next_matcher import covers

# written as the pattern is after JavaScript has read the string literal
NOT_API = "/((?!api|_next/static|favicon.ico).*)"
NO_DOT = r"/((?!.*\..*).*)"


@pytest.mark.parametrize("matcher,path,catch_all,expected", [
    ("/dashboard/:path*", "/dashboard", False, "yes"),
    ("/dashboard/:path*", "/dashboard/x", False, "yes"),
    ("/dashboard/:path*", "/dash", False, "no"),
    ("/dashboard/:path*", "/dashboard/:id", False, "yes"),
    ("/dashboard/:path*", "/dashboard/:slug", True, "yes"),
    ("/dashboard/:path*", "/dashboards", False, "no"),
    ("/api/:path+", "/api", False, "no"),
    ("/api/:path+", "/api/x", False, "yes"),
    ("/api/:name", "/api/x", False, "yes"),
    ("/api/:name", "/api/x/y", False, "no"),
    ("/api/:name?", "/api", False, "yes"),
    ("/api/:name", "/api/:slug", True, "maybe"),
    (NOT_API, "/settings", False, "yes"),
    (NOT_API, "/api/x", False, "no"),
    (NOT_API, "/posts/:id", False, "yes"),
    (NOT_API, "/:slug", False, "maybe"),
    (NOT_API, "/", False, "yes"),
    (NO_DOT, "/api/users/:id", False, "maybe"),
    (NO_DOT, "/settings", False, "yes"),
    (r"/((?!_next/static|.*\.(?:svg|png|jpg)$).*)", "/posts/:id", False, "maybe"),
    (r"/((?!_next/static|.*\.(?:svg|png|jpg)$).*)", "/posts", False, "yes"),
    ("/((?!login).*)", "/users/:id", False, "yes"),
    ("/((?!login).*)", "/:id", False, "maybe"),
    ("/((?!users/admin).*)", "/users/:id", False, "maybe"),
    ("/((?!.*public).*)", "/files/:id", False, "maybe"),
    ("/((?!.*-draft).*)", "/posts/:id", False, "maybe"),
    ("/((?!posts/.*/edit).*)", "/posts/:id/edit", False, "no"),
    ("/((?!a/b).*)", "/:x/:y", False, "maybe"),
    ("/((?![A-Z]).*)", "/:id", False, "maybe"),
    ("/users/((?!zed).*)", "/users/:id", False, "maybe"),
    (r"/users/([a-y0-9._]+)", "/users/:id", False, "maybe"),
    (r"/users/:id(\d+)", "/users/:id", False, "no"),
    ("/(en|fr)/dashboard", "/en/dashboard", False, "yes"),
    ("/(en|fr)/dashboard", "/:lang/dashboard", False, "maybe"),
    ("/(dashboard|account)/:path*", "/dashboard/:id", False, "yes"),
    ("/", "/", False, "yes"),
    ("/", "/about", False, "no"),
    ("/about", "/about", False, "yes"),
    ("/About", "/about", False, "no"),
    ("/a.b", "/axb", False, "no"),
    ("/(.*)", "/api/users/:id", False, "yes"),
    ("/:path*", "/api/:rest", True, "yes"),
    # an exclusion that is more than plain text, or plain text a URL of the route can hold
    (r"/((?!api/(?:public|share)-).*)", "/api/:id", False, "maybe"),
    (r"/((?!files/public.*\.pdf$).*)", "/files/:name", False, "maybe"),
    (r"/((?!users/\@).*)", "/users/:id", False, "maybe"),
    ("/((?!files/(?:public|share)-).*)", "/files/:id", False, "maybe"),
    ("/((?!(?:public|share)-).*)", "/:slug", False, "maybe"),
    ("/((?!docs/.*/raw/file).*)", "/docs/:r", True, "maybe"),
    (r"/files/:n((?!public.*pdf).*)", "/files/:n", False, "maybe"),
    # common matchers of the Next.js documentation
    ("/((?!api|_next/static|_next/image|sitemap.xml|robots.txt).*)", "/dashboard/:id", False, "yes"),
    (r"/((?!api|_next/static|_next/image|.*\.png$).*)", "/dashboard", False, "yes"),
    (r"/((?!api|_next/static|_next/image|.*\.png$).*)", "/dashboard/:id", False, "maybe"),
    ("/((?!register|api|login).*)", "/dashboard/:id", False, "yes"),
    ("/(api|trpc)(.*)", "/api/u/:id", False, "yes"),
    ("/((?!api/public$).*)", "/api/:id", False, "maybe"),
    ("/((?!api/public/x$).*)", "/api/:id", False, "yes"),
    ("/((?!api/a/b).*)", "/api/:id", False, "yes"),
    ("/((?!api/a/b).*)", "/api/:rest", True, "maybe"),
    ("/(.*)", "/api/:rest", True, "yes"),
    ("/docs/:p+", "/docs/:rest", True, "yes"),
    ("/docs/:a/:b?/:c?", "/docs/:rest", True, "maybe"),
    ("/:path*", "/", False, "yes"),
    # the last character before a quantifier need not be there; a URL may end in a slash
    ("/((?!ax?/1).*)", "/a/:id", False, "maybe"),
    ("/((?!login/$).*)", "/:slug", False, "maybe"),
    ("/users/:x:y((?!a).+)", "/users/:id", False, "maybe"),
    ("/(.*)/edit", "/posts/:id", False, "maybe"),
    ("/posts/:a?/:b", "/posts/:id", False, "yes"),
    # only sample values show that these can match at all
    ("/f/([a]bar)", "/f/:id", False, "maybe"),
    ("/f/(bar[x])", "/f/:id", False, "maybe"),
    ("/f/([a][.]bar)", "/f/:id", False, "maybe"),
    ("/f/(p/q/r)", "/f/:rest", True, "maybe"),
    ("/f/([x]1/bar)", "/f/:rest", True, "maybe"),
    ("/zz/(" + "|".join(f"w{i}" for i in range(60)) + ")", "/q/:id", False, "maybe"),
    # not read
    ("/api/{:x}?", "/api", False, "maybe"),
    ("/api*", "/api", False, "maybe"),
    ("/([)", "/a", False, "maybe"),
    ("/(a(b))", "/ab", False, "maybe"),
    ("api/:path*", "/api", False, "maybe"),
    ("", "/", False, "maybe"),
    ("/(?<n>a)", "/a", False, "maybe"),
    # a route parameter is a whole segment, whatever its name
    ("/((?!api/admin$).*)", "/api/:user-id", False, "maybe"),
    ("/((?!api/admin$).*)", "/api/:user.id", False, "maybe"),
    ("/((?!api/admin$).*)", "/api/:\u00fcid", False, "maybe"),
    ("/((?!api/admin$).*)", "/api/:id-x?", False, "maybe"),
    ("/((?!api/a/b$).*)", "/api/:all-rest*", True, "maybe"),
    ("/((?!api/a/b$).*)", "/api/:all.rest+", True, "maybe"),
    ("/users/((?!zed).*)", "/users/:user-id", False, "maybe"),
    ("/api/:path*", "/api/:user-id", False, "yes"),
    ("/api/:name", "/api/:user.id", False, "yes"),
    ("/((?!login).*)", "/users/:\u00fcid", False, "yes"),
    ("/other", "/api/:user-id", False, "no"),
])
def test_covers(matcher, path, catch_all, expected):
    assert covers(matcher, path, catch_all) == expected


@pytest.mark.parametrize("matcher", [
    "/((?:a+)+)b", "/((?:.*)*)x", "/" + "(.*)" * 30, "/((?:x|xx)*)y", "/" + "a" * 5000])
def test_a_hostile_pattern_does_not_hang(matcher):
    start = time.time()
    assert covers(matcher, "/" + "x" * 60, False) == "maybe"
    assert time.time() - start < 2


# path-to-regexp 6 as Next.js compiles a matcher: no `i` flag, the data prefix and `.json` around it
_PATH_TO_REGEXP = r"""
function lexer(s){const t=[];let i=0;while(i<s.length){const c=s[i];
 if(c==='*'||c==='+'||c==='?'){t.push({type:'MODIFIER',value:s[i++]});continue}
 if(c==='\\'){i++;t.push({type:'ESCAPED_CHAR',value:s[i++]});continue}
 if(c==='{'){t.push({type:'OPEN',value:s[i++]});continue}
 if(c==='}'){t.push({type:'CLOSE',value:s[i++]});continue}
 if(c===':'){let n='',j=i+1;while(j<s.length&&/[0-9A-Za-z_]/.test(s[j]))n+=s[j++];if(!n)throw new TypeError('name');
  t.push({type:'NAME',value:n});i=j;continue}
 if(c==='('){let d=1,p='',j=i+1;if(s[j]==='?')throw new TypeError('?');while(j<s.length){
  if(s[j]==='\\'){p+=s[j++]+s[j++];continue}
  if(s[j]===')'){d--;if(d===0){j++;break}}else if(s[j]==='('){d++;if(s[j+1]!=='?')throw new TypeError('capturing')}p+=s[j++]}
  if(d||!p)throw new TypeError('pattern');t.push({type:'PATTERN',value:p});i=j;continue}
 t.push({type:'CHAR',value:s[i++]})}t.push({type:'END',value:''});return t}
const esc=s=>s.replace(/([.+*?=^!:${}()[\]|/\\])/g,'\\$1');
function parse(str){const T=lexer(str),def='[^'+esc('/#?')+']+?',res=[];let key=0,i=0,path='';
 const tc=y=>i<T.length&&T[i].type===y?T[i++].value:undefined;
 const must=y=>{const v=tc(y);if(v===undefined)throw new TypeError('unexpected');return v};
 const text=()=>{let r='',v;while((v=tc('CHAR')||tc('ESCAPED_CHAR')))r+=v;return r};
 while(i<T.length){const ch=tc('CHAR'),name=tc('NAME'),pat=tc('PATTERN');
  if(name||pat){let prefix=ch||'';if('./'.indexOf(prefix)===-1){path+=prefix;prefix=''}if(path){res.push(path);path=''}
   res.push({name:name||key++,prefix,suffix:'',pattern:pat||def,modifier:tc('MODIFIER')||''});continue}
  const v=ch||tc('ESCAPED_CHAR');if(v){path+=v;continue}if(path){res.push(path);path=''}
  if(tc('OPEN')){const prefix=text(),n=tc('NAME')||'',p=tc('PATTERN')||'',suffix=text();must('CLOSE');
   res.push({name:n||(p?key++:''),pattern:n&&!p?def:p,prefix,suffix,modifier:tc('MODIFIER')||''});continue}must('END')}return res}
function re(str){let r='^';for(const t of parse(str)){if(typeof t==='string'){r+=esc(t);continue}
 const p=esc(t.prefix),s=esc(t.suffix);
 if(t.pattern){if(p||s){if(t.modifier==='+'||t.modifier==='*'){const m=t.modifier==='*'?'?':'';
   r+=`(?:${p}((?:${t.pattern})(?:${s}${p}(?:${t.pattern}))*)${s})${m}`}else r+=`(?:${p}(${t.pattern})${s})${t.modifier}`}
  else r+=(t.modifier==='+'||t.modifier==='*')?`((?:${t.pattern})${t.modifier})`:`(${t.pattern})${t.modifier}`}
 else r+=`(?:${p}${s})${t.modifier}`}return new RegExp(r+'[\\/#\\?]?$')}
function next(src){return re('/:nextData(_next/data/[^/]{1,})?'+src+(src==='/'?'(/?index|/?index\\.json)?':'{(\\.json)}?'))}
const cases=JSON.parse(require('fs').readFileSync(0,'utf8'));
console.log(JSON.stringify(cases.map(([m,urls])=>{let r;try{r=next(m)}catch(e){return []}
 return urls.filter(u=>!r.test(u)).slice(0,2)})))
"""

_WORDS = ["api", "draft", "login", "img", "raw", "x", "old", "public", "_next", "en", "favicon.ico", "v1", "me"]


def _fuzz_case(rnd):
    w = lambda: rnd.choice(_WORDS)

    def excluded():
        return rnd.choice([
            lambda: w(), lambda: w() + "/" + w(), lambda: w() + "/.*/" + w(), lambda: ".*" + w(),
            lambda: w() + ".*" + w(), lambda: w() + "-.*", lambda: "(?:%s|%s)-%s" % (w(), w(), w()),
            lambda: r".*\.(?:png|jpg)$", lambda: w() + "/$", lambda: w() + "$", lambda: "$",
            lambda: w() + "/" + w() + "$",
            lambda: w() + "/.+\\.png", lambda: "%s/(?:%s|%s)" % (w(), w(), w()), lambda: "\\@" + w(),
            lambda: ".+/" + w()])()

    def group():
        return "((?!" + "|".join(excluded() for _ in range(rnd.randint(1, 3))) + ")" + rnd.choice([".*", ".+"]) + ")"

    matcher = "".join("/" + rnd.choice(_WORDS + [":a", ":b?", ":c*", ":d+", "(en|api)", r":e(\d+)"])
                      for _ in range(rnd.randint(0, 2)))
    matcher += rnd.choice(["", "/" + group(), "/" + group(), "/:path*", "/:path+", "/:p", "/:p" + group(),
                           "/(.*)", "/"])
    parts = [rnd.choice(_WORDS + [":", ":", ":"]) for _ in range(rnd.randint(1, 3))]
    parts = [f":q{rnd.choice(['', '-id', '.id', '\u00fc'])}{i}" if p == ":" else p for i, p in enumerate(parts)]
    catch_all = parts[-1].startswith(":") and rnd.random() < .5
    return matcher, "/" + "/".join(parts), catch_all


def _fuzz_urls(rnd, path, catch_all):
    pool = _WORDS + [a + s + b for a in _WORDS for b in _WORDS for s in ("", "-", "-z")] \
        + ["a.png", "img1.png", "@me", "@x", "@api", "login-x1", "q", "7", "a.b"]
    parts = path.strip("/").split("/")
    out = []
    for _ in range(150):
        segments = []
        for i, p in enumerate(parts):
            segments.append(rnd.choice(rnd.choice([pool, _WORDS])) if p.startswith(":") else p)
            if catch_all and i == len(parts) - 1:
                segments += [rnd.choice(pool) for _ in range(rnd.randint(0, 3))]
        out.append("/" + "/".join(segments))
    return out


def test_yes_holds_for_urls_the_way_next_matches_them():
    node = helper.find_node()
    if not node:
        pytest.skip("Node is not available")
    rnd = random.Random(1)
    cases = []
    for _ in range(12000):
        matcher, path, catch_all = _fuzz_case(rnd)
        if covers(matcher, path, catch_all) == "yes":
            urls = _fuzz_urls(rnd, path, catch_all) if ":" in path else [path]
            cases.append((matcher, urls, path, catch_all))
    assert len(cases) > 300
    out = subprocess.run([str(node), "-e", _PATH_TO_REGEXP], input=json.dumps([c[:2] for c in cases]),
                         capture_output=True, text=True, encoding="utf-8", check=True, timeout=60).stdout
    assert [(c[0], c[2], c[3], missed) for c, missed in zip(cases, json.loads(out)) if missed] == []
