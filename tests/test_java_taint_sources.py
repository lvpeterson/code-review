"""Which parameters and methods seed the Java taint analysis."""
from __future__ import annotations

from checks.javaengine import taint_sources
from languages.java import engine_analyzers as E
from tests.javaengine_util import fresh_model, write_tree

SRC = "src/main/java/com/example/"


def seeds_of(tmp_path, files):
    write_tree(tmp_path, {SRC + k: v for k, v in files.items()})
    model = fresh_model(tmp_path)
    return taint_sources.seeds(model, E._discover(model))


def names(seed):
    return [seed.method.params[i].name for i in sorted(seed.params)]


def test_spring_params_seeded_and_exclusions(tmp_path):
    got = seeds_of(tmp_path, {"C.java": """package com.example;
import org.springframework.web.bind.annotation.*;
@RestController
public class C {
  @PostMapping("/a/{p}")
  public void a(@PathVariable String p, @RequestParam String rp, @RequestHeader HttpHeaders h,
      @CookieValue String cv, @MatrixVariable String mv, @RequestPart String part,
      @ModelAttribute Form form, @RequestBody Form body, String plain, Form dto, Errors own,
      @AuthenticationPrincipal User me, Principal pr, Authentication au, Model model, ModelMap mm,
      HttpServletResponse res, Locale loc, BindingResult br, Pageable pg, Sort sort, HttpSession s,
      RedirectAttributes ra, UriComponentsBuilder u, HttpServletRequest req, ServerWebExchange ex,
      ServerRequest sr, int n, Long id, boolean flag, java.util.UUID uid, Color color) {}
}
""", "Form.java": "package com.example;\npublic class Form {}\n",
        "Errors.java": "package com.example;\npublic class Errors {}\n",     # a project type is not excluded
        "Color.java": "package com.example;\npublic enum Color { RED }\n"})
    assert [names(s) for s in got] == [["p", "rp", "h", "cv", "mv", "part", "form", "body", "plain", "dto", "own"]]
    assert got[0].route is not None
    origin = next(iter(got[0].params[0].origins))
    assert (origin.kind, origin.label, origin.line) == ("request", "p", got[0].method.line)


def test_jaxrs_params_seeded(tmp_path):
    got = seeds_of(tmp_path, {"R.java": """package com.example;
import jakarta.ws.rs.*;
import jakarta.ws.rs.core.*;
@Path("/r")
public class R {
  @POST @Path("/{p}")
  public void a(@QueryParam("q") String q, @PathParam("p") String p, @FormParam("f") String f,
      @HeaderParam("h") String h, @CookieParam("c") String c, @MatrixParam("m") String m,
      @BeanParam Bean bean, String entity, @Context UriInfo ui, HttpHeaders hh,
      @Context SecurityContext sc) {}
}
""", "Sub.java": """package com.example;
import jakarta.ws.rs.*;
public class Sub {
  public Object locate(@QueryParam("x") String x, String other) { return null; }
}
""", "Bean.java": "package com.example;\npublic class Bean {}\n"})
    found = {s.method.name: names(s) for s in got}
    assert found == {"a": ["q", "p", "f", "h", "c", "m", "bean", "entity"], "locate": ["x"]}


def test_methods_with_source_calls_are_seeds(tmp_path):
    got = seeds_of(tmp_path, {"F.java": """package com.example;
import jakarta.servlet.http.*;
public class F extends HttpServlet {
  protected void doGet(HttpServletRequest req, HttpServletResponse res) { helper(req); }
  void helper(HttpServletRequest req) { String q = req.getParameter("q"); }
  Runnable later(HttpServletRequest req) { return () -> req.getHeader("x"); }
  void plain(String s) { s.length(); }
}
"""})
    assert [(s.method.name, s.params) for s in got] == [("helper", {}), ("later", {})]
