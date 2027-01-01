"""Symfony: a route whose only doubt is the redirect after a submitted form stays unknown, but is rated like an open
one."""
import pytest

from tests.test_php_symfony import action, app, auth, controller, state, why

USES = "use Symfony\\Component\\HttpFoundation\\Request;\nuse App\\Form\\PostType;\nuse App\\Entity\\Post;\n"
ENTITY = """<?php
namespace App\\Entity;
use Doctrine\\ORM\\Mapping as ORM;
#[ORM\\Entity]
class Post {}
"""
TYPE = """<?php
namespace App\\Form;
use Symfony\\Component\\Form\\AbstractType;
class PostType extends AbstractType {
    public function buildForm($builder, array $options): void { $builder->add('title'); }
}
"""
FORM = "$form = $this->createForm(PostType::class, $post);\n $form->handleRequest($r);\n "
SENT = "if ($form->isSubmitted() && $form->isValid())"
DONE = " { $em->remove($post); $em->flush(); return $this->redirectToRoute('list'); }\n "
SHOW = "return $this->render('a.twig', ['form' => $form->createView()]);"
BODY = FORM + SENT + DONE + SHOW
PARAMS = "Request $r, Post $post, \\Doctrine\\ORM\\EntityManagerInterface $em"
TITLE = "Route that changes data without a login check"


def run(root, body=BODY, form=TYPE, more="", params=PARAMS, attrs="", files=None):
    route = "#[Route('/admin/x', methods: ['GET', 'POST'])]" + attrs
    text = controller(action(route, body, params) + more, uses=USES)
    given = {"src/Controller/PageController.php": text, "src/Form/PostType.php": form, "src/Entity/Post.php": ENTITY}
    return app(root, {**given, **(files or {})})


def rated(result):
    assert state(result) == "unknown", why(result)
    found, = auth(result)
    assert (found.severity, found.confidence, found.title) == ("high", "REVIEW", TITLE), why(result)
    assert "no login check was seen" in found.description and "PageController.php:" in found.description
    assert "redirect" in found.description and not result.routes[0].meta.get("open_in_handler")


def as_before(result):
    assert state(result) == "unknown", why(result)
    assert TITLE not in [f.title for f in auth(result)], why(result)
    assert all(f.severity != "high" for f in auth(result))
    assert not result.routes[0].meta.get("open_in_handler")


@pytest.mark.parametrize("body", [
    BODY,
    FORM + "if ($form->isSubmitted())" + DONE + SHOW,
    FORM + SENT + " { $em->remove($post); $em->flush(); return $this->redirect('/list'); }\n " + SHOW,
    "if (!$post) { throw $this->createNotFoundException(); }\n " + BODY,
])
def test_only_the_success_redirect(tmp_path, body):
    rated(run(tmp_path, body))


@pytest.mark.parametrize("body", [
    FORM + "if ($r->query->get('a'))" + DONE + SHOW,
    FORM + "if ($form->isSubmitted() && $this->ok)" + DONE + SHOW,
    FORM + "if ($form->isSubmitted() || $form->isValid())" + DONE + SHOW,
    FORM + "if ($this->ok) { " + SENT + DONE + "}\n " + SHOW,
    FORM + SENT + " { $em->remove($post); $em->flush(); if ($this->ok) { return $this->redirectToRoute('a'); } }\n "
    + SHOW,
    FORM + SENT + " { $em->remove($post); $em->flush(); throw new \\RuntimeException(); }\n " + SHOW,
    FORM + SENT + DONE + "if ($r->query->get('a')) { exit; }\n " + SHOW,
    FORM + SENT + DONE + FORM.replace("$form", "$two") + SENT.replace("$form", "$two") + DONE + SHOW,
    "$form = $this->other(); $form->handleRequest($r);\n " + SENT + DONE + SHOW,
    FORM + "$form = $this->other();\n " + SENT + DONE + SHOW,
    FORM.replace("PostType::class", "$this->type") + SENT + DONE + SHOW,
    FORM + SENT + " { $em->remove($post); $em->flush(); return $this->redirectToRoute('a') ?: exit; }\n " + SHOW,
])
def test_anything_else_stays_as_before(tmp_path, body):
    as_before(run(tmp_path, body))


@pytest.mark.parametrize("form", [
    None,
    TYPE.replace("$builder->add('title');", "$builder->add('p', null, ['constraints' => new UserPassword()]);"),
    TYPE.replace("class PostType", "use Symfony\\Bundle\\SecurityBundle\\Security;\nclass PostType"),
    TYPE.replace("$builder->add('title');", "if (!$this->who->getUser()) { $builder->add('a'); }"),
    TYPE.replace("$builder->add('title');", "$builder->addEventListener('x', function () { throw new \\E(); });"),
    TYPE.replace("$builder->add('title');", "$builder->addEventListener('x', [$this->who, 'check']);"),
    TYPE.replace("extends AbstractType", "extends \\Acme\\BaseType"),
    TYPE.replace("$builder->add('title');", "$builder->add('p', PartType::class);"),
])
def test_a_form_type_that_may_ask_who_it_is(tmp_path, form):
    part = TYPE.replace("PostType", "PartType").replace("'title'", "'p', null, ['constraints' => new UserPassword()]")
    as_before(run(tmp_path, form=form, files={"src/Form/PartType.php": part}))


@pytest.mark.parametrize("kw", [
    {"attrs": "\n    #[IsGranted('ROLE_ADMIN')]"},
    {"more": "\n    private function who() { return $this->getUser(); }", "body": "$this->who();\n " + BODY},
    {"more": "\n    protected function createForm($t, $d = null) { return $this->mine($t); }"},
    {"more": "\n    protected function redirectToRoute($t) { return $this->mine($t); }"},
])
def test_a_named_check_or_an_own_method_stays_as_before(tmp_path, kw):
    as_before(run(tmp_path, **kw))


def test_without_a_change_of_data_the_route_is_marked(tmp_path):
    result = run(tmp_path, FORM + SENT + " { return $this->redirectToRoute('list'); }\n " + SHOW)
    assert state(result) == "unknown", why(result)
    assert TITLE not in [f.title for f in auth(result)]
    mark = result.routes[0].meta["open_in_handler"]
    assert "redirect" in mark and "PageController.php:" in mark, mark


def test_what_looks_at_a_password_stays_as_before(tmp_path):
    as_before(run(tmp_path, "$x = password_verify('a', 'b');\n " + BODY))


@pytest.mark.parametrize("body,params", [
    (BODY.replace("$form->handleRequest($r)", "$form->handleRequest($data)"), PARAMS + ", $data"),
    (BODY, PARAMS.replace("Request $r", "$r")),
])
def test_only_the_request_given_to_the_form_is_no_doubt(tmp_path, body, params):
    gate = ("<?php\nnamespace App;\nclass Gate { public function handleRequest($r) "
            "{ throw new \\RuntimeException(); } }\n")
    as_before(run(tmp_path, body, params=params, files={"src/Gate.php": gate}))


def test_handle_request_of_the_form_is_not_followed_by_its_name(tmp_path):
    gate = ("<?php\nnamespace App;\nclass Gate { public function handleRequest($r) "
            "{ throw new \\RuntimeException(); } }\n")
    rated(run(tmp_path, files={"src/Gate.php": gate}))


@pytest.mark.parametrize("asked", [
    "if ($form->isSubmitted(1))",
    "if ($form->isSubmitted() && $other->isValid())",
    "if ($form->isClicked())",
])
def test_another_condition_stays_as_before(tmp_path, asked):
    as_before(run(tmp_path, FORM + asked + DONE + SHOW))


@pytest.mark.parametrize("form,data", [
    (TYPE.replace("$builder->add('title');", "$builder->setData(\\App\\Entity\\Other::class);"),
     "class Other { #[UserPassword] public $old; }"),
    (TYPE.replace("$builder->add('title');", "new Helper();"), None),
])
def test_what_the_form_type_names_is_looked_at(tmp_path, form, data):
    files = {"src/Entity/Other.php": f"<?php\nnamespace App\\Entity;\n{data or ''}\n",
             "src/Form/Helper.php": "<?php\nnamespace App\\Form;\nclass Helper extends \\Acme\\UserPassword {}\n"}
    as_before(run(tmp_path, form=form, files=files))


def test_a_plain_data_class_is_no_doubt(tmp_path):
    form = TYPE.replace("$builder->add('title');", "$builder->setData(Post::class);")
    rated(run(tmp_path, form=form.replace("class PostType", "use App\\Entity\\Post;\nclass PostType")))


def test_a_redirect_that_is_not_returned_stays_as_before(tmp_path):
    body = FORM + SENT + " { $em->remove($post); $em->flush(); $this->redirectToRoute('a'); }\n " + SHOW
    as_before(run(tmp_path, body))


def test_a_variable_that_may_be_the_parameter_stays_as_before(tmp_path):
    body = FORM.replace("$form = ", "if ($post) $form = ") + SENT + DONE + SHOW
    as_before(run(tmp_path, body, params=PARAMS + ", $form = null"))


@pytest.mark.parametrize("form", [
    TYPE.replace(" extends AbstractType", ""),
    TYPE.replace("extends AbstractType {", "extends AbstractType {\n    use \\Acme\\Checks;"),
])
def test_a_form_class_that_is_not_all_read(tmp_path, form):
    as_before(run(tmp_path, form=form))


def test_a_form_of_a_helper_stays_as_before(tmp_path):
    helper = f"\n    private function save({PARAMS}) {{ {BODY} }}"
    as_before(run(tmp_path, "return $this->save($r, $post, $em);", more=helper))
