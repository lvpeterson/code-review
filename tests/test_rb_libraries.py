"""`libraries.py`: one gap per library whose code is not all followed, and none without the library."""
import pytest

from test_rb_entries import routes
from test_rb_rules_taint import engine

SHOW = '  get "posts/show", to: "posts#show"'
CTL = "app/controllers/posts_controller.rb"


def notes(tmp_path, files, gems=()):
    lock = "GEM\n  specs:\n    rails (7.1.0)\n" + "".join(f"    {g} (4.0.0)\n" for g in gems)
    eng = engine(tmp_path, {"Gemfile.lock": lock, "config/routes.rb": routes(SHOW),
                            CTL: "class PostsController < ApplicationController\n  def show\n  end\nend\n", **files})
    return {name: [r for _, _, r in eng.gaps if name in r] for name in ("decent_exposure", "Mongoid", "Draper")}


def counts(found):
    return {k: len(v) for k, v in found.items()}


NONE = {"decent_exposure": 0, "Mongoid": 0, "Draper": 0}


def test_no_note_without_the_library(tmp_path):
    assert counts(notes(tmp_path, {})) == NONE


@pytest.mark.parametrize("gem, name", [("decent_exposure", "decent_exposure"), ("mongoid", "Mongoid"),
                                       ("draper", "Draper")])
def test_the_gem_gives_one_note(tmp_path, gem, name):
    assert counts(notes(tmp_path, {}, (gem,))) == {**NONE, name: 1}


@pytest.mark.parametrize("name, files", [
    ("decent_exposure", {CTL: "class PostsController < ApplicationController\n  expose :post\n"
                              "  expose(:tag) { 1 }\n  def show\n  end\nend\n"}),
    ("Mongoid", {"app/models/a.rb": "class A\n  include Mongoid::Document\nend\n",
                 "app/models/b.rb": "class B\n  include Mongoid::Document\nend\n"}),
    ("Draper", {"app/decorators/post_decorator.rb": "class PostDecorator < Draper::Decorator\nend\n"}),
])
def test_a_clear_use_gives_one_note(tmp_path, name, files):
    assert counts(notes(tmp_path, files)) == {**NONE, name: 1}


def test_grapes_own_expose_is_not_decent_exposure(tmp_path):
    body = "class PostEntity < Grape::Entity\n  expose :title\nend\n"
    assert counts(notes(tmp_path, {"app/entities/post_entity.rb": body})) == NONE


def test_without_the_gem_the_note_does_not_say_the_library_is_used(tmp_path):
    body = "class PostsController < ApplicationController\n  expose(:tag) { 1 }\n  def show\n  end\nend\n"
    (note,) = notes(tmp_path, {CTL: body})["decent_exposure"]
    assert "no decent_exposure gem" in note and "never certain" in note
    (note,) = notes(tmp_path, {CTL: body}, ("decent_exposure",))["decent_exposure"]
    assert "no decent_exposure gem" not in note
