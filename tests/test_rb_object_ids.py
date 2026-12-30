"""The Ruby engine uses `id()` of syntax objects as keys. Once an object is gone, Python may give its number to another one,
and an answer would then depend on memory. So an object whose id is stored must live as long as the id does."""
import builtins
import importlib
import pkgutil
import sys
import weakref

import pytest
from test_rb_auth_rails import IDX, resolve
from test_rb_conditions import FORMS
from test_rb_own_login import MODEL
from test_rb_proven_forms import F3_APP, GUARDED, defm

import languages.ruby.engine as engine_package
from languages.ruby.engine.project import reset_cache

WITHIN_ONE_CALL = {"_record_deferred"}      # functions that store ids in local variables only
DEFAULTS = defm("a(x = 1, y = 2, z = 3)", "b { |p = 1, q = 2| p }\nc { |r = 1, s = 2| r }\nl = ->(t = 1) { t }\nl.call(2)")


APPS = {"guarded": GUARDED, "own": F3_APP, "defaults": "  before_action :a\n" + GUARDED + DEFAULTS, **FORMS}


@pytest.mark.parametrize("name", APPS)
def test_no_id_is_used_after_its_object_is_gone(tmp_path, monkeypatch, name):
    app, files = (APPS[name] if isinstance(APPS[name], tuple) else (APPS[name], {}))[:2]
    everywhere, one_call, reused = {}, {}, []
    call = [None]

    def watched(o):
        n, frame, owners = builtins.id(o), sys._getframe(1), everywhere
        if frame.f_code.co_name in WITHIN_ONE_CALL:
            if frame is not call[0]:
                one_call.clear()
                call[0] = frame
            owners = one_call
        first = owners.get(n)
        if first is not None and first() is None:
            reused.append(f"{type(o).__name__} {o!r}"[:100])
        try:
            owners[n] = weakref.ref(o)
        except TypeError:           # a list: only used together with the statement that holds it
            pass
        return n

    for m in pkgutil.iter_modules(engine_package.__path__):
        monkeypatch.setattr(importlib.import_module(f"{engine_package.__name__}.{m.name}"), "id", watched, raising=False)
    reset_cache()
    resolve(tmp_path, app=app, ctrl=IDX, extra_files={**MODEL, **files})
    reset_cache()
    assert not reused
