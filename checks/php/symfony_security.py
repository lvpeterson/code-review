"""Symfony's security: the security config and which paths its rules and firewalls cover.

A rule or a firewall "covers" a route's path "yes", "maybe" or "no". "yes" and "no" are said only when they are sure.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import NamedTuple

from checks.php.parse import node_text
from checks.php.project import Cls, Project, _arguments, _value
from checks.php.symfony_config import may_set, replaced
from checks.php.symfony_regex import ANY, DIGITS, NO_SLASH, SEPARATORS, may_match
from checks.php.symfony_values import ancestors, value
from checks.php.yaml_min import Tag, UNREAD, load

LOGIN_ROLES = frozenset({"IS_AUTHENTICATED", "IS_AUTHENTICATED_FULLY", "IS_AUTHENTICATED_REMEMBERED"})
PUBLIC_ROLES = frozenset({"PUBLIC_ACCESS", "IS_AUTHENTICATED_ANONYMOUSLY"})
_PLAIN_PATH = re.compile(r"\^[A-Za-z0-9_/\-]*\$?")

# `security:` keys that are read, or that cannot remove a login
_TOP_KEYS = frozenset({"firewalls", "access_control", "access_decision_manager", "providers", "password_hashers",
                       "encoders", "role_hierarchy", "enable_authenticator_manager", "hide_user_not_found",
                       "expose_security_errors", "erase_credentials", "session_fixation_strategy"})
# The firewall keys that do not themselves turn a request away (MainConfiguration and the authenticator
# factories): https://github.com/symfony/symfony/blob/7.4/src/Symfony/Bundle/SecurityBundle/DependencyInjection/
# A project's own authenticator is not here (`custom_authenticators`, `guard`): its code may refuse anyone.
_TEXT_KEYS = frozenset({"pattern", "host", "provider", "context", "user_checker", "entry_point", "access_denied_url",
                        "access_denied_handler"})
_BOOL_KEYS = frozenset({"stateless", "lazy", "logout_on_user_change"})
_MAP_KEYS = frozenset({"anonymous", "form_login", "form_login_ldap", "http_basic", "http_basic_ldap", "json_login",
                       "json_login_ldap", "login_link", "x509", "remote_user", "remember_me", "logout", "switch_user",
                       "two_factor", "login_throttling", "access_token", "jwt", "fos_oauth"})


def _unknown_key(config: dict) -> str | None:
    """The first key of a firewall that may check the request, or is not known."""
    if getattr(config, "merged", False):
        return "a merge key"
    for key, given in config.items():
        if key == "security":
            fine = given is True or given is False
        elif key == "methods":
            fine = isinstance(given, str) or isinstance(given, list) and all(isinstance(m, str) for m in given)
        elif key in _TEXT_KEYS:
            fine = given is None or isinstance(given, str)
        elif key in _BOOL_KEYS:
            fine = isinstance(given, bool)
        else:
            fine = key in _MAP_KEYS and (given is None or isinstance(given, (bool, dict)) or given == "lazy")
        if not fine:
            return str(key)[:40]
    return None


def is_login_role(role) -> bool:
    return isinstance(role, str) and (role in LOGIN_ROLES or re.fullmatch(r"ROLE_\w+", role) is not None)


# ---------------------------------------------------------------- paths

class Param(NamedTuple):
    any_slash: bool     # its requirement may let it hold a "/"
    optional: bool
    only: object = None     # `DIGITS` or the words its requirement allows, when that is all it says


def template(path: str, requirements=None, defaults=None) -> tuple[list, str]:
    """(the parts of a route path: text and `Param`s, the path as shown). The URLs are taken wide: a placeholder
    whose requirement is missing or not read holds anything, and every part that may be left out gives both forms."""
    requirements = requirements if isinstance(requirements, dict) else {}
    defaults = defaults if isinstance(defaults, dict) else {}
    every = "\0unread" in defaults
    parts: list = []
    shown, i, text = [], 0, ""
    while i < len(path):
        if path[i] != "{":
            text += path[i]
            i += 1
            continue
        depth, end = 0, i
        while end < len(path):
            depth += {"{": 1, "}": -1}.get(path[end], 0)
            if not depth:
                break
            end += 1
        found = re.match(r"!?(\w+)(?::(\w+)(?:\.\w+)?)?", path[i + 1:end])
        if depth or not found:
            text += path[i]
            i += 1
            continue
        name, rest = found[1], path[i + 1 + found.end():end]
        requirement = None if "\0unread" in requirements else requirements.get(name)
        # `{id:post}`: the default of the parameter `post` is the placeholder's
        optional = every or name in defaults or found[2] in defaults or name == "_format"
        if rest.startswith("<"):
            close = rest.rfind(">")
            requirement, rest = rest[1:close], rest[close + 1:]
        optional = optional or "?" in rest
        only = None
        if requirement in (r"\d+", "[0-9]+"):
            only = DIGITS
        elif isinstance(requirement, str) and len(requirement) < 500 \
                and re.fullmatch(r"[\w\-]+(?:\|[\w\-]+)*", requirement, re.A):
            only = tuple(requirement.split("|"))
        any_slash = only is None
        if text:
            parts.append(text)
        parts.append(Param(any_slash, optional, only))
        shown += [text, "{" + name + "}"]
        text, i = "", end + 1
    if text:
        parts.append(text)
    return parts, "".join(shown) + text


def fixed_start(parts: list) -> tuple[str, bool]:
    """(the text every path of the route starts with, whether that text is the whole path)."""
    if not parts:
        return "", True
    if isinstance(parts[0], str):
        if len(parts) == 1:
            return parts[0], True
        following = parts[1]
        if following.optional:      # with no value, the separator before it goes away too
            return parts[0].rstrip(SEPARATORS), False
        return parts[0], False
    return "", False


def covers(pattern, parts: list | None) -> str:
    """Whether a path pattern of a rule or firewall covers the route: "yes", "maybe" or "no"."""
    if pattern is None:
        return "yes"
    if not isinstance(pattern, str) or "%" in pattern or parts is None:
        return "maybe"      # a container parameter may hold anything
    found = may_match(pattern, tuple(p if isinstance(p, str) else (p.only or (ANY if p.any_slash else NO_SLASH),
                                                                   p.optional) for p in parts))
    if found is False:
        return "no"
    if found and all(isinstance(p, str) for p in parts):
        return "yes"
    if _PLAIN_PATH.fullmatch(pattern) and fixed_start(parts)[0].startswith(pattern[1:]):    # a "$" never does
        return "yes"
    return "maybe"


# ---------------------------------------------------------------- the config

@dataclass
class Security:
    present: bool = False               # a security config was found
    firewalls: list | None = None       # [(name, config)] in order
    rules: list | None = None           # [(rule, "file:line")]
    doubts: list = field(default_factory=list)      # why more may be checked than what is read here
    manager: str = ""                   # where the decision on an access rule is changed

    def turned_away(self, parts: list | None) -> str | None:
        """Why the firewall of the path may itself turn a request away, or None."""
        for name, config, where in self.firewalls or ():
            if not isinstance(config, (dict, type(None))):
                return f"the firewall {name} was not read ({where})"
            config = config or {}
            found = covers(config.get("pattern"), parts)
            if found == "no":
                continue
            strange = _unknown_key(config)
            if strange:
                return f"the firewall {name} has something that may check the request, {strange} ({where})"
            if found == "yes" and not {"host", "methods"} & set(config):
                break
        return None

    def unguarded(self, parts: list | None) -> str:
        """Why a rule or attribute may do nothing for the path: "" when a firewall with security on surely covers it,
        and none that may come first has it off."""
        for name, config, where in self.firewalls or ():
            if not isinstance(config, (dict, type(None))):
                return f"the firewall {name} was not read ({where})"
            config = config or {}
            found = covers(config.get("pattern"), parts)
            if found == "no":
                continue
            if config.get("security", True) is not True:
                return f"the firewall {name}, which may cover the path, has `security: false` ({where})"
            if found == "yes" and not {"host", "methods", "request_matcher"} & set(config):
                return ""
        return "no firewall was found that surely covers the path"

    def access(self, parts: list | None) -> tuple[str, str, str]:
        """What access_control asks for the path: ("login" | "open" | "unknown" | "none", why it is not known, the
        first rule that may apply and asks for a login). "login" is said when that rule surely comes first."""
        maybe = named = ""
        for rule, where in self.rules or ():
            if not isinstance(rule, dict):
                return "unknown", f"an access_control rule was not read ({where})", named
            # Symfony takes the singular for `roles`, and a text under it stays one role. With both keys, which wins
            # is not relied on. https://github.com/symfony/symfony/blob/5.4/src/Symfony/Bundle/SecurityBundle/
            # DependencyInjection/MainConfiguration.php (`fixXmlConfig('role')`); 7.4: `arrayNode('roles', 'role')`
            if "role" in rule and "roles" not in rule:
                role = rule["role"]
                rule = {k: v for k, v in rule.items() if k != "role"}
                rule["roles"] = role if isinstance(role, list) else [role]
            found = covers(rule.get("path"), parts)
            if found == "no":
                continue
            roles = rule.get("roles")
            roles = re.split(r"\s*,\s*", roles.strip()) if isinstance(roles, str) else roles
            asks = isinstance(roles, list) and bool(roles) and all(is_login_role(r) for r in roles)
            extra = ", ".join(sorted(str(k) for k in set(rule) - {"path", "roles"}))
            sure = found == "yes" and not extra
            if asks and not named:
                may = "" if sure and not maybe else " that may apply"
                named = f"an access_control rule{may} asks for {', '.join(roles)[:60]} ({where})"
            if not sure:
                depends = f" that depends on {extra}" if extra else ""
                maybe = maybe or f"an access_control rule{depends} may apply ({where})"
                continue
            if maybe:
                break
            if asks:
                return "login", "", named
            if isinstance(roles, list) and any(r in PUBLIC_ROLES for r in roles):
                return "open", f"access_control makes it public ({where})", ""
            return "unknown", f"an access_control rule asks for something that is not a login role ({where})", ""
        return ("unknown", maybe, named) if maybe else ("none", "", "")


def _php_config(project: Project, rel: str) -> dict | None:
    """`$container->extension('security', [...])`, alone in the returned closure, with constant arrays."""
    file = project.files.get(rel)
    if file is None or file.tree.unread:
        return None
    holder = Cls("config", None, [], [], {}, {}, file.tree.root, rel)
    bodies = []
    for node in file.tree.root.named_children:
        if node.type == "return_statement":
            inner = next((c for c in node.named_children if c.type != "comment"), None)
            if inner is None or inner.type != "anonymous_function":
                return None
            bodies.append(inner.child_by_field_name("body"))
        elif node.type not in ("php_tag", "namespace_use_declaration", "comment", "declare_statement"):
            return None
    if len(bodies) != 1 or bodies[0] is None:
        return None
    out: dict = {}
    for statement in bodies[0].named_children:
        if statement.type == "comment":
            continue
        call = statement.named_children[0] if statement.type == "expression_statement" else None
        if call is None or call.type != "member_call_expression" \
                or node_text(file.tree, call.child_by_field_name("name")) != "extension":
            return None
        args = [_value(a) for a in _arguments(call)]
        if len(args) != 2 or value(project, holder, args[0]) != "security":
            return None
        given = value(project, holder, args[1])
        if not isinstance(given, dict) or set(given) & set(out):
            return None
        out.update(given)
    return out


def read_config(project: Project, app, files: list) -> Security:
    """The security config of one app. `files` are the config files that production surely loads, as (rel, text)."""
    out = Security()
    base: list = []         # (rel, map)
    prod: list = []
    for rel, text in files:
        parts = rel[len(app.prefix):].split("/")
        name = rel.rpartition("/")[2].rsplit(".", 1)[0]
        suffix = "." + rel.rsplit(".", 1)[-1].lower()
        in_prod = parts[1:3] == ["packages", "prod"]
        if suffix in (".php", ".xml"):
            found = _php_config(project, rel) if suffix == ".php" and name == "security" else None
            if found is not None:
                (prod if in_prod else base).append((rel, found))
            elif name == "security" or may_set(project, app, rel):
                out.present = True
                out.doubts.append(f"the security config in {rel} is not read")
            continue
        loaded = load(text)
        if loaded.error:
            if name == "security" or "security" in text:
                out.present = True
                out.doubts.append(f"{rel} was not read: {loaded.error}")
            continue
        for document in loaded.documents:
            if not isinstance(document, dict):
                if document is not None and "security" in text:
                    out.doubts.append(f"{rel} was not read")
                continue
            if replaced(document):
                out.doubts.append(f"a security service is replaced or decorated ({rel})")
            own = []
            if "security" in document:
                own.append((base if not in_prod else prod, document["security"]))
            when = document.get("when@prod")
            if isinstance(when, dict) and "security" in when:
                own.append((prod, when["security"]))
            elif when is not None and not isinstance(when, dict):
                out.doubts.append(f"when@prod in {rel} was not read")
            for key, part in document.items():
                if str(key).startswith("when@") and key not in ("when@prod", "when@dev", "when@test") \
                        and (not isinstance(part, (dict, type(None))) or part and "security" in part):
                    out.doubts.append(f"{rel} has security config for another environment, {str(key)[:40]}")
            for into, config in own:
                out.present = True
                if isinstance(config, dict):
                    into.append((rel, config))
                elif config is not None:
                    out.doubts.append(f"the security config in {rel} was not read")
    out.present = out.present or bool(base or prod)
    _merge(out, base, prod)
    return out


def _where(rel: str, holder, key) -> str:
    lines = getattr(holder, "lines", None)
    line = lines.get(key) if isinstance(lines, dict) else lines[key] if lines else None
    return f"{rel}:{line or 1}"


def _merge(out: Security, base: list, prod: list) -> None:
    firewalls: dict = {}
    seen: set = set()
    for in_prod, (rel, config) in [(False, c) for c in base] + [(True, c) for c in prod]:
        strange = sorted(str(k) for k in config if k not in _TOP_KEYS)
        if strange:
            out.doubts.append(f"the security config has a key that is not known, {strange[0][:40]} ({rel})")
        manager = config.get("access_decision_manager")
        if manager is not None and manager != {"strategy": "affirmative"}:
            out.manager = _where(rel, config, "access_decision_manager")
        if "access_control" in config:
            rules = config["access_control"]
            if "access_control" in seen or not isinstance(rules, (list, type(None))):
                out.doubts.append(f"access_control was not read in one piece ({rel})")
            else:
                out.rules = [(rule, _where(rel, rules, i)) for i, rule in enumerate(rules or [])]
            seen.add("access_control")
        if "firewalls" in config:
            found = config["firewalls"]
            if not isinstance(found, dict):
                out.doubts.append(f"the firewalls were not read ({rel})")
                continue
            if "firewalls" in seen and not in_prod:
                out.doubts.append(f"the firewalls are written in several places ({rel})")
            seen.add("firewalls")
            for name, settings in found.items():
                where = _where(rel, found, name)
                if in_prod and name in firewalls:
                    old = firewalls[name][0]
                    if isinstance(old, dict) and isinstance(settings, dict):
                        settings = {**old, **settings}
                    elif settings is None:
                        continue
                firewalls[name] = (settings, where)
    if "firewalls" in seen:
        out.firewalls = [(name, settings, where) for name, (settings, where) in firewalls.items()]
    for rule, where in out.rules or ():
        if isinstance(rule, dict) and any(v is UNREAD or isinstance(v, Tag) for v in rule.values()):
            out.doubts.append(f"an access_control rule was not read ({where})")
    out.doubts = list(dict.fromkeys(out.doubts))


# ---------------------------------------------------------------- voters

_VOTER = "symfony\\component\\security\\core\\authorization\\voter\\"
_VOTERS = frozenset(_VOTER + n for n in ("voter", "voterinterface", "cacheablevoterinterface", "rolevoter",
                                         "rolehierarchyvoter", "authenticatedvoter", "expressionvoter"))


def outside(project: Project, chain: list) -> list:
    """What the classes of a chain take from outside the project, as (whether it is a trait, the name)."""
    out = []
    for here in chain:
        out += [(True, t.lower()) for t in here.traits if project.cls(t) is None]
        if here.parent and project.cls(here.parent) is None:
            out.append((False, here.parent.lower()))
    return out


def voter_classes(project: Project, classes: list) -> list[tuple[Cls, set]]:
    """The voters of the project, each with what it extends. A class on a base from outside counts when it has a
    voter's methods, or the base is called one."""
    out = []
    for cls in classes:
        if not cls.concrete:
            continue
        chain, names = ancestors(project, cls)
        if names & _VOTERS or any(
                not trait and (name.endswith(("voter", "voterinterface")) or any(
                    m in c.methods for c in chain for m in ("supports", "voteonattribute", "vote")))
                for trait, name in outside(project, chain)):
            out.append((cls, names))
    return out
