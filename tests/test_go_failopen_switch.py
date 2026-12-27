"""GO-ERR-004: an error tested in a switch, and an abort that stops nothing (on ``c.Copy()``, in a new goroutine).

Every middleware has a correct check first (no header -> 401), so a shape that is not seen makes the route look
protected. A switch never gives the proof of a definite finding: ``fail_open`` is None there (medium, REVIEW).
"""
import shutil

import pytest

from languages.go import helper, model
from tests.test_go_failopen import HTTP_HEAD, _front, _http_app, _mw
from tests.test_go_failopen_proof import _gin_stop_app

OPEN, DENIES, REVIEW = ("fail_open", None), ("denies", False), ("unknown", None)
LOG = 'log.Println("auth", err)'
DENY = "c.AbortWithStatus(401)\n\t\treturn"
SET = 'c.Set("u", raw)'


def _sw(tag, *cases):
    return f"switch {tag}{' ' if tag else ''}{{\n" + "".join(f"\t{h}:\n\t\t{b}\n" for h, b in cases) + "\t}"


NE, EQ, DEF = "case err != nil", "case err == nil", "default"

OKERR = "if err != nil {\n\t\t" + DENY + "\n\t}\n\tc.Next()"

# name -> (statements before the parse, statements that test err, (behaviour, fail_open))
GIN = {
    "swLog": ("", _sw("", (NE, LOG)), OPEN),
    "swLogNext": ("", _sw("", (NE, LOG)) + "\n\tc.Next()", OPEN),
    "swLogDeny": ("", _sw("", (NE, LOG), ('case raw == "x"', DENY)) + "\n\tc.Next()", OPEN),
    "swNextInCase": ("", _sw("", (NE, LOG + "\n\t\tc.Next()"), (DEF, "c.Next()")), OPEN),
    "swDefaultLogs": ("", _sw("", (EQ, SET), (DEF, LOG)) + "\n\tc.Next()", OPEN),
    "swDefaultFirst": ("", _sw("", (DEF, LOG), (EQ, SET)) + "\n\tc.Next()", OPEN),
    "swNilOnly": ("", _sw("", (EQ, SET)) + "\n\tc.Next()", OPEN),
    "swLaterCase": ("", _sw("", (EQ, SET), ('case raw == "x"', LOG), (DEF, DENY)), OPEN),
    "swTrue": ("", _sw("true", (NE, LOG)), OPEN),
    "swList": ("", _sw("", ('case err != nil, raw == "x"', LOG)), OPEN),
    "swAnd": ("", _sw("", ('case err != nil && raw != "x"', DENY)) + "\n\tc.Next()", OPEN),
    "swWrites": ("", _sw("", (NE, 'c.String(401, "bad")')), OPEN),
    "swReturn": ("", _sw("", (NE, "return")), OPEN),
    "swDefaultReturns": ("", _sw("", (EQ, SET), (DEF, "return")), OPEN),
    "swInit": ("", "switch _, err := jwt.Parse(raw, kf); {\n\tcase err != nil:\n\t\t" + LOG + "\n\t}\n\t_ = err", OPEN),
    "swBreak": ("", _sw("", (NE, 'if raw == "x" {\n\t\t\tbreak\n\t\t}\n\t\t' + DENY)), OPEN),
    "swFallLog": ("", _sw("", (NE, "fallthrough"), ('case raw == "x"', LOG)), OPEN),
    "tagDefaultLogs": ("", _sw("err", ("case nil", SET), (DEF, LOG)) + "\n\tc.Next()", OPEN),
    "tagOneLogs": ("", _sw("err", ("case http.ErrNoCookie", LOG), ("case nil", SET), (DEF, DENY)), OPEN),
    "tagNilOnly": ("", _sw("err", ("case nil", SET)) + "\n\tc.Next()", OPEN),
    "tagNilWithOther": ("", _sw("err", ("case nil, http.ErrNoCookie", SET), (DEF, DENY)), OPEN),
    "tagUnwrap": ("", _sw("errors.Unwrap(err)", ("case nil", SET), (DEF, LOG)), OPEN),
    "typeDefaultLogs": ("", _sw("err.(type)", ("case nil", SET), (DEF, LOG)), OPEN),
    "typeCaseReturns": ("", _sw("err.(type)", ("case *http.ProtocolError", "return"), ("case nil", SET), (DEF, DENY)), OPEN),
    "typeBound": ("", _sw("e := err.(type)", ("case nil", SET), (DEF, "log.Println(e)")), OPEN),
    # correct code: nothing may be reported
    "okDeny": ("", _sw("", (NE, DENY)) + "\n\tc.Next()", DENIES),
    "okDenyLog": ("", _sw("", (NE, LOG + "\n\t\t" + DENY), (DEF, SET)) + "\n\tc.Next()", DENIES),
    "okDefaultDenies": ("", _sw("", (EQ, SET), (DEF, DENY)) + "\n\tc.Next()", DENIES),
    "okDefaultFirst": ("", _sw("", (DEF, DENY), (EQ, SET)) + "\n\tc.Next()", DENIES),
    "okAbort500": ("", _sw("", (NE, "c.AbortWithStatus(500)\n\t\treturn")) + "\n\tc.Next()", DENIES),
    "okEveryCase": ("", _sw("", (EQ, SET), ("case errors.Is(err, http.ErrNoCookie)", DENY), (DEF, DENY)), DENIES),
    "okNilTwice": ("", _sw("", ('case err == nil && raw == "x"', SET), (EQ, SET), (DEF, DENY)), DENIES),
    "okFall": ("", _sw("", (NE, LOG + "\n\t\tfallthrough"), ('case raw == "x"', DENY)) + "\n\tc.Next()", DENIES),
    "okBreak": ("", _sw("", (EQ, SET + "\n\t\tbreak"), (DEF, DENY)) + "\n\tc.Next()", DENIES),
    "okTagDeny": ("", _sw("err", ("case nil", SET), ("case http.ErrNoCookie", DENY), (DEF, DENY)), DENIES),
    "okTypeDeny": ("", _sw("err.(type)", ("case nil", SET), (DEF, DENY)), DENIES),
    # the error is the one before the switch, whatever an earlier clause assigns
    "swShadow": ("", _sw("", ('case raw == "x"', 'err := http.ErrNoCookie\n\t\tlog.Println(err)'), (NE, LOG)), OPEN),
    "swAssign": ("", _sw("", ('case raw == "x"', 'err = nil'), (NE, LOG)), OPEN),
    "swParenTrue": ("", _sw("(true)", (NE, LOG)), OPEN),
    "swShortName": ("", "_, e := jwt.Parse(raw, kf)\n\t" + _sw("", ("case e != nil", "log.Println(e)")) + "\n\t_ = err", OPEN),
    # a switch on the credential, or on what was looked up with it, is no switch on an error
    "okRaw": ("", _sw("raw", ('case "admin"', SET)) + "\n\t" + OKERR, DENIES),
    "okRawDefault": ("", OKERR.replace("\n\tc.Next()", "") + "\n\t" + _sw("raw", ('case "a", "b"', SET), (DEF, DENY)), DENIES),
    "okScheme": ("scheme := lower(raw)", _sw("scheme", ('case "bearer"', SET), (DEF, DENY)) + "\n\t" + OKERR, DENIES),
    "okUserNil": ("user := lookupUser(raw)", _sw("", ("case user == nil", DENY), (DEF, SET)) + "\n\t" + OKERR, DENIES),
    "okUserRole": ("userRole := lower(raw)", _sw("userRole", ('case "admin"', SET), (DEF, DENY)) + "\n\t" + OKERR, DENIES),
    "okUserRecord": ("userRecord := lookupUser(raw)", _sw("", ("case userRecord == nil", DENY), (DEF, SET)) + "\n\t" + OKERR, DENIES),
    "okHeaderRaw": ("headerRaw := lower(raw)", _sw("headerRaw", ('case "x"', SET)) + "\n\t" + OKERR, DENIES),
    "swErrNames": ("", "_, parseErr := jwt.Parse(raw, kf)\n\t" + _sw("", ("case parseErr != nil", "log.Println(parseErr)")) + "\n\t_ = err", OPEN),
    "swErrPrefix": ("", "_, perr := jwt.Parse(raw, kf)\n\t" + _sw("", ("case perr != nil", "log.Println(perr)")) + "\n\t_ = err", OPEN),
    "swErrNumber": ("", "_, err2 := jwt.Parse(raw, kf)\n\t" + _sw("err2", ("case nil", SET), (DEF, LOG)) + "\n\t_ = err", OPEN),
    "swErrJWT": ("", "_, JWTErr := jwt.Parse(raw, kf)\n\t" + _sw("JWTErr", ("case nil", SET), (DEF, LOG)) + "\n\t_ = err", OPEN),
    "okUserSet": ("user := lookupUser(raw)", _sw("", ("case user != nil", SET), (DEF, DENY)) + "\n\t" + OKERR, DENIES),
}

RAW401 = 'if len(raw) == 0 {{\n\t\t{}\n\t\treturn\n\t}}'
OKPARSE = "if err != nil {\n\t\t" + DENY + "\n\t}\n\tc.Next()"
# an abort that stops nothing: the request goes on, as after a response written without Abort.
# The error branch is a plain if, so a proven lookup error is definite as for any if.
GIN_COPY = {
    "copyCred": (RAW401.format("c.Copy().AbortWithStatus(401)"), OKPARSE, OPEN),
    "copyVar": (RAW401.format("cp := c.Copy()\n\t\tcp.AbortWithStatusJSON(401, nil)"), OKPARSE, OPEN),
    "copyShadow": (RAW401.format("c := c.Copy()\n\t\tc.AbortWithStatus(401)"), OKPARSE, OPEN),
    "goCred": (RAW401.format("go c.AbortWithStatus(401)"), OKPARSE, OPEN),
    "copyErr": ("", "if err != nil {\n\t\tc.Copy().AbortWithStatus(401)\n\t\treturn\n\t}\n\tc.Next()", ("fail_open", True)),
    "copyErrSwitch": ("", _sw("", (NE, "c.Copy().AbortWithStatus(401)\n\t\treturn")) + "\n\tc.Next()", OPEN),
    "okCopyUnused": ("cp := c.Copy()\n\tgo func() { log.Println(cp.FullPath()) }()", OKPARSE, DENIES),
    "okShadowElsewhere": ('if raw == "z" {\n\t\tc := c.Copy()\n\t\tgo func() { log.Println(c.FullPath()) }()\n\t}', OKPARSE, DENIES),
    "okCopyAndReal": (RAW401.format("c.Copy().AbortWithStatus(401)\n\t\tc.AbortWithStatus(401)"), OKPARSE, DENIES),
}
ERRBR = "if err != nil {{\n\t\t{}\n\t\treturn\n\t}}\n\tc.Next()"
ROLE = OKERR.replace("\n\tc.Next()", "") + '\n\tif c.GetString("role") != "admin" {\n\t\t%s\n\t}\n\tc.Next()'
VALID = "tok, err := jwt.Parse(raw, kf)\n\t" + OKERR.replace("\n\tc.Next()", "") + "\n\tif !tok.Valid {\n\t\t%s\n\t}\n\tc.Next()"
GIN_COPY.update({
    # no return after it: the handler runs
    "copyRole": ("", ROLE % "c.Copy().AbortWithStatus(403)", REVIEW),
    "goRole": ("", ROLE % "go c.AbortWithStatus(403)", REVIEW),
    "copyInvalid": ("", VALID % "c.Copy().AbortWithStatus(401)", OPEN),
    "goInvalid": ("", VALID % "go c.AbortWithStatus(401)", OPEN),
    "goCopyRole": ("", ROLE % "go c.Copy().AbortWithStatus(403)", REVIEW),
    "goCopyInvalid": ("", VALID % "go c.Copy().AbortWithStatus(401)", OPEN),
    "helperCopyRole": ("", ROLE % "denyCopy(c)", REVIEW),
    "helperCopyInvalid": ("", VALID % "denyCopyVar(c)", OPEN),
    "helperCopyErr": ("", ERRBR.format("denyCopy(c)"), ("fail_open", True)),
    "goHelperRole": ("", ROLE % "go denyCopy(c)", REVIEW),
    "copyVarDecl": ("", ERRBR.format("var cp = c.Copy()\n\t\tcp.AbortWithStatus(401)"), ("fail_open", True)),
    "copyOfCopy": ("", ERRBR.format("cp := c.Copy()\n\t\td := cp\n\t\td.AbortWithStatus(401)"), ("fail_open", True)),
    "copyToHelper": ("", ERRBR.format("denyAll(c.Copy())"), OPEN),
    "copyVarToHelper": ("", ERRBR.format("cp := c.Copy()\n\t\tdenyAll(cp)"), OPEN),
    "goInHelper": ("", ERRBR.format("denyLater(c)"), REVIEW),
    "copyInIf": ("", "if c := c.Copy(); err != nil {\n\t\tc.AbortWithStatus(401)\n\t\treturn\n\t}\n\tc.Next()", ("fail_open", True)),
    "copyInSwitch": ("", "switch c := c.Copy(); {\n\tcase err != nil:\n\t\tc.AbortWithStatus(401)\n\t\treturn\n\t}\n\tc.Next()", OPEN),
    "okHelper": ("", ERRBR.format("denyAll(c)"), DENIES),
    "okHelperAfterCopy": ("", ERRBR.format("cp := c.Copy()\n\t\tlog.Println(cp.FullPath())\n\t\tdenyAll(c)"), DENIES),
})
IS, ISNOT = "errors.Is(err, http.ErrNoCookie)", "!errors.Is(err, http.ErrNoCookie)"
NEXT = "\n\tc.Next()"


def _if(cond, body, more=""):
    return f"if {cond} {{\n\t\t{body}\n\t}}{more}"


# errors.Is and errors.As are true only on an error
GIN_IS = {
    "isLog": ("", _if(IS, LOG) + NEXT, OPEN),
    "isLogEnd": ("", _if(IS, LOG), OPEN),
    "isNext": ("", _if(IS, "c.Next()\n\t\treturn") + "\n\t" + OKERR, OPEN),
    "isWrites": ("", _if(IS, 'c.String(401, "bad")') + NEXT, OPEN),
    "isReturn": ("", _if(IS, "return") + "\n\t" + OKERR, OPEN),
    "isElseDenies": ("", _if(IS, LOG, " else if err != nil {\n\t\t" + DENY + "\n\t}") + NEXT, OPEN),
    "isOr": ("", _if(IS + " || errors.Is(err, http.ErrBodyNotAllowed)", LOG) + NEXT, OPEN),
    "isAnd": ("", _if(IS + ' && raw != "x"', LOG) + NEXT, OPEN),
    "isNot": ("", _if(ISNOT, DENY) + NEXT, OPEN),
    "isNotTwice": ("", _if(ISNOT + " && !errors.Is(err, http.ErrBodyNotAllowed)", DENY) + NEXT, OPEN),
    "isNotElse": ("", _if(ISNOT, DENY, " else {\n\t\t" + LOG + "\n\t}") + NEXT, OPEN),
    "asLog": ("", "var pe *http.ProtocolError\n\t" + _if("errors.As(err, &pe)", LOG) + NEXT, OPEN),
    "isInit": ("", _if("_, err := jwt.Parse(raw, kf); " + IS, LOG) + "\n\t_ = err", OPEN),
    "swIsLog": ("", _sw("", ("case " + IS, LOG)) + NEXT, OPEN),
    "swIsLogDefaultDenies": ("", _sw("", ("case " + IS, LOG), (NE, DENY)) + NEXT, OPEN),
    "swIsNext": ("", _sw("", ("case " + IS, "c.Next()\n\t\treturn"), (NE, DENY)) + NEXT, OPEN),
    "swIsNot": ("", _sw("", ("case " + ISNOT, DENY)) + NEXT, OPEN),
    "swAsLog": ("var pe *http.ProtocolError", _sw("", ("case errors.As(err, &pe)", LOG), (NE, DENY)) + NEXT, OPEN),
    # correct code
    "okIsDeny": ("", _if(IS, DENY) + "\n\t" + OKERR, DENIES),
    "okIsInside": ("", _if("err != nil", _if(IS, LOG) + "\n\t\t" + DENY) + NEXT, DENIES),
    "okIsBoth": ("", _if(IS, DENY, " else if err != nil {\n\t\t" + DENY + "\n\t}") + NEXT, DENIES),
    "okSwIs": ("", _sw("", ("case " + IS, DENY), (NE, DENY)) + NEXT, DENIES),
    "okSwIsDefault": ("", _sw("", (EQ, SET), ("case " + IS, LOG + "\n\t\t" + DENY), (DEF, DENY)) + NEXT, DENIES),
    # any name: what errors.Is is given is an error
    "isNamed": ("failure := lookupErr(raw)", _if("errors.Is(failure, http.ErrNoCookie)", "log.Println(failure)") + "\n\t" + OKERR, OPEN),
    "swIsNamed": ("failure := lookupErr(raw)", _sw("", ("case errors.Is(failure, http.ErrNoCookie)", "log.Println(failure)")) + "\n\t" + OKERR, OPEN),
    # an error that has nothing to do with the credential
    "okIsOther": ("other := loadPrefs()", _if("errors.Is(other, http.ErrNoCookie)", "log.Println(other)") + "\n\t" + OKERR, DENIES),
    "okSwIsOther": ("other := loadPrefs()", _sw("", ("case errors.Is(other, http.ErrNoCookie)", "log.Println(other)")) + "\n\t" + OKERR, DENIES),
}
DENYERR = OKERR.replace("\n\tc.Next()", "")
GIN_IS.update({
    # a later test of the error, or of what the branch replaced, decides
    "okIsLogged": ("", _if(IS, LOG) + "\n\t" + OKERR, DENIES),
    "okIsMsg": ("", 'msg := "bad"\n\t' + _if(IS, 'msg = "expired"') + "\n\t" + _if("err != nil", 'c.AbortWithStatusJSON(401, msg)\n\t\treturn') + NEXT, DENIES),
    "okIsRefresh": ("", "tok, err := jwt.Parse(raw, kf)\n\t" + _if(IS, "tok, err = jwt.Parse(lower(raw), kf)") + "\n\t" + _if("err != nil || !tok.Valid", DENY) + NEXT, DENIES),
    "okIsHeader": ("val, cerr := c.Cookie(raw)\n\t" + _if("errors.Is(cerr, http.ErrNoCookie)", 'val = c.GetHeader("X")') + "\n\t" + _if('val == ""', DENY), OKERR, DENIES),
    "okIsRetry": ("", "for i := 0; i < 3; i++ {\n\t\t_, err = jwt.Parse(raw, kf)\n\t\tif " + ISNOT + " {\n\t\t\tbreak\n\t\t}\n\t}\n\t" + OKERR, DENIES),
    "okSwIsLogged": ("", _sw("", ("case " + IS, LOG)) + "\n\t" + OKERR, DENIES),
    # a second lookup after a correct check: no entry is the good answer
    "okIsRevoked": ("", DENYERR + "\n\trerr := lookupErr(raw)\n\t" + _if("!errors.Is(rerr, http.ErrNoCookie)", DENY) + NEXT, DENIES),
    "okSwIsRevoked": ("", DENYERR + "\n\trerr := lookupErr(raw)\n\t" + _sw("", ("case errors.Is(rerr, http.ErrNoCookie)", "c.Next()"), (DEF, DENY)), DENIES),
    "okIsCreate": ("", DENYERR + "\n\tuerr := lookupErr(raw)\n\t" + _if("errors.Is(uerr, http.ErrNoCookie)", "uerr = loadPrefs()\n\t\tif uerr != nil {\n\t\t\t" + DENY + "\n\t\t}", " else if uerr != nil {\n\t\t" + DENY + "\n\t}") + NEXT, DENIES),
    "okIsNil": ("", _if("!errors.Is(err, nil)", DENY) + NEXT, DENIES),
    # the later test does not see the error, or there is none
    "isClears": ("", _if(IS, "err = nil") + "\n\t" + OKERR, OPEN),
    "isReplaced": ("", _if(IS, LOG) + '\n\t_, err = jwt.Parse("x", kf)\n\t' + OKERR, OPEN),
    "isReplacedInit": ("", _if(IS, LOG) + '\n\t' + _if('_, err := jwt.Parse("x", kf); err != nil', DENY) + NEXT, OPEN),
    "isOtherSide": ("", 'if raw == "x" {\n\t\t' + _if(IS, LOG) + "\n\t} else {\n\t\t" + DENYERR + "\n\t}" + NEXT, OPEN),
    "isTwoOnly": ("", _if(IS, LOG) + "\n\t" + _if("errors.Is(err, http.ErrBodyNotAllowed)", DENY) + NEXT, OPEN),
    "isSkips": ("", "skip := false\n\t" + _if(IS, "skip = true") + "\n\t" + _if("err != nil && !skip", DENY) + NEXT, OPEN),
    # other ways to write the test
    "isGroup": ("", _if('!(raw == "x" || ' + IS + ")", DENY) + NEXT, OPEN),
    "isFalse": ("", _if(IS + " == false", DENY) + NEXT, OPEN),
    "falseIs": ("", _if("false == " + IS, DENY) + NEXT, OPEN),
    "isNotTrue": ("", _if(IS + " != true", DENY) + NEXT, OPEN),
    "isTrue": ("", _if(IS + " == true", LOG) + NEXT, OPEN),
    "isParen": ("", _if("errors.Is((err), http.ErrNoCookie)", LOG) + NEXT, OPEN),
    "swIsGroup": ("", _sw("", ('case !(raw == "x" || ' + IS + ")", DENY)) + NEXT, OPEN),
    "okIsInCall": ("", _if('lower(raw) == "x" && c.GetBool(lower(raw))', LOG) + "\n\t" + OKERR, DENIES),
})
DENYIF = _if("err != nil", DENY)
SKIPS = "skip := false\n\t" + _if(IS, "skip = true") + "\n\t"
AGAIN = '_, err = jwt.Parse("x", kf)'
GIN_IS.update({
    # the later test does not decide: it only logs, tests another value, or this path does not get to it
    "isMsgLog": ('msg := ""', _if(IS, "msg = err.Error()") + "\n\t" + _if('msg != ""', "log.Println(msg)") + NEXT, OPEN),
    "isLaterLog": ("", _if(IS, LOG) + "\n\t" + _if("err != nil", "log.Println(err)") + NEXT, OPEN),
    "isAudit": ("", _if(IS, "aerr := loadPrefs()\n\t\t" + _if("aerr != nil", DENY)) + NEXT, OPEN),
    "isBreak": ("", "for i := 0; i < 2; i++ {\n\t\t" + _if(IS, "break") + "\n\t\t" + DENYIF + "\n\t}" + NEXT, OPEN),
    "isContinue": ("", "for i := 0; i < 2; i++ {\n\t\t" + _if(IS, "continue") + "\n\t\t" + DENYIF + "\n\t}" + NEXT, OPEN),
    "isSwContinue": ("", "for i := 0; i < 2; i++ {\n\t\t" + _sw("", ("case " + IS, "continue")) + "\n\t\t" + DENYIF + "\n\t}" + NEXT, OPEN),
    "isGoto": ("", _if(IS, "goto done") + "\n\t" + DENYIF + "\ndone:" + NEXT, OPEN),
    "isFlagElse": ("", SKIPS + _if("skip", LOG, " else if err != nil {\n\t\t" + DENY + "\n\t}") + NEXT, OPEN),
    "isFlagSw": ("", SKIPS + _sw("", ("case skip", LOG), ("case err != nil", DENY)) + NEXT, OPEN),
    "isFlagNext": ("", SKIPS + _if("skip", "c.Next()\n\t\treturn") + "\n\t" + OKERR, OPEN),
    "isNextIn": ("", _if(IS, "c.Next()") + "\n\t" + OKERR, OPEN),
    # the error is replaced where the later test cannot tell
    "isNestNil": ("", _if(IS, LOG) + "\n\t" + _if('raw != "x"', "err = nil") + "\n\t" + OKERR, OPEN),
    "isNestNew": ("", _if(IS, LOG) + "\n\t" + _if('raw != "x"', AGAIN) + "\n\t" + OKERR, OPEN),
    "isBlockNew": ("", _if(IS, LOG) + "\n\t{\n\t\t" + AGAIN + "\n\t}\n\t" + OKERR, OPEN),
    "isNilPair": ('msg := ""', _if(IS, 'err, msg = nil, "a"') + "\n\tlog.Println(msg)\n\t" + OKERR, OPEN),
    "isShadowNew": ("", _if(IS, "err := loadPrefs()\n\t\tlog.Println(err)") + "\n\t" + AGAIN + "\n\t" + OKERR, OPEN),
    "isClosureNil": ("", _if(IS, "func() { err = nil }()") + "\n\t" + OKERR, OPEN),
    "isInCall": ("", _if("keep(" + IS + ")", LOG) + NEXT, OPEN),
    # the later test decides (a next before the last deny is unknown, with or without errors.Is)
    "okIsWrap": ("", _if(IS, 'err = errors.New("w: " + err.Error())') + "\n\t" + OKERR, DENIES),
    "okIsNamed": ("", _if(IS, "err = http.ErrNoCookie") + "\n\t" + OKERR, DENIES),
    "okIsEqNil": ("", _if(IS, LOG) + "\n\t" + _if("err == nil", "c.Next()\n\t\treturn") + "\n\t" + DENY, ("unknown", None)),
    "okIsSwNil": ("", _if(IS, LOG) + "\n\t" + _sw("err", ("case nil", "c.Next()"), (DEF, DENY)), DENIES),
    "okIsSwNe": ("", _if(IS, LOG) + "\n\t" + _sw("", ("case err != nil", DENY)) + NEXT, DENIES),
    "okIsRefreshIn": ("", _if(IS, "_, err = jwt.Parse(lower(raw), kf)\n\t\t" + DENYIF + "\n\t\tc.Next()\n\t\treturn") + "\n\t" + OKERR, ("unknown", None)),
    "okIsRefreshInit": ("", _if(IS, "if _, err := jwt.Parse(lower(raw), kf); err != nil {\n\t\t\t" + DENY + "\n\t\t}", " else if err != nil {\n\t\t" + DENY + "\n\t}") + NEXT, DENIES),
    "okIsRetryContinue": ("", "for i := 0; i < 3; i++ {\n\t\t_, err = jwt.Parse(raw, kf)\n\t\t" + _if(IS, "continue") + "\n\t\tbreak\n\t}\n\t" + OKERR, DENIES),
})
BLANK = "tok, _ := jwt.Parse(raw, kf)\n\t"
SETU = 'c.Set("u", raw)'
UNUSED = NEXT + "\n\t_ = err"
VALID = _if("!validTok(raw)", LOG.replace("err", "raw"))
GIN_MORE = {
    # the operands of the comparison the other way round
    "nilNeLog": ("", _if("nil != err", LOG) + NEXT, OPEN),
    "nilEqSet": ("", _if("nil == err", SETU) + NEXT, OPEN),
    "swNilNe": ("", _sw("", ("case nil != err", LOG)) + NEXT, OPEN),
    "okNilNe": ("", _if("nil != err", DENY) + NEXT, DENIES),
    "okSwNilEq": ("", _sw("", ("case nil == err", "c.Next()"), (DEF, DENY)), DENIES),
    # the error of a token parse is thrown away
    "blank": ("", BLANK + 'c.Set("u", tok)' + UNUSED, OPEN),
    "blankAll": ("", "_, _ = jwt.Parse(raw, kf)" + UNUSED, OPEN),
    "blankNil": ("", BLANK + _if("tok == nil", DENY) + UNUSED, OPEN),
    "blankClaims": ("", BLANK + "_, ok := tok.Claims.(jwt.MapClaims)\n\t" + _if("!ok", DENY) + UNUSED, OPEN),
    "blankLog": ("", BLANK + _if("!tok.Valid", 'log.Println("bad")') + UNUSED, OPEN),
    "okBlankValid": ("", BLANK + _if("!tok.Valid", DENY) + UNUSED, DENIES),
    "okBlankNilValid": ("", BLANK + _if("tok == nil || !tok.Valid", DENY) + UNUSED, DENIES),
    "okBlankTwo": ("", BLANK + "_, ok := tok.Claims.(jwt.MapClaims)\n\t" + _if("!ok || !tok.Valid", DENY) + UNUSED, DENIES),
    "okBlankSw": ("", BLANK + _sw("", ("case !tok.Valid", DENY)) + UNUSED, DENIES),
    "okBlankFirst": ("", BLANK + "log.Println(tok)\n\t" + OKERR, DENIES),
    "okBlankCookie": ('ck, _ := c.Cookie("s")\n\t' + _if('ck == ""', LOG.replace("err", "ck")), OKERR, DENIES),
    # a validity test that fails and only logs
    "validLog": ("", VALID + UNUSED, OPEN),
    "validElse": ("", _if("validTok(raw)", SETU, " else {\n\t\tlog.Println(raw)\n\t}") + UNUSED, OPEN),
    "validOnly": ("", _if("validTok(raw)", SETU) + UNUSED, OPEN),
    "validFalse": ("", _if("validTok(raw) == false", "log.Println(raw)") + UNUSED, OPEN),
    "validSw": ("", _sw("", ("case !validTok(raw)", "log.Println(raw)")) + UNUSED, OPEN),
    "validHmac": ("", _if('!hmac.Equal([]byte(raw), []byte("x"))', "log.Println(raw)") + UNUSED, OPEN),
    "validCmp": ("", _if('subtle.ConstantTimeCompare([]byte(raw), []byte("x")) != 1', "log.Println(raw)") + UNUSED, OPEN),
    "okValid": ("", _if("!validTok(raw)", DENY) + UNUSED, DENIES),
    "okValidLater": ("", VALID + "\n\t" + OKERR, DENIES),
    "okValidTwice": ("", VALID + "\n\t" + _if("!validTok(raw)", DENY) + UNUSED, DENIES),
    "okValidCached": ("", _if("validTok(raw)", "log.Println(raw)") + "\n\t" + OKERR, DENIES),
    "okValidAny": ("", _if("validTok(raw)", SETU, " else if validTok(lower(raw)) {\n\t\t" + SETU + "\n\t} else {\n\t\t" + DENY + "\n\t}") + UNUSED, DENIES),
    "okValidRepair": ("", _if("!validTok(raw)", 'raw = c.GetHeader("X")') + "\n\t" + _if('raw == ""', DENY) + UNUSED, DENIES),
    "okPrefix": ('if !strings.HasPrefix(raw, "x") {\n\t\traw = "x" + raw\n\t}', OKERR, DENIES),
}
MANY = range(18)
GIN_MORE.update({
    # many tests in one function: the number of paths must stay small
    "okIsMany": ("", "\n\t".join(_if(IS, LOG) for _ in MANY) + "\n\t" + OKERR, DENIES),
    "isManySw": ("", "\n\t".join(_sw("", ("case " + IS, LOG), ("case errors.Is(err, http.ErrBodyNotAllowed)", LOG)) for _ in MANY) + NEXT, OPEN),
    "isManyVars": ("", "\n\t".join(f"err{i} := lookupErr(raw)\n\t" + _if(f"errors.Is(err{i}, http.ErrNoCookie)", LOG) for i in MANY) + "\n\t" + OKERR, OPEN),
    "validMany": ("", "\n\t".join(_if(f'!validTok(raw + "{i}")', "log.Println(raw)") for i in MANY) + UNUSED, OPEN),
    "okIsSwContinue": ("", "for i := 0; i < 3; i++ {\n\t\t_, err = jwt.Parse(raw, kf)\n\t\t" + _sw("", ("case " + IS, "continue"), ("case err != nil", DENY)) + "\n\t\tbreak\n\t}\n\t" + OKERR, DENIES),
    "okIsThenValid": ("tok, terr := jwt.Parse(raw, kf)", _if("errors.Is(terr, http.ErrNoCookie)", "log.Println(terr)") + "\n\t" + _if("tok == nil || !tok.Valid", DENY) + UNUSED, DENIES),
    "isShadowVar": ("", _if(IS, LOG) + "\n\t{\n\t\tvar err error\n\t\t" + DENYIF + "\n\t}" + NEXT, OPEN),
    "isNotEmpty": ("user, uerr := jwt.Parse(raw, kf)", _if("errors.Is(uerr, http.ErrNoCookie)", "user, uerr = jwt.Parse(lower(raw), kf)\n\t\tlog.Println(uerr)") + "\n\t" + _if("!(user == nil)", DENY) + UNUSED, OPEN),
})
CK = 'ck, cerr := c.Cookie("s")\n\t' + _if("cerr != nil", DENY)
LOGRAW = "log.Println(raw)"
EMAIL = _if("!validEmail(raw)", LOGRAW) + UNUSED
GIN_MORE.update({
    # reading the credential is not checking it
    "blankCookie": (CK, "tok, _ := jwt.Parse(ck, kf)\n\t" + 'c.Set("u", tok)' + UNUSED, OPEN),
    "blankExtract": ("ck, cerr := extractToken(c)\n\t" + _if("cerr != nil", DENY), "_, _ = jwt.Parse(ck, kf)" + UNUSED, OPEN),
    "validCookie": (CK, _if("!validTok(ck)", "log.Println(ck)") + UNUSED, OPEN),
    "isCookie": (CK, "_, perr := jwt.Parse(ck, kf)\n\t" + _if("errors.Is(perr, http.ErrNoCookie)", "log.Println(perr)") + UNUSED, OPEN),
    "blankSwInit": ("", "switch tok, _ := jwt.Parse(raw, kf); {\n\tcase tok == nil:\n\t\t" + DENY + "\n\tdefault:\n\t\tc.Next()\n\t}\n\t_ = err", OPEN),
    "validFormat": ("", _if("!validTok(raw)", DENY) + "\n\t" + BLANK + 'c.Set("u", tok)' + UNUSED, OPEN),
    "validScheme": ("", _if('raw[:6] != "Bearer"', DENY) + "\n\t" + VALID + UNUSED, OPEN),
    "validPrefix": ("", 'key, found := strings.CutPrefix(raw, "Bearer ")\n\t' + _if("!found", DENY) + "\n\t" + _if("!validTok(key)", LOGRAW) + UNUSED, OPEN),
    "blankStored": ("", BLANK + "valid := tok.Valid\n\t" + _if('raw == "x"', "valid = true") + "\n\t" + _if("!valid", DENY) + UNUSED, OPEN),
    # another right check of the credential
    "okValidRole": ("", BLANK + _if("tok == nil || !tok.Valid", DENY) + "\n\t" + _if("claims, ok := tok.Claims.(jwt.MapClaims); ok && tok.Valid", 'c.Set("u", claims)') + UNUSED, DENIES),
    "okValidEmail": ("", _if("!validTok(raw)", DENY) + "\n\t" + EMAIL, DENIES),
    "okSecretEmail": ("", _if('raw != "Bearer "+secret', DENY) + "\n\t" + EMAIL, DENIES),
    "okMapEmail": ("", "_, ok := sessions[raw]\n\t" + _if("!ok", DENY) + "\n\t" + EMAIL, DENIES),
    "okValidOrSecret": ("", _if("validTok(raw)", SETU, " else if raw == secret {\n\t\t" + SETU + "\n\t} else {\n\t\t" + DENY + "\n\t}") + UNUSED, DENIES),
    "okBlankStored": ("", BLANK + "valid := tok != nil && tok.Valid\n\t" + _if("!valid", DENY) + UNUSED, DENIES),
    "validLoops": ("", "\n\t".join(f'for i := 0; i < 2; i++ {{\n\t\tif !validTok(raw + "{i}") {{\n\t\t\tbreak\n\t\t}}\n\t}}' for i in MANY) + UNUSED, OPEN),
})
BASIC = "u, p, _ := c.Request.BasicAuth()\n\t"
BADPASS = _if("!validTok(p)", "log.Println(u)") + UNUSED
GIN_MORE.update({
    # finding the account, the key or the scheme is not checking the login
    "validUserMap": ("", BASIC + "_, found := sessions[u]\n\t" + _if("!found", DENY) + "\n\t" + BADPASS, OPEN),
    "validUserFind": ("", BASIC + "usr, uerr := findUser(u)\n\t" + _if("uerr != nil", DENY) + "\n\tlog.Println(usr)\n\t" + BADPASS, OPEN),
    "validUserName": ("", BASIC + _if("u != account", DENY) + "\n\t" + BADPASS, OPEN),
    "validFirst": ("", BASIC + BADPASS.replace(UNUSED, "") + "\n\t" + _if("u != account", DENY) + UNUSED, OPEN),
    "validOkTrue": ("", "ok := true\n\t" + _if("len(raw) > 9", "_, ok = sessions[raw]") + "\n\t" + _if("!ok", DENY) + "\n\t" + EMAIL, OPEN),
    "validFlagAny": ("", "found := false\n\t" + _if("validTok(raw)", "found = true") + "\n\t" + _if('raw == "x"', "found = true") + "\n\t" + _if("!found", DENY) + UNUSED, OPEN),
    "validRoleOnly": ("", _if("!validRole(raw)", DENY) + "\n\t" + VALID + UNUSED, OPEN),
    "validFlagAddr": ("", "found := false\n\tsetFlag(&found)\n\t" + _if("validTok(raw)", "found = true") + "\n\t" + _if("!found", DENY) + UNUSED, OPEN),
    "validBearer": ("", _if("raw[:6] != bearer", DENY) + "\n\t" + VALID + UNUSED, OPEN),
    "validKeyID": ("", _if("raw != signingKey.ID", DENY) + "\n\t" + VALID + UNUSED, OPEN),
    "validType": ("", "typ := raw[:6]\n\t" + _if("typ != accessToken", DENY) + "\n\t" + VALID + UNUSED, OPEN),
    "validDecode": ("", "sig, derr := unhex(raw)\n\t" + _if("derr != nil", DENY) + "\n\t" + _if("!hmac.Equal([]byte(sig), []byte(raw))", LOGRAW) + UNUSED, OPEN),
    "validFetchKey": ("", "key, kerr := fetchKey(raw)\n\t" + _if("kerr != nil", DENY) + "\n\t" + _if("!validTok(raw + key)", LOGRAW) + UNUSED, OPEN),
    # a second way to log in, and what the found user may do
    "okKeyOrSession": ("", _if("validTok(raw)", SETU, ' else if u, ok := sessions[raw]; ok {\n\t\tc.Set("u", u)\n\t} else {\n\t\t' + DENY + "\n\t}") + UNUSED, DENIES),
    "okKeyOrFind": ("", _if("!validTok(raw)", "usr, uerr := findUser(raw)\n\t\t" + _if("uerr != nil", DENY) + '\n\t\tc.Set("u", usr)') + UNUSED, DENIES),
    "okKeyOrCookie": ("", _if("!validTok(raw)", 'ck, cerr := c.Cookie("s")\n\t\t' + _if("cerr != nil", DENY) + "\n\t\t" + _if("_, ok := sessions[ck]; !ok", DENY)) + UNUSED, DENIES),
    "okFindAllowed": ("", "usr, uerr := findUser(raw)\n\t" + _if("uerr != nil", DENY) + "\n\t" + _if("allowed(usr)", SETU) + UNUSED, DENIES),
    # a flag that is set only where a check held
    "okFlagLoop": ("", 'found := false\n\tfor _, k := range []string{"a", "b"} {\n\t\t' + _if("subtle.ConstantTimeCompare([]byte(raw), []byte(k)) == 1", "found = true\n\t\tbreak") + "\n\t}\n\t" + _if("!found", DENY) + UNUSED, DENIES),
    "okFlagGuard": ("", 'found := false\n\tfor _, k := range []string{"a", "b"} {\n\t\t' + _if("!validTok(raw + k)", "continue") + "\n\t\tfound = true\n\t\tbreak\n\t}\n\t" + _if("!found", DENY) + UNUSED, DENIES),
    "okFlagElse": ("", "found := false\n\t" + _if("validTok(raw)", "found = true", " else if raw == secret {\n\t\tfound = true\n\t}") + "\n\t" + _if("!found", DENY) + UNUSED, DENIES),
    "okFlagRole": ("", 'role := ""\n\t' + _if("validTok(raw)", 'role = "admin"') + "\n\t" + _if('role == ""', DENY) + UNUSED, DENIES),
    "okErrNilValid": ("", "tok, terr := jwt.Parse(raw, kf)\n\t" + _if("terr == nil", _if("tok.Valid", 'c.Set("u", tok)'), " else {\n\t\t" + DENY + "\n\t}") + UNUSED, DENIES),
    "validChain": ("", "a0 := validTok(raw)\n\t" + "\n\t".join(f'a{i} := validTok(raw + "{i}") && ' + " && ".join(f"a{j}" for j in range(i)) for i in range(1, 25)) + "\n\t" + _if("!a24", LOGRAW) + "\n\t" + VALID + UNUSED, OPEN),
})
HELPERS = """package main

import "github.com/gin-gonic/gin"

func denyAll(c *gin.Context) { c.AbortWithStatus(401) }

func denyCopy(c *gin.Context) { c.Copy().AbortWithStatus(401) }

func denyCopyVar(c *gin.Context) {
	cp := c.Copy()
	cp.AbortWithStatus(401)
}

func denyLater(c *gin.Context) { go c.AbortWithStatus(401) }

func lower(s string) string { return s }

func lookupErr(raw string) error { return nil }

var secret = "s"
var sessions = map[string]string{}
func extractToken(c *gin.Context) (string, error) { return c.Cookie("s") }
var account = "root"
func findUser(name string) (string, error) { return name, nil }
func setFlag(p *bool) { *p = true }
func validRole(s string) bool { return s != "" }
const bearer = "Bearer"
const accessToken = "access"
var signingKey = struct{ ID string }{"k1"}
func unhex(s string) (string, error) { return s, nil }
func fetchKey(s string) (string, error) { return s, nil }
func allowed(u string) bool { return u != "" }
func validEmail(s string) bool { return s != "" }
func validTok(s string) bool { return s != "" }
func keep(b bool) bool { return b }
func loadPrefs() error { return nil }

type user struct{}

func lookupUser(raw string) *user { return nil }

type rec struct{ ID string }

var ErrGone error

func findRec(raw string) (*rec, error)           { return nil, nil }
func findFlag(raw string) (string, bool, error) { return raw, true, nil }
type acct struct{}

func (a *acct) Allowed(role string) bool       { return a != nil }
func findAccount(raw string) (*acct, error)    { return nil, nil }
func validPass(a *acct, p string) bool         { return p != "" }
func authorized(n, p string) bool              { return n == p }
func allowedLogin(n, p string) bool            { return n == p }
func isAuthorized(s string, r ...string) bool  { return s != "" }
func parseUUID(s string) (string, error)       { return s, nil }
func checkRate(s string) (string, error)       { return s, nil }
func checkFormat(s string) (string, error)     { return s, nil }
func tenantFor(s string) (string, error)       { return s, nil }
func getSession(s string) (string, error)      { return s, nil }
func comparePw(h, p string) (string, error)    { return h, nil }
func parseAuthorizationHeader(s string) (string, error) { return s, nil }
func extractAuthorization(s string) (string, error) { return s, nil }
func authorizeUser(s string) (string, error)   { return s, nil }
func decodeToken(s string) (string, error)     { return s, nil }

type service struct{}

func (service) Touch(s string) (string, error)  { return s, nil }
func (service) Allow(s string) (string, error)  { return s, nil }
func (service) Whoami(s string) (string, error) { return s, nil }
func (service) Login(s string) (string, error)  { return s, nil }

var svc service
var Nil error
"""
# Lowercase error names, and only one specific error denied (LOW review).
ONE = "only one kind of error is denied"
LOW = ("fail_open", None, ONE)
NF, GONE = "errors.Is(err, http.ErrBodyNotAllowed)", "errors.Is(err, ErrGone)"
LOOK = "u, err := findRec(raw)\n\t"
END = '\n\tc.Set("u", u)\n\tc.Next()'
NEXTRET = "c.Next()\n\t\treturn"
PARSETOK = "tok, err := jwt.Parse(raw, kf)\n\t"
TOKEND = '\n\tc.Set("u", tok)\n\tc.Next()'


def _look(body, end=END):
    return ("", LOOK + body + end, LOW)


def _ok(body, end=END):
    return ("", LOOK + body + end, DENIES)


def _low_name(name):
    return ("", f"_, {name} := jwt.Parse(raw, kf)\n\t" + _sw("", (f"case {name} != nil", f"log.Println({name})"))
            + "\n\t_ = err" + NEXT, OPEN)


GIN_ONE = {
    # an error name in lower case
    "swLowerPrefix": _low_name("errtoken"),
    "swLowerSuffix": _low_name("jwterrs"),
    "swLowerTag": ("", "_, errtoken := jwt.Parse(raw, kf)\n\t" + _sw("errtoken", ("case nil", SET), (DEF, "log.Println(errtoken)"))
                   + "\n\t_ = err" + NEXT, OPEN),
    "okSwLower": ("", "_, errtoken := jwt.Parse(raw, kf)\n\t" + _sw("", ("case errtoken != nil", DENY)) + "\n\t_ = err" + NEXT, DENIES),
    "okSwLowerTag": ("", "_, errtoken := jwt.Parse(raw, kf)\n\t" + _sw("errtoken", ("case nil", SET), (DEF, DENY))
                     + "\n\t_ = err" + NEXT, DENIES),
    "okVerrazano": ("verrazano := lower(raw)", _sw("verrazano", ('case "x"', SET)) + "\n\t" + OKERR, DENIES),
    # only one kind of error is denied: any other goes on
    "oneIs": _look(_if(NF, DENY)),
    "oneEq": _look(_if("err == http.ErrBodyNotAllowed", DENY)),
    "oneEqLocal": _look(_if("ErrGone == err", DENY)),
    "oneNot": _look(_if("!" + NF, NEXTRET) + "\n\t" + DENY + "\n\tlog.Println(u)", ""),
    "oneNotEq": _look(_if("err != ErrGone", NEXTRET) + "\n\t" + DENY + "\n\tlog.Println(u)", ""),
    "oneElse": _look(_if(NF, DENY, " else {\n\t\tc.Next()\n\t}") + "\n\tlog.Println(u)", ""),
    "oneSw": _look(_sw("", ("case " + NF, DENY))),
    "oneSwEq": _look(_sw("", ("case err == ErrGone", DENY))),
    "oneSwDefault": _look(_sw("", ("case " + NF, DENY), (DEF, SET))),
    "oneTag": _look(_sw("err", ("case ErrGone", DENY))),
    "oneTagDefault": _look(_sw("err", ("case ErrGone", DENY), (DEF, SET))),
    "oneType": _look(_sw("err.(type)", ("case *http.ProtocolError", DENY))),
    "twoIs": _look(_if(NF, DENY) + "\n\t" + _if(GONE, DENY)),
    "oneAs": _look("var pe *http.ProtocolError\n\t" + _if("errors.As(err, &pe)", DENY)),
    "oneThenAudit": _look(_if(NF, DENY) + "\n\terr = loadPrefs()\n\t" + DENYIF),
    "oneThenNil": _look(_if(NF, DENY) + "\n\terr = nil\n\t" + DENYIF),
    "oneThenUserLog": _look(_if(NF, DENY) + "\n\t" + _if("u == nil", "log.Println(raw)")),
    "oneThenOtherUser": _look(_if(NF, DENY) + "\n\tu, _ = findRec(lower(raw))\n\t" + _if("u == nil", DENY)),
    "oneContinue": _look(_if(NF, DENY) + '\n\tfor i := 0; i < 2; i++ {\n\t\t' + _if('raw == "x"', "continue") + "\n\t\t" + DENYIF + "\n\t}"),
    "oneRange": _look(_if(NF, DENY) + "\n\tfor _, p := range []string{raw} {\n\t\tlog.Println(p)\n\t}"),
    "okOneRange": _ok(_if(NF, DENY) + "\n\tfor _, p := range []string{raw} {\n\t\tlog.Println(p)\n\t}\n\t" + DENYIF),
    "oneGoto": _look(_if(NF, DENY) + '\n\t' + _if('raw == "x"', "goto done") + "\n\t" + DENYIF + "\ndone:"),
    "oneTokenNil": ("", PARSETOK + _if("errors.Is(err, ErrGone)", DENY) + "\n\t" + _if("tok == nil", DENY) + TOKEND, LOW),
    # the medium verdict wins
    "oneThenLog": ("", LOOK + _if(NF, DENY) + "\n\t" + _if("err != nil", "log.Println(err)") + END, OPEN),
    # correct code
    "okOneThenErr": _ok(_if(NF, DENY) + "\n\t" + DENYIF),
    "okOneElseIf": _ok(_if(NF, DENY, " else if err != nil {\n\t\t" + DENY + "\n\t}")),
    "okTwoThenErr": _ok(_if(NF, DENY) + "\n\t" + _if(GONE, DENY) + "\n\t" + DENYIF),
    "okOneMsg": _ok('msg := "bad"\n\t' + _if(NF, 'msg = "gone"') + "\n\t" + _if("err != nil", "c.AbortWithStatusJSON(401, msg)\n\t\treturn")),
    "okOneInside": _ok(_if("err != nil", _if(NF, DENY) + "\n\t\t" + DENY)),
    "okOneSwErr": _ok(_sw("", ("case " + NF, DENY), (NE, DENY))),
    "okOneSwErrDefault": _ok(_sw("", ("case " + NF, DENY), (NE, DENY), (DEF, SET))),
    "okOneSwDefault": _ok(_sw("", ("case " + NF, DENY), (EQ, SET), (DEF, DENY))),
    "okOneSwThenErr": _ok(_sw("", ("case " + NF, DENY)) + "\n\t" + DENYIF),
    "okOneTag": _ok(_sw("err", ("case nil", "log.Println(raw)"), ("case ErrGone", DENY), (DEF, DENY))),
    "okOneTagNilLast": _ok(_sw("err", ("case ErrGone", DENY), ("case nil", "log.Println(raw)"), (DEF, DENY))),
    "okOneUserNil": _ok(_if(NF, DENY) + "\n\t" + _if("u == nil", DENY)),
    "okOneUserID": _ok(_if(NF, DENY) + "\n\t" + _if('u.ID == ""', DENY)),
    "okOneUserOr": _ok(_if(NF, DENY) + "\n\t" + _if('u == nil || u.ID == ""', DENY)),
    # as before: a next ahead of the last deny is unknown, and the other side is denied
    "okOneUserSet": ("", LOOK + _if(NF, DENY) + "\n\t" + _if("u != nil", 'c.Set("u", u)\n\t\t' + NEXTRET) + "\n\t" + DENY, ("unknown", None)),
    "okOneFound": ("", "name, ok, err := findFlag(raw)\n\t" + _if(NF, DENY) + "\n\t" + _if("!ok", DENY) + '\n\tc.Set("u", name)\n\tc.Next()', DENIES),
    "okOneCookie": ('ck, cerr := c.Cookie("s")\n\t' + _if("errors.Is(cerr, http.ErrNoCookie)", DENY) + "\n\t"
                    + _if("_, ok := sessions[ck]; !ok", DENY), OKERR, DENIES),
    "okOneThenParse": _ok(_if(NF, DENY) + "\n\ttok, err2 := jwt.Parse(raw, kf)\n\t" + _if("err2 != nil", DENY) + "\n\tlog.Println(tok)"),
    "okOneReparse": ("", PARSETOK + _if("errors.Is(err, ErrGone)", DENY) + "\n\ttok, err = jwt.Parse(lower(raw), kf)\n\t"
                     + _if("err != nil || !tok.Valid", DENY) + TOKEND, DENIES),
    "okOneTokenValid": ("", PARSETOK + _if("errors.Is(err, ErrGone)", DENY) + "\n\t" + _if("!tok.Valid", DENY) + TOKEND, DENIES),
    "okOneTokenNilValid": ("", PARSETOK + _if("errors.Is(err, ErrGone)", DENY) + "\n\t" + _if("tok == nil || !tok.Valid", DENY) + TOKEND, DENIES),
    "okOneRevoked": ("", DENYERR + "\n\trerr := lookupErr(raw)\n\t" + _if("errors.Is(rerr, ErrGone)", DENY) + NEXT, DENIES),
}
# A range without variables; a failed password test after a lookup; lookups that prove nothing; redis.Nil.
def _deny(cond):
    return _if(cond, DENY)


def _after(pre, cond, body="log.Println(raw)"):
    return ("", pre + _if(cond, body) + UNUSED, OPEN)


BASICOK = "n, p, ok := c.Request.BasicAuth()\n\t" + _deny("!ok") + "\n\t"
def _find(name):
    return f"usr, uerr := findUser({name})\n\t" + _deny("uerr != nil") + "\n\t"


def _sess(name):
    return f"usr, sok := sessions[{name}]\n\t" + _deny("!sok") + "\n\t"


def _before(call, var="id"):
    return _look_at(f"{var}, err := {call}\n\t" + DENYIF + f"\n\tu, err := findRec({var})\n\t" + _if(NF, DENY), LOW)


def _then(call):
    return _look(_if(NF, DENY) + f"\n\t_, err2 := {call}\n\t" + _deny("err2 != nil"))


def _look_at(body, want):
    return ("", body + END, want)


GIN_ONE.update({
    "rangeLog": ("", _if("err != nil", LOG) + "\n\tfor range 3 {\n\t\tlog.Println(raw)\n\t}" + NEXT, OPEN),
    "rangeVarLog": ("", _if("err != nil", LOG) + "\n\tfor range raw {\n\t}" + NEXT, OPEN),
    "oneRangeBare": _look(_if(NF, DENY) + "\n\tfor range raw {\n\t}"),
    "okOneRangeBare": _ok(_if(NF, DENY) + "\n\tfor range raw {\n\t}\n\t" + DENYIF),
    # the words allowed and authoriz do not make a test of the password soft
    "passAuthorized": _after(BASICOK + _find("n") + "log.Println(usr)\n\t", "!authorized(n, p)"),
    "passAllowedMap": _after(BASICOK + _sess("n") + "log.Println(usr)\n\t", "!allowedLogin(n, p)"),
    "passIsAuthorized": _after(_find("raw") + "log.Println(usr)\n\t", "!isAuthorized(raw)"),
    "passTrimmed": _after("k := raw\n\tk = strings.TrimPrefix(k, bearer)[1:]\n\t" + _find("k") + "log.Println(usr)\n\t", "!isAuthorized(k)"),
    "okRoleArg": ("", _find("raw") + _if('!isAuthorized(usr, "admin")', "log.Println(raw)") + UNUSED, DENIES),
    "okMethodAllowed": ("", "usr, uerr := findAccount(raw)\n\t" + _deny("uerr != nil") + "\n\t" + _if('!usr.Allowed("admin")', "log.Println(raw)") + UNUSED, DENIES),
    "okAllowedUser": ("", _find("raw") + _if("!allowed(usr)", "log.Println(raw)") + UNUSED, DENIES),
    # the user name of BasicAuth is no second way to log in
    "nameFind": _after("n, p, _ := c.Request.BasicAuth()\n\t", "!validPass(nil, p)",
                       "usr, uerr := findUser(n)\n\t\t" + _deny("uerr != nil") + "\n\t\tlog.Println(usr)"),
    "nameMap": _after("n, p, _ := c.Request.BasicAuth()\n\t", "!validPass(nil, p)",
                      "usr, sok := sessions[strings.ToLower(n)]\n\t\t" + _deny("!sok") + "\n\t\tlog.Println(usr)"),
    "okPassOrMap": ("", BASICOK + _if("!validPass(nil, p)", "usr, sok := sessions[raw]\n\t\t" + _deny("!sok") + "\n\t\tlog.Println(usr, n)") + UNUSED, DENIES),
    # calls that check nothing do not settle the one error
    "oneAfterUUID": _before("parseUUID(raw)"),
    "oneAfterUnhex": _before("unhex(raw)"),
    "oneAfterAtoi": _look_at("num, err := strconv.Atoi(raw)\n\t" + DENYIF + "\n\tlog.Println(num)\n\tu, err := findRec(raw)\n\t" + _if(NF, DENY), LOW),
    "oneAfterRate": _before("checkRate(raw)"),
    "oneAfterFormat": _before("checkFormat(raw)"),
    "oneAfterTenant": _before("tenantFor(raw)"),
    "oneThenRate": _then("checkRate(raw)"),
    "oneThenUnhex": _then("unhex(raw)"),
    "oneThenTouch": _then("svc.Touch(raw)"),
    "oneThenAllow": _then("svc.Allow(raw)"),
    "okOneThenFind": _ok(_if(NF, DENY) + "\n\t_, err2 := findUser(raw)\n\t" + _deny("err2 != nil")),
    "okOneThenSession": _ok(_if(NF, DENY) + "\n\t_, err2 := getSession(raw)\n\t" + _deny("err2 != nil")),
    "okOneThenWhoami": _ok(_if(NF, DENY) + "\n\t_, err2 := svc.Whoami(raw)\n\t" + _deny("err2 != nil")),
    "okOneThenLogin": _ok(_if(NF, DENY) + "\n\t_, err2 := svc.Login(raw)\n\t" + _deny("err2 != nil")),
    # a decoded value is not a found account
    "unhexAuth": _after("sig, serr := unhex(raw)\n\t" + _deny("serr != nil") + "\n\t", "!isAuthorized(raw)"),
    "unhexSoft": _after("sig, serr := unhex(raw)\n\t" + _deny("serr != nil") + "\n\t", "!allowed(sig)"),
    "okDecodeToken": ("", "claims, derr := decodeToken(raw)\n\t" + _deny("derr != nil") + "\n\t" + _if("!validRole(claims)", "log.Println(raw)") + UNUSED, DENIES),
    # redis.Nil is a named error
    "oneNilEq": _look(_if("err == Nil", DENY)),
    "oneNilTag": _look(_sw("err", ("case Nil", DENY))),
    "oneNilNot": _look(_if("err != Nil", NEXTRET) + "\n\t" + DENY + "\n\tlog.Println(u)", ""),
    # strings.Cut and CutPrefix give parts of the credential
    "cutPrefixAuth": _after('t, cok := strings.CutPrefix(raw, "Bearer ")\n\t' + _deny("!cok") + "\n\t" + _find("t") + "log.Println(usr)\n\t", "!isAuthorized(t)"),
    "cutAuth": _after('_, t, cok := strings.Cut(raw, " ")\n\t' + _deny("!cok") + "\n\t" + _find("t") + "log.Println(usr)\n\t", "!isAuthorized(t)"),
    "okCutRole": ("", 't, cok := strings.CutPrefix(raw, "Bearer ")\n\t' + _deny("!cok") + "\n\t" + _find("t") + _if('!isAuthorized(usr, "admin")', "log.Println(raw)") + UNUSED, DENIES),
    # finding the user by the Basic auth name does not settle the one error of the password check
    "onePassFind": _look_at(BASICOK + _find("n") + "u, err := comparePw(usr, p)\n\t" + _if(GONE, DENY), LOW),
    "onePassFindEq": _look_at(BASICOK + _find("n") + "u, err := comparePw(usr, p)\n\t" + _if("err == ErrGone", DENY), LOW),
    "onePassFindSw": _look_at(BASICOK + _find("n") + "u, err := comparePw(usr, p)\n\t" + _sw("", ("case " + GONE, DENY)), LOW),
    "onePassMap": _look_at(BASICOK + _sess("n") + "u, err := comparePw(usr, p)\n\t" + _if(GONE, DENY), LOW),
    "okPassFind": _look_at(BASICOK + _find("n") + "u, err := comparePw(usr, p)\n\t" + _if(GONE, DENY) + "\n\t" + DENYIF, DENIES),
    # reading the Authorization header is no login check, whatever the reader is called
    "oneAfterHeader": _before("parseAuthorizationHeader(raw)"),
    "oneAfterExtract": _before("extractAuthorization(raw)"),
    "okOneThenAuthorize": _ok(_if(NF, DENY) + "\n\t_, err2 := authorizeUser(raw)\n\t" + _deny("err2 != nil")),
    "okNilThenErr": _ok(_if("err == Nil", DENY) + "\n\t" + DENYIF),
})
GIN_ALL = {**GIN, **GIN_COPY, **GIN_IS, **GIN_MORE, **GIN_ONE}


def _gin(root):
    _gin_stop_app(root, GIN_ALL)
    main = root / "main.go"
    main.write_text(main.read_text(encoding="utf-8").replace('"errors"\n', '"errors"\n\t"strconv"\n\t"strings"\n'), encoding="utf-8")
    (root / "switchhelp.go").write_text(HELPERS, encoding="utf-8")

HDENY = 'http.Error(w, "bad", 401)\n\t\t\treturn'
PARSE = "_, err := jwt.Parse(raw, kf)\n\t\t"
HTTP = {
    "hLog": (_sw("", (NE, "logErr(err)")), OPEN),
    "hDefaultLogs": (_sw("", (EQ, "logErr(nil)"), (DEF, "logErr(err)")), OPEN),
    "hTag": (_sw("err", ("case nil", ""), (DEF, "logErr(err)")), OPEN),
    "hIsLog": (_if(IS, "logErr(err)"), OPEN),
    "hIsNot": (_if(ISNOT, HDENY), OPEN),
    "hSwIsLog": (_sw("", ("case " + IS, "logErr(err)"), (NE, HDENY)), OPEN),
    "hOkIsDeny": (_if(IS, HDENY) + "\n\t\t" + _if("err != nil", HDENY), DENIES),
    "hOneIs": (_if(NF, HDENY), LOW),
    "hOneThenErr": (_if(NF, HDENY) + "\n\t\t" + _if("err != nil", HDENY), DENIES),
    "hWrites": (_sw("", (NE, 'http.Error(w, "bad", 401)')), OPEN),
    "hOkDeny": (_sw("", (NE, HDENY)), DENIES),
    "hOkDefault": (_sw("err", ("case nil", ""), (DEF, HDENY)), DENIES),
    "hOkReturn": (_sw("", (NE, HDENY), ('case raw == "x"', HDENY)), DENIES),
}


def _http(root):
    _http_app(root, [_mw(n, PARSE + b) for n, (b, _) in HTTP.items()], HTTP_HEAD.replace("import (", 'import (\n\t"errors"', 1))
    (root / "log.go").write_text("package main\n\nfunc logErr(err error) {}\n", encoding="utf-8")


def _verdict(behaviour, fail_open, reason):
    return (behaviour, fail_open, reason) if reason == ONE else (behaviour, fail_open)


def _seen(got, names):
    return {n: _verdict(got[n].behaviour, got[n].fail_open, got[n].reason) for n in names}


def _refs(root):
    f = model.prepare(root, True).facts
    return f.producer, {m.name: _verdict(m.behaviour, m.fail_open, m.reason) for r in f.routes for m in r.middleware}


def _both(root, monkeypatch):
    model.clear_cache()
    producer, helper_refs = _refs(root)
    assert producer == "go-ir"
    model.clear_cache()
    with monkeypatch.context() as mp:
        mp.setattr(helper, "find_go", lambda: None)
        producer, front_refs = _refs(root)
    model.clear_cache()
    assert producer == "frontend_ts"
    return helper_refs, front_refs


def test_front_end_gin(tmp_path):
    _gin(tmp_path)
    got = _front(tmp_path)
    assert _seen(got, GIN_ALL) == {n: v[2] for n, v in GIN_ALL.items()}


def test_front_end_http(tmp_path):
    _http(tmp_path)
    got = _front(tmp_path)
    assert _seen(got, HTTP) == {n: v[1] for n, v in HTTP.items()}


@pytest.mark.needs_go
def test_both_producers_gin(tmp_path, apps, go_helper, monkeypatch):
    from tests.conftest import REPO_ROOT
    shutil.copytree(apps / "gin", tmp_path, dirs_exist_ok=True)
    shutil.copytree(REPO_ROOT / "tests/fixtures/go/failopen_base/vendor/github.com/golang-jwt/jwt/v5",
                    tmp_path / "vendor/github.com/golang-jwt/jwt/v5")
    dep = "github.com/golang-jwt/jwt/v5 v5.2.1"
    with (tmp_path / "go.mod").open("a", encoding="utf-8") as fh:
        fh.write(f"\nrequire {dep}\n")
    with (tmp_path / "vendor" / "modules.txt").open("a", encoding="utf-8") as fh:
        fh.write(f"# {dep}\n## explicit; go 1.26\ngithub.com/golang-jwt/jwt/v5\n")
    _gin(tmp_path)
    want = {n: v[2] for n, v in GIN_ALL.items()}
    helper_refs, front_refs = _both(tmp_path, monkeypatch)
    assert {n: helper_refs.get(n) for n in want} == want
    assert {n: front_refs.get(n) for n in want} == want


@pytest.mark.needs_go
def test_both_producers_http(tmp_path, go_helper, monkeypatch):
    from tests.conftest import REPO_ROOT
    shutil.copytree(REPO_ROOT / "tests/fixtures/go/failopen_base", tmp_path, dirs_exist_ok=True)
    _http(tmp_path)
    want = {n: v[1] for n, v in HTTP.items()}
    helper_refs, front_refs = _both(tmp_path, monkeypatch)
    assert {n: helper_refs.get(n) for n in want} == want
    assert {n: front_refs.get(n) for n in want} == want


def test_one_denied_error_is_a_low_review(tmp_path):
    from languages.go.rules_auth import _fail_open_findings
    _http_app(tmp_path, [_mw(n, PARSE + b) for n, b in (("oneOnly", _if(NF, HDENY)), ("logOnly", _if(IS, "logErr(err)")))],
              HTTP_HEAD.replace("import (", 'import (\n\t"errors"', 1))
    (tmp_path / "log.go").write_text("package main\n\nfunc logErr(err error) {}\n", encoding="utf-8")
    model.clear_cache()
    found = {f.title.split()[2]: f for f in _fail_open_findings(model.prepare(tmp_path, True), None, True)}
    low, medium = found["oneOnly"], found["logOnly"]
    assert (low.severity, low.confidence) == ("low", "REVIEW")
    assert "one specific error" in low.description and "next" in low.description
    assert (medium.severity, medium.confidence) == ("medium", "REVIEW")
    assert medium.description.startswith("logOnly rejects some requests but also calls next on an error branch")
    model.clear_cache()
