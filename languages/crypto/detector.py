"""Detection for the crypto review. Runs independently of the java/spring
deep-dive -- a plain-Java service with Bouncy Castle FIPS jars and no Spring
would otherwise get no review at all."""
from __future__ import annotations

import re
from pathlib import Path

from checks.crypto import bc_inventory
from checks.php.files import collect
from core.fsutil import iter_files, read_text_safe

_JAVA_CRYPTO = re.compile(r"javax\.crypto|java\.security|org\.bouncycastle|SSLContext|KeyStore")


def detect_frameworks(target_path: Path) -> list[str]:
    found = []
    if bc_inventory(target_path) or any(_JAVA_CRYPTO.search(read_text_safe(p)) for p in iter_files(target_path, (".java", ".kt"))):
        found.append("java")
    if collect(target_path).sources:     # every PHP project: md5() of a password or cURL options need no crypto call
        found.append("php")
    return found


def detect_language(target_path: Path) -> bool:
    return bool(detect_frameworks(target_path))
