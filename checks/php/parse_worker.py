"""Run by checks/php/parse.py in a process of its own, which can be killed: does the grammar get through this file?

Some broken input takes the parser quadratic time, partly in stretches where it cannot be stopped from inside.
It first says `r` and its process id (4 bytes). Each request on standard input is then a length (4 bytes) and a
source; the answer is one byte when the parse is done. A parse that takes the seconds of the first argument ends the
process, also when the parent is gone: faulthandler's timer needs no lock of the interpreter, which the parse holds.
"""
import faulthandler
import os
import sys


def main() -> None:
    limit = float(sys.argv[1])
    sys.path[:] = sys.argv[2:]      # the parent's
    import threading

    import tree_sitter_php
    from tree_sitter import Language, Parser

    threading.stack_size(64 * 1024 * 1024)
    language = Language(tree_sitter_php.language_php())
    requests, answers = sys.stdin.buffer, sys.stdout.buffer

    def answer(byte: bytes) -> None:
        answers.write(byte)
        answers.flush()

    answer(b"r" + os.getpid().to_bytes(4, "little"))
    while len(head := requests.read(4)) == 4:
        source = requests.read(int.from_bytes(head, "little"))
        faulthandler.dump_traceback_later(limit, exit=True)
        done: list = []
        thread = threading.Thread(target=lambda: done.append(Parser(language).parse(source)))
        thread.start()
        thread.join()
        faulthandler.cancel_dump_traceback_later()
        answer(b"." if done else b"!")
        done.clear()


if __name__ == "__main__":
    main()
