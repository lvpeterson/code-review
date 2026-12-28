"""Run by checks/php/parse.py in a process of its own, which can be killed: does the grammar get through this file?

Some broken input takes the parser quadratic time, partly in stretches where it cannot be stopped from inside.
Each request on standard input is a length (4 bytes) and a source; the answer is one byte when the parse is done.
"""
import sys


def main() -> None:
    sys.path[:] = sys.argv[1:]      # the parent's
    import threading

    import tree_sitter_php
    from tree_sitter import Language, Parser

    threading.stack_size(64 * 1024 * 1024)
    language = Language(tree_sitter_php.language_php())
    requests, answers = sys.stdin.buffer, sys.stdout.buffer

    def answer(byte: bytes) -> None:
        answers.write(byte)
        answers.flush()

    answer(b"r")
    while len(head := requests.read(4)) == 4:
        source = requests.read(int.from_bytes(head, "little"))
        done: list = []
        thread = threading.Thread(target=lambda: done.append(Parser(language).parse(source)))
        thread.start()
        thread.join()
        answer(b"." if done else b"!")
        done.clear()


if __name__ == "__main__":
    main()
