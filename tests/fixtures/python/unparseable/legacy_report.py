import hashlib
import pickle
import sys


def main():
    data = pickle.loads(sys.stdin.read())
    print "rows", len(data)
    print hashlib.md5(data).hexdigest()
    try:
        eval(data)
    except Exception, exc:
        print exc


main()
