import os
import tempfile

# B605: os.system with a non-constant -> HIGH severity
def run(user_input):
    os.system("echo " + user_input)

# B108: hardcoded tmp path
path = "/tmp/scratch.txt"

# B110: try/except/pass
def f():
    try:
        do()
    except ZeroDivisionError:
        pass

# B101: assert
def check(x):
    assert x > 0
