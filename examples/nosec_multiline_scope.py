import subprocess

# A nosec comment on a line belonging to a nested statement must not
# suppress a finding reported on the enclosing multi-line statement.
subprocess.Popen(
    "/bin/ls",
    shell=True,
    stdout=subprocess.check_output(["true"]),  # nosec B603
)

# A blanket nosec on an unrelated nested line is scoped to that line only.
subprocess.Popen(
    "/bin/ls",
    shell=True,
    stdout=some_call("x"),  # nosec
)

# A nosec on the last line of a multi-line statement still suppresses the
# finding for that statement.
subprocess.Popen(
    "/bin/ls",
    shell=True,
)  # nosec B602

# A nosec on an interior, leaf-only line also suppresses the statement.
subprocess.Popen(
    "/bin/ls",  # nosec B602
    shell=True,
)

# The same statement, reordered so the unrelated call comes first, keeps
# the same suppression semantics: the specific nosec only silences B603.
x = (
    subprocess.check_output(["a"])  # nosec B603
    and subprocess.Popen("/bin/ls", shell=True)
)
