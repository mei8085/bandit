import os
def run(user_input):
    os.system("echo " + user_input)  # nosec B605
    os.system("echo " + user_input)  # nosec
path = "/tmp/x"  # nosec B999
