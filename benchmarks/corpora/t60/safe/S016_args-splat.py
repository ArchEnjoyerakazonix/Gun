import os
def run(cmd):
    os.system(cmd)
argv = ['free -m']
run(*argv)
