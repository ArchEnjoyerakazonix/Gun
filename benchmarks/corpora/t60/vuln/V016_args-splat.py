import os
def run(cmd):
    os.system(cmd)
argv = [request.args['c']]
run(*argv)
