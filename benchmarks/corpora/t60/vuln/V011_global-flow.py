import os
CMD = 'ls'
def load():
    global CMD
    CMD = request.args['c']
def go():
    os.system(CMD)
load()
go()
