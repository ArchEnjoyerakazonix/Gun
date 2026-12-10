import os
CMD = 'ls'
def load():
    global CMD
    CMD = 'ls -l'
def go():
    os.system(CMD)
load()
go()
