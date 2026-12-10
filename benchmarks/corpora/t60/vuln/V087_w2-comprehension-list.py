import os
raw = request.args['c']
cmds = [raw]
os.system(cmds[0])
