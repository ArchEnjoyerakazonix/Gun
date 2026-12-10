import os
cfg = {}
cfg['cmd'] = request.args['c']
os.system(cfg['cmd'])
