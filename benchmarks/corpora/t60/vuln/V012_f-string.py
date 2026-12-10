import os
c = request.args['c']
os.system(f'ping -c1 {c}')
