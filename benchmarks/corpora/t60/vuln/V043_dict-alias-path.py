paths = {}
paths['out'] = request.args['p']
open(paths['out'], 'w').write('x')
