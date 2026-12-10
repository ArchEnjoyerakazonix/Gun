import os
def stash():
    request.session['note'] = request.args['x']
def emit():
    os.system(request.session['note'])
