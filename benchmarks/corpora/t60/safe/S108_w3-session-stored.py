import os, shlex
def stash():
    request.session['note_ok'] = shlex.quote(request.args['x'])
def emit():
    os.system(request.session['note_ok'])
