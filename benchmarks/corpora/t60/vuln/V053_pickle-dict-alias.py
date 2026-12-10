import pickle
blobs = {}
blobs['k'] = request.args['b']
pickle.loads(blobs['k'])
