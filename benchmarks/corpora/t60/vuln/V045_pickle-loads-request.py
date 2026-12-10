import pickle
obj = pickle.loads(request.args['blob'].encode())
