import pickle
def restore(raw):
    return pickle.loads(raw)
restore(request.json['payload'].encode())
