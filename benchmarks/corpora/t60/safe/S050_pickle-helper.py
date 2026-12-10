import pickle
def restore(raw):
    return pickle.loads(raw)
restore(b'')
