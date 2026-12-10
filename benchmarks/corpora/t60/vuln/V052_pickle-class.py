import pickle
class Cache:
    def load(self, raw):
        self.value = pickle.loads(raw)
c = Cache()
c.load(request.args['v'].encode())
