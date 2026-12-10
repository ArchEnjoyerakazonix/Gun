import pickle
class Cache:
    def load(self, raw):
        self.value = pickle.loads(raw)
c = Cache()
c.load(b'\x80\x04\x95\x03\x00\x00\x00\x00\x00\x00\x00}\x94.')
