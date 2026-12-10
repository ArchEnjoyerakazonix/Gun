import yaml
def load_cfg(data=request.args['y']):
    return yaml.safe_load(data)
load_cfg()
