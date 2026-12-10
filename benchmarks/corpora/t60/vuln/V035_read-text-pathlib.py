from pathlib import Path
txt = Path(request.args['p']).read_text()
