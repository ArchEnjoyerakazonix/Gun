import subprocess
cmd = request.args['cmd']
subprocess.run(cmd, shell=True)
