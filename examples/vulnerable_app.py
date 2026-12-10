"""Static-analysis example. Do not expose as a service or execute with untrusted data."""
import os


def run_command(request):
    os.system(request.args["command"])
