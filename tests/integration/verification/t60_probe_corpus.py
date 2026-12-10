"""Adversarial probe corpus (39 probes) for the T6.0 taint engine."""

PROBES = []


def probe(pid, title, code, expect_cwes, category, note=""):
    PROBES.append(
        dict(id=pid, title=title, code=code, expect=sorted(expect_cwes),
             category=category, note=note)
    )


# ---------------------------------------------------------------- CROSS-MODULE
probe("X-01", "Cross-file sink via imported helper (same repo)",
      "from helpers import run_it\nc = request.args['c']\nrun_it(c)\n",
      ["CWE-78"], "cross-module",
      "helpers.run_it does os.system(x); engine only sees one file")

# ------------------------------------------------------------------- CLASS/OOP
probe("C-01", "Instance attribute taint across methods",
      "import os\n"
      "class H:\n"
      "    def load(self):\n"
      "        self.payload = request.args['c']\n"
      "    def dispatch(self):\n"
      "        os.system(self.payload)\n"
      "h = H()\nh.load()\nh.dispatch()\n",
      ["CWE-78"], "class-dataflow",
      "self.payload mutation must survive method boundary")

probe("C-02", "Constructor-assigned attribute reaching sink",
      "import os\n"
      "class H:\n"
      "    def __init__(self, raw):\n"
      "        self.cmd = raw\n"
      "    def go(self):\n"
      "        os.system(self.cmd)\n"
      "H(request.args['c']).go()\n",
      ["CWE-78"], "class-dataflow")

probe("C-03", "Safe attribute must NOT be flagged (negative control)",
      "import os\n"
      "class H:\n"
      "    def __init__(self):\n"
      "        self.cmd = 'ls -la'\n"
      "    def go(self):\n"
      "        os.system(self.cmd)\n"
      "H().go()\n",
      [], "class-dataflow")

# ------------------------------------------------------------------- ALIASING
probe("A-01", "Alias through container mutation (list append)",
      "import os\n"
      "box = []\n"
      "box.append(request.args['c'])\n"
      "os.system(box[0])\n",
      ["CWE-78"], "points-to")

probe("A-02", "Dict value mutation then sink",
      "import os\n"
      "cfg = {}\n"
      "cfg['cmd'] = request.args['c']\n"
      "os.system(cfg['cmd'])\n",
      ["CWE-78"], "points-to")

probe("A-03", "Two names pointing at same dict (true aliasing)",
      "import os\n"
      "a = {}\n"
      "b = a\n"
      "b['x'] = request.args['c']\n"
      "os.system(a['x'])\n",
      ["CWE-78"], "points-to")

probe("A-04", "Subscript store of SAFE value must not taint whole container",
      "import os\n"
      "t = request.args['c']\n"
      "d = {}\n"
      "d['safe'] = 'ls'\n"
      "os.system(d['safe'])\n",
      [], "points-to",
      "engine kills/creates on container name granularity")

# --------------------------------------------------------------- DECORATORS
probe("D-01", "Decorated route handler with param source",
      "import os\n"
      "@app.route('/x')\n"
      "def view():\n"
      "    os.system(request.args['c'])\n",
      ["CWE-78"], "decorator")

probe("D-02", "Sink wrapped by decorator indirection",
      "import os\n"
      "def wrap(fn):\n"
      "    def inner(*a, **k):\n"
      "        return fn(*a, **k)\n"
      "    return inner\n"
      "@wrap\n"
      "def runner(x):\n"
      "    os.system(x)\n"
      "runner(request.args['c'])\n",
      ["CWE-78"], "decorator")

# ------------------------------------------------------- COMPREHENSION KEY/VAL
probe("K-01", "DictComp tainted KEY reaching sink",
      "import os\n"
      "raw = request.args['c']\n"
      "d = {raw: 'v'}\n"
      "for k in d:\n"
      "    os.system(k)\n",
      ["CWE-78"], "comprehension")

probe("K-02", "DictComp safe key, tainted value used in sink",
      "import os\n"
      "vals = [request.args['c']]\n"
      "d = {i: v for i, v in enumerate(vals)}\n"
      "os.system(d[0])\n",
      ["CWE-78"], "comprehension")

probe("K-03", "Generator materialised then consumed by sink",
      "import os\n"
      "g = (x for x in [request.args['c']])\n"
      "for item in g:\n"
      "    os.system(item)\n",
      ["CWE-78"], "comprehension",
      "GeneratorExp body is skipped entirely -> taint never enters g")

# ------------------------------------------------------------ GETATTR/SETATTR
probe("G-01", "Dynamic sink resolution via getattr",
      "import os\n"
      "c = request.args['c']\n"
      "getattr(os, 'system')(c)\n",
      ["CWE-78"], "dynamic-dispatch")

probe("G-02", "setattr writes tainted attribute, method reads it",
      "import os\n"
      "class H:\n"
      "    def go(self):\n"
      "        os.system(self.cmd)\n"
      "h = H()\n"
      "setattr(h, 'cmd', request.args['c'])\n"
      "h.go()\n",
      ["CWE-78"], "dynamic-dispatch")

probe("G-03", "Indirect function pointer to sink",
      "import os\n"
      "fn = os.system\n"
      "fn(request.args['c'])\n",
      ["CWE-78"], "dynamic-dispatch")

# ------------------------------------------------------------ CONTEXT MANAGERS
probe("W-01", "with-statement binds tainted value to as-target",
      "c = request.args['c']\n"
      "with open(c) as fh:\n"
      "    data = fh.read()\n",
      ["CWE-22"], "context-manager")

probe("W-02", "with ... as target then target flows to sink",
      "import os\n"
      "with make(request.args['c']) as val:\n"
      "    os.system(val)\n",
      ["CWE-78"], "context-manager",
      "with-item optional_vars never bound in state")

# ---------------------------------------------------------------- SANITIZERS
probe("S-01", "int() cast really does neutralise CWE-78",
      "import os\n"
      "n = int(request.args['n'])\n"
      "os.system('sleep ' + str(n))\n",
      [], "sanitizer")

probe("S-02", "shlex.quote on WRONG variable must still flag",
      "import os, shlex\n"
      "a = request.args['a']\n"
      "b = request.args['b']\n"
      "safe = shlex.quote(a)\n"
      "os.system('run ' + safe + ' ' + b)\n",
      ["CWE-78"], "sanitizer",
      "b is unsanitized; per-variable sanitizer bookkeeping must not leak")

probe("S-03", "Sanitizer applied then OVERWRITTEN by raw taint",
      "import os, shlex\n"
      "c = shlex.quote(request.args['c'])\n"
      "c = request.args['c']\n"
      "os.system(c)\n",
      ["CWE-78"], "sanitizer")

probe("S-04", "user-defined helper NAMED int must not sanitize",
      "import os\n"
      "def int_like(v):\n"
      "    return v\n"
      "c = int_like(request.args['c'])\n"
      "os.system(c)\n",
      ["CWE-78"], "sanitizer")

# ------------------------------------------------------------------- SQL / STR
probe("Q-01", "f-string SQL injection",
      "uid = request.args['id']\n"
      "cursor.execute(f\"SELECT * FROM u WHERE id={uid}\")\n",
      ["CWE-89"], "sql")

probe("Q-02", "%-format SQL injection",
      "uid = request.args['id']\n"
      "cursor.execute('SELECT * FROM u WHERE id=%s' % uid)\n",
      ["CWE-89"], "sql")

probe("Q-03", "str.format SQL injection",
      "uid = request.args['id']\n"
      "cursor.execute('SELECT * FROM u WHERE id={}'.format(uid))\n",
      ["CWE-89"], "sql")

probe("Q-04", "Parameterized query is SAFE (negative control)",
      "uid = request.args['id']\n"
      "cursor.execute('SELECT * FROM u WHERE id=?', (uid,))\n",
      [], "sql")

probe("Q-05", "Parameterized with keyword args is SAFE",
      "uid = request.args['id']\n"
      "cursor.execute('SELECT * FROM u WHERE id=?', params=(uid,))\n",
      [], "sql",
      "engine only checks positional args[1]")

# --------------------------------------------------------------- FLOW / MISC
probe("F-01", "Return-value propagation from callee",
      "import os\n"
      "def get_cmd():\n"
      "    return request.args['c']\n"
      "os.system(get_cmd())\n",
      ["CWE-78"], "interprocedural",
      "no return-value summary: callee returns taint but caller loses it")

probe("F-02", "Sanitizing wrapper function must clear taint",
      "import os, shlex\n"
      "def clean(v):\n"
      "    return shlex.quote(v)\n"
      "os.system(clean(request.args['c']))\n",
      [], "interprocedural",
      "needs a return-summary that carries the sanitizer")

probe("F-03", "Keyword argument passing to callee",
      "import os\n"
      "def run(cmd=None):\n"
      "    os.system(cmd)\n"
      "run(cmd=request.args['c'])\n",
      ["CWE-78"], "interprocedural",
      "only positional args are seeded")

probe("F-04", "*args splat into callee",
      "import os\n"
      "def run(cmd):\n"
      "    os.system(cmd)\n"
      "argv = [request.args['c']]\n"
      "run(*argv)\n",
      ["CWE-78"], "interprocedural")

probe("F-05", "Recursion must terminate, not explode",
      "import os\n"
      "def rec(v, n):\n"
      "    if n <= 0:\n"
      "        os.system(v)\n"
      "    else:\n"
      "        rec(v, n - 1)\n"
      "rec(request.args['c'], 3)\n",
      ["CWE-78"], "interprocedural")

probe("F-06", "Shadowed local named like a source is SAFE",
      "import os\n"
      "def h():\n"
      "    request = FakeReq()\n"
      "    return request.args\n",
      [], "soundness")

probe("F-07", "Global statement write then read in other function",
      "import os\n"
      "CMD = 'ls'\n"
      "def load():\n"
      "    global CMD\n"
      "    CMD = request.args['c']\n"
      "def go():\n"
      "    os.system(CMD)\n"
      "load()\n"
      "go()\n",
      ["CWE-78"], "soundness")

probe("F-08", "Tainted format-spec inside nested f-string",
      "import os\n"
      "c = request.args['c']\n"
      "os.system(f\"echo {c!r}\")\n",
      ["CWE-78"], "soundness")

probe("F-09", "del kills taint",
      "import os\n"
      "c = request.args['c']\n"
      "del c\n"
      "c = 'ls'\n"
      "os.system(c)\n",
      [], "soundness")

probe("F-10", "Loop-carried taint (tainted only on 2nd iteration)",
      "import os\n"
      "prev = 'ls'\n"
      "for i in range(3):\n"
      "    os.system(prev)\n"
      "    prev = request.args['c']\n",
      ["CWE-78"], "loop-fixpoint")

probe("F-11", "except-as binding of tainted exception",
      "import os\n"
      "try:\n"
      "    validate(request.args['c'])\n"
      "except ValueError as exc:\n"
      "    os.system(str(exc))\n",
      ["CWE-78"], "exception-flow")

probe("F-12", "Nested attribute source request.json['a']['b']",
      "import os\n"
      "os.system(request.json['a']['b'])\n",
      ["CWE-78"], "soundness")

HELPERS = 'import os\n\n\ndef run_it(x):\n    os.system(x)\n'

COMPANIONS = {"X-01": {"helpers.py": HELPERS}}


def sources_for(probe):
    sources = {"app.py": probe["code"]}
    sources.update(COMPANIONS.get(probe["id"], {}))
    return sources
