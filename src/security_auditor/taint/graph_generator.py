import os
import ast
import json

class CallGraphBuilder:
    def __init__(self, root_dir):
        self.root_dir = os.path.abspath(root_dir)
        self.nodes = {}  # key: func_id -> node_data
        self.edges = []  # list of { caller, callee, line_no }
        
    def get_module_name(self, file_path):
        rel = os.path.relpath(os.path.abspath(file_path), self.root_dir)
        base, _ = os.path.splitext(rel)
        if base == "__init__" or base.endswith(".__init__"):
            base = os.path.dirname(rel)
        return base.replace(os.path.sep, ".").strip(".")

    def build(self):
        defined_funcs = {} # key: full_name -> node_id
        
        # 1. First pass: Collect all defined functions and classes
        for root, _, files in os.walk(self.root_dir):
            for file in files:
                if file.endswith(".py"):
                    file_path = os.path.join(root, file)
                    module_name = self.get_module_name(file_path)
                    try:
                        with open(file_path, "r", encoding="utf-8") as f:
                            code = f.read()
                        tree = ast.parse(code)
                    except Exception:
                        continue
                        
                    # Parse definitions
                    class_ctx = None
                    for node in ast.walk(tree):
                        if isinstance(node, ast.ClassDef):
                            class_ctx = node.name
                        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                            func_name = node.name
                            if class_ctx:
                                full_name = f"{module_name}.{class_ctx}.{func_name}" if module_name else f"{class_ctx}.{func_name}"
                            else:
                                full_name = f"{module_name}.{func_name}" if module_name else func_name
                                
                            node_id = full_name
                            defined_funcs[full_name] = node_id
                            self.nodes[node_id] = {
                                "id": node_id,
                                "name": func_name,
                                "class_name": class_ctx,
                                "module": module_name,
                                "file_path": os.path.relpath(file_path, self.root_dir),
                                "line_no": node.lineno,
                                "type": "function",
                                "ast_node": node
                            }
                            
        # 2. Second pass: Find call sites and build edges
        for root, _, files in os.walk(self.root_dir):
            for file in files:
                if file.endswith(".py"):
                    file_path = os.path.join(root, file)
                    module_name = self.get_module_name(file_path)
                    try:
                        with open(file_path, "r", encoding="utf-8") as f:
                            code = f.read()
                        tree = ast.parse(code)
                    except Exception:
                        continue
                        
                    outer = self
                    
                    class ScopeVisitor(ast.NodeVisitor):
                        def __init__(self):
                            self.current_class = None
                            self.current_func = None
                            
                        def visit_ClassDef(self, node):
                            old_class = self.current_class
                            self.current_class = node.name
                            self.generic_visit(node)
                            self.current_class = old_class
                            
                        def visit_FunctionDef(self, node):
                            old_func = self.current_func
                            if self.current_class:
                                self.current_func = f"{module_name}.{self.current_class}.{node.name}" if module_name else f"{self.current_class}.{node.name}"
                            else:
                                self.current_func = f"{module_name}.{node.name}" if module_name else node.name
                            self.generic_visit(node)
                            self.current_func = old_func
                            
                        def visit_AsyncFunctionDef(self, node):
                            self.visit_FunctionDef(node)
                            
                        def visit_Call(self, node):
                            if self.current_func:
                                callee = self.resolve_callee(node.func, module_name)
                                if callee in defined_funcs:
                                    outer.edges.append({
                                        "caller": self.current_func,
                                        "callee": callee,
                                        "line_no": node.lineno
                                    })
                            self.generic_visit(node)
                            
                        def resolve_callee(self, func_node, current_mod):
                            if isinstance(func_node, ast.Name):
                                # Local call
                                local_res = f"{current_mod}.{func_node.id}" if current_mod else func_node.id
                                if local_res in defined_funcs:
                                    return local_res
                                return func_node.id
                            elif isinstance(func_node, ast.Attribute):
                                value_name = ""
                                if isinstance(func_node.value, ast.Name):
                                    value_name = func_node.value.id
                                    attr_res = f"{value_name}.{func_node.attr}"
                                    local_attr_res = f"{current_mod}.{value_name}.{func_node.attr}" if current_mod else attr_res
                                    if local_attr_res in defined_funcs:
                                        return local_attr_res
                                    for key in defined_funcs:
                                        if key.endswith(attr_res):
                                            return key
                                return func_node.attr
                            return "unknown"
                            
                    visitor = ScopeVisitor()
                    visitor.visit(tree)
                    
        return self.nodes, self.edges


class CFGBlock:
    def __init__(self, block_id):
        self.block_id = block_id
        self.statements = []
        self.successors = []
        
    def to_dict(self):
        return {
            "id": self.block_id,
            "statements": [ast.unparse(stmt) if hasattr(ast, 'unparse') else str(stmt) for stmt in self.statements],
            "successors": self.successors
        }


class CFGBuilder:
    def __init__(self):
        self.block_counter = 0
        self.blocks = {}
        
    def new_block(self):
        bid = f"B{self.block_counter}"
        self.block_counter += 1
        block = CFGBlock(bid)
        self.blocks[bid] = block
        return block

    def build_cfg(self, func_node):
        self.block_counter = 0
        self.blocks = {}
        
        start_block = self.new_block()
        self.process_statements(func_node.body, start_block, None)
        return {bid: b.to_dict() for bid, b in self.blocks.items()}
        
    def process_statements(self, stmts, current_block, exit_block):
        if not stmts:
            if exit_block and current_block:
                if exit_block.block_id not in current_block.successors:
                    current_block.successors.append(exit_block.block_id)
            return current_block
            
        stmt = stmts[0]
        rest = stmts[1:]
        
        if isinstance(stmt, ast.If):
            then_block = self.new_block()
            else_block = self.new_block()
            merge_block = self.new_block()
            
            # The condition goes into current block
            current_block.statements.append(stmt.test)
            current_block.successors.append(then_block.block_id)
            current_block.successors.append(else_block.block_id)
            
            # Process then branch
            last_then = self.process_statements(stmt.body, then_block, merge_block)
            if last_then and merge_block.block_id not in last_then.successors:
                last_then.successors.append(merge_block.block_id)
                
            # Process else branch
            if stmt.orelse:
                last_else = self.process_statements(stmt.orelse, else_block, merge_block)
                if last_else and merge_block.block_id not in last_else.successors:
                    last_else.successors.append(merge_block.block_id)
            else:
                else_block.successors.append(merge_block.block_id)
                else_block.statements.append(ast.Constant(value="pass"))
                
            # Process rest of statements from merge block
            return self.process_statements(rest, merge_block, exit_block)
            
        elif isinstance(stmt, (ast.For, ast.While)):
            loop_cond_block = self.new_block()
            loop_body_block = self.new_block()
            after_loop_block = self.new_block()
            
            # Current block leads to loop condition
            current_block.successors.append(loop_cond_block.block_id)
            if isinstance(stmt, ast.For):
                loop_cond_block.statements.append(stmt.iter)
            else:
                loop_cond_block.statements.append(stmt.test)
                
            # Loop condition branches to body or exits loop
            loop_cond_block.successors.append(loop_body_block.block_id)
            loop_cond_block.successors.append(after_loop_block.block_id)
            
            # Loop body ends by routing back to condition
            last_body = self.process_statements(stmt.body, loop_body_block, loop_cond_block)
            if last_body and loop_cond_block.block_id not in last_body.successors:
                last_body.successors.append(loop_cond_block.block_id)
                
            return self.process_statements(rest, after_loop_block, exit_block)
            
        elif isinstance(stmt, (ast.Return, ast.Raise)):
            current_block.statements.append(stmt)
            return None
            
        else:
            current_block.statements.append(stmt)
            return self.process_statements(rest, current_block, exit_block)


def generate_repo_graphs(root_dir):
    """
    Scans a Python repository directory and generates Call Graph + CFG representations.
    """
    cg_builder = CallGraphBuilder(root_dir)
    nodes, edges = cg_builder.build()
    
    cfg_builder = CFGBuilder()
    cfgs = {}
    
    # Generate CFG for every function found
    for func_id, node_data in nodes.items():
        ast_node = node_data.pop("ast_node")  # Remove ast_node from JSON output
        try:
            cfgs[func_id] = cfg_builder.build_cfg(ast_node)
        except Exception:
            cfgs[func_id] = {}
            
    # Format graph output
    cleaned_nodes = list(nodes.values())
    
    return {
        "call_graph": {
            "nodes": cleaned_nodes,
            "edges": edges
        },
        "cfgs": cfgs
    }

if __name__ == "__main__":
    import sys
    if len(sys.argv) > 1:
        target = sys.argv[1]
    else:
        target = "/tmp/full_audit_demo"
        
    print(f"Generating Call & CFG graphs for: {target}")
    graph_data = generate_repo_graphs(target)
    print(json.dumps(graph_data, indent=2))
