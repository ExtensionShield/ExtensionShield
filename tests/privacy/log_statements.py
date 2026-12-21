"""Reads the package's log lines, prints and warnings, and lists each value that is not safe by rule.

A log line's text is a constant. Each value a line, a print or a warning writes
is safe by its form: a constant, a count, a yes or no, a choice between
constants, an exception's type or place (``describe``, ``kind``), a clock
reading, or a combination of these; or it is listed for its module in the
allowlist the caller passes, with why it is safe. No line passes extra fields,
and nothing writes a traceback with its messages.
"""

import ast
import re
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional, Set

LEVELS = {"debug", "info", "warning", "warn", "error", "exception", "critical", "fatal"}
LOGGER_NAME = re.compile(r"(^|_)(logger|log)$", re.IGNORECASE)
SAFE_HELPERS = {"describe", "kind"}
HELPER_MODULE = "extension_shield.utils.log_safety"
COUNTS = {"len", "bool"}
CONVERSIONS = {"str", "repr", "int", "float", "round", "abs"}
CLOCKS = {"time.time", "time.monotonic", "time.perf_counter", "time.process_time"}
TRACEBACK_WRITERS = {
    "print_exc",
    "format_exc",
    "print_exception",
    "format_exception",
    "format_exception_only",
    "print_last",
}
PRINT_KEYWORDS = {"sep", "end", "flush", "file"}
LOG_KEYWORDS = {"exc_info", "stack_info", "stacklevel"}


@dataclass
class Module:
    """What the check needs to know about one module."""

    rel: str
    allowed: Dict[str, str] = field(default_factory=dict)
    outside_scans: Set[str] = field(default_factory=set)
    used: Set[str] = field(default_factory=set)
    problems: List[str] = field(default_factory=list)
    helpers: Set[str] = field(default_factory=set)
    helper_module: Set[str] = field(default_factory=set)
    loggers: Set[str] = field(default_factory=set)


def _source(node: ast.AST) -> str:
    return ast.unparse(node)


def _imports(tree: ast.Module, module: Module) -> None:
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module == HELPER_MODULE:
            module.helpers |= {a.asname or a.name for a in node.names if a.name in SAFE_HELPERS}
        elif isinstance(node, ast.ImportFrom) and node.module == "extension_shield.utils":
            module.helper_module |= {a.asname or a.name for a in node.names if a.name == "log_safety"}
        elif isinstance(node, ast.Import):
            module.helper_module |= {a.asname for a in node.names if a.name == HELPER_MODULE and a.asname}
        elif isinstance(node, ast.Assign) and isinstance(node.value, ast.Call):
            if _source(node.value.func) in ("logging.getLogger", "getLogger"):
                module.loggers |= {t.id for t in node.targets if isinstance(t, ast.Name)}


def _rebound(tree: ast.Module, module: Module) -> List[str]:
    """Names imported from the helper module that the module binds again."""
    problems = []
    for node in ast.walk(tree):
        names = []
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            names = [node.name]
        elif isinstance(node, ast.arg):
            names = [node.arg]
        elif isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
            names = [node.id]
        elif isinstance(node, ast.ExceptHandler) and node.name:
            names = [node.name]
        elif isinstance(node, (ast.Import, ast.ImportFrom)) and getattr(node, "module", None) != HELPER_MODULE:
            names = [a.asname or a.name.split(".")[0] for a in node.names]
        for name in names:
            if name in module.helpers:
                problems.append(f"{module.rel}:{node.lineno}: binds {name}, which it imports from the helper")
    return problems


def _is_logger(node: ast.AST, module: Module) -> bool:
    if isinstance(node, ast.Name):
        return node.id == "logging" or bool(LOGGER_NAME.search(node.id)) or node.id in module.loggers
    if isinstance(node, ast.Attribute):
        return bool(LOGGER_NAME.search(node.attr))
    if isinstance(node, ast.Call):
        return _source(node.func) in ("logging.getLogger", "getLogger")
    return False


def safe(node: Optional[ast.AST], module: Module) -> bool:
    """Whether a value is safe by its form, or listed for this module."""
    if node is None or isinstance(node, ast.Constant):
        return True
    if isinstance(node, ast.JoinedStr):
        return all(safe(v.value, module) for v in node.values if isinstance(v, ast.FormattedValue))
    if isinstance(node, ast.Call):
        name = _source(node.func)
        if isinstance(node.func, ast.Name) and node.func.id in module.helpers:
            return True
        if isinstance(node.func, ast.Attribute) and node.func.attr in SAFE_HELPERS:
            if isinstance(node.func.value, ast.Name) and node.func.value.id in module.helper_module:
                return True
        if name in COUNTS or name in CLOCKS:
            return True
        if name in CONVERSIONS and len(node.args) >= 1 and not node.keywords:
            return safe(node.args[0], module) and all(isinstance(a, ast.Constant) for a in node.args[1:])
    if isinstance(node, ast.Attribute) and node.attr == "__name__":
        inner = node.value
        if isinstance(inner, ast.Call) and _source(inner.func) == "type":
            return True
        if isinstance(inner, ast.Attribute) and inner.attr == "__class__":
            return True
    if isinstance(node, ast.IfExp):
        return safe(node.body, module) and safe(node.orelse, module)
    if isinstance(node, ast.Compare):
        return True
    if isinstance(node, ast.UnaryOp):
        return isinstance(node.op, ast.Not) or safe(node.operand, module)
    if isinstance(node, ast.BinOp):
        return safe(node.left, module) and safe(node.right, module)
    if isinstance(node, ast.BoolOp):
        return all(safe(v, module) for v in node.values)
    text = _source(node)
    if text in module.allowed:
        module.used.add(text)
        return True
    return False


class _Visitor(ast.NodeVisitor):
    def __init__(self, module: Module):
        self.module = module
        self.functions: List[str] = []

    def _outside(self) -> bool:
        return any(name in self.module.outside_scans for name in self.functions)

    def visit_FunctionDef(self, node):
        self.functions.append(node.name)
        self.generic_visit(node)
        self.functions.pop()

    visit_AsyncFunctionDef = visit_FunctionDef

    def _problem(self, node: ast.AST, what: str) -> None:
        self.module.problems.append(f"{self.module.rel}:{node.lineno}: {what}")

    def _allowed(self, node: ast.AST) -> bool:
        text = _source(node)
        if text in self.module.allowed:
            self.module.used.add(text)
            return True
        return False

    def _values(self, node: ast.Call, values: Iterable[ast.AST]) -> None:
        for value in values:
            if isinstance(value, ast.Starred):
                if not self._allowed(value):
                    self._problem(node, f"writes {_source(value)}")
            elif not safe(value, self.module):
                self._problem(node, f"writes {_source(value)}")

    def visit_Call(self, node):
        self.generic_visit(node)
        if self._outside():
            return
        func = node.func
        name = _source(func)
        if isinstance(func, ast.Attribute) and func.attr in TRACEBACK_WRITERS:
            if isinstance(func.value, ast.Name) and func.value.id == "traceback":
                self._problem(node, f"writes a traceback with its messages ({name})")
                return
        if isinstance(func, ast.Attribute) and func.attr in LEVELS | {"log"} and _is_logger(func.value, self.module):
            args = list(node.args)
            if func.attr == "log":
                args = args[1:]
            message = args[0] if args else next((k.value for k in node.keywords if k.arg == "msg"), None)
            if not (isinstance(message, ast.Constant) and isinstance(message.value, str)):
                if message is None or not self._allowed(message):
                    self._problem(node, f"its text is not a constant: {_source(message) if message else '(none)'}")
            self._values(node, args[1:])
            for keyword in node.keywords:
                if keyword.arg not in LOG_KEYWORDS | {"msg", "level"}:
                    self._problem(node, f"passes {keyword.arg or '**'}=")
            return
        if name == "print":
            self._values(node, node.args)
            for keyword in node.keywords:
                if keyword.arg not in PRINT_KEYWORDS:
                    self._problem(node, f"passes {keyword.arg or '**'}=")
                elif keyword.arg == "file" and _source(keyword.value) not in ("sys.stderr", "sys.stdout"):
                    self._problem(node, f"prints to {_source(keyword.value)}")
            return
        if name in ("warnings.warn", "sys.stderr.write", "sys.stdout.write"):
            self._values(node, node.args[:1])


def check(source: str, rel: str, allowed: Optional[Dict[str, str]] = None, outside_scans=()) -> Module:
    """The values in ``source`` that are neither safe by form nor allowed."""
    module = Module(rel=rel, allowed=dict(allowed or {}), outside_scans=set(outside_scans))
    tree = ast.parse(source)
    _imports(tree, module)
    module.problems += _rebound(tree, module)
    _Visitor(module).visit(tree)
    return module
