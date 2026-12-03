import ast
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PLUGINS = ROOT / "collections/ansible_collections/local/cis_audit/plugins"

# The one parser: entities, DTDs and network off (no XXE from target config).
PARSER_HOME = PLUGINS / "plugin_utils/tomcat_config.py"
PARSE_CALLS = {"fromstring", "parse", "XML", "iterparse"}


def _etree_call(node):
    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and isinstance(node.func.value, ast.Name)
        and node.func.value.id == "etree"
    ):
        return node.func.attr
    return None


def _passes_parser(call):
    args = [*call.args, *(k.value for k in call.keywords if k.arg == "parser")]
    return any(isinstance(a, ast.Name) and a.id == "PARSER" for a in args)


def _violations(path, source):
    found = []
    for node in ast.walk(ast.parse(source)):
        name = _etree_call(node)
        if name == "XMLParser" and path != PARSER_HOME:
            found.append(f"{path.name}:{node.lineno} builds its own XMLParser")
        if name in PARSE_CALLS and not _passes_parser(node):
            found.append(f"{path.name}:{node.lineno} etree.{name} without PARSER")
    return found


def test_plugins_parse_xml_with_the_shared_parser():
    found = []
    for path in sorted(PLUGINS.rglob("*.py")):
        found += _violations(path, path.read_text())

    assert found == []


def test_a_private_parser_or_bare_parse_is_reported():
    source = (
        "from lxml import etree\n"
        "P = etree.XMLParser()\n"
        "etree.fromstring(b'<a/>')\n"
        "etree.fromstring(b'<a/>', PARSER)\n"
        "etree.parse('x.xml', parser=PARSER)\n"
    )

    assert _violations(PLUGINS / "plugin_utils/section99.py", source) == [
        "section99.py:2 builds its own XMLParser",
        "section99.py:3 etree.fromstring without PARSER",
    ]
