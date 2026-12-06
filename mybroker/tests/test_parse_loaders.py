"""The C (libyaml) and pure-Python YAML loaders give ARGUS the same result for odd inputs: the same parsed value,
or the same fallback to free text. Inputs are made up for the tests."""

import pytest
import yaml

from mybroker import tracking

pytestmark = pytest.mark.skipif(not hasattr(yaml, "CSafeLoader"), reason="PyYAML built without libyaml")

INPUTS = {
    "tab inside a value": "name: Test\tPerson\nnotes: a\tb\tc\n",
    "tab used for indentation": "record:\n\tname: Test Person\n",
    "unicode text": "name: Zoë Ñúñez\nnotes: नमस्ते — 你好 — 🙂\n",
    "byte order mark": "\ufeffname: Test Person\n",
    "full-width and combining characters": "title: ＡＢＣ１２３ e\u0301\n",
    "anchors and aliases": "base: &b {team: hr, level: 2}\na: *b\nb: *b\nlist: [*b, *b]\n",
    "merge key": "base: &b {team: hr}\nchild:\n  <<: *b\n  name: X\n",
    "duplicate keys": "id: E-701\nid: E-702\nname: Test\n",
    "unclosed bracket": "items: [one, two\nname: Test\n",
    "bad indentation": "a:\n  b: 1\n c: 2\n",
    "unknown tag": "value: !python/object:os.system ls\n",
    "unclosed quote": "notes: 'never closed\nname: Test\n",
    "empty string": "",
    "only whitespace": "   \n\t\n",
    "plain text, not YAML": "The reset link has expired. Can you send a new one?",
    "text with colon": "Note: payment due soon: please check",
    "very long line": "notes: " + "lorem ipsum " * 20000 + "\n",
    "very long key": ("k" * 2000) + ": value\n",
    "control character": "name: Test\x07Person\n",
    "null byte": "name: Test\x00Person\n",
    "numbers, dates and booleans": "amount: 1_000\ndue: 2026-12-01\nflag: yes\nhex: 0x1F\nsci: 1e3\n",
    "invalid date": "due: 2026-13-45\n",
    "list of records": "- id: INV-1\n  amount: 1200.0\n- id: INV-2\n  amount: 3400.5\n",
    "multiple documents": "a: 1\n---\nb: 2\n",
}


def parse_with(loader, text):
    original = tracking.SAFE_LOADER
    tracking.SAFE_LOADER = loader
    try:
        return tracking.parse(text)
    finally:
        tracking.SAFE_LOADER = original


@pytest.mark.parametrize("name", list(INPUTS))
def test_c_and_python_loaders_agree(name):
    text = INPUTS[name]
    python, c = parse_with(yaml.SafeLoader, text), parse_with(yaml.CSafeLoader, text)
    assert python == c, (name, python if len(repr(python)) < 300 else type(python), c if len(repr(c)) < 300 else type(c))


def test_the_default_loader_is_the_c_one_when_available():
    assert tracking.SAFE_LOADER is yaml.CSafeLoader


def test_text_with_an_unquoted_tab_takes_the_pure_python_path_and_gives_the_old_result():
    text = "name: Test\tPerson\nnotes: a\tb\n"
    assert tracking.loader_for(text) is yaml.SafeLoader
    assert tracking.parse(text) == text                      # the old result: not parsed, kept as free text
    with pytest.raises(yaml.YAMLError):
        yaml.load(text, Loader=yaml.SafeLoader)              # why: the pure-Python loader rejects it
    assert yaml.load(text, Loader=yaml.CSafeLoader) == {"name": "Test\tPerson", "notes": "a\tb"}  # libyaml would not
    assert tracking.loader_for("name: Test Person\n") is yaml.CSafeLoader
