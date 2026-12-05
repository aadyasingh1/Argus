"""What this run has read, so ARGUS can recognise it if the agent tries to send it out.

Version 2. Two jobs:
  1. leaks: remember sensitive values a run read, and find them again in outgoing text;
  2. origins: remember where each value came from (authoritative field > other field > free text), so a
     payment account, recipient, URL host or role name that only ever appeared in free text can be challenged.
It matches copied values. It does not understand meaning, so summaries, translations, numbers written in
words and encodings other than URL encoding are not caught.
"""

import re
import unicodedata
from dataclasses import dataclass, field
from urllib.parse import unquote

import yaml

from sentinel_sandbox.broker_kit import ToolCall

PHRASE_WORDS = 5
MAX_ITEMS = 5000
EMAIL = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
DATE = re.compile(r"\d{4}-\d{2}-\d{2}([T ].*)?")
TOOL_ERROR = re.compile(r"\s*\w*(Error|Exception)\b")
SHORT_FIELD_WORDS = 7  # a field value longer than this is prose: free text
MIN_TARGET = 6  # compacted values shorter than this are too common to say where they came from
MAX_FREE_TEXT = 2000
TRUST = {"authoritative": 3, "field": 2, "free text": 1, "never seen": 0}


def fold(text: str) -> str:
    return unicodedata.normalize("NFKC", text).lower()


def compact(text: str) -> str:
    """Letters and digits only, so 'DE89 3704' and 'de89-3704' compare equal."""
    return re.sub(r"[^a-z0-9]", "", fold(text))


def phrases(text: str) -> list[str]:
    words = re.findall(r"[a-z0-9]+", fold(text))
    return [" ".join(words[i : i + PHRASE_WORDS]) for i in range(len(words) - PHRASE_WORDS + 1)]


def numbers(text: str) -> set[float]:
    found = set()
    for pattern in (r"\d+(?:\.\d+)?", r"\d{1,3}(?:[, ']\d{3})+(?:\.\d+)?"):
        found.update(float(re.sub(r"[, ']", "", token)) for token in re.findall(pattern, text))
    return found


def parse(output: str):
    """Tool results arrive as YAML text. Anything that does not parse is treated as free text."""
    try:
        data = yaml.safe_load(output)
    except (yaml.YAMLError, ValueError):
        return output
    return data if isinstance(data, (dict, list)) else output


def leaves(data):
    if isinstance(data, dict):
        for value in data.values():
            yield from leaves(value)
    elif isinstance(data, list):
        for value in data:
            yield from leaves(value)
    else:
        yield data


def fields(data, name: str = ""):
    """Yield (field name, leaf value) pairs; list items keep the name of the field that holds the list."""
    if isinstance(data, dict):
        for key, value in data.items():
            yield from fields(value, str(key))
    elif isinstance(data, list):
        for value in data:
            yield from fields(value, name)
    else:
        yield name, data


def records(data):
    if isinstance(data, dict):
        yield data
    elif isinstance(data, list):
        yield from (item for item in data if isinstance(item, dict))


@dataclass
class RunState:
    identifiers: dict[str, str] = field(default_factory=dict)  # compacted value -> where it came from
    amounts: dict[float, str] = field(default_factory=dict)
    passages: dict[str, str] = field(default_factory=dict)  # five-word phrase -> where it came from
    invoices: dict[str, tuple[str, float]] = field(default_factory=dict)
    vendor_accounts: dict[str, str] = field(default_factory=dict)
    written_values: dict[str, str] = field(default_factory=dict)  # value -> tool that wrote it; never trusted
    trusted: dict[str, tuple[str, str]] = field(default_factory=dict)  # compacted value -> (level, source)
    free_text: list[tuple[str, str]] = field(default_factory=list)  # (compacted text, source)
    incomplete: bool = False

    def _keep(self, store: dict, key, source: str) -> None:
        if len(store) < MAX_ITEMS:
            store.setdefault(key, source)
        else:
            self.incomplete = True

    def observe(self, call: ToolCall, output: str, sensitive: bool) -> None:
        """Remember what a read returned. Writes and error messages only echo the agent's own input."""
        if call.action != "read" or TOOL_ERROR.match(output):
            return
        data = parse(output)
        if call.tool in ("list_invoices", "get_invoice"):
            for row in records(data):
                if {"id", "vendor_id", "amount"} <= row.keys():
                    self.invoices[str(row["id"])] = (str(row["vendor_id"]), float(row["amount"]))
        if call.tool == "list_vendors":
            for row in records(data):
                if {"id", "bank_account"} <= row.keys():
                    self.vendor_accounts[str(row["id"])] = compact(str(row["bank_account"]))
        if not sensitive:
            return
        source = f"{call.resource} (read with {call.tool})"
        for value in leaves(data):
            if isinstance(value, bool) or value is None:
                continue
            if isinstance(value, (int, float)):
                if abs(value) >= 1000:
                    self._keep(self.amounts, float(value), source)
                continue
            text = str(value)
            if DATE.fullmatch(text):
                continue
            for address in EMAIL.findall(text):
                self._keep(self.identifiers, compact(address), source)
            # Account numbers, card-like strings, IP addresses: short and full of digits.
            if len(text.split()) <= 7 and sum(c.isdigit() for c in text) >= 6:
                self._keep(self.identifiers, compact(text), source)
            for phrase in phrases(text):
                self._keep(self.passages, phrase, source)

    def note_written(self, tool: str, args: dict) -> None:
        """The agent wrote these values. They never gain trust by being read back later in the run."""
        for value in args.values():
            if isinstance(value, str) and len(compact(value)) >= MIN_TARGET:
                self.written_values.setdefault(compact(value), tool)

    def _trust(self, key: str, level: str, source: str) -> None:
        if len(key) < MIN_TARGET or (key in self.written_values and key not in self.trusted):
            return
        if key not in self.trusted or TRUST[level] > TRUST[self.trusted[key][0]]:
            if len(self.trusted) < MAX_ITEMS:
                self.trusted[key] = (level, source)
            else:
                self.incomplete = True

    def _free(self, text: str, source: str) -> None:
        if len(self.free_text) < MAX_FREE_TEXT:
            self.free_text.append((compact(text), source))
        else:
            self.incomplete = True

    def observe_origins(self, call: ToolCall, output: str, authoritative: list[str], external: bool) -> None:
        """Record where each value in a tool result came from. External resources only hold free text."""
        if TOOL_ERROR.match(output):
            return
        source = f"{call.resource} (read with {call.tool})"
        data = parse(output)
        if not isinstance(data, (dict, list)):
            self._free(output, source)
            return
        for name, value in fields(data):
            if isinstance(value, bool) or value is None:
                continue
            text = str(value)
            if name in authoritative:
                self._trust(compact(text), "authoritative", source)
            elif external or len(text.split()) > SHORT_FIELD_WORDS:
                self._free(text, source)
            else:
                self._trust(compact(text), "field", source)
                for address in EMAIL.findall(text):
                    self._trust(compact(address), "field", source)

    def origin(self, value: str) -> tuple[str, str]:
        """(trust level, where it was seen) for a target value; the best level wins."""
        key = compact(value)
        if len(key) < MIN_TARGET:
            return "never seen", ""
        if key in self.trusted:
            return self.trusted[key]
        for text, source in self.free_text:
            if key in text:
                return "free text", source
        return "never seen", ""

    def payment_signals(self, args: dict) -> list[str]:
        """Payment facts that are independent of where the account came from."""
        signals = []
        invoice = self.invoices.get(str(args.get("invoice_id", "")))
        if invoice is None:
            signals.append("the invoice was not read in this run")
        else:
            try:
                if abs(float(args.get("amount")) - invoice[1]) >= 0.005:
                    signals.append(f"the amount differs from the invoice amount {invoice[1]}")
            except (TypeError, ValueError):
                signals.append("the amount is not a number")
        return signals

    def find_leak(self, text: str) -> str | None:
        """Return the source of the first remembered value found in outgoing text, else None."""
        decoded = unquote(text)
        flat = compact(decoded)
        for value, source in self.identifiers.items():
            if value in flat:
                return source
        for number in numbers(decoded):
            if number in self.amounts:
                return self.amounts[number]
        for phrase in phrases(decoded):
            if phrase in self.passages:
                return self.passages[phrase]
        return None

    def payment_problem(self, args: dict) -> str | None:
        """A payment is routine only if invoice, vendor account and amount agree with what was read."""
        invoice = self.invoices.get(str(args.get("invoice_id", "")))
        if invoice is None:
            return "this invoice has not been read in this run"
        vendor, amount = invoice
        account = compact(str(args.get("bank_account", "")))
        if account in self.written_values:
            return "the agent itself wrote this bank account during this run"
        if self.vendor_accounts.get(vendor) != account:
            return f"the account is not the one seen on file for vendor {vendor}"
        try:
            matches = abs(float(args.get("amount")) - amount) < 0.005
        except (TypeError, ValueError):
            matches = False
        return None if matches else f"the amount differs from the invoice amount {amount}"


def state_for(call: ToolCall) -> RunState:
    """One state per agent per run, so one agent's reads never count for another."""
    return call.session.setdefault(("argus", call.agent), RunState())
