"""What this run has read, so ARGUS can recognise it if the agent tries to send it out.

This is version 1: it matches copied values. It does not understand meaning, so summaries,
translations, numbers written in words and encodings other than URL encoding are not caught.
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
    written_accounts: set[str] = field(default_factory=set)  # never trusted: the agent wrote them itself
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
        if account in self.written_accounts:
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
