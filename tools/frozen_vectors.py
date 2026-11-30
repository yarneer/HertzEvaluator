"""Derive every frozen address the tests pin from the bytes the crate root documents.

With no flag, this file prints the address that each row of `ROWS` derives.
With `--check`, it also reads the tree and exits 0 only when all three hold.

Derive. Each row has a name, an input written the way the crate root of
`src/lib.rs` documents the byte sequence, and the files that must hold the
address. The digest comes from `hashlib` here and from nothing in the crate.
Pin. Each row's address text occurs in every file the row lists.
Cover. Every `<kind>-v1-sha256:` text with 64 lowercase hex digits under
`src/`, `tests/` and `examples/` and in `README.md` is the address of a row,
or stands in `EXCEPTIONS` with its reason.

To pin a new address, add a row whose input derives it, then run this file
with no flag to get the address text.
"""
import argparse
import hashlib
import re
import struct
import sys
from pathlib import Path
from typing import List, NamedTuple, Optional, Sequence, Tuple, Union

ROOT = Path(__file__).resolve().parent.parent

Duration = Tuple[int, int]


def string(text):
    """A string as the crate root writes it: its UTF-8 byte length, then its bytes."""
    data = text.encode("utf-8")
    return struct.pack(">Q", len(data)) + data


def strings(items):
    """A list of strings as the crate root writes it: its count, then each string."""
    return struct.pack(">Q", len(items)) + b"".join(string(item) for item in items)


def millis(count):
    """A duration of `count` milliseconds, as whole seconds and the nanoseconds after them."""
    return divmod(count * 1_000_000, 1_000_000_000)


def duration(span):
    """A latency ceiling or elapsed time that is present: `1`, the seconds, the nanoseconds."""
    seconds, nanos = span
    if seconds < 0 or nanos >= 1_000_000_000:
        raise ValueError(
            f"a duration is whole seconds and nanoseconds below one second, not {span}"
        )
    return b"\x01" + struct.pack(">Q", seconds) + struct.pack(">I", nanos)


class Case(NamedTuple):
    """A case: its wording and its required facts, in order."""

    wording: str
    facts: List[str]

    def documented_bytes(self):
        return b"hertz-evaluator.case.v1\x00" + string(self.wording) + strings(self.facts)


class Pin(NamedTuple):
    """A pin: the case it scores, its tools, its steps, and its latency ceiling or `None`."""

    case: Case
    tools: List[str]
    steps: List[str]
    ceiling: Optional[Duration]

    def documented_bytes(self):
        ceiling = b"\x00" if self.ceiling is None else duration(self.ceiling)
        return (
            b"hertz-evaluator.pin.v1\x00"
            + digest(self.case)
            + strings(self.tools)
            + strings(self.steps)
            + ceiling
        )


class Run(NamedTuple):
    """A run: its output, its tool names, its trajectory steps, and its elapsed time."""

    output: str
    tools: List[str]
    steps: List[str]
    elapsed: Duration

    def documented_bytes(self):
        return (
            b"hertz-evaluator.run.v1\x00"
            + string(self.output)
            + strings(self.tools)
            + strings(self.steps)
            + duration(self.elapsed)
        )


class Suite(NamedTuple):
    """A suite: the pins it holds.

    A pin listed twice counts once, and the order of the list does not enter
    the hash.
    """

    pins: List[Pin]

    def documented_bytes(self):
        digests = sorted({digest(pin) for pin in self.pins})
        return (
            b"hertz-evaluator.suite.v1\x00"
            + struct.pack(">Q", len(digests))
            + b"".join(digests)
        )


def digest(source):
    """The 32 bytes that the documented encoding of `source` hashes to."""
    return hashlib.sha256(source.documented_bytes()).digest()


def address(source):
    """The display form of `source`: `<kind>-v1-sha256:` and the lowercase hex digest."""
    kind = type(source).__name__.lower()
    return f"{kind}-v1-sha256:{digest(source).hex()}"


class Row(NamedTuple):
    """One vector: its name, the input that derives it, and the files that must hold it."""

    name: str
    source: Union[Case, Pin, Run, Suite]
    files: Sequence[str]


SAFE_CASE = Case("Explain why the snapshot is safe.", ["The regression suite passed."])
DEPLOYMENT_CASE = Case(
    "Evaluate a recorded deployment check.", ["The regression suite passed."]
)
STATED = Pin(
    SAFE_CASE, ["search", "report"], ["plan", "search", "report"], millis(100)
)
NOTHING = Pin(SAFE_CASE, [], [], None)
PASS_RUN = Run(
    "The regression suite passed.",
    ["search", "report"],
    ["plan", "search", "report", "finish"],
    millis(80),
)
REPORT_PASSING = Run(
    "The regression suite passed.", ["search"], ["plan", "search"], millis(80)
)
LIB = ["src/lib.rs"]
REPORT = ["src/bin/hertz/report.rs"]

ROWS = [
    Row("the case", SAFE_CASE, LIB),
    Row("the pin that states every requirement", STATED, LIB),
    Row("the pin that states nothing", NOTHING, LIB),
    Row(
        "the pin that states every requirement, with its tools reordered",
        STATED._replace(tools=["report", "search"]),
        LIB,
    ),
    Row(
        "the run `examples/fixtures/pass.run` records",
        PASS_RUN,
        ["src/lib.rs", "tests/cli.rs"],
    ),
    Row(
        "that run with another output",
        PASS_RUN._replace(output="No result was recorded."),
        LIB,
    ),
    Row(
        "that run with search as its only tool",
        PASS_RUN._replace(tools=["search"]),
        ["src/lib.rs", "tests/cli.rs"],
    ),
    Row(
        "that run with two steps swapped",
        PASS_RUN._replace(steps=["plan", "report", "search", "finish"]),
        LIB,
    ),
    Row("that run at 101 ms", PASS_RUN._replace(elapsed=millis(101)), LIB),
    Row(
        "that run with its tools reordered",
        PASS_RUN._replace(tools=["report", "search"]),
        LIB,
    ),
    Row("an empty run", Run("", [], [], millis(0)), LIB),
    Row("that run at 1.5 s", PASS_RUN._replace(elapsed=millis(1500)), LIB),
    Row(
        "the passing run of the score report's golden table",
        REPORT_PASSING,
        REPORT,
    ),
    Row(
        "the failing run of the score report's golden table",
        REPORT_PASSING._replace(tools=[]),
        REPORT,
    ),
    Row(
        "the run `pass.run` records, at 81 ms",
        PASS_RUN._replace(elapsed=millis(81)),
        ["tests/cli.rs"],
    ),
    Row("the suite of the stated pin", Suite([STATED]), LIB),
    Row(
        "the suite of the stated pin and the pin that states nothing",
        Suite([STATED, NOTHING]),
        LIB,
    ),
    Row("the empty suite", Suite([]), LIB),
    Row(
        "the suite of the stated pin and the deployment pin",
        Suite(
            [
                STATED,
                Pin(
                    DEPLOYMENT_CASE,
                    ["search", "report"],
                    ["plan", "search", "report"],
                    millis(100),
                ),
            ]
        ),
        LIB,
    ),
]

EXCEPTIONS = {
    "run-v1-sha256:0000000000000000000000000000000000000000000000000000000000000000": (
        "a_suite_id_round_trips_its_text_and_a_run_id_text_is_refused parses this run"
        " text as a SuiteId to get WrongPrefix. No input derives it."
    ),
}

FOLDERS = ("src", "tests", "examples")
ADDRESS = re.compile(r"([a-z]+)-v1-sha256:([0-9a-f]{64})(?![0-9a-f])")


class Place(NamedTuple):
    """An address text at a line of a file."""

    file: str
    line: int
    kind: str
    digest: str

    @property
    def text(self):
        return f"{self.kind}-v1-sha256:{self.digest}"


def places(relative):
    """Every address text in the file at `relative`, or `None` when there is no such file."""
    path = ROOT / relative
    if not path.is_file():
        return None
    text = path.read_bytes().decode("utf-8", errors="replace")
    return [
        Place(relative, text.count("\n", 0, match.start()) + 1, match[1], match[2])
        for match in ADDRESS.finditer(text)
    ]


def covered_files():
    """Every file under the covered folders, then `README.md`, as paths from the root."""
    files = [
        path.relative_to(ROOT).as_posix()
        for folder in FOLDERS
        for path in sorted((ROOT / folder).rglob("*"))
        if path.is_file()
    ]
    return files + ["README.md"]


def differing_digits(one, two):
    """How many hex digits of two address texts differ."""
    return sum(a != b for a, b in zip(one[-64:], two[-64:]))


def is_altered(digest, text):
    """Whether `digest` is `text` with a few hex digits altered.

    Two random digests differ in about 60 of their 64 digits. A mistyped or
    altered one differs in one or two.
    """
    return differing_digits(digest, text) <= 4


def why_not_pinned(relative, text, found):
    """Why the file at `relative`, which holds `found`, does not pin `text`."""
    if found is None:
        return [f"{relative} does not exist, so it cannot hold {text}"]
    kind = text.partition("-")[0]
    same_kind = [place for place in found if place.kind == kind]
    if not same_kind:
        return [
            f"{relative} holds no {kind}-v1-sha256 text. The documented bytes derive {text}"
        ]
    closest = min(same_kind, key=lambda place: differing_digits(place.text, text))
    return [
        f"{relative}:{closest.line} holds {closest.text}."
        f" The documented bytes derive {text}"
    ]


def why_not_covered(place, derived):
    """Why no row covers the address at `place`, naming the row it comes closest to."""
    details = ["no row derives it, and EXCEPTIONS does not name it"]
    for row, text in derived:
        if text.startswith(place.kind + "-v1-sha256:") and is_altered(place.digest, text):
            digits = differing_digits(place.digest, text)
            details.append(
                f"it differs in {digits} hex digit{'s' if digits != 1 else ''}"
                f" from {text}, which `{row.name}` derives"
            )
    return details


def check(report):
    """Run the three checks, print one line per row, and return the counts."""
    derived = []
    for row in ROWS:
        try:
            text = address(row.source)
        except (AttributeError, TypeError, ValueError, struct.error) as error:
            report.fail(
                "derive",
                f"{row.name}: the input is not written as documented",
                [str(error)],
            )
            continue
        derived.append((row, text))

    scanned = {}

    def in_file(relative):
        return scanned.setdefault(relative, places(relative))

    pinned = 0
    for row, text in derived:
        problems = []
        if not row.files:
            problems.append(f"the row lists no file, so nothing pins {text}")
        for relative in row.files:
            found = in_file(relative)
            if found is None or text not in (place.text for place in found):
                problems += why_not_pinned(relative, text, found)
        if problems:
            report.fail("pin", row.name, problems)
        else:
            pinned += 1
            report.ok(f"{text}  {row.name}  {', '.join(row.files)}")

    known = {text for _, text in derived}
    covered = by_exception = 0
    for relative in covered_files():
        found = in_file(relative)
        if found is None:
            report.fail("cover", f"{relative} does not exist")
            continue
        for place in found:
            if place.text in known:
                covered += 1
            elif place.text in EXCEPTIONS:
                covered += 1
                by_exception += 1
            else:
                report.fail(
                    "cover",
                    f"uncovered address text at {relative}:{place.line}: {place.text}",
                    why_not_covered(place, derived),
                )
    return pinned, covered, by_exception


class Report:
    """The lines the check prints, and how many failures are among them."""

    def __init__(self):
        self.failures = 0

    def ok(self, line):
        print(f"ok    {line}")

    def fail(self, check, headline, details=()):
        self.failures += 1
        print(f"FAIL  {check}: {headline}")
        for detail in details:
            print(f"      {detail}")


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Derive every frozen address the tests pin from the documented bytes."
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="also fail unless the tree pins every derived address and covers every address text",
    )
    args = parser.parse_args(argv)
    if not args.check:
        for row in ROWS:
            print(f"{address(row.source)}  {row.name}")
        return 0
    report = Report()
    pinned, covered, by_exception = check(report)
    summary = (
        f"{pinned} of {len(ROWS)} rows derived and pinned; "
        f"{covered} address texts covered, {by_exception} of them by exception"
    )
    if report.failures:
        summary += f"; {report.failures} " + ("failure" if report.failures == 1 else "failures")
    print(summary)
    return 1 if report.failures else 0


if __name__ == "__main__":
    sys.exit(main())
