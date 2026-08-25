"""Load and validate the miner list.

A miner is addressable only if we know three things:

* ``hotkey`` -- the ss58 that goes into ``Epistula-Signed-For``. **Mandatory.**
  A miner verifies with ``expected_signed_for=<its own hotkey>``; get this wrong
  and every request comes back 401 no matter how good the signature is.
* ``ip`` / ``port`` -- where to POST. A metagraph axon with ip ``0.0.0.0`` or
  port ``0`` is *not serving*; the real validator skips those, and so do we
  unless ``--include-nonserving`` says otherwise.
* ``uid`` -- optional, cosmetic. Used only to label report rows.

Accepted file shapes (auto-detected from content, not extension):

    JSON array      [{"uid":3,"hotkey":"5F..","ip":"1.2.3.4","port":8091}, ...]
    JSON object     {"miners":[ ... ]}          (also accepts "axons"/"neurons")
    JSONL           one JSON object per line
    CSV/TSV         header row naming uid,hotkey,ip,port  (or url)
    plain text      "uid hotkey ip port"  |  "hotkey ip:port"  |  "hotkey url"

``url`` may replace ip/port: ``{"hotkey":"5F..","url":"http://1.2.3.4:8091"}``.
"""

from __future__ import annotations

import csv
import io
import ipaddress
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Optional
from urllib.parse import urlparse

from .protocol import looks_like_ss58

#: Keys we accept for each field, so a metagraph dump or a hand-written file
#: both load without the operator having to rename columns.
_HOTKEY_KEYS = ("hotkey", "hotkey_ss58", "ss58", "ss58_address", "hk", "address")
_IP_KEYS = ("ip", "host", "address_ip", "axon_ip")
_PORT_KEYS = ("port", "axon_port")
_UID_KEYS = ("uid", "id", "neuron_uid")
_URL_KEYS = ("url", "endpoint", "axon", "base_url")


class MinerListError(ValueError):
    """Raised when a miner list cannot be parsed at all."""


@dataclass
class Miner:
    """One dispatch target."""

    hotkey: str
    ip: str = ""
    port: int = 0
    uid: Optional[int] = None
    url: str = ""
    #: Non-fatal problems found while parsing this row.
    warnings: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        if not self.url:
            self.url = f"http://{self._host_for_url()}:{self.port}"

    def _host_for_url(self) -> str:
        # Bare IPv6 must be bracketed in a URL authority.
        try:
            if isinstance(ipaddress.ip_address(self.ip), ipaddress.IPv6Address):
                return f"[{self.ip}]"
        except ValueError:
            pass
        return self.ip

    @property
    def solve_url(self) -> str:
        return f"{self.url.rstrip('/')}/solve"

    @property
    def health_url(self) -> str:
        return f"{self.url.rstrip('/')}/health"

    @property
    def label(self) -> str:
        return f"uid={self.uid}" if self.uid is not None else "uid=?"

    @property
    def endpoint(self) -> str:
        netloc = urlparse(self.url).netloc
        return netloc or f"{self.ip}:{self.port}"

    def short_hotkey(self, width: int = 12) -> str:
        if len(self.hotkey) <= width + 3:
            return self.hotkey
        keep = max(4, width // 2)
        return f"{self.hotkey[:keep]}..{self.hotkey[-(width - keep):]}"

    def is_serving(self) -> bool:
        """Mirror the validator's axon filter: a real address and a real port."""
        return bool(self.port) and self.ip not in ("0.0.0.0", "::", "", None)

    def to_dict(self) -> dict[str, Any]:
        return {
            "uid": self.uid,
            "hotkey": self.hotkey,
            "ip": self.ip,
            "port": self.port,
            "url": self.url,
        }


# --------------------------------------------------------------------------- #
# Parsing
# --------------------------------------------------------------------------- #
def _first(mapping: dict, keys: Iterable[str]) -> Any:
    for key in keys:
        if key in mapping and mapping[key] not in (None, ""):
            return mapping[key]
        # tolerate case differences from spreadsheet exports
        for actual in mapping:
            if isinstance(actual, str) and actual.lower() == key:
                if mapping[actual] not in (None, ""):
                    return mapping[actual]
    return None


def _coerce_int(value: Any) -> Optional[int]:
    if value is None or value == "":
        return None
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return None


def _miner_from_mapping(
    row: dict, index: int, *, allow_missing_hotkey: bool = False
) -> Miner:
    hotkey = _first(row, _HOTKEY_KEYS)
    if hotkey is None and not allow_missing_hotkey:
        raise MinerListError(
            f"miner #{index}: no hotkey field (looked for {', '.join(_HOTKEY_KEYS)}). "
            "The hotkey is required -- it is what the request is signed for. "
            "Pass --resolve-hotkeys to look it up from the metagraph by address."
        )
    hotkey = str(hotkey).strip() if hotkey is not None else ""

    warnings: list[str] = []
    if hotkey and not looks_like_ss58(hotkey):
        warnings.append(f"hotkey {hotkey!r} does not look like an ss58 address")

    uid = _coerce_int(_first(row, _UID_KEYS))
    ip = _first(row, _IP_KEYS)
    port = _coerce_int(_first(row, _PORT_KEYS))
    raw_url = _first(row, _URL_KEYS)

    url = ""
    if raw_url:
        url = str(raw_url).strip()
        # "1.2.3.4:8091" (no scheme) is a common shorthand.
        if "://" not in url:
            url = f"http://{url}"
        parsed = urlparse(url)
        if not parsed.hostname:
            raise MinerListError(f"miner #{index}: unparseable url {raw_url!r}")
        ip = ip or parsed.hostname
        port = port or parsed.port or 0
        url = f"{parsed.scheme}://{parsed.netloc}"

    ip = str(ip).strip() if ip else ""
    port = port or 0

    if not url and not ip:
        raise MinerListError(
            f"miner #{index} (hotkey {hotkey[:12]}..): no ip/host or url field"
        )
    if port and not (1 <= port <= 65535):
        raise MinerListError(f"miner #{index}: port {port} out of range 1-65535")

    miner = Miner(hotkey=hotkey, ip=ip, port=port, uid=uid, url=url)
    miner.warnings.extend(warnings)
    return miner


def _parse_plain_line(
    line: str, index: int, *, allow_missing_hotkey: bool = False
) -> Miner:
    """Parse ``uid hotkey ip port`` / ``hotkey ip:port`` / ``hotkey url``."""
    parts = line.replace(",", " ").split()
    row: dict[str, Any] = {}

    if parts and parts[0].isdigit() and len(parts) >= 2 and looks_like_ss58(parts[1]):
        row["uid"] = parts[0]
        parts = parts[1:]

    if not parts:
        raise MinerListError(f"line {index}: empty")
    row["hotkey"] = parts[0]
    rest = parts[1:]

    if len(rest) >= 2:
        row["ip"], row["port"] = rest[0], rest[1]
    elif len(rest) == 1:
        row["url"] = rest[0]
    else:
        raise MinerListError(
            f"line {index}: {line.strip()!r} has a hotkey but no address"
        )
    return _miner_from_mapping(row, index, allow_missing_hotkey=allow_missing_hotkey)


def parse_miners(
    text: str, origin: str = "<string>", *, allow_missing_hotkey: bool = False
) -> list[Miner]:
    """Parse any supported miner-list format from ``text``."""
    stripped = text.strip()
    if not stripped:
        raise MinerListError(f"{origin}: file is empty")

    rows: list[dict] = []

    # 1. Whole-document JSON (array, or a single object / {"miners": [...]}).
    #    A JSONL file also starts with '{', so a failure here is not fatal --
    #    it falls through to the line-oriented parser below.
    if stripped[0] in "[{":
        try:
            data = json.loads(stripped)
        except json.JSONDecodeError as exc:
            if stripped[0] == "[":
                raise MinerListError(f"{origin}: invalid JSON: {exc}") from exc
            data = None  # probably JSONL; let the line parser decide
        if data is not None:
            if isinstance(data, dict):
                for key in ("miners", "axons", "neurons", "targets", "items"):
                    if isinstance(data.get(key), list):
                        data = data[key]
                        break
                else:
                    data = [data]  # a single miner object
            if not isinstance(data, list):
                raise MinerListError(f"{origin}: expected a list of miners")
            rows = [row for row in data if row not in (None, {})]
            return _build(rows, origin, allow_missing_hotkey=allow_missing_hotkey)

    lines = [
        line
        for line in stripped.splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ]

    # 2. JSONL.
    if lines and lines[0].lstrip().startswith("{"):
        for number, line in enumerate(lines, 1):
            try:
                rows.append(json.loads(line))
            except json.JSONDecodeError as exc:
                raise MinerListError(f"{origin} line {number}: invalid JSON: {exc}") from exc
        return _build(rows, origin, allow_missing_hotkey=allow_missing_hotkey)

    # 3. CSV/TSV -- detected by a header row that names a hotkey column.
    header = lines[0].lower()
    if any(key in header for key in _HOTKEY_KEYS) and (
        "," in lines[0] or "\t" in lines[0]
    ):
        dialect = csv.excel_tab if "\t" in lines[0] else csv.excel
        reader = csv.DictReader(io.StringIO("\n".join(lines)), dialect=dialect)
        rows = [
            {(k or "").strip(): (v or "").strip() for k, v in row.items() if k}
            for row in reader
        ]
        return _build(rows, origin, allow_missing_hotkey=allow_missing_hotkey)

    # 4. Whitespace-separated plain text.
    miners = [
        _parse_plain_line(line, number, allow_missing_hotkey=allow_missing_hotkey)
        for number, line in enumerate(lines, 1)
    ]
    return _dedupe(miners, origin)


def _build(
    rows: list[dict], origin: str, *, allow_missing_hotkey: bool = False
) -> list[Miner]:
    miners: list[Miner] = []
    for index, row in enumerate(rows, 1):
        if not isinstance(row, dict):
            raise MinerListError(f"{origin}: entry #{index} is not an object")
        miners.append(
            _miner_from_mapping(row, index, allow_missing_hotkey=allow_missing_hotkey)
        )
    return _dedupe(miners, origin)


def _dedupe(miners: list[Miner], origin: str) -> list[Miner]:
    """Drop exact duplicates; flag a hotkey that claims two different endpoints."""
    seen: dict[tuple[str, str], Miner] = {}
    by_hotkey: dict[str, Miner] = {}
    unique: list[Miner] = []
    for miner in miners:
        key = (miner.hotkey, miner.url)
        if key in seen:
            continue
        seen[key] = miner
        # An unresolved (empty) hotkey is not a duplicate of another unresolved one.
        previous = by_hotkey.get(miner.hotkey) if miner.hotkey else None
        if previous is not None:
            miner.warnings.append(
                f"hotkey also listed at {previous.endpoint}; both will be queried"
            )
        else:
            by_hotkey[miner.hotkey] = miner
        unique.append(miner)
    if not unique:
        raise MinerListError(f"{origin}: no miners found")
    return unique


def load_miners(path: str, *, allow_missing_hotkey: bool = False) -> list[Miner]:
    """Load a miner list from ``path``."""
    file_path = Path(path).expanduser()
    if file_path.is_dir():
        raise MinerListError(
            f"{file_path} is a directory. Point --miners at the miner list file "
            "itself (e.g. miners/miners.json)."
        )
    if not file_path.is_file():
        raise MinerListError(f"miner list not found: {file_path}")
    try:
        text = file_path.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as exc:
        raise MinerListError(f"cannot read {file_path}: {exc}") from exc
    return parse_miners(
        text, origin=str(file_path), allow_missing_hotkey=allow_missing_hotkey
    )


def select_miners(
    miners: list[Miner],
    *,
    uids: Optional[Iterable[int]] = None,
    hotkeys: Optional[Iterable[str]] = None,
    include_nonserving: bool = False,
    limit: Optional[int] = None,
) -> tuple[list[Miner], list[tuple[Miner, str]]]:
    """Apply CLI filters. Returns ``(selected, [(miner, skip_reason), ...])``.

    Skips are returned rather than dropped so the report can account for every
    miner in the input file -- a silently missing row is how you end up
    wondering why 40 miners produced 37 results.
    """
    uid_set = set(uids) if uids else None
    hotkey_set = set(hotkeys) if hotkeys else None

    selected: list[Miner] = []
    skipped: list[tuple[Miner, str]] = []

    for miner in miners:
        if uid_set is not None and miner.uid not in uid_set:
            skipped.append((miner, "filtered out by --uid"))
            continue
        if hotkey_set is not None and miner.hotkey not in hotkey_set:
            skipped.append((miner, "filtered out by --hotkey"))
            continue
        if not miner.hotkey:
            skipped.append(
                (miner, "hotkey unknown (--resolve-hotkeys could not match this address)")
            )
            continue
        if not include_nonserving and not miner.is_serving():
            skipped.append(
                (miner, f"not serving an axon (ip={miner.ip or '?'} port={miner.port})")
            )
            continue
        selected.append(miner)

    if limit is not None and limit >= 0 and len(selected) > limit:
        for miner in selected[limit:]:
            skipped.append((miner, f"beyond --limit {limit}"))
        selected = selected[:limit]

    return selected, skipped
