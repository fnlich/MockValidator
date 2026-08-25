"""Optional Bittensor chain access: registration preflight and miner discovery.

Everything here is opt-in and degrades to a clear message when the full
``bittensor`` package is absent -- the core tool only needs ``bittensor-wallet``
for signing.

Two jobs:

* :func:`check_validator_status` -- answer, before sending anything, the
  question that otherwise costs a fleet of HTTP 403s: *is this hotkey registered
  on the subnet, and does it hold a validator permit?* The reference miner
  requires both.
* :func:`miners_from_metagraph` -- build the miner list live from the chain,
  applying the same "is this axon actually serving" filter a validator uses.

**Two API generations.** bittensor 11 replaced ``Subtensor.metagraph(netuid)``
with a read registry (``Subtensor.read("metagraph", netuid=...)``) returning
column-oriented raw data, and moved axons to integer-encoded ip plus ip_type.
Both shapes are normalized to :class:`NeuronRow` here so the rest of the tool
never has to care which SDK is installed.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from typing import Any, Optional

from .miners import Miner

#: rao per TAO, for normalizing raw stake columns.
_RAO = 1_000_000_000


class ChainError(RuntimeError):
    """Raised when chain access is requested but unavailable or failing."""


def _require_bittensor():
    try:
        import bittensor as bt  # type: ignore[import-not-found]

        return bt
    except Exception as exc:  # noqa: BLE001
        raise ChainError(
            "this needs the full bittensor package:\n"
            "    pip install bittensor\n"
            "(or ./setup.sh --chain). The lighter bittensor-wallet is enough for "
            "signing, but not for reading the metagraph."
        ) from exc


def connect(network: str = "finney", chain_endpoint: str = "") -> Any:
    """Open a Subtensor connection. ``chain_endpoint`` wins when set."""
    bt = _require_bittensor()
    target = chain_endpoint or network
    try:
        subtensor = bt.Subtensor(network=target)
    except Exception as exc:  # noqa: BLE001
        raise ChainError(f"could not connect to subtensor {target!r}: {exc}") from exc

    # bittensor 11 clients connect lazily and expose an explicit connect().
    opener = getattr(subtensor, "connect", None)
    if callable(opener):
        try:
            opener()
        except Exception as exc:  # noqa: BLE001
            raise ChainError(f"could not connect to subtensor {target!r}: {exc}") from exc
    return subtensor


def _close(subtensor: Any) -> None:
    closer = getattr(subtensor, "close", None)
    if callable(closer):
        try:
            closer()
        except Exception:  # noqa: BLE001 - closing must never mask a real error
            pass


# --------------------------------------------------------------------------- #
# Normalized metagraph
# --------------------------------------------------------------------------- #
@dataclass
class NeuronRow:
    """One neuron, flattened to the handful of fields this tool needs."""

    uid: int
    hotkey: str
    ip: str = ""
    port: int = 0
    validator_permit: Optional[bool] = None
    stake: Optional[float] = None

    def is_serving(self) -> bool:
        return bool(self.port) and self.ip not in ("", "0.0.0.0", "::")


def _decode_axon(value: Any) -> tuple[str, int]:
    """Turn either SDK's axon representation into ``(ip, port)``.

    bittensor <= 10 hands back an object with ``.ip``/``.port`` strings.
    bittensor 11 hands back ``{"ip": <int>, "port": <int>, "ip_type": 4|6}``.
    """
    if value is None:
        return "", 0

    if isinstance(value, dict):
        raw_ip = int(value.get("ip") or 0)
        port = int(value.get("port") or 0)
        if not raw_ip:
            return "", port
        family = int(value.get("ip_type") or 4)
        address = (
            ipaddress.IPv6Address(raw_ip)
            if family == 6
            else ipaddress.IPv4Address(raw_ip)
        )
        return str(address), port

    ip = getattr(value, "ip", "")
    try:
        port = int(getattr(value, "port", 0) or 0)
    except (TypeError, ValueError):
        port = 0
    # Older SDKs sometimes carry the integer form here too.
    if isinstance(ip, int):
        return (str(ipaddress.IPv4Address(ip)) if ip else ""), port
    return str(ip or ""), port


def _as_float(value: Any) -> Optional[float]:
    """Best-effort float from a Balance, a rao int, or a plain number."""
    if value is None:
        return None
    for accessor in ("tao", "item"):
        candidate = getattr(value, accessor, None)
        if candidate is not None:
            try:
                return float(candidate() if callable(candidate) else candidate)
            except (TypeError, ValueError):
                pass
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def _column(graph: dict, name: str, length: int) -> list:
    values = list(graph.get(name) or [])
    return values + [None] * max(0, length - len(values))


def _rows_from_raw(graph: dict) -> list[NeuronRow]:
    """bittensor 11: column-oriented raw metagraph."""
    hotkeys = [str(hotkey) for hotkey in graph.get("hotkeys") or []]
    if not hotkeys:
        return []
    count = len(hotkeys)
    axons = _column(graph, "axons", count)
    permits = _column(graph, "validator_permit", count)
    stakes = graph.get("total_stake") or graph.get("alpha_stake") or []
    stakes = list(stakes) + [None] * max(0, count - len(stakes))

    rows: list[NeuronRow] = []
    for uid, hotkey in enumerate(hotkeys):
        ip, port = _decode_axon(axons[uid])
        raw_stake = stakes[uid]
        stake = None
        if raw_stake is not None:
            stake = _as_float(raw_stake)
            # A raw runtime column is in rao; a Balance already reports TAO.
            if stake is not None and isinstance(raw_stake, (int, float)):
                stake /= _RAO
        rows.append(
            NeuronRow(
                uid=uid,
                hotkey=hotkey,
                ip=ip,
                port=port,
                validator_permit=(
                    None if permits[uid] is None else bool(permits[uid])
                ),
                stake=stake,
            )
        )
    return rows


def _rows_from_object(metagraph: Any) -> list[NeuronRow]:
    """bittensor <= 10: an object with parallel .hotkeys/.axons/... arrays."""
    hotkeys = list(getattr(metagraph, "hotkeys", []) or [])
    if not hotkeys:
        return []
    axons = list(getattr(metagraph, "axons", []) or [])
    permits = getattr(metagraph, "validator_permit", None)

    stakes = None
    for attribute in ("S", "stake", "total_stake"):
        candidate = getattr(metagraph, attribute, None)
        if candidate is not None:
            stakes = candidate
            break

    rows: list[NeuronRow] = []
    for uid, hotkey in enumerate(hotkeys):
        ip, port = _decode_axon(axons[uid] if uid < len(axons) else None)
        permit: Optional[bool] = None
        if permits is not None:
            try:
                permit = bool(permits[uid])
            except (IndexError, TypeError):
                permit = None
        stake: Optional[float] = None
        if stakes is not None:
            try:
                stake = _as_float(stakes[uid])
            except (IndexError, TypeError, KeyError):
                stake = None
        rows.append(
            NeuronRow(
                uid=uid,
                hotkey=str(hotkey),
                ip=ip,
                port=port,
                validator_permit=permit,
                stake=stake,
            )
        )
    return rows


def fetch_neurons(subtensor: Any, netuid: int) -> list[NeuronRow]:
    """Read the metagraph through whichever API this SDK exposes."""
    errors: list[str] = []

    # bittensor <= 10
    legacy = getattr(subtensor, "metagraph", None)
    if callable(legacy):
        try:
            rows = _rows_from_object(legacy(netuid))
            if rows:
                return rows
            errors.append("Subtensor.metagraph() returned no hotkeys")
        except Exception as exc:  # noqa: BLE001 - try the newer API instead
            errors.append(f"Subtensor.metagraph(): {type(exc).__name__}: {exc}")

    # bittensor 11+
    reader = getattr(subtensor, "read", None)
    if callable(reader):
        try:
            graph = reader("metagraph", netuid=netuid)
            if isinstance(graph, dict):
                rows = _rows_from_raw(graph)
                if rows:
                    return rows
                errors.append("read('metagraph') returned no hotkeys")
            else:
                rows = _rows_from_object(graph)
                if rows:
                    return rows
                errors.append(f"read('metagraph') returned {type(graph).__name__}")
        except Exception as exc:  # noqa: BLE001
            errors.append(f"read('metagraph'): {type(exc).__name__}: {exc}")

    detail = "; ".join(errors) if errors else "no supported metagraph API found"
    raise ChainError(f"could not fetch the metagraph for netuid {netuid}: {detail}")


def load_neurons(netuid: int, *, network: str = "finney", chain_endpoint: str = "") -> list[NeuronRow]:
    """Connect, read the metagraph, and close."""
    subtensor = connect(network=network, chain_endpoint=chain_endpoint)
    try:
        return fetch_neurons(subtensor, netuid)
    finally:
        _close(subtensor)


# --------------------------------------------------------------------------- #
# Registration preflight
# --------------------------------------------------------------------------- #
@dataclass
class ValidatorStatus:
    """What the chain says about our signing hotkey."""

    hotkey: str
    netuid: int
    registered: bool
    uid: Optional[int] = None
    validator_permit: Optional[bool] = None
    stake: Optional[float] = None
    error: str = ""

    def summary(self) -> str:
        if self.error:
            return f"lookup failed: {self.error}"
        if not self.registered:
            return (
                f"hotkey is NOT registered on netuid {self.netuid}. Miners running "
                "the default policy will answer 403 'unauthorized signer'."
            )
        parts = [f"registered on netuid {self.netuid} as uid {self.uid}"]
        if self.stake is not None:
            parts.append(f"stake={self.stake:.4f}")
        if self.validator_permit is True:
            parts.append("validator_permit=YES")
        elif self.validator_permit is False:
            parts.append(
                "validator_permit=NO -> miners with "
                "MINER_REQUIRE_VALIDATOR_PERMIT=true will answer 403"
            )
        return ", ".join(parts)

    @property
    def likely_accepted(self) -> bool:
        """True when the default miner policy would let this hotkey through."""
        return bool(self.registered and self.validator_permit)


def check_validator_status(
    hotkey: str, netuid: int, *, network: str = "finney", chain_endpoint: str = ""
) -> ValidatorStatus:
    """Look up our hotkey on the subnet. Never raises -- failures are reported."""
    status = ValidatorStatus(hotkey=hotkey, netuid=netuid, registered=False)
    try:
        rows = load_neurons(netuid, network=network, chain_endpoint=chain_endpoint)
    except ChainError as exc:
        status.error = str(exc)
        return status

    match = next((row for row in rows if row.hotkey == hotkey), None)
    if match is None:
        return status

    status.registered = True
    status.uid = match.uid
    status.validator_permit = match.validator_permit
    status.stake = match.stake
    return status


# --------------------------------------------------------------------------- #
# Miner discovery
# --------------------------------------------------------------------------- #
def miners_from_metagraph(
    netuid: int,
    *,
    network: str = "finney",
    chain_endpoint: str = "",
    include_nonserving: bool = False,
    exclude_hotkey: str = "",
) -> list[Miner]:
    """Build a miner list from the live metagraph.

    Mirrors the validator's own axon filter: an axon with ip ``0.0.0.0`` or port
    ``0`` is not serving and is left out unless ``include_nonserving``.
    """
    rows = load_neurons(netuid, network=network, chain_endpoint=chain_endpoint)

    miners: list[Miner] = []
    for row in rows:
        if exclude_hotkey and row.hotkey == exclude_hotkey:
            continue
        if not include_nonserving and not row.is_serving():
            continue
        miners.append(Miner(hotkey=row.hotkey, ip=row.ip, port=row.port, uid=row.uid))

    if not miners:
        raise ChainError(
            f"netuid {netuid} has no miners serving an axon"
            + ("" if include_nonserving else " (try --include-nonserving)")
        )
    return miners


def resolve_missing_hotkeys(
    miners: list[Miner],
    netuid: int,
    *,
    network: str = "finney",
    chain_endpoint: str = "",
) -> list[str]:
    """Fill in hotkeys for entries that only carry an ip/port. Returns notes.

    Matching is by axon address, which is unique per serving miner at any given
    block. Anything unmatched is left alone and reported, and
    :func:`~mockvalidator.miners.select_miners` then refuses to query it -- a
    request signed for nobody is a guaranteed 401.
    """
    pending = [miner for miner in miners if not miner.hotkey]
    if not pending:
        return []

    rows = load_neurons(netuid, network=network, chain_endpoint=chain_endpoint)
    by_address = {
        (row.ip, row.port): row for row in rows if row.ip and row.port
    }

    notes: list[str] = []
    for miner in pending:
        match = by_address.get((miner.ip, miner.port))
        if match is None:
            notes.append(f"{miner.endpoint}: no metagraph axon at this address")
            continue
        miner.hotkey = match.hotkey
        if miner.uid is None:
            miner.uid = match.uid
        notes.append(
            f"{miner.endpoint}: resolved to uid {match.uid} ({match.hotkey[:12]}..)"
        )
    return notes
