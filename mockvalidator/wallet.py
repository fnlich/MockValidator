"""Resolve a signing Keypair from whatever the operator actually has.

Only the **hotkey** ever signs. The coldkey is never touched, never read, and
never needs to be present -- a hotkey-only wallet directory is enough.

Four sources, in the order the CLI prefers them:

1. ``--wallet-name/--wallet-hotkey``  a standard btcli wallet under
   ``~/.bittensor/wallets/<name>/hotkeys/<hotkey>``. This is the normal path.
2. ``--hotkey-file``                  a raw btcli hotkey JSON file, read
   directly. Useful when the wallet lives somewhere non-standard.
3. ``--mnemonic-env VAR``             the 12/24-word phrase from an env var.
   Never a CLI argument, so it stays out of shell history and ``ps``.
4. ``--uri //Alice``                  a well-known dev key. Testing only; these
   keys are public and must never touch a real subnet.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Optional

DEFAULT_WALLET_PATH = "~/.bittensor/wallets"

#: btcli writes encrypted keys with this magic prefix.
_NACL_MAGIC = b"$NACL"


class WalletError(RuntimeError):
    """Raised when no usable signing key could be produced."""


@dataclass(frozen=True)
class SigningIdentity:
    """A loaded hotkey plus how we got it, for the run record."""

    keypair: Any
    ss58_address: str
    source: str

    def describe(self) -> str:
        return f"{self.ss58_address} (source: {self.source})"


def _require_keypair_cls():
    try:
        from bittensor_wallet import Keypair  # type: ignore[import-not-found]

        return Keypair
    except Exception:  # noqa: BLE001
        pass
    try:
        from substrateinterface import Keypair  # type: ignore[import-not-found]

        return Keypair
    except Exception as exc:  # noqa: BLE001
        raise WalletError(
            "no sr25519 signing stack found. Install one with:\n"
            "    pip install bittensor-wallet\n"
            "(or the full `bittensor` package). Real miners verify sr25519 "
            "signatures, so this is required -- there is no offline shortcut."
        ) from exc


def load_from_wallet(
    name: str,
    hotkey: str,
    path: str = DEFAULT_WALLET_PATH,
    password: Optional[str] = None,
) -> SigningIdentity:
    """Load ``<path>/<name>/hotkeys/<hotkey>`` the way btcli/bittensor would."""
    expanded = os.path.expanduser(path)
    hotkey_path = Path(expanded) / name / "hotkeys" / hotkey
    source = f"wallet {name}/{hotkey} at {hotkey_path}"

    try:
        from bittensor_wallet import Wallet  # type: ignore[import-not-found]
    except Exception:  # noqa: BLE001 - no wallet package: read the file directly
        if not hotkey_path.is_file():
            raise WalletError(
                f"hotkey file not found: {hotkey_path}\n"
                f"Create it with:  btcli wallet new_hotkey --wallet.name {name} "
                f"--wallet.hotkey {hotkey}"
            )
        return load_from_hotkey_file(str(hotkey_path), password=password)

    if not hotkey_path.is_file():
        raise WalletError(
            f"hotkey file not found: {hotkey_path}\n"
            f"Expected layout: {expanded}/{name}/hotkeys/{hotkey}\n"
            f"Create it with:  btcli wallet new_hotkey --wallet.name {name} "
            f"--wallet.hotkey {hotkey}\n"
            f"Or point elsewhere with --wallet-path."
        )

    try:
        wallet = Wallet(name=name, hotkey=hotkey, path=expanded)
        keypair = wallet.hotkey  # decrypts / prompts if the key is encrypted
    except Exception as exc:  # noqa: BLE001 - fall back to the raw file
        try:
            return load_from_hotkey_file(str(hotkey_path), password=password)
        except WalletError:
            raise WalletError(f"could not open wallet {name}/{hotkey}: {exc}") from exc

    address = getattr(keypair, "ss58_address", "")
    if not address:
        raise WalletError(f"wallet {name}/{hotkey} produced no ss58 address")
    return SigningIdentity(keypair=keypair, ss58_address=str(address), source=source)


def load_from_hotkey_file(
    file_path: str, password: Optional[str] = None
) -> SigningIdentity:
    """Read a btcli hotkey JSON file directly.

    btcli writes either plaintext JSON (the common case for hotkeys) or a
    NaCl-encrypted blob. We handle plaintext here and give a precise, actionable
    error for the encrypted case rather than a stack trace.
    """
    path = Path(os.path.expanduser(file_path))
    if not path.is_file():
        raise WalletError(f"hotkey file not found: {path}")

    raw = path.read_bytes()
    if raw.startswith(_NACL_MAGIC):
        if password is None:
            raise WalletError(
                f"{path} is an encrypted hotkey. Either decrypt it, or use "
                "--wallet-name/--wallet-hotkey so bittensor can prompt for the "
                "password, or supply --hotkey-password-env VAR."
            )
        raise WalletError(
            f"{path} is an encrypted hotkey; decryption of raw files is not "
            "supported here. Use --wallet-name/--wallet-hotkey instead."
        )

    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise WalletError(f"{path} is not readable hotkey JSON: {exc}") from exc

    keypair_cls = _require_keypair_cls()
    source = f"hotkey file {path}"

    # btcli writes several equivalent secrets. Prefer the seed: it is exact and
    # unambiguous, where the phrase depends on the derivation path.
    secret_seed = data.get("secretSeed") or data.get("secret_seed")
    if secret_seed:
        keypair = keypair_cls.create_from_seed(secret_seed)
        return _identity(keypair, data, source + " [secretSeed]")

    phrase = data.get("secretPhrase") or data.get("secret_phrase")
    if phrase:
        keypair = keypair_cls.create_from_mnemonic(phrase)
        return _identity(keypair, data, source + " [secretPhrase]")

    private_key = data.get("privateKey") or data.get("private_key")
    if private_key:
        keypair = keypair_cls.create_from_private_key(
            private_key, ss58_address=data.get("ss58Address")
        )
        return _identity(keypair, data, source + " [privateKey]")

    raise WalletError(
        f"{path} contains no signing secret (looked for secretSeed, "
        "secretPhrase, privateKey). A *pub-only* hotkey file cannot sign."
    )


def _identity(keypair: Any, data: dict, source: str) -> SigningIdentity:
    address = str(getattr(keypair, "ss58_address", "") or "")
    if not address:
        raise WalletError(f"could not derive an ss58 address from {source}")

    # If the file records an address, make sure the secret actually matches it.
    # A mismatch means the wrong secret or a bad derivation -- silently signing
    # with an unexpected identity would produce a fleet of confusing 403s.
    declared = data.get("ss58Address") or data.get("ss58_address")
    if declared and str(declared) != address:
        raise WalletError(
            f"key mismatch in {source}: file declares {declared} but the secret "
            f"derives {address}"
        )
    return SigningIdentity(keypair=keypair, ss58_address=address, source=source)


def load_from_mnemonic_env(var_name: str) -> SigningIdentity:
    """Load a keypair from a mnemonic held in an environment variable."""
    phrase = os.environ.get(var_name, "").strip()
    if not phrase:
        raise WalletError(
            f"environment variable {var_name} is empty or unset. Set it to the "
            f"hotkey mnemonic, e.g.  export {var_name}='word word ... word'"
        )
    keypair_cls = _require_keypair_cls()
    try:
        keypair = keypair_cls.create_from_mnemonic(phrase)
    except Exception as exc:  # noqa: BLE001
        raise WalletError(f"{var_name} is not a valid mnemonic: {exc}") from exc
    address = str(getattr(keypair, "ss58_address", ""))
    return SigningIdentity(
        keypair=keypair, ss58_address=address, source=f"mnemonic from ${var_name}"
    )


def load_from_uri(uri: str) -> SigningIdentity:
    """Load a dev key such as ``//Alice``. Testing only -- these keys are public."""
    keypair_cls = _require_keypair_cls()
    try:
        keypair = keypair_cls.create_from_uri(uri)
    except Exception as exc:  # noqa: BLE001
        raise WalletError(f"could not derive a keypair from URI {uri!r}: {exc}") from exc
    address = str(getattr(keypair, "ss58_address", ""))
    return SigningIdentity(
        keypair=keypair, ss58_address=address, source=f"dev URI {uri} (INSECURE)"
    )
