from __future__ import annotations

import hashlib
import sys
from pathlib import Path

import pytest
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))


def _install_scrypt_compat() -> None:
    """
    Some local Python builds ship without hashlib.scrypt even though the project
    code expects it. The course spec still wants scrypt-based wallet storage, so
    the test patches in an equivalent implementation for local verification.
    """
    if hasattr(hashlib, "scrypt"):
        return

    def compat_scrypt(password, *, salt, n, r, p, dklen):
        kdf = Scrypt(
            salt=salt,
            length=dklen,
            n=n,
            r=r,
            p=p,
            backend=default_backend(),
        )
        return kdf.derive(password)

    hashlib.scrypt = compat_scrypt


_install_scrypt_compat()

from chain_utils import compute_block_hash
from models import Block, TxOutput, Value
from transaction import Transaction
from validator import Validator
from wallet import Wallet


def _make_genesis_block(recipients_and_values: list[tuple[str, int]]) -> Block:
    txoutputs = [
        TxOutput(value=Value(value), recipient=recipient)
        for recipient, value in recipients_and_values
    ]
    genesis_tx = Transaction(txinputs=[], txoutputs=txoutputs)
    genesis_tx.authorize_tx([])
    return Block(
        prev_hash=hashlib.sha256(b"genesis").hexdigest(),
        transaction=genesis_tx,
    )


def test_wallet_validator_smoke_flow() -> None:
    alice = Wallet.create()
    bob = Wallet.create()
    charlie = Wallet.create()

    validator = Validator(
        _make_genesis_block(
            [
                (alice.get_address(), 10),
                (bob.get_address(), 5),
            ]
        )
    )

    # Initial scan should discover Alice's genesis coin.
    coins = alice.scan_for_coins(validator.chain)
    assert len(coins) == 1
    assert coins[0]["value"] == 10

    # Wallet files should decrypt correctly and use fresh randomness per save.
    saved1 = alice.save("pw")
    saved2 = alice.save("pw")
    assert saved1 != saved2

    loaded = Wallet.load(saved1, "pw")
    assert loaded.get_address() == alice.get_address()
    assert loaded.get_authkey() == alice.get_authkey()

    with pytest.raises(ValueError):
        Wallet.load(saved1, "wrong-passphrase")

    # Alice pays Bob and Charlie, receiving change back to herself.
    payment_tx = alice.create_transaction(
        [bob.get_address(), charlie.get_address()],
        [4, 3],
    )
    validator.append_block(payment_tx)

    coins_after = alice.scan_for_coins(validator.chain)
    assert len(coins_after) == 1
    assert coins_after[0]["value"] == 3
    assert alice.scan_for_coins(validator.chain) == coins_after

    # Once Alice is blocklisted, her original coin and the resulting change are tainted.
    taint_result = alice.classify_coins_by_taint(validator.chain, {alice.get_address()})
    assert len(taint_result["tainted"]) == 1
    assert len(taint_result["untainted"]) == 0


def test_scan_rejects_non_extension() -> None:
    wallet = Wallet.create()
    validator = Validator(_make_genesis_block([(wallet.get_address(), 7)]))

    wallet.scan_for_coins(validator.chain)

    payment_tx = wallet.create_transaction([Wallet.create().get_address()], [5])
    validator.append_block(payment_tx)
    wallet.scan_for_coins(validator.chain)

    competing_genesis = _make_genesis_block([(wallet.get_address(), 7)])
    competing_chain = Validator(competing_genesis).chain

    # Matching contents are not enough: a different genesis block produces a
    # different chain identity, which scan_for_coins should reject.
    with pytest.raises(ValueError):
        wallet.scan_for_coins(competing_chain)


def test_blocks_link_to_previous_tip_hash() -> None:
    alice = Wallet.create()
    bob = Wallet.create()
    validator = Validator(_make_genesis_block([(alice.get_address(), 9)]))

    alice.scan_for_coins(validator.chain)
    original_tip_hash = compute_block_hash(validator.chain[-1])
    tx = alice.create_transaction([bob.get_address()], [4])
    validator.append_block(tx)

    assert validator.chain[-1].prev_hash == original_tip_hash
