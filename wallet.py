from __future__ import annotations

import json

from crypto_utils import (
    SymEncScheme, SymCiphertext,
)
from chain_utils import compute_txid, compute_block_hash
from models import Blockchain, TxInput, TxOutput, Value
from address import address, authkey, generate_addr_and_key
from transaction import Transaction


class Wallet:
    """
    An in-memory wallet that manages a keypair and interacts with the blockchain.

    Attributes:
        auth_key (authkey): The secret key used to authorize transactions.
        addr     (address): The address identifying this wallet on-chain.

    You may add any additional internal state that your design requires.
    """

    def __init__(
        self,
        auth_key: authkey,
        addr: address,
    ) -> None:
        self.auth_key = auth_key
        self.addr = addr
        # Current wallet-owned UTXOs keyed by outpoint for fast spend/removal.
        self._owned_utxos: dict[tuple[str, int], dict] = {}
        # Chain continuity cache so repeated scans only process appended blocks.
        self._seen_chain_len = 0
        self._seen_tip_hash: str | None = None
        # Output ancestry graph used to propagate taint forward incrementally.
        self._tracked_outputs: dict[tuple[str, int], dict] = {}
        self._children: dict[tuple[str, int], set[tuple[str, int]]] = {}
        self._tainted_outpoints: set[tuple[str, int]] = set()
        self._known_blocklist: set[address] = set()

    # -----------------------------------------------------------------------
    # Pre-implemented accessors — do not modify
    # -----------------------------------------------------------------------

    def get_authkey(self) -> authkey:
        return self.auth_key

    def get_address(self) -> address:
        return self.addr

    # -----------------------------------------------------------------------
    # Methods to implement
    # -----------------------------------------------------------------------

    @classmethod
    def create(cls) -> "Wallet":
        """Generate a fresh keypair and return a new Wallet."""
        addr, key = generate_addr_and_key()
        return cls(key, addr)

    @classmethod
    def load(cls, wallet_file: dict, passphrase: str) -> "Wallet":
        """
        Decrypt and reconstruct a Wallet from a saved wallet file dict.
        Raises ValueError for wrong passphrase or malformed file.
        """
        try:
            if not isinstance(wallet_file, dict):
                raise ValueError("Wallet file must be a dictionary")
            if wallet_file.get("version") != 1:
                raise ValueError("Unsupported wallet file version")

            # The ciphertext contains a JSON payload with the wallet's address
            # and secret authorization key
            ciphertext = SymCiphertext(wallet_file["ciphertext"])
            key = SymEncScheme.keygen(passphrase)
            plaintext = SymEncScheme.dec(key, ciphertext)
            payload = json.loads(plaintext.decode("utf-8"))

            return cls(
                auth_key=authkey(payload["authkey"]),
                addr=address(payload["address"]),
            )
        except (KeyError, TypeError, ValueError, json.JSONDecodeError) as exc:
            raise ValueError("Malformed wallet file or incorrect passphrase") from exc

    def save(self, passphrase: str) -> dict:
        """
        Encrypt the wallet's key material with passphrase and return a
        JSON-serializable dict. The dict must contain whatever your encryption
        scheme needs to fully recover the wallet's keypair in a new session.
        The format is up to you.

        Each call to save() must produce a different dict even when the
        passphrase is the same — use fresh randomness on every call.
        """
        payload = json.dumps(
            {
                "address": self.get_address(),
                "authkey": self.get_authkey(),
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        key = SymEncScheme.keygen(passphrase)
        ciphertext = SymEncScheme.enc(key, payload)
        return {
            "version": 1,
            "ciphertext": str(ciphertext),
        }

    def scan_for_coins(self, chain: Blockchain) -> list[dict]:
        """
        Scan the blockchain and return all UTXOs currently owned by this wallet.

        Each returned UTXO dict must contain at least:
            txid, out_idx, value, recipient

        An output is owned by this wallet if output.recipient == self.get_address().
        An output is unspent if no later transaction in the chain claims it as an input.

        If the provided chain is empty, return an empty list.

        This method may be called multiple times as the chain grows. When called
        more than once, the newly supplied chain must be an extension of the chain
        this wallet has previously processed — that is, the new chain must be the
        old chain with zero or more additional blocks appended at the end. If the
        provided chain is not an extension of the previously seen chain, raise
        ValueError.

        Think carefully about how to handle repeated calls on chain extensions
        efficiently — naively rescanning the entire chain each time will not
        meet the efficiency requirements of the grading suite.

        Non-extension detection must be efficient.
        """
        if len(chain) == 0:
            if self._seen_chain_len > 0:
                raise ValueError("Provided chain is not an extension of the previous chain")
            return []

        if self._seen_chain_len > len(chain):
            raise ValueError("Provided chain is not an extension of the previous chain")

        if self._seen_chain_len > 0:
            # The new chain must still have the exact same block at the old tip
            # position, otherwise it is a different chain, not an extension
            prior_tip_hash = compute_block_hash(chain[self._seen_chain_len - 1])
            if prior_tip_hash != self._seen_tip_hash:
                raise ValueError("Provided chain is not an extension of the previous chain")

        for block_idx in range(self._seen_chain_len, len(chain)):
            block = chain[block_idx]
            tx = block.transaction
            txid = compute_txid(tx)

            for txinput in tx.txinputs:
                spent_outpoint = (txinput.prev_txid, txinput.prev_out_idx)
                # Only wallet-owned live coins matter here. non-owned spends can
                # be ignored for balance tracking.
                self._owned_utxos.pop(spent_outpoint, None)

            parent_outpoints = [
                (txinput.prev_txid, txinput.prev_out_idx) for txinput in tx.txinputs
            ]
            # If any parent is already tainted, every descendant output of this
            # transaction is tainted as well.
            parent_tainted = any(parent in self._tainted_outpoints for parent in parent_outpoints)

            for out_idx, txoutput in enumerate(tx.txoutputs):
                outpoint = (txid, out_idx)
                utxo = {
                    "txid": txid,
                    "out_idx": out_idx,
                    "value": int(txoutput.value),
                    "recipient": address(txoutput.recipient),
                }
                self._tracked_outputs[outpoint] = {
                    "utxo": utxo,
                    "parents": parent_outpoints,
                    "recipient": address(txoutput.recipient),
                }

                # Build the forward edges once so later taint updates can walk
                # descendants instead of recomputing ancestry from scratch.
                for parent in parent_outpoints:
                    self._children.setdefault(parent, set()).add(outpoint)

                if txoutput.recipient == self.get_address():
                    self._owned_utxos[outpoint] = dict(utxo)

                if parent_tainted or txoutput.recipient in self._known_blocklist:
                    self._taint_descendants_from(outpoint)

        self._seen_chain_len = len(chain)
        self._seen_tip_hash = compute_block_hash(chain[-1])
        return list(self._owned_utxos.values())

    def classify_coins_by_taint(
        self,
        chain: Blockchain,
        blocklist: set[address],
    ) -> dict:
        """
        Classify owned UTXOs as tainted or untainted given a blocklist.

        A coin is tainted if any output anywhere in its ancestry was paid to
        an address in blocklist. Ancestry is determined by recursively following
        transaction inputs back to genesis.

        scan_for_coins will always be called before this method.

        Returns:
            {"tainted": [<utxo>, ...], "untainted": [<utxo>, ...]}

        Think carefully about how to handle repeated calls with the same or
        a changing blocklist efficiently — redundant traversal will not meet
        the efficiency requirements of the grading suite.
        """
        # The spec guarantees the blocklist only grows, so we only need to
        # propagate taint starting from newly blocked addresses.
        newly_blocked = set(blocklist) - self._known_blocklist
        if newly_blocked:
            for outpoint, info in self._tracked_outputs.items():
                if info["recipient"] in newly_blocked:
                    self._taint_descendants_from(outpoint)
            self._known_blocklist = set(blocklist)

        tainted = []
        untainted = []
        for outpoint, utxo in self._owned_utxos.items():
            if outpoint in self._tainted_outpoints:
                tainted.append(dict(utxo))
            else:
                untainted.append(dict(utxo))

        return {"tainted": tainted, "untainted": untainted}

    def create_transaction(
        self,
        recipients: list[address],
        values: list[int],
    ) -> Transaction:
        """
        Construct and authorize a transaction paying each recipient the
        corresponding value, funded from this wallet's available UTXOs.

        scan_for_coins will always be called before this method.

        Steps:
          1. Sum the requested values to find the total payment amount.
          2. Select enough of this wallet's UTXOs to cover the total.
          3. If the selected inputs exceed the total, add a change output
             back to this wallet for the difference.
          4. Construct a Transaction with the chosen inputs and all outputs
             (recipients + change if needed).
          5. Authorize the transaction using this wallet's authkey.
          6. Return the fully authorized Transaction.

        Raises ValueError if the wallet's available balance is insufficient
        to cover the requested total.
        """
        if len(recipients) != len(values):
            raise ValueError("Recipients and values must have the same length")

        # A simple greedy selection is enough because the spec accepts any
        # choice of UTXOs that covers the requested amount.
        total_value = sum(values)
        selected_utxos = []
        selected_total = 0
        for utxo in self._owned_utxos.values():
            selected_utxos.append(utxo)
            selected_total += utxo["value"]
            if selected_total >= total_value:
                break

        if selected_total < total_value:
            raise ValueError("Insufficient funds")

        txinputs = [
            TxInput(prev_txid=utxo["txid"], prev_out_idx=utxo["out_idx"])
            for utxo in selected_utxos
        ]
        txoutputs = [
            TxOutput(value=Value(value), recipient=recipient)
            for recipient, value in zip(recipients, values)
        ]

        change = selected_total - total_value
        if change > 0:
            txoutputs.append(TxOutput(value=Value(change), recipient=self.get_address()))

        tx = Transaction(txinputs=txinputs, txoutputs=txoutputs)
        # All selected inputs belong to this wallet, so the same authkey signs
        # each input position.
        tx.authorize_tx([self.get_authkey()] * len(txinputs))
        return tx

    def _taint_descendants_from(self, start_outpoint: tuple[str, int]) -> None:
        # Depth-first propagation over the cached output graph marks the entire
        # descendant subgraph once, even across repeated classifications.
        stack = [start_outpoint]
        while stack:
            outpoint = stack.pop()
            if outpoint in self._tainted_outpoints:
                continue
            self._tainted_outpoints.add(outpoint)
            stack.extend(self._children.get(outpoint, ()))
