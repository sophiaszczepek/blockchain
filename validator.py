from __future__ import annotations

from models import Block, Blockchain, TxOutput
from address import address

from chain_utils import compute_block_hash, compute_txid

from transaction import Transaction


class Validator:
    """
    A stateful validator that maintains a blockchain and its UTXO set.

    The validator is the chain authority: it receives proposed transactions,
    validates them against all applicable rules, and appends valid ones to
    the chain as new blocks.

    Attributes:
        chain (Blockchain): The chain of Block objects, genesis at index 0.
    """

    def __init__(self, genesis_block: Block) -> None:
        self.chain = Blockchain([genesis_block])
        # Map each live outpoint to its output so validation can do fast
        # existence checks, owner lookup, and spend/update operations.
        self.utxos: dict[tuple[str, int], TxOutput] = {}

        # Genesis outputs enter the UTXO set immediately because they are the
        # first spendable coins in the system.
        genesis_txid = compute_txid(genesis_block.transaction)
        for out_idx, output in enumerate(genesis_block.transaction.txoutputs):
            self.utxos[(genesis_txid, out_idx)] = output

    def validate_transaction(self, authed_tx: Transaction, blocklist: set[address]) -> None:
        """
        Validate a authorized transaction against the current UTXO set.

        Raises ValueError if any of the following hold:
          - Any input references a non-existent or already-spent UTXO
          - Duplicate input outpoints exist in the transaction
          - The sum of output values does not equal the sum of input values
          - Any output pays to a blocklisted address
          - The transaction is not authorized by the rightful owners of the inputs
        """
        seen_outpoints: set[tuple[str, int]] = set()
        input_owners: list[address] = []
        input_total = 0

        for txinput in authed_tx.txinputs:
            outpoint = (txinput.prev_txid, txinput.prev_out_idx)
            if outpoint in seen_outpoints:
                raise ValueError("Transaction contains duplicate inputs")
            seen_outpoints.add(outpoint)

            output = self.utxos.get(outpoint)
            if output is None:
                raise ValueError("Transaction references a missing or spent UTXO")

            # Keep the owners in input order because Transaction checks
            # authorization positionally against the inputs.
            input_owners.append(address(output.recipient))
            input_total += output.value

        output_total = 0
        for txoutput in authed_tx.txoutputs:
            if txoutput.recipient in blocklist:
                raise ValueError("Transaction pays to a blocklisted address")
            output_total += txoutput.value

        if input_total != output_total:
            raise ValueError("Transaction does not conserve value")

        if not authed_tx.check_authorization(input_owners):
            raise ValueError("Transaction authorization is invalid")

    def append_block(self, authed_tx: Transaction, blocklist: set[address] | None = None) -> None:
        """
        Validate authed_tx and, if valid, append a new Block to self.chain.

        The new block's prev_hash must equal compute_block_hash(self.chain[-1]).
        The full authorized transaction (including any in-memory authentication
        material) is stored in the block.
        If blocklist is None, treat it as an empty set (no AML check).
        Raises ValueError (unchanged chain) if the transaction is invalid.
        """
        effective_blocklist = blocklist if blocklist is not None else set()
        self.validate_transaction(authed_tx, effective_blocklist)

        # Only mutate validator state after validation succeeds so failures are
        # atomic and cannot partially spend or create outputs.
        new_txid = compute_txid(authed_tx)
        for txinput in authed_tx.txinputs:
            del self.utxos[(txinput.prev_txid, txinput.prev_out_idx)]

        for out_idx, output in enumerate(authed_tx.txoutputs):
            self.utxos[(new_txid, out_idx)] = output

        # Each appended block links to the current chain tip.
        prev_hash = compute_block_hash(self.chain[-1])
        self.chain.append(Block(prev_hash=prev_hash, transaction=authed_tx))
