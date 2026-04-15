from __future__ import annotations

from dataclasses import dataclass
import json

from models import TxInput, TxOutput
from address import address, authkey
from crypto_utils import SignScheme


@dataclass
class Transaction:
    """
    A transaction: a list of inputs, a list of outputs, and whatever
    authorization data your scheme requires.

    The base serialization methods (to_dict, from_dict) are pre-implemented
    with the core fields only.  Your tasks are:
      1. Implement authorize_tx and check_authorization (required).
      2. Override to_dict and from_dict to include and restore your
         authorization data so it survives save_chain / parse_chain
         round-trips.

    You may add any additional attributes to store authorization data —
    for example, a list of signatures or MAC tags.

    Implementation note — two valid approaches for storing authorization data:
      (a) Assign it directly on self inside authorize_tx() (e.g.
          ``self.my_field = ...``).  No class-level declaration needed.
      (b) Declare it as a dataclass field above.  If you do this, the field
          must have a default value (e.g. ``field(default_factory=...)``)
          so that the base from_dict(), which calls
          cls(txinputs=..., txoutputs=...), continues to work.

    Usage pattern:
        tx = Transaction(txinputs=[...], txoutputs=[...])
        tx.authorize_tx([authkey1, authkey2, ...])
        # tx is now ready to submit to the validator
    """

    txinputs: list[TxInput]
    txoutputs: list[TxOutput]
    # We attach `self.signatures` dynamically after authorization so the
    # transaction can still be constructed from just inputs and outputs.

    # -----------------------------------------------------------------------
    # Base serialization — override both methods to include your auth data
    # -----------------------------------------------------------------------

    def to_dict(self) -> dict:
        """
        Serialize this transaction to a dict.

        The base implementation covers txinputs and txoutputs only.
        Override this method to also include your authorization data
        (e.g. signatures) so that it is persisted when the chain is saved.
        """
        # Persist signatures with the transaction so a chain saved to disk can
        # later be reloaded and still pass authorization checks.
        return {
            "txinputs": [inp.to_dict() for inp in self.txinputs],
            "txoutputs": [out.to_dict() for out in self.txoutputs],
            "signatures": list(getattr(self, "signatures", [])),
        }

    @classmethod
    def from_dict(cls, data: dict) -> "Transaction":
        """
        Reconstruct a Transaction from a dict produced by to_dict().

        The base implementation restores txinputs and txoutputs only.
        Override this method to also restore your authorization data so
        that check_authorization() returns True on the reconstructed object.
        Use data.get("your_field", default) to handle dicts that predate
        your auth field.
        """
        # Rebuild the core transaction first, then restore the attached auth
        # material in the same shape authorize_tx() produces.
        tx = cls(
            txinputs=[TxInput.from_dict(inp) for inp in data.get("txinputs", [])],
            txoutputs=[TxOutput.from_dict(out) for out in data.get("txoutputs", [])],
        )
        tx.signatures = list(data.get("signatures", []))
        return tx

    # -----------------------------------------------------------------------
    # To implement
    # -----------------------------------------------------------------------

    def authorize_tx(self, authkeys: list[authkey]) -> None:
        """
        Attach authorization data to this transaction in-place.

        authkeys[i] is the authkey of the owner of self.txinputs[i].

        Compute whatever authorization data your scheme requires and store it
        as attributes on self. After this call, check_authorization must return
        True when passed the matching list of addresses.
        """
        # Every input owner signs the same payload, which binds the
        # full transaction contents instead of only an individual input
        payload = self._authorization_payload()
        self.signatures = [SignScheme.sign(key, payload) for key in authkeys]

    def check_authorization(self, input_addresses: list[address]) -> bool:
        """
        Return True if this transaction is validly authorized for the given
        input owners, False otherwise.

        input_addresses[i] is the address of the owner of txinputs[i].

        Never raises; return False for any authorization failure including
        mismatched counts, invalid data, or wrong keys.
        """
        try:
            signatures = getattr(self, "signatures", None)
            if not isinstance(signatures, list):
                return False
            if len(signatures) != len(self.txinputs):
                return False
            if len(input_addresses) != len(self.txinputs):
                return False

            payload = self._authorization_payload()
            # validator provides the expected owner for each input in order
            # verify the matching signature against that owner's address
            return all(
                isinstance(signature, str)
                and SignScheme.verify(owner, payload, signature)
                for owner, signature in zip(input_addresses, signatures)
            )
        except Exception:
            return False

    def _authorization_payload(self) -> bytes:
        # ensures signing and verification always hash the same
        # byte sequence for the same transaction contents
        core = {
            "txinputs": [inp.to_dict() for inp in self.txinputs],
            "txoutputs": [out.to_dict() for out in self.txoutputs],
        }
        return json.dumps(core, sort_keys=True, separators=(",", ":")).encode("utf-8")
