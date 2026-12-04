"""One-time setup: create the Aegis audit-trail topic on Hedera testnet.

Usage:
    pip install hiero-sdk-python
    export HEDERA_ACCOUNT_ID=0.0.xxxxx          # testnet account (Hedera Portal)
    export HEDERA_OPERATOR_KEY=302e...          # that account's private key
    python3 -m hedera.create_topic

Prints the new topic id; set it as HEDERA_TOPIC_ID (plus
HEDERA_ENABLE_LIVE=1) and `python3 run.py` starts attesting on-chain.
Testnet only — the client is hard-wired to Client.for_testnet().
Without credentials this script prints the setup steps and exits.
"""

from __future__ import annotations

import os
import sys


def main() -> int:
    account = os.environ.get("HEDERA_ACCOUNT_ID")
    key = os.environ.get("HEDERA_OPERATOR_KEY")
    if not account or not key:
        print("HEDERA_ACCOUNT_ID / HEDERA_OPERATOR_KEY are not set.\n"
              "Get a free testnet account at https://portal.hedera.com, "
              "export both variables, and re-run.")
        return 1
    try:
        from hiero_sdk_python import (  # type: ignore
            AccountId,
            Client,
            PrivateKey,
            TopicCreateTransaction,
        )
    except ImportError:
        print("hiero-sdk-python is not installed. Run: pip install hiero-sdk-python")
        return 1

    client = Client.for_testnet()
    operator_key = PrivateKey.from_string(key)
    client.set_operator(AccountId.from_string(account), operator_key)

    response = (
        TopicCreateTransaction()
        .set_memo("Aegis — audited prediction-market agent: decision + audit attestations")
        .set_admin_key(operator_key.public_key())
        .execute(client)
    )
    # hiero-sdk-python 0.3.0: execute() returns the TransactionReceipt
    # directly (older versions returned a response needing .get_receipt()).
    receipt = response
    topic_id = getattr(receipt, "topic_id", None)
    print(f"Topic created on Hedera testnet: {topic_id}")
    print("Now set:")
    print(f"  export HEDERA_TOPIC_ID={topic_id}")
    print("  export HEDERA_ENABLE_LIVE=1")
    print("…and run `python3 run.py` — attestations will land on this topic.")
    print(f"Watch them at https://hashscan.io/testnet/topic/{topic_id}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
