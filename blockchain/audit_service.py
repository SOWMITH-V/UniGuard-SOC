"""Tamper-evident security-event registration and verification service."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from sqlalchemy.orm import Session

from app.models.database import ActivityLog, BlockchainRecord, ThreatEvent
from app.services.threat_service import (
    build_canonical_event_payload,
    compute_canonical_event_hash,
)


THREAT_REGISTRY_ABI = [
    {
        "inputs": [
            {"internalType": "string", "name": "eventUid", "type": "string"},
            {"internalType": "bytes32", "name": "eventHash", "type": "bytes32"},
        ],
        "name": "registerEvent",
        "outputs": [],
        "stateMutability": "nonpayable",
        "type": "function",
    },
    {
        "inputs": [
            {"internalType": "string", "name": "eventUid", "type": "string"},
            {"internalType": "bytes32", "name": "expectedHash", "type": "bytes32"},
        ],
        "name": "verifyEvent",
        "outputs": [
            {"internalType": "bool", "name": "exists", "type": "bool"},
            {"internalType": "bool", "name": "matches", "type": "bool"},
            {"internalType": "bytes32", "name": "storedHash", "type": "bytes32"},
            {"internalType": "uint256", "name": "registeredAt", "type": "uint256"},
        ],
        "stateMutability": "view",
        "type": "function",
    },
]

GENESIS_PREV_HASH = "0" * 64
REQUIRED_LEDGER_FIELDS = (
    "event_uid",
    "event_hash",
    "prev_chain_hash",
    "timestamp",
    "chain_hash",
)


def recompute_threat_event_hash(threat_event: ThreatEvent) -> str:
    """Recalculate the canonical SHA-256 hash from a ThreatEvent ORM record."""
    detected_at = threat_event.detected_at
    if detected_at.tzinfo is None:
        detected_at = detected_at.replace(tzinfo=timezone.utc)

    evidence = json.loads(threat_event.evidence_json or "[]")
    payload = build_canonical_event_payload(
        event_uid=threat_event.event_uid,
        threat_category=threat_event.threat_category,
        severity=threat_event.severity,
        src_ip=threat_event.src_ip,
        dst_ip=threat_event.dst_ip,
        dst_port=threat_event.dst_port,
        protocol=threat_event.protocol,
        evidence=evidence,
        detected_at_iso=detected_at.isoformat(),
    )
    return compute_canonical_event_hash(payload)


def _compute_ledger_chain_hash(entry_without_chain_hash: dict[str, Any]) -> str:
    """Compute deterministic SHA-256 link hash for a local ledger entry."""
    encoded = json.dumps(
        entry_without_chain_hash,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


class BlockchainAuditService:
    """
    Manage tamper-evident registration and verification of threat-event hashes.

    Uses a local Ethereum-compatible RPC node (via web3) when configured and
    reachable; otherwise falls back to a clearly labeled local hash-chained
    ledger without falsely claiming decentralized consensus.
    """

    def __init__(
        self,
        rpc_url: str = "http://127.0.0.1:8545",
        contract_address: str = "",
        network_name: str = "local_ethereum",
        ledger_path: str | Path = "blockchain/local_audit_ledger.jsonl",
        expected_chain_id: int | None = None,
    ) -> None:
        self.rpc_url = rpc_url
        self.contract_address = contract_address.strip()
        self.network_name = network_name
        self.ledger_path = Path(ledger_path)
        self.expected_chain_id = expected_chain_id

    def _get_web3_contract(self) -> tuple[Any | None, Any | None, str | None]:
        """Attempt to connect to an Ethereum RPC node and validate contract."""
        if not self.contract_address:
            return None, None, "No smart contract address configured."
        try:
            from web3 import Web3  # type: ignore
        except ImportError:
            return None, None, "web3 package is not installed."

        try:
            w3 = Web3(Web3.HTTPProvider(self.rpc_url, request_kwargs={"timeout": 3}))
            if not w3.is_connected():
                return None, None, f"Unable to connect to RPC at {self.rpc_url}."

            chain_id = int(w3.eth.chain_id)
            if (
                self.expected_chain_id is not None
                and chain_id != self.expected_chain_id
            ):
                return (
                    None,
                    None,
                    f"Unexpected chain ID {chain_id} (expected {self.expected_chain_id}).",
                )

            if not w3.is_address(self.contract_address):
                return None, None, "Configured contract address is invalid."

            checksum = w3.to_checksum_address(self.contract_address)
            code = w3.eth.get_code(checksum)
            if not code:
                return (
                    None,
                    None,
                    f"No contract bytecode deployed at {checksum}.",
                )

            contract = w3.eth.contract(address=checksum, abi=THREAT_REGISTRY_ABI)
            return w3, contract, None
        except Exception as exc:
            return None, None, str(exc)

    def _append_local_ledger(self, event_uid: str, event_hash: str) -> str:
        """Append a hash-chained entry to the local tamper-evident ledger."""
        self.ledger_path.parent.mkdir(parents=True, exist_ok=True)
        prev_chain_hash = GENESIS_PREV_HASH
        if self.ledger_path.is_file():
            lines = [
                ln.strip()
                for ln in self.ledger_path.read_text(encoding="utf-8").splitlines()
                if ln.strip()
            ]
            if lines:
                last_entry = json.loads(lines[-1])
                prev_chain_hash = last_entry.get("chain_hash", prev_chain_hash)

        entry = {
            "event_uid": event_uid,
            "event_hash": event_hash,
            "prev_chain_hash": prev_chain_hash,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
        chain_digest = _compute_ledger_chain_hash(entry)
        entry["chain_hash"] = chain_digest

        with self.ledger_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry, sort_keys=True) + "\n")

        return f"0x{chain_digest}"

    def verify_local_ledger_chain(
        self,
        session: Session | None = None,
    ) -> dict[str, Any]:
        """
        Verify full integrity of the local hash-chained JSONL ledger.

        Detects modified entries, invalid hashes, broken prev_chain_hash links,
        reordered entries, deleted entries, and duplicate event_uids.
        """
        errors: list[str] = []
        entries_by_uid: dict[str, dict[str, Any]] = {}

        if not self.ledger_path.is_file():
            if session is not None:
                db_sim_count = (
                    session.query(BlockchainRecord)
                    .filter(BlockchainRecord.registration_status == "local_simulated")
                    .count()
                )
                if db_sim_count > 0:
                    errors.append(
                        f"Ledger file missing while {db_sim_count} local_simulated "
                        "records exist in database."
                    )
            return {
                "valid": len(errors) == 0,
                "total_entries": 0,
                "errors": errors,
                "entries_by_uid": entries_by_uid,
            }

        raw_lines = self.ledger_path.read_text(encoding="utf-8").splitlines()
        expected_prev_hash = GENESIS_PREV_HASH
        total_entries = 0

        for line_no, raw in enumerate(raw_lines, start=1):
            stripped = raw.strip()
            if not stripped:
                continue

            total_entries += 1
            try:
                entry = json.loads(stripped)
            except json.JSONDecodeError:
                errors.append(f"Line {line_no}: malformed JSON entry.")
                continue

            missing = [f for f in REQUIRED_LEDGER_FIELDS if f not in entry]
            if missing:
                errors.append(f"Line {line_no}: missing fields {missing}.")
                continue

            uid = str(entry["event_uid"])
            if uid in entries_by_uid:
                errors.append(f"Line {line_no}: duplicate event_uid '{uid}'.")

            if entry["prev_chain_hash"] != expected_prev_hash:
                errors.append(
                    f"Line {line_no} ({uid}): broken prev_chain_hash link "
                    f"(expected {expected_prev_hash[:12]}..., got "
                    f"{str(entry['prev_chain_hash'])[:12]}...)."
                )

            payload_for_hash = {
                "event_uid": entry["event_uid"],
                "event_hash": entry["event_hash"],
                "prev_chain_hash": entry["prev_chain_hash"],
                "timestamp": entry["timestamp"],
            }
            recomputed_chain = _compute_ledger_chain_hash(payload_for_hash)
            if entry["chain_hash"] != recomputed_chain:
                errors.append(
                    f"Line {line_no} ({uid}): chain_hash mismatch (entry modified)."
                )

            expected_prev_hash = entry["chain_hash"]
            entries_by_uid[uid] = entry

        if session is not None:
            db_records = (
                session.query(BlockchainRecord)
                .filter(BlockchainRecord.registration_status == "local_simulated")
                .order_by(BlockchainRecord.id.asc())
                .all()
            )
            db_uids = [r.event_uid for r in db_records]
            ledger_uids = list(entries_by_uid.keys())

            for rec in db_records:
                if rec.event_uid not in entries_by_uid:
                    errors.append(
                        f"Missing ledger entry for DB event '{rec.event_uid}'."
                    )
                else:
                    ledger_entry = entries_by_uid[rec.event_uid]
                    if ledger_entry["event_hash"] != rec.event_hash:
                        errors.append(
                            f"Event hash mismatch between DB and ledger for '{rec.event_uid}'."
                        )
                    if rec.tx_hash != f"0x{ledger_entry['chain_hash']}":
                        errors.append(
                            f"Chain reference mismatch between DB and ledger for '{rec.event_uid}'."
                        )

            # Verify ordering matches DB insertion order for shared UIDs.
            shared_ledger = [u for u in ledger_uids if u in set(db_uids)]
            shared_db = [u for u in db_uids if u in entries_by_uid]
            if shared_ledger != shared_db:
                errors.append(
                    "Ledger event ordering does not match database registration order."
                )

        return {
            "valid": len(errors) == 0,
            "total_entries": total_entries,
            "errors": errors,
            "entries_by_uid": entries_by_uid,
        }

    def register_threat_event(
        self,
        session: Session,
        threat_event_id: int,
        require_onchain: bool = False,
    ) -> BlockchainRecord:
        """Register a ThreatEvent's SHA-256 hash on-chain or in local ledger."""
        threat_event = session.get(ThreatEvent, threat_event_id)
        if threat_event is None:
            raise LookupError(f"ThreatEvent id={threat_event_id} not found.")

        existing = (
            session.query(BlockchainRecord)
            .filter(BlockchainRecord.threat_event_id == threat_event_id)
            .first()
        )
        if existing is not None and existing.registration_status in (
            "registered",
            "local_simulated",
        ):
            return existing

        event_hash = recompute_threat_event_hash(threat_event)
        w3, contract, rpc_error = self._get_web3_contract()

        if w3 is not None and contract is not None:
            try:
                accounts = w3.eth.accounts
                if not accounts:
                    raise RuntimeError("No unlocked accounts available on RPC node.")
                hash_bytes = bytes.fromhex(event_hash)
                tx_hash = contract.functions.registerEvent(
                    threat_event.event_uid,
                    hash_bytes,
                ).transact({"from": accounts[0]})
                receipt = w3.eth.wait_for_transaction_receipt(tx_hash)
                if int(receipt.get("status", 0)) != 1:
                    raise RuntimeError("On-chain transaction reverted (status != 1).")

                record = BlockchainRecord(
                    threat_event_id=threat_event.id,
                    event_uid=threat_event.event_uid,
                    event_hash=event_hash,
                    tx_hash=receipt["transactionHash"].hex(),
                    block_number=int(receipt["blockNumber"]),
                    network_name=self.network_name,
                    registration_status="registered",
                    verification_status="verified",
                    last_verified_at=datetime.now(timezone.utc),
                )
            except Exception as exc:
                record = BlockchainRecord(
                    threat_event_id=threat_event.id,
                    event_uid=threat_event.event_uid,
                    event_hash=event_hash,
                    network_name=self.network_name,
                    registration_status="failed",
                    verification_status="error",
                    error_message=str(exc),
                )
        elif require_onchain:
            record = BlockchainRecord(
                threat_event_id=threat_event.id,
                event_uid=threat_event.event_uid,
                event_hash=event_hash,
                network_name=self.network_name,
                registration_status="failed",
                verification_status="error",
                error_message=rpc_error or "On-chain node unavailable.",
            )
        else:
            local_chain_ref = self._append_local_ledger(
                threat_event.event_uid, event_hash
            )
            record = BlockchainRecord(
                threat_event_id=threat_event.id,
                event_uid=threat_event.event_uid,
                event_hash=event_hash,
                tx_hash=local_chain_ref,
                block_number=None,
                network_name="local_hash_ledger",
                registration_status="local_simulated",
                verification_status="verified",
                last_verified_at=datetime.now(timezone.utc),
                error_message=rpc_error,
            )

        session.add(record)
        session.add(
            ActivityLog(
                level="INFO" if record.registration_status != "failed" else "ERROR",
                module="blockchain_audit",
                action="register_event_hash",
                details=(
                    f"Event {threat_event.event_uid}: status={record.registration_status}, "
                    f"network={record.network_name}"
                ),
            )
        )
        session.commit()
        return record

    def verify_threat_event(
        self,
        session: Session,
        threat_event_id: int,
    ) -> dict[str, Any]:
        """Recalculate event hash and verify full chain/on-chain integrity."""
        threat_event = session.get(ThreatEvent, threat_event_id)
        if threat_event is None:
            raise LookupError(f"ThreatEvent id={threat_event_id} not found.")

        record = (
            session.query(BlockchainRecord)
            .filter(BlockchainRecord.threat_event_id == threat_event_id)
            .order_by(BlockchainRecord.id.desc())
            .first()
        )
        if record is None:
            raise LookupError(
                f"No BlockchainRecord found for ThreatEvent id={threat_event_id}."
            )

        recalculated_hash = recompute_threat_event_hash(threat_event)
        stored_hash = record.event_hash
        on_chain_checked = False
        failure_reasons: list[str] = []

        if recalculated_hash != threat_event.canonical_hash:
            failure_reasons.append("ThreatEvent canonical_hash does not match fields.")
        if recalculated_hash != stored_hash:
            failure_reasons.append("BlockchainRecord event_hash does not match recalculated hash.")

        if record.registration_status == "registered":
            w3, contract, rpc_error = self._get_web3_contract()
            if w3 is not None and contract is not None:
                exists, matches, chain_hash_bytes, _ = (
                    contract.functions.verifyEvent(
                        threat_event.event_uid,
                        bytes.fromhex(recalculated_hash),
                    ).call()
                )
                on_chain_checked = True
                stored_hash = chain_hash_bytes.hex() if exists else record.event_hash
                if not exists:
                    failure_reasons.append("Event not found on smart contract.")
                elif not matches:
                    failure_reasons.append("On-chain eventHash does not match recalculated hash.")
            else:
                record.verification_status = "error"
                record.error_message = rpc_error
                session.commit()
                return {
                    "event_uid": threat_event.event_uid,
                    "passed": False,
                    "verification_status": "error",
                    "recalculated_hash": recalculated_hash,
                    "registered_hash": stored_hash,
                    "on_chain_checked": False,
                    "error": rpc_error,
                }
        else:
            chain_report = self.verify_local_ledger_chain(session=session)
            if not chain_report["valid"]:
                failure_reasons.extend(chain_report["errors"])
            entry = chain_report["entries_by_uid"].get(threat_event.event_uid)
            if entry is None:
                failure_reasons.append(
                    f"Event '{threat_event.event_uid}' missing from local ledger."
                )
            elif entry.get("event_hash") != recalculated_hash:
                failure_reasons.append(
                    "Local ledger event_hash does not match recalculated hash."
                )

        passed = len(failure_reasons) == 0
        record.verification_status = "verified" if passed else "mismatch"
        record.last_verified_at = datetime.now(timezone.utc)
        record.error_message = "; ".join(failure_reasons) if failure_reasons else None

        session.add(
            ActivityLog(
                level="INFO" if passed else "CRITICAL",
                module="blockchain_audit",
                action="verify_event_hash",
                details=(
                    f"Event {threat_event.event_uid} integrity check: "
                    f"{record.verification_status}"
                    + (f" ({record.error_message})" if failure_reasons else "")
                ),
            )
        )
        session.commit()

        return {
            "event_uid": threat_event.event_uid,
            "passed": passed,
            "verification_status": record.verification_status,
            "recalculated_hash": recalculated_hash,
            "registered_hash": stored_hash,
            "network_name": record.network_name,
            "on_chain_checked": on_chain_checked,
            "failure_reasons": failure_reasons,
        }
